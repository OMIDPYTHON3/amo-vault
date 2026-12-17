//! Settings, sessions, storage usage, consistency verification, and storage
//! relocation endpoints.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::api::json_response;
use crate::auth::{revoke_other_sessions as auth_revoke_other_sessions, AuthContext};
use crate::consistency::verify_consistency;
use crate::error::AppError;
use crate::models::{validate_id, MessageResponse};
use crate::state::{
    clamp_cache_bytes, clamp_chunk_size, clamp_storage_ops, clamp_transcode_jobs, setting_bool,
    setting_i64, setting_string, setting_u64, AppState, MAX_CACHE_BYTES, MIN_CACHE_BYTES,
};
use crate::storage::format::{FORMAT_VERSION, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use crate::storage::manager::persist_storage_root;
use crate::storage::StorageError;
use crate::util::unix_secs;

pub const MAX_STREAMS_RANGE: (i64, i64) = (1, 64);
pub const MAX_UPLOADS_RANGE: (i64, i64) = (1, 16);

#[derive(Serialize)]
pub struct AccountSection {
    pub username: String,
    pub created_at: i64,
    pub password_changed_at: i64,
}

#[derive(Serialize)]
pub struct SecuritySection {
    pub key_version: i64,
    pub format_version: u16,
    pub vault_id: String,
    pub kdf_opslimit: i64,
    pub kdf_memlimit: i64,
    pub recovery_configured: bool,
    pub unlocked: bool,
}

#[derive(Serialize)]
pub struct StorageSection {
    pub storage_root: String,
    pub data_dir: String,
    pub cache_bytes: usize,
    pub max_concurrent_storage_ops: usize,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub blob_bytes: u64,
    pub blob_count: usize,
    pub logical_bytes: i64,
    pub file_count: i64,
}

#[derive(Serialize)]
pub struct StreamingSection {
    pub max_concurrent_streams: i64,
    pub max_concurrent_uploads: i64,
    pub default_chunk_size: u32,
    pub max_upload_size_bytes: u64,
    pub min_chunk_size: u32,
    pub max_chunk_size: u32,
}

#[derive(Serialize)]
pub struct TranscodingSection {
    pub enabled: bool,
    pub max_jobs: usize,
    pub ffmpeg_path: String,
    pub ffprobe_path: String,
    pub ffmpeg_available: bool,
    pub ffprobe_available: bool,
    pub resolved_ffmpeg_path: Option<String>,
    pub resolved_ffprobe_path: Option<String>,
}

#[derive(Serialize)]
pub struct NetworkSection {
    pub bind_address: String,
    pub cookie_secure: bool,
}

#[derive(Serialize)]
pub struct SettingsResponse {
    pub account: AccountSection,
    pub security: SecuritySection,
    pub storage: StorageSection,
    pub streaming: StreamingSection,
    pub transcoding: TranscodingSection,
    pub network: NetworkSection,
    pub theme: String,
}

// `f_blocks`/`f_bavail` are `c_ulong`: already `u64` on 64-bit targets (so the
// casts look redundant to clippy there) but `u32` on 32-bit targets, where they
// are required. Keeping the casts makes the code correct on both.
#[allow(clippy::unnecessary_cast)]
fn filesystem_stats(path: &std::path::Path) -> (u64, u64) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return (0, 0);
    };
    // statvfs is read-only and safe for a valid NUL-terminated path.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return (0, 0);
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let available = (stat.f_bavail as u64).saturating_mul(frsize);
    (total, available)
}

async fn build_settings_response(state: &Arc<AppState>) -> Result<SettingsResponse, AppError> {
    let user =
        sqlx::query("SELECT username, created_at, password_changed_at FROM users WHERE id = 1")
            .fetch_optional(&state.pool)
            .await?;
    let username = user
        .as_ref()
        .and_then(|r| r.try_get::<String, _>("username").ok())
        .unwrap_or_else(|| "admin".to_string());
    let created_at: i64 = user
        .as_ref()
        .and_then(|r| r.try_get("created_at").ok())
        .unwrap_or(0);
    let password_changed_at: i64 = user
        .as_ref()
        .and_then(|r| r.try_get("password_changed_at").ok())
        .unwrap_or(0);

    let config_row = sqlx::query(
        "SELECT vault_id, kdf_opslimit, kdf_memlimit, key_version FROM encryption_config WHERE id = 1",
    )
    .fetch_optional(&state.pool)
    .await?;
    let vault_id = config_row
        .as_ref()
        .and_then(|r| r.try_get::<String, _>("vault_id").ok())
        .unwrap_or_default();
    let kdf_opslimit: i64 = config_row
        .as_ref()
        .and_then(|r| r.try_get("kdf_opslimit").ok())
        .unwrap_or(0);
    let kdf_memlimit: i64 = config_row
        .as_ref()
        .and_then(|r| r.try_get("kdf_memlimit").ok())
        .unwrap_or(0);
    let key_version: i64 = config_row
        .as_ref()
        .and_then(|r| r.try_get("key_version").ok())
        .unwrap_or(1);

    let cache_bytes = clamp_cache_bytes(
        setting_i64(
            &state.pool,
            "chunk_cache_bytes",
            state.storage.cache_bytes() as i64,
        )
        .await,
    );
    let max_storage_ops = clamp_storage_ops(
        setting_i64(
            &state.pool,
            "max_concurrent_storage_ops",
            state.storage.max_concurrent_ops() as i64,
        )
        .await,
    );
    let default_chunk_size = clamp_chunk_size(
        setting_i64(
            &state.pool,
            "default_chunk_size",
            crate::storage::format::DEFAULT_CHUNK_SIZE as i64,
        )
        .await,
    );
    let max_streams = setting_i64(&state.pool, "max_concurrent_streams", 4)
        .await
        .clamp(MAX_STREAMS_RANGE.0, MAX_STREAMS_RANGE.1);
    let max_uploads = setting_i64(&state.pool, "max_concurrent_uploads", 2)
        .await
        .clamp(MAX_UPLOADS_RANGE.0, MAX_UPLOADS_RANGE.1);
    let max_upload_size_bytes = setting_u64(&state.pool, "max_upload_size_bytes", 0).await;
    let transcoding_enabled = setting_bool(&state.pool, "transcoding_enabled", false).await;
    let max_transcode_jobs = clamp_transcode_jobs(
        setting_i64(
            &state.pool,
            "max_transcode_jobs",
            state.media.max_jobs() as i64,
        )
        .await,
    );
    let ffmpeg_path = setting_string(&state.pool, "ffmpeg_path", String::new()).await;
    let ffprobe_path = setting_string(&state.pool, "ffprobe_path", String::new()).await;
    let bind_address = setting_string(
        &state.pool,
        "bind_address",
        state.config.bind_default.clone(),
    )
    .await;
    let theme = setting_string(&state.pool, "theme", "dark".to_string()).await;
    let theme = if matches!(theme.as_str(), "dark" | "light" | "system") {
        theme
    } else {
        "dark".to_string()
    };

    let storage = Arc::clone(&state.storage);
    let storage_task = Arc::clone(&storage);
    let (blob_bytes, blob_count) = storage
        .run_bounded(move || storage_task.disk_usage())
        .await
        .map_err(|e| AppError::internal("storage usage", e))?;
    let logical_bytes: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM files")
        .fetch_one(&state.pool)
        .await?;
    let file_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&state.pool)
        .await?;
    let root = state.storage.root();
    let (disk_total_bytes, disk_available_bytes) = filesystem_stats(&root);
    let tool_status = state.media.tool_status(&state.pool).await?;

    Ok(SettingsResponse {
        account: AccountSection {
            username,
            created_at,
            password_changed_at,
        },
        security: SecuritySection {
            key_version,
            format_version: FORMAT_VERSION,
            vault_id,
            kdf_opslimit,
            kdf_memlimit,
            recovery_configured: true,
            unlocked: state.vault.is_unlocked(),
        },
        storage: StorageSection {
            storage_root: root.display().to_string(),
            data_dir: state.config.data_dir.display().to_string(),
            cache_bytes,
            max_concurrent_storage_ops: max_storage_ops,
            disk_total_bytes,
            disk_available_bytes,
            blob_bytes,
            blob_count,
            logical_bytes,
            file_count,
        },
        streaming: StreamingSection {
            max_concurrent_streams: max_streams,
            max_concurrent_uploads: max_uploads,
            default_chunk_size,
            max_upload_size_bytes,
            min_chunk_size: MIN_CHUNK_SIZE,
            max_chunk_size: MAX_CHUNK_SIZE,
        },
        transcoding: TranscodingSection {
            enabled: transcoding_enabled,
            max_jobs: max_transcode_jobs,
            ffmpeg_path,
            ffprobe_path,
            ffmpeg_available: tool_status.ffmpeg_available,
            ffprobe_available: tool_status.ffprobe_available,
            resolved_ffmpeg_path: tool_status.ffmpeg_path,
            resolved_ffprobe_path: tool_status.ffprobe_path,
        },
        network: NetworkSection {
            bind_address,
            cookie_secure: state.config.cookie_secure,
        },
        theme,
    })
}

pub async fn get_settings(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let body = build_settings_response(&state).await?;
    Ok(json_response(StatusCode::OK, &body))
}

#[derive(Deserialize)]
pub struct UpdateSettingsRequest {
    pub cache_bytes: Option<i64>,
    pub max_concurrent_storage_ops: Option<i64>,
    pub max_concurrent_streams: Option<i64>,
    pub max_concurrent_uploads: Option<i64>,
    pub default_chunk_size: Option<i64>,
    pub max_upload_size_bytes: Option<i64>,
    pub transcoding_enabled: Option<bool>,
    pub max_transcode_jobs: Option<i64>,
    pub ffmpeg_path: Option<String>,
    pub ffprobe_path: Option<String>,
    pub bind_address: Option<String>,
    pub theme: Option<String>,
}

fn validate_tool_path(value: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.len() > 512 {
        return Err(AppError::BadRequest(
            "Tool path is too long (maximum 512 bytes).".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err(AppError::BadRequest(
            "Tool path contains invalid characters.".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_bind_address(value: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(AppError::BadRequest(
            "Bind address must be a non-empty host:port string.".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Bind address contains invalid characters.".into(),
        ));
    }
    // Accept IPv4/IPv6 socket addresses; hostnames are accepted only if they
    // parse as a socket address without DNS resolution to avoid network I/O.
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.split_once("]:"))
        .map(|(host, port)| format!("[{host}]:{port}"))
        .unwrap_or_else(|| trimmed.to_string());
    candidate
        .parse::<std::net::SocketAddr>()
        .map(|_| trimmed.to_string())
        .map_err(|_| {
            AppError::BadRequest(
                "Bind address must be an IP:port such as 127.0.0.1:8090 or [::1]:8090.".into(),
            )
        })
}

pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Response, AppError> {
    // Validate everything before writing anything.
    if let Some(v) = req.cache_bytes {
        if !(MIN_CACHE_BYTES as i64..=MAX_CACHE_BYTES as i64).contains(&v) {
            return Err(AppError::BadRequest(format!(
                "Chunk cache limit must be between {} and {} bytes.",
                MIN_CACHE_BYTES, MAX_CACHE_BYTES
            )));
        }
    }
    if let Some(v) = req.max_concurrent_storage_ops {
        if !(crate::state::MIN_MAX_STORAGE_OPS as i64..=crate::state::MAX_MAX_STORAGE_OPS as i64)
            .contains(&v)
        {
            return Err(AppError::BadRequest(format!(
                "Concurrent storage operations must be between {} and {}.",
                crate::state::MIN_MAX_STORAGE_OPS,
                crate::state::MAX_MAX_STORAGE_OPS
            )));
        }
    }
    if let Some(v) = req.max_concurrent_streams {
        if !(MAX_STREAMS_RANGE.0..=MAX_STREAMS_RANGE.1).contains(&v) {
            return Err(AppError::BadRequest(
                "Concurrent streams must be between 1 and 64.".into(),
            ));
        }
    }
    if let Some(v) = req.max_concurrent_uploads {
        if !(MAX_UPLOADS_RANGE.0..=MAX_UPLOADS_RANGE.1).contains(&v) {
            return Err(AppError::BadRequest(
                "Concurrent uploads must be between 1 and 16.".into(),
            ));
        }
    }
    if let Some(v) = req.default_chunk_size {
        if !(MIN_CHUNK_SIZE as i64..=MAX_CHUNK_SIZE as i64).contains(&v) {
            return Err(AppError::BadRequest(format!(
                "Default chunk size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes."
            )));
        }
    }
    if let Some(v) = req.max_upload_size_bytes {
        if v < 0 {
            return Err(AppError::BadRequest(
                "Maximum upload size must not be negative.".into(),
            ));
        }
        if v > 100 * 1024 * 1024 * 1024 * 1024 {
            return Err(AppError::BadRequest(
                "Maximum upload size is unreasonably large.".into(),
            ));
        }
    }
    if let Some(v) = req.max_transcode_jobs {
        if !(crate::state::MIN_MAX_TRANSCODE_JOBS as i64
            ..=crate::state::MAX_MAX_TRANSCODE_JOBS as i64)
            .contains(&v)
        {
            return Err(AppError::BadRequest(format!(
                "Concurrent transcode jobs must be between {} and {}.",
                crate::state::MIN_MAX_TRANSCODE_JOBS,
                crate::state::MAX_MAX_TRANSCODE_JOBS
            )));
        }
    }
    let ffmpeg_path = match req.ffmpeg_path.as_deref() {
        Some(v) => Some(validate_tool_path(v)?),
        None => None,
    };
    let ffprobe_path = match req.ffprobe_path.as_deref() {
        Some(v) => Some(validate_tool_path(v)?),
        None => None,
    };
    let bind_address = match req.bind_address.as_deref() {
        Some(v) => Some(validate_bind_address(v)?),
        None => None,
    };
    if let Some(theme) = req.theme.as_deref() {
        if !matches!(theme, "dark" | "light" | "system") {
            return Err(AppError::BadRequest(
                "Theme must be dark, light, or system.".into(),
            ));
        }
    }

    let pool = &state.pool;
    if let Some(v) = req.cache_bytes {
        crate::db::set_setting(pool, "chunk_cache_bytes", &v.to_string()).await?;
        state.storage.set_cache_bytes(v as usize);
    }
    if let Some(v) = req.max_concurrent_storage_ops {
        crate::db::set_setting(pool, "max_concurrent_storage_ops", &v.to_string()).await?;
        state.storage.set_max_concurrent_ops(v as usize);
    }
    if let Some(v) = req.max_concurrent_streams {
        crate::db::set_setting(pool, "max_concurrent_streams", &v.to_string()).await?;
    }
    if let Some(v) = req.max_concurrent_uploads {
        crate::db::set_setting(pool, "max_concurrent_uploads", &v.to_string()).await?;
    }
    if let Some(v) = req.default_chunk_size {
        crate::db::set_setting(pool, "default_chunk_size", &v.to_string()).await?;
    }
    if let Some(v) = req.max_upload_size_bytes {
        crate::db::set_setting(pool, "max_upload_size_bytes", &v.to_string()).await?;
    }
    if let Some(v) = req.transcoding_enabled {
        crate::db::set_setting(
            pool,
            "transcoding_enabled",
            if v { "true" } else { "false" },
        )
        .await?;
    }
    if let Some(v) = req.max_transcode_jobs {
        crate::db::set_setting(pool, "max_transcode_jobs", &v.to_string()).await?;
        state.media.set_max_jobs(v as usize);
    }
    if let Some(v) = ffmpeg_path {
        crate::db::set_setting(pool, "ffmpeg_path", &v).await?;
    }
    if let Some(v) = ffprobe_path {
        crate::db::set_setting(pool, "ffprobe_path", &v).await?;
    }
    if let Some(v) = bind_address {
        crate::db::set_setting(pool, "bind_address", &v).await?;
    }
    if let Some(v) = req.theme.as_deref() {
        crate::db::set_setting(pool, "theme", v).await?;
    }
    let body = build_settings_response(&state).await?;
    Ok(json_response(StatusCode::OK, &body))
}

#[derive(Serialize)]
pub struct SessionItem {
    pub id: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub idle_expires_at: i64,
    pub user_agent: Option<String>,
    pub is_current: bool,
    pub active: bool,
}

#[derive(Serialize)]
pub struct SessionListResponse {
    pub items: Vec<SessionItem>,
}

pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Response, AppError> {
    let now = unix_secs();
    let rows = sqlx::query(
        "SELECT id, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, user_agent
         FROM sessions
         ORDER BY (revoked_at IS NULL AND expires_at > ? AND idle_expires_at > ?) DESC, last_seen_at DESC
         LIMIT 100",
    )
    .bind(now)
    .bind(now)
    .fetch_all(&state.pool)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id")?;
        let revoked_at: Option<i64> = row.try_get("revoked_at")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        let idle_expires_at: i64 = row.try_get("idle_expires_at")?;
        let active = revoked_at.is_none() && now < expires_at && now < idle_expires_at;
        items.push(SessionItem {
            is_current: id == ctx.session_id,
            id,
            created_at: row.try_get("created_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            expires_at,
            idle_expires_at,
            user_agent: row.try_get("user_agent")?,
            active,
        });
    }
    Ok(json_response(
        StatusCode::OK,
        &SessionListResponse { items },
    ))
}

pub async fn revoke_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    if id == ctx.session_id {
        return Err(AppError::BadRequest(
            "Use Sign out to end the current session.".into(),
        ));
    }
    let result =
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(unix_secs())
            .bind(&id)
            .execute(&state.pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Session revoked."),
    ))
}

pub async fn revoke_other_sessions(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Response, AppError> {
    let revoked = auth_revoke_other_sessions(&state.pool, &ctx.session_id).await?;
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({ "revoked": revoked }),
    ))
}

#[derive(Serialize)]
pub struct AboutResponse {
    pub name: &'static str,
    pub version: &'static str,
    pub format_version: u16,
    pub started_at: i64,
    pub uptime_seconds: i64,
    pub arch: &'static str,
    pub os: &'static str,
    pub data_dir: String,
    pub storage_root: String,
    pub ffmpeg: crate::media::ffmpeg::ToolStatus,
}

pub async fn about(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let tool_status = state.media.tool_status(&state.pool).await?;
    let now = unix_secs();
    Ok(json_response(
        StatusCode::OK,
        &AboutResponse {
            name: "amo-vault",
            version: env!("CARGO_PKG_VERSION"),
            format_version: FORMAT_VERSION,
            started_at: state.started_at,
            uptime_seconds: (now - state.started_at).max(0),
            arch: std::env::consts::ARCH,
            os: std::env::consts::OS,
            data_dir: state.config.data_dir.display().to_string(),
            storage_root: state.storage.root().display().to_string(),
            ffmpeg: tool_status,
        },
    ))
}

#[derive(Deserialize)]
pub struct VerifyQuery {
    pub deep: Option<String>,
}

pub async fn verify_storage(
    State(state): State<Arc<AppState>>,
    Query(q): Query<VerifyQuery>,
) -> Result<Response, AppError> {
    let master = state.vault.master_key()?;
    let deep = matches!(
        q.deep.as_deref(),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    );
    let report = verify_consistency(&state, &master, deep).await?;
    Ok(json_response(StatusCode::OK, &report))
}

#[derive(Serialize)]
pub struct StorageUsageResponse {
    pub storage_root: String,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub blob_bytes: u64,
    pub blob_count: usize,
    pub logical_bytes: i64,
    pub file_count: i64,
    pub folder_count: i64,
    pub active_uploads: i64,
    pub encrypted_bytes: i64,
}

pub async fn storage_usage(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let storage = Arc::clone(&state.storage);
    let storage_task = Arc::clone(&storage);
    let (blob_bytes, blob_count) = storage
        .run_bounded(move || storage_task.disk_usage())
        .await
        .map_err(|e| AppError::internal("storage usage", e))?;
    let logical_bytes: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM files")
        .fetch_one(&state.pool)
        .await?;
    // Only rows that are actually encrypted on disk count: library files still
    // marked `plaintext` store no ciphertext, and app-managed legacy rows are
    // always encrypted blobs.
    let encrypted_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(encrypted_size), 0) FROM files
         WHERE managed_physical = 1 OR encryption_state = 'encrypted'",
    )
    .fetch_one(&state.pool)
    .await?;
    let file_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&state.pool)
        .await?;
    let folder_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM folders")
        .fetch_one(&state.pool)
        .await?;
    let active_uploads: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM upload_sessions WHERE expires_at > ? AND status = 'uploading'",
    )
    .bind(unix_secs())
    .fetch_one(&state.pool)
    .await?;
    let root = state.storage.root();
    let (disk_total_bytes, disk_available_bytes) = filesystem_stats(&root);
    Ok(json_response(
        StatusCode::OK,
        &StorageUsageResponse {
            storage_root: root.display().to_string(),
            disk_total_bytes,
            disk_available_bytes,
            blob_bytes,
            blob_count,
            logical_bytes,
            file_count,
            folder_count,
            active_uploads,
            encrypted_bytes,
        },
    ))
}

#[derive(Deserialize)]
pub struct RelocateRequest {
    pub path: String,
}

/// Count files under a directory tree (bounded) to detect a non-empty target.
fn directory_has_files(root: &std::path::Path, limit: usize) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > limit {
                return true;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() {
                return true;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    false
}

pub async fn relocate_storage(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RelocateRequest>,
) -> Result<Response, AppError> {
    // Exclusive key-operation guard + no active streams/uploads (best effort
    // check; active requests holding read locks are drained by write lock).
    let _guard = state.key_lock.write().await;
    let trimmed = req.path.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.contains('\0') {
        return Err(AppError::BadRequest("Storage path is invalid.".into()));
    }
    let new_path = PathBuf::from(trimmed);
    if !new_path.is_absolute() {
        return Err(AppError::BadRequest(
            "Storage location must be an absolute path.".into(),
        ));
    }
    let active_streams = state
        .active_streams
        .load(std::sync::atomic::Ordering::SeqCst);
    let active_uploads = state
        .active_uploads
        .load(std::sync::atomic::Ordering::SeqCst);
    if active_streams > 0 || active_uploads > 0 {
        return Err(AppError::Conflict(
            "Wait for active streams and uploads to finish before relocating storage.".into(),
        ));
    }
    if new_path.exists() && !new_path.is_dir() {
        return Err(AppError::BadRequest(
            "Storage location exists and is not a directory.".into(),
        ));
    }
    if new_path.exists() && directory_has_files(&new_path, 1024) {
        return Err(AppError::Conflict(
            "Target storage directory is not empty. Choose an empty or new directory.".into(),
        ));
    }
    let old_root = state.storage.root();
    let old_canonical = std::fs::canonicalize(&old_root).unwrap_or_else(|_| old_root.clone());
    if new_path == old_root || new_path == old_canonical {
        let body = build_settings_response(&state).await?;
        return Ok(json_response(StatusCode::OK, &body));
    }
    let storage = Arc::clone(&state.storage);
    let new_for_blocking = new_path.clone();
    let old_root_clone = old_root.clone();
    let moved = tokio::task::spawn_blocking(move || -> Result<PathBuf, StorageError> {
        storage.relocate_root(&new_for_blocking)
    })
    .await
    .map_err(|e| AppError::internal("relocate storage task", e))?;
    let moved_root = match moved {
        Ok(old) => old,
        Err(e) => return Err(AppError::from(e)),
    };
    let data_dir = state.config.data_dir.clone();
    let active_root = state.storage.root();
    let pointer_root = active_root.clone();
    let persist_result =
        tokio::task::spawn_blocking(move || persist_storage_root(&data_dir, &pointer_root))
            .await
            .map_err(|e| AppError::internal("persist storage pointer task", e))?;
    if let Err(io_err) = persist_result {
        // Try to roll back to the old root so runtime and persisted pointer do
        // not diverge across a restart.
        tracing::error!(error = %io_err, "failed to persist new storage root pointer; rolling back relocation");
        let storage = Arc::clone(&state.storage);
        let _ = tokio::task::spawn_blocking(move || storage.relocate_root(&old_root_clone)).await;
        return Err(AppError::internal("persist storage pointer", io_err));
    }
    tracing::info!(
        old_root = %moved_root.display(),
        new_root = %state.storage.root().display(),
        "encrypted storage relocated"
    );
    let body = build_settings_response(&state).await?;
    Ok(json_response(StatusCode::OK, &body))
}

// Keep unused imports referenced for future settings fields without warnings.
#[allow(dead_code)]
fn _unused_marker() {
    let _ = |r: Response| r.into_response();
}
