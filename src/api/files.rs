//! Files, folders, metadata, thumbnails, subtitles, streaming, and transcoding
//! endpoints.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::api::json_response;
use crate::crypto::keys::decrypt_thumbnail;
use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::library::{
    assert_name_available, build_file_item, build_file_items, decrypt_row_name, encrypt_row_name,
    folder_breadcrumbs, folder_is_descendant_of, get_file_item, get_file_row, list_all_file_rows,
    list_child_folders, list_favorite_file_rows, list_folder_file_rows, list_recent_file_rows,
    record_playback, require_folder, unwrap_file_dek, FileItem, FileRow, FolderItem,
};
use crate::media::{srt_to_vtt, StreamInfo};
use crate::media_open::open_media_source;
use crate::models::{optional_id, validate_id, validate_name, MessageResponse};
use crate::pipeline::{store_encrypted_thumbnail, thumbnail_kind_for_media};
use crate::state::{setting_bool, setting_i64, AppState};
use crate::storage::format::FORMAT_VERSION;
use crate::stream::{parse_range_header, source_range_stream, ByteRange, RangeParseError};
use crate::util::unix_secs;
use crate::vault::Vault;

// ---------------------------------------------------------------------------
// Counter guards for resource limits
// ---------------------------------------------------------------------------

pub struct CounterGuard {
    counter: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn try_enter(
    counter: &Arc<std::sync::atomic::AtomicUsize>,
    max: usize,
) -> Result<CounterGuard, AppError> {
    use std::sync::atomic::Ordering;
    loop {
        let current = counter.load(Ordering::SeqCst);
        if current >= max.max(1) {
            return Err(AppError::TooManyRequests {
                retry_after_secs: 1,
            });
        }
        if counter
            .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Ok(CounterGuard {
                counter: Arc::clone(counter),
            });
        }
    }
}

async fn delete_blob_best_effort(state: &Arc<AppState>, storage_id: String) {
    let mgr = Arc::clone(&state.storage);
    let result = state
        .storage
        .run_bounded(move || mgr.delete_blob(&storage_id))
        .await;
    if let Err(e) = result {
        tracing::warn!(error = %e, "failed to delete encrypted blob after row removal; startup reconcile will clean it");
    }
}

async fn discard_staging_best_effort(state: &Arc<AppState>, upload_id: String) {
    let mgr = Arc::clone(&state.storage);
    if let Err(e) = state
        .storage
        .run_bounded(move || mgr.discard_staging(&upload_id))
        .await
    {
        tracing::warn!(error = %e, "failed to discard upload staging file");
    }
}

// ---------------------------------------------------------------------------
// Folders
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FolderQuery {
    pub parent_id: Option<String>,
}

#[derive(Serialize)]
pub struct BreadcrumbItem {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
pub struct FolderListing {
    pub folder_id: Option<String>,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub folders: Vec<FolderItem>,
    pub files: Vec<FileItem>,
}

pub async fn list_folder(
    State(state): State<Arc<AppState>>,
    Query(q): Query<FolderQuery>,
) -> Result<Response, AppError> {
    let parent_id = optional_id(q.parent_id.as_deref())?.map(str::to_owned);
    let master = state.vault.master_key()?;
    require_folder(&state.pool, parent_id.as_deref()).await?;
    let breadcrumbs_raw = folder_breadcrumbs(&state.pool, &master, parent_id.as_deref()).await?;
    let breadcrumbs = breadcrumbs_raw
        .into_iter()
        .map(|(id, name)| BreadcrumbItem { id, name })
        .collect();
    let folders = list_child_folders(&state.pool, &master, parent_id.as_deref()).await?;
    let rows = list_folder_file_rows(&state.pool, parent_id.as_deref()).await?;
    let files = build_file_items(&state.pool, &master, &rows).await?;
    Ok(json_response(
        StatusCode::OK,
        &FolderListing {
            folder_id: parent_id,
            breadcrumbs,
            folders,
            files,
        },
    ))
}

#[derive(Deserialize)]
pub struct CreateFolderRequest {
    pub name: String,
    pub parent_id: Option<String>,
}

pub async fn create_folder(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateFolderRequest>,
) -> Result<Response, AppError> {
    validate_name(&req.name)?;
    let parent_id = optional_id(req.parent_id.as_deref())?.map(str::to_owned);
    require_folder(&state.pool, parent_id.as_deref()).await?;
    let master = state.vault.master_key()?;
    assert_name_available(&state.pool, &master, parent_id.as_deref(), &req.name, None).await?;
    let id = crate::crypto::random_hex(16)?;
    let name_enc = encrypt_row_name(&master, "folder", &id, &req.name).await?;
    let now = unix_secs();
    sqlx::query(
        "INSERT INTO folders (id, parent_id, name_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&parent_id)
    .bind(&name_enc)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;
    let item = FolderItem {
        id,
        name: req.name,
        parent_id,
        created_at: now,
        updated_at: now,
        library_id: None,
        encryption_state: "plaintext".into(),
        missing: false,
    };
    Ok(json_response(StatusCode::CREATED, &item))
}

async fn fetch_folder_item(
    state: &AppState,
    master: &[u8; KEY_LEN],
    folder_id: &str,
) -> Result<FolderItem, AppError> {
    let row = sqlx::query(
        "SELECT id, parent_id, name_enc, created_at, updated_at, library_id, encryption_state, missing
         FROM folders WHERE id = ?",
    )
    .bind(folder_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let name_enc: Vec<u8> = row.try_get("name_enc")?;
    Ok(FolderItem {
        id: row.try_get("id")?,
        name: decrypt_row_name(master, "folder", folder_id, &name_enc).await?,
        parent_id: row.try_get("parent_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        library_id: row.try_get("library_id").unwrap_or(None),
        encryption_state: row
            .try_get("encryption_state")
            .unwrap_or_else(|_| "plaintext".to_string()),
        missing: row.try_get::<i64, _>("missing").unwrap_or(0) != 0,
    })
}

#[derive(Deserialize)]
pub struct RenameRequest {
    pub name: String,
}

pub async fn rename_folder(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<RenameRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    validate_name(&req.name)?;
    let master = state.vault.master_key()?;
    let row = sqlx::query("SELECT parent_id, library_id FROM folders WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let parent_id: Option<String> = row.try_get("parent_id")?;
    let library_id: Option<String> = row.try_get("library_id")?;
    assert_name_available(
        &state.pool,
        &master,
        parent_id.as_deref(),
        &req.name,
        Some(("folder", &id)),
    )
    .await?;
    if library_id.is_some() {
        // Rename the real directory first; the DB follows only on success.
        crate::fsops::rename_folder(&state, &master, &id, &req.name).await?;
    } else {
        let name_enc = encrypt_row_name(&master, "folder", &id, &req.name).await?;
        let now = unix_secs();
        sqlx::query("UPDATE folders SET name_enc = ?, updated_at = ? WHERE id = ?")
            .bind(&name_enc)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    let item = fetch_folder_item(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &item))
}

#[derive(Deserialize)]
pub struct MoveRequest {
    pub parent_id: Option<String>,
    pub folder_id: Option<String>,
}

pub async fn move_folder(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<MoveRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let new_parent = optional_id(req.parent_id.as_deref())?.map(str::to_owned);
    let master = state.vault.master_key()?;
    let item = fetch_folder_item(&state, &master, &id).await?;
    require_folder(&state.pool, new_parent.as_deref()).await?;
    if let Some(target) = &new_parent {
        if target == &id || folder_is_descendant_of(&state.pool, &id, target).await? {
            return Err(AppError::BadRequest(
                "A folder cannot be moved inside itself or its own subtree.".into(),
            ));
        }
    }
    assert_name_available(
        &state.pool,
        &master,
        new_parent.as_deref(),
        &item.name,
        Some(("folder", &id)),
    )
    .await?;
    let library_id: Option<String> =
        sqlx::query_scalar("SELECT library_id FROM folders WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    if let Some(library_id) = library_id {
        let target_library: Option<String> = match new_parent.as_deref() {
            Some(pid) => sqlx::query_scalar("SELECT library_id FROM folders WHERE id = ?")
                .bind(pid)
                .fetch_optional(&state.pool)
                .await?
                .flatten(),
            None => None,
        };
        if target_library.as_deref() != Some(library_id.as_str()) {
            return Err(AppError::BadRequest(
                "Folders must stay inside their own library. Use the matching library root.".into(),
            ));
        }
        crate::fsops::move_folder(&state, &master, &id, new_parent.as_deref(), None).await?;
    } else {
        let now = unix_secs();
        sqlx::query("UPDATE folders SET parent_id = ?, updated_at = ? WHERE id = ?")
            .bind(&new_parent)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    let updated = fetch_folder_item(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &updated))
}

#[derive(Deserialize)]
pub struct DeleteFolderQuery {
    pub recursive: Option<bool>,
}

pub async fn delete_folder(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<DeleteFolderQuery>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let recursive = q.recursive.unwrap_or(false);
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    if exists == 0 {
        return Err(AppError::NotFound);
    }
    if !recursive {
        let child_folders: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE parent_id = ?")
                .bind(&id)
                .fetch_one(&state.pool)
                .await?;
        let files: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE folder_id = ?")
            .bind(&id)
            .fetch_one(&state.pool)
            .await?;
        let uploads: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_sessions WHERE folder_id = ?")
                .bind(&id)
                .fetch_one(&state.pool)
                .await?;
        if child_folders > 0 || files > 0 || uploads > 0 {
            return Err(AppError::Conflict(
                "Folder is not empty. Delete its contents first or use recursive delete.".into(),
            ));
        }
        sqlx::query("DELETE FROM folders WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await?;
        return Ok(json_response(
            StatusCode::OK,
            &MessageResponse::new("Folder deleted."),
        ));
    }
    let master = state.vault.master_key()?;
    let (storage_ids, staging_ids) = crate::fsops::delete_folder_tree(&state, &master, &id).await?;
    for storage_id in storage_ids {
        delete_blob_best_effort(&state, storage_id).await;
    }
    for upload_id in staging_ids {
        discard_staging_best_effort(&state, upload_id).await;
    }
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Folder deleted."),
    ))
}

// ---------------------------------------------------------------------------
// Files listing and CRUD
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ListFilesQuery {
    pub folder_id: Option<String>,
    pub library: Option<String>,
    pub kind: Option<String>,
    pub q: Option<String>,
    pub favorite: Option<bool>,
    pub recent: Option<bool>,
    pub in_progress: Option<bool>,
    pub sort: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Serialize)]
pub struct FileListResponse {
    pub items: Vec<FileItem>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

fn sort_files(items: &mut [FileItem], sort: &str) {
    match sort {
        "name_asc" => items.sort_by_key(|a| a.name.to_lowercase()),
        "name_desc" => items.sort_by_key(|a| std::cmp::Reverse(a.name.to_lowercase())),
        "size_asc" => items.sort_by_key(|a| a.size_bytes),
        "size_desc" => items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes)),
        "created_asc" => items.sort_by_key(|a| a.created_at),
        "created_desc" => items.sort_by_key(|a| std::cmp::Reverse(a.created_at)),
        "updated_desc" => items.sort_by_key(|a| std::cmp::Reverse(a.updated_at)),
        "recent" => items.sort_by(|a, b| {
            b.last_played_at
                .unwrap_or(0)
                .cmp(&a.last_played_at.unwrap_or(0))
        }),
        _ => items.sort_by_key(|a| std::cmp::Reverse(a.created_at)),
    }
}

pub async fn list_files(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListFilesQuery>,
) -> Result<Response, AppError> {
    let folder_id = optional_id(q.folder_id.as_deref())?.map(str::to_owned);
    if let Some(kind) = q.kind.as_deref() {
        if !["video", "audio", "image", "subtitle", "other"].contains(&kind) {
            return Err(AppError::BadRequest("Invalid media kind filter.".into()));
        }
    }
    if let Some(library) = q.library.as_deref() {
        if !["movies", "tv", "videos", "music", "photos", "files"].contains(&library) {
            return Err(AppError::BadRequest("Invalid library filter.".into()));
        }
    }
    let master = state.vault.master_key()?;
    if folder_id.is_some() {
        require_folder(&state.pool, folder_id.as_deref()).await?;
    }
    let rows = if let Some(fid) = folder_id.as_deref() {
        list_folder_file_rows(&state.pool, Some(fid)).await?
    } else if q.favorite == Some(true) {
        list_favorite_file_rows(&state.pool).await?
    } else if q.recent == Some(true) {
        list_recent_file_rows(&state.pool, 500).await?
    } else {
        list_all_file_rows(&state.pool).await?
    };
    let mut items = build_file_items(&state.pool, &master, &rows).await?;

    if let Some(library) = q.library.as_deref() {
        items.retain(|item| item.library == library);
    }
    if let Some(kind) = q.kind.as_deref() {
        items.retain(|item| item.media_kind == kind);
    }
    if q.favorite == Some(true) {
        items.retain(|item| item.is_favorite);
    }
    if q.recent == Some(true) {
        items.retain(|item| item.last_played_at.is_some());
    }
    if q.in_progress == Some(true) {
        items.retain(|item| {
            let pos = item.progress_ms.unwrap_or(0);
            let dur = item.duration_ms.unwrap_or(0);
            pos > 0 && (dur <= 0 || pos < dur * 95 / 100)
        });
    }
    if let Some(query) = q.q.as_deref() {
        let needle = query.trim().to_lowercase();
        if !needle.is_empty() {
            if needle.len() > 128 {
                return Err(AppError::BadRequest("Search query is too long.".into()));
            }
            items.retain(|item| item.name.to_lowercase().contains(&needle));
        }
    }
    let sort = q.sort.clone().unwrap_or_else(|| {
        if q.recent == Some(true) {
            "recent".to_string()
        } else {
            "created_desc".to_string()
        }
    });
    sort_files(&mut items, &sort);
    let total = items.len();
    let limit = q.limit.unwrap_or(200).clamp(1, 1000) as usize;
    let offset = q.offset.unwrap_or(0) as usize;
    let page: Vec<FileItem> = items.into_iter().skip(offset).take(limit).collect();
    Ok(json_response(
        StatusCode::OK,
        &FileListResponse {
            items: page,
            total,
            limit,
            offset,
        },
    ))
}

#[derive(Serialize, Clone)]
pub struct MediaMetadataDto {
    pub container: Option<String>,
    pub video_codec: Option<String>,
    pub audio_codec: Option<String>,
    pub duration_ms: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub bit_rate: Option<i64>,
    pub video_streams: Vec<StreamInfo>,
    pub audio_streams: Vec<StreamInfo>,
    pub subtitle_streams: Vec<StreamInfo>,
    pub browser_compatible: bool,
    pub compatibility_reason: Option<String>,
    pub probed_at: i64,
}

#[derive(Serialize, Clone)]
pub struct SubtitleTrack {
    pub id: String,
    pub label: String,
    pub language: Option<String>,
    pub source: &'static str,
    pub format: Option<String>,
}

#[derive(Serialize)]
pub struct FileDetail {
    pub file: FileItem,
    pub metadata: Option<MediaMetadataDto>,
    pub subtitles: Vec<SubtitleTrack>,
}

pub async fn metadata_dto_for_file(
    pool: &sqlx::SqlitePool,
    file_id: &str,
) -> Result<Option<MediaMetadataDto>, AppError> {
    let row = sqlx::query(
        "SELECT container, video_codec, audio_codec, duration_ms, width, height, bit_rate,
                video_streams_json, audio_streams_json, subtitle_streams_json,
                browser_compatible, compatibility_reason, probed_at
         FROM media_metadata WHERE file_id = ?",
    )
    .bind(file_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let parse_streams =
        |s: String| -> Vec<StreamInfo> { serde_json::from_str(&s).unwrap_or_default() };
    Ok(Some(MediaMetadataDto {
        container: row.try_get("container")?,
        video_codec: row.try_get("video_codec")?,
        audio_codec: row.try_get("audio_codec")?,
        duration_ms: row.try_get("duration_ms")?,
        width: row.try_get("width")?,
        height: row.try_get("height")?,
        bit_rate: row.try_get("bit_rate")?,
        video_streams: parse_streams(row.try_get("video_streams_json")?),
        audio_streams: parse_streams(row.try_get("audio_streams_json")?),
        subtitle_streams: parse_streams(row.try_get("subtitle_streams_json")?),
        browser_compatible: row.try_get::<i64, _>("browser_compatible")? != 0,
        compatibility_reason: row.try_get("compatibility_reason")?,
        probed_at: row.try_get("probed_at")?,
    }))
}

fn strip_extension(name: &str) -> String {
    match name.rfind('.') {
        Some(idx) if idx > 0 => name[..idx].to_lowercase(),
        _ => name.to_lowercase(),
    }
}

async fn collect_subtitle_tracks(
    pool: &sqlx::SqlitePool,
    master: &[u8; KEY_LEN],
    row: &FileRow,
    item_name: &str,
    metadata: Option<&MediaMetadataDto>,
) -> Result<Vec<SubtitleTrack>, AppError> {
    let mut tracks = Vec::new();
    if matches!(row.media_kind.as_str(), "video" | "audio") {
        let video_stem = strip_extension(item_name);
        let subtitle_rows = match row.folder_id.as_deref() {
            Some(fid) => {
                sqlx::query(
                    "SELECT id, name_enc, mime_type FROM files WHERE media_kind = 'subtitle' AND folder_id = ?",
                )
                .bind(fid)
                .fetch_all(pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, name_enc, mime_type FROM files WHERE media_kind = 'subtitle' AND folder_id IS NULL",
                )
                .fetch_all(pool)
                .await?
            }
        };
        for sub in subtitle_rows {
            let sub_id: String = sub.try_get("id")?;
            let enc: Vec<u8> = sub.try_get("name_enc")?;
            let name = decrypt_row_name(master, "file", &sub_id, &enc).await?;
            if strip_extension(&name) == video_stem {
                let mime: String = sub.try_get("mime_type")?;
                let format = if mime == "text/vtt" {
                    "vtt".to_string()
                } else {
                    "srt".to_string()
                };
                tracks.push(SubtitleTrack {
                    id: format!("file-{sub_id}"),
                    label: name,
                    language: None,
                    source: "external",
                    format: Some(format),
                });
            }
        }
    }
    if let Some(meta) = metadata {
        for (idx, stream) in meta.subtitle_streams.iter().enumerate() {
            let lang = stream.language.clone();
            let codec = stream.codec.clone().unwrap_or_else(|| "text".into());
            let label = match &lang {
                Some(l) => format!("Embedded {} ({}, {})", idx + 1, l, codec),
                None => format!("Embedded {} ({})", idx + 1, codec),
            };
            tracks.push(SubtitleTrack {
                id: format!("embedded-{}", stream.index),
                label,
                language: lang,
                source: "embedded",
                format: Some("vtt".into()),
            });
        }
    }
    Ok(tracks)
}

pub async fn build_file_detail(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<FileDetail, AppError> {
    let row = get_file_row(&state.pool, file_id).await?;
    let mut cache = crate::library::FolderCache::new();
    let item = build_file_item(&state.pool, master, &row, &mut cache).await?;
    let metadata = metadata_dto_for_file(&state.pool, file_id).await?;
    let subtitles =
        collect_subtitle_tracks(&state.pool, master, &row, &item.name, metadata.as_ref()).await?;
    Ok(FileDetail {
        file: item,
        metadata,
        subtitles,
    })
}

pub async fn get_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let detail = build_file_detail(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &detail))
}

pub async fn get_file_metadata(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let detail = build_file_detail(&state, &master, &id).await?;
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "file_id": id,
            "metadata": detail.metadata,
            "subtitles": detail.subtitles,
        }),
    ))
}

pub async fn rename_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<RenameRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    validate_name(&req.name)?;
    let master = state.vault.master_key()?;
    let row = get_file_row(&state.pool, &id).await?;
    assert_name_available(
        &state.pool,
        &master,
        row.folder_id.as_deref(),
        &req.name,
        Some(("file", &id)),
    )
    .await?;
    if row.library_id.is_some() {
        crate::fsops::rename_file(&state, &master, &id, &req.name).await?;
    } else {
        let name_enc = encrypt_row_name(&master, "file", &id, &req.name).await?;
        let now = unix_secs();
        sqlx::query("UPDATE files SET name_enc = ?, updated_at = ? WHERE id = ?")
            .bind(&name_enc)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    let item = get_file_item(&state.pool, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &item))
}

pub async fn move_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<MoveRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let target = optional_id(req.folder_id.as_deref())?.map(str::to_owned);
    require_folder(&state.pool, target.as_deref()).await?;
    let master = state.vault.master_key()?;
    let row = get_file_row(&state.pool, &id).await?;
    let name = decrypt_row_name(&master, "file", &id, &row.name_enc).await?;
    assert_name_available(
        &state.pool,
        &master,
        target.as_deref(),
        &name,
        Some(("file", &id)),
    )
    .await?;
    if let Some(library_id) = row.library_id.as_deref() {
        let target_library: Option<String> = match target.as_deref() {
            Some(fid) => sqlx::query_scalar("SELECT library_id FROM folders WHERE id = ?")
                .bind(fid)
                .fetch_optional(&state.pool)
                .await?
                .flatten(),
            None => None,
        };
        if target_library.as_deref() != Some(library_id) {
            return Err(AppError::BadRequest(
                "Files must stay inside their own library. Choose a folder in the same library."
                    .into(),
            ));
        }
        crate::fsops::move_file(&state, &master, &id, target.as_deref(), None).await?;
    } else {
        let now = unix_secs();
        sqlx::query("UPDATE files SET folder_id = ?, updated_at = ? WHERE id = ?")
            .bind(&target)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    let item = get_file_item(&state.pool, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &item))
}

pub async fn delete_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let deleted = crate::fsops::delete_file(&state, &master, &id).await?;
    if let Some(storage_id) = deleted.storage_id {
        delete_blob_best_effort(&state, storage_id).await;
    }
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("File deleted."),
    ))
}

#[derive(Deserialize)]
pub struct FavoriteRequest {
    pub favorite: bool,
}

pub async fn set_favorite(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<FavoriteRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await?;
    if exists == 0 {
        return Err(AppError::NotFound);
    }
    if req.favorite {
        sqlx::query("INSERT OR IGNORE INTO favorites (file_id, created_at) VALUES (?, ?)")
            .bind(&id)
            .bind(unix_secs())
            .execute(&state.pool)
            .await?;
    } else {
        sqlx::query("DELETE FROM favorites WHERE file_id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({ "file_id": id, "is_favorite": req.favorite }),
    ))
}

#[derive(Deserialize)]
pub struct ProgressRequest {
    pub position_ms: i64,
    pub duration_ms: Option<i64>,
}

pub async fn set_progress(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ProgressRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    if req.position_ms < 0 || req.duration_ms.map(|d| d < 0).unwrap_or(false) {
        return Err(AppError::BadRequest(
            "Playback position and duration must be non-negative.".into(),
        ));
    }
    let row = sqlx::query("SELECT duration_ms FROM files WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let stored_duration: Option<i64> = row.try_get("duration_ms")?;
    let duration = req.duration_ms.or(stored_duration).unwrap_or(0);
    record_playback(&state.pool, &id, req.position_ms, duration).await?;
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "file_id": id,
            "position_ms": req.position_ms.min(if duration > 0 { duration } else { req.position_ms }),
            "duration_ms": duration,
        }),
    ))
}

#[derive(Deserialize)]
pub struct BulkRequest {
    pub action: String,
    pub file_ids: Vec<String>,
    pub folder_id: Option<String>,
}

pub async fn bulk_files(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BulkRequest>,
) -> Result<Response, AppError> {
    if req.file_ids.is_empty() || req.file_ids.len() > 500 {
        return Err(AppError::BadRequest(
            "Select between 1 and 500 files for a bulk operation.".into(),
        ));
    }
    for id in &req.file_ids {
        validate_id(id)?;
    }
    match req.action.as_str() {
        "delete" => {
            let master = state.vault.master_key()?;
            for id in &req.file_ids {
                let deleted = crate::fsops::delete_file(&state, &master, id).await?;
                if let Some(storage_id) = deleted.storage_id {
                    delete_blob_best_effort(&state, storage_id).await;
                }
            }
        }
        "move" => {
            let target = optional_id(req.folder_id.as_deref())?.map(str::to_owned);
            require_folder(&state.pool, target.as_deref()).await?;
            let master = state.vault.master_key()?;
            // Validate uniqueness for all moved files before mutating.
            let mut seen_names: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut planned: Vec<String> = Vec::new();
            for id in &req.file_ids {
                let row = get_file_row(&state.pool, id).await?;
                let name = decrypt_row_name(&master, "file", id, &row.name_enc).await?;
                assert_name_available(
                    &state.pool,
                    &master,
                    target.as_deref(),
                    &name,
                    Some(("file", id)),
                )
                .await?;
                if !seen_names.insert(name.clone()) {
                    return Err(AppError::Conflict(
                        "Two selected files share the same name; rename one before moving.".into(),
                    ));
                }
                planned.push(id.clone());
            }
            let now = unix_secs();
            let mut tx = state.pool.begin().await?;
            for id in &planned {
                sqlx::query("UPDATE files SET folder_id = ?, updated_at = ? WHERE id = ?")
                    .bind(&target)
                    .bind(now)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        "favorite" | "unfavorite" => {
            let now = unix_secs();
            for id in &req.file_ids {
                let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE id = ?")
                    .bind(id)
                    .fetch_one(&state.pool)
                    .await?;
                if exists == 0 {
                    return Err(AppError::NotFound);
                }
                if req.action == "favorite" {
                    sqlx::query(
                        "INSERT OR IGNORE INTO favorites (file_id, created_at) VALUES (?, ?)",
                    )
                    .bind(id)
                    .bind(now)
                    .execute(&state.pool)
                    .await?;
                } else {
                    sqlx::query("DELETE FROM favorites WHERE file_id = ?")
                        .bind(id)
                        .execute(&state.pool)
                        .await?;
                }
            }
        }
        _ => {
            return Err(AppError::BadRequest(
                "Unsupported bulk action. Use delete, move, favorite, or unfavorite.".into(),
            ))
        }
    }
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({ "processed": req.file_ids.len(), "action": req.action }),
    ))
}

// ---------------------------------------------------------------------------
// Thumbnails, previews
// ---------------------------------------------------------------------------

fn jpeg_response(bytes: Vec<u8>, cacheable: bool) -> Response {
    let cache = if cacheable {
        "private, max-age=3600"
    } else {
        "no-store"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, cache),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response()
}

pub async fn get_thumbnail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let stored = sqlx::query(
        "SELECT kind, encrypted FROM thumbnails WHERE file_id = ? ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(row) = stored {
        let kind: String = row.try_get("kind")?;
        let encrypted: Vec<u8> = row.try_get("encrypted")?;
        let file_dek = unwrap_file_dek(&state.pool, &master, &id).await?;
        let plain = decrypt_thumbnail(&file_dek, &id, &kind, &encrypted)
            .map_err(|e| AppError::internal("decrypt thumbnail", e))?;
        return Ok(jpeg_response(plain.to_vec(), true));
    }
    // On-demand generation for supported media.
    let row = get_file_row(&state.pool, &id).await?;
    let media_kind = row.media_kind.clone();
    let Some(kind) = thumbnail_kind_for_media(&media_kind) else {
        return Err(AppError::NotFound);
    };
    let file_dek = unwrap_file_dek(&state.pool, &master, &id).await?;
    let source = Arc::new(open_media_source(&state, &master, &row).await?);
    let Some(jpeg) = state
        .media
        .generate_poster(&state.pool, Arc::clone(&source), &media_kind)
        .await
    else {
        return Err(AppError::Conflict(
            "FFmpeg is not available to generate a thumbnail for this file.".into(),
        ));
    };
    store_encrypted_thumbnail(&state, &file_dek, &id, kind, &jpeg).await?;
    Ok(jpeg_response(jpeg, true))
}

#[derive(Deserialize)]
pub struct PreviewQuery {
    pub t: Option<f64>,
}

pub async fn get_preview(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<PreviewQuery>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let row = get_file_row(&state.pool, &id).await?;
    let media_kind = row.media_kind.clone();
    if media_kind != "video" {
        return Err(AppError::BadRequest(
            "Preview frames are only available for video files.".into(),
        ));
    }
    if state
        .active_transcodes
        .load(std::sync::atomic::Ordering::SeqCst)
        >= 4
    {
        return Err(AppError::TooManyRequests {
            retry_after_secs: 1,
        });
    }
    let _guard = try_enter(&state.active_transcodes, 4)?;
    let source = Arc::new(open_media_source(&state, &master, &row).await?);
    let t = q.t.unwrap_or(0.0);
    let Some(jpeg) = state.media.generate_preview(&state.pool, source, t).await else {
        return Err(AppError::Conflict(
            "FFmpeg is not available to generate a preview frame.".into(),
        ));
    };
    Ok(jpeg_response(jpeg, false))
}

// ---------------------------------------------------------------------------
// Subtitles
// ---------------------------------------------------------------------------

pub async fn list_subtitles(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let detail = build_file_detail(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &detail.subtitles))
}

pub async fn get_subtitle_track(
    State(state): State<Arc<AppState>>,
    Path((id, track)): Path<(String, String)>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    // Ensure parent file exists and is media that can carry subtitles.
    let row = get_file_row(&state.pool, &id).await?;
    if !matches!(row.media_kind.as_str(), "video" | "audio") {
        return Err(AppError::BadRequest(
            "Subtitles are only available for video or audio files.".into(),
        ));
    }
    let vtt_bytes: Vec<u8> = if let Some(rest) = track.strip_prefix("file-") {
        validate_id(rest)?;
        let sub_row = get_file_row(&state.pool, rest).await?;
        if sub_row.media_kind != "subtitle" {
            return Err(AppError::NotFound);
        }
        let size_bytes = sub_row.size_bytes;
        if !(0..=16 * 1024 * 1024).contains(&size_bytes) {
            return Err(AppError::BadRequest(
                "Subtitle file is too large to convert safely.".into(),
            ));
        }
        let mime_type = sub_row.mime_type.clone();
        let source = open_media_source(&state, &master, &sub_row).await?;
        let plain = source
            .read_range(0, size_bytes as u64)
            .map_err(AppError::from)?;
        if mime_type == "text/vtt" {
            let text = std::str::from_utf8(&plain)
                .map_err(|_| AppError::BadRequest("Subtitle file is not valid UTF-8.".into()))?;
            text.as_bytes().to_vec()
        } else {
            srt_to_vtt(&plain)
                .map_err(AppError::BadRequest)?
                .into_bytes()
        }
    } else if let Some(idx_str) = track.strip_prefix("embedded-") {
        let stream_index: u32 = idx_str
            .parse()
            .map_err(|_| AppError::BadRequest("Invalid subtitle track identifier.".into()))?;
        // Verify the embedded stream exists in probed metadata.
        let meta = metadata_dto_for_file(&state.pool, &id).await?;
        let allowed = meta
            .as_ref()
            .map(|m| m.subtitle_streams.iter().any(|s| s.index == stream_index))
            .unwrap_or(false);
        if !allowed {
            return Err(AppError::NotFound);
        }
        let source = Arc::new(open_media_source(&state, &master, &row).await?);
        match state
            .media
            .extract_subtitle(&state.pool, source, stream_index)
            .await
        {
            Some(bytes) => bytes,
            None => {
                return Err(AppError::Conflict(
                    "FFmpeg is not available or the embedded subtitle could not be extracted."
                        .into(),
                ))
            }
        }
    } else {
        return Err(AppError::BadRequest(
            "Invalid subtitle track identifier.".into(),
        ));
    };
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/vtt; charset=utf-8".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        vtt_bytes,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Streaming and transcoding
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct StreamQuery {
    pub download: Option<String>,
}

fn is_truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1") | Some("true") | Some("TRUE") | Some("yes"))
}

fn rfc5987_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn content_disposition_attachment(name: &str) -> Option<HeaderValue> {
    let fallback: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .take(120)
        .collect();
    let fallback = if fallback.trim().is_empty() {
        "download".to_string()
    } else {
        fallback.trim().to_string()
    };
    let header_text = format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        fallback.replace('"', "_"),
        rfc5987_encode(name)
    );
    HeaderValue::from_str(&header_text).ok()
}

fn range_not_satisfiable(total: u64) -> Response {
    let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    resp.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn stream_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<StreamQuery>,
    headers: HeaderMap,
    method: Method,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    if method != Method::GET && method != Method::HEAD {
        return Err(AppError::BadRequest("Method not allowed.".into()));
    }
    let master = state.vault.master_key()?;
    let row = get_file_row(&state.pool, &id).await?;
    let source = Arc::new(open_media_source(&state, &master, &row).await?);
    let total = source.plaintext_len();
    if row.encryption_state == "encrypted" && total != row.size_bytes.max(0) as u64 {
        tracing::error!(file_id = %id, "encrypted file plaintext length mismatch");
        return Err(AppError::internal(
            "stream blob metadata mismatch",
            "plaintext length mismatch",
        ));
    }

    let (status, range) = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match parse_range_header(raw, total) {
            Ok(r) => (StatusCode::PARTIAL_CONTENT, Some(r)),
            Err(RangeParseError::InvalidSyntax) | Err(RangeParseError::Unsatisfiable) => {
                return Ok(range_not_satisfiable(total));
            }
        },
        None => (StatusCode::OK, None),
    };
    let (start, len) = match range {
        Some(ByteRange {
            start,
            end_inclusive,
        }) => (start, end_inclusive - start + 1),
        None => (0, total),
    };

    let download = is_truthy(q.download.as_deref());
    let mut builder = Response::builder().status(status);
    let content_type = if download {
        "application/octet-stream".to_string()
    } else {
        row.mime_type.clone()
    };
    let content_type_header = HeaderValue::from_str(&content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    builder = builder
        .header(header::CONTENT_TYPE, content_type_header)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if let Some(r) = range {
        builder = builder.header(header::CONTENT_RANGE, r.content_range_header(total));
    }
    if download {
        let name = decrypt_row_name(&master, "file", &id, &row.name_enc).await?;
        if let Some(cd) = content_disposition_attachment(&name) {
            builder = builder.header(header::CONTENT_DISPOSITION, cd);
        }
    }
    let response = builder
        .body(Body::empty())
        .map_err(|e| AppError::internal("build stream response", e))?;
    if method == Method::HEAD {
        return Ok(response);
    }

    // Bound concurrent plaintext streams (configurable setting; default 4).
    let max_streams = setting_i64(&state.pool, "max_concurrent_streams", 4)
        .await
        .max(1) as usize;
    let guard = try_enter(&state.active_streams, max_streams)?;
    let stream_source = Arc::clone(&source);
    let body_stream = async_stream::stream! {
        let _guard = guard;
        let mut inner = Box::pin(source_range_stream(stream_source, start, len));
        while let Some(item) = inner.next().await {
            yield item;
        }
    };
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if let Some(r) = range {
        resp = resp.header(header::CONTENT_RANGE, r.content_range_header(total));
    }
    if download {
        let name = decrypt_row_name(&master, "file", &id, &row.name_enc).await?;
        if let Some(cd) = content_disposition_attachment(&name) {
            resp = resp.header(header::CONTENT_DISPOSITION, cd);
        }
    }
    resp.body(Body::from_stream(body_stream))
        .map_err(|e| AppError::internal("build stream body", e))
}

#[derive(Deserialize)]
pub struct TranscodeQuery {
    pub start: Option<f64>,
    pub audio: Option<u32>,
    pub preset: Option<String>,
    pub crf: Option<u32>,
    pub height: Option<u32>,
    pub threads: Option<u32>,
}

pub async fn transcode_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<TranscodeQuery>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    if !setting_bool(&state.pool, "transcoding_enabled", false).await {
        return Err(AppError::Conflict(
            "On-demand transcoding is disabled on this server. Enable it in Settings.".into(),
        ));
    }
    let max_jobs = setting_i64(&state.pool, "max_transcode_jobs", 1)
        .await
        .clamp(1, 4) as usize;
    let guard = try_enter(&state.active_transcodes, max_jobs)?;
    let master = state.vault.master_key()?;
    let row = get_file_row(&state.pool, &id).await?;
    if row.media_kind != "video" {
        return Err(AppError::BadRequest(
            "Transcoding is only available for video files.".into(),
        ));
    }
    let source = Arc::new(open_media_source(&state, &master, &row).await?);
    let opts = crate::media::ffmpeg::TranscodeOptions {
        audio_stream_index: q.audio,
        start_secs: q.start.unwrap_or(0.0),
        preset: q.preset.clone().unwrap_or_else(|| "veryfast".to_string()),
        crf: q.crf.unwrap_or(23),
        threads: q.threads.unwrap_or(2),
        max_height: q.height.unwrap_or(720),
    };
    let mut handle = state
        .media
        .start_transcode(&state.pool, source, opts)
        .await?;
    let stdout = handle
        .stdout
        .take()
        .ok_or_else(|| AppError::internal("transcode stdout pipe", "missing stdout"))?;
    let body_stream = async_stream::stream! {
        let _guard = guard;
        let _handle = &mut handle;
        let mut stdout = stdout;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tokio::io::AsyncReadExt::read(&mut stdout, &mut buf).await {
                Ok(0) => break,
                Ok(n) => yield Ok::<Bytes, std::io::Error>(Bytes::copy_from_slice(&buf[..n])),
                Err(e) => {
                    yield Err(e);
                    break;
                }
            }
        }
        let _ = _handle.child.wait().await;
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from_stream(body_stream))
        .map_err(|e| AppError::internal("build transcode response", e))
}

// Keep imports used by tests/build variants.
#[allow(dead_code)]
fn _format_version_marker() -> u16 {
    FORMAT_VERSION
}

#[allow(dead_code)]
fn _unwrap_dek_marker(v: &[u8]) -> bool {
    v.len() == 72
}

#[allow(dead_code)]
fn _vault_marker(_: &Vault) {}
