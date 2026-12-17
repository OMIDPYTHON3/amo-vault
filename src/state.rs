//! Application runtime state and startup wiring.

use std::collections::HashSet;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use sqlx::SqlitePool;
use tokio::sync::{Mutex, RwLock};

use crate::auth::AttemptLimiter;
use crate::config::AppConfig;
use crate::crypto::keys::KdfParams;
use crate::error::AppError;
use crate::media::ffmpeg::MediaEngine;
use crate::storage::format::{DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use crate::storage::manager::resolve_storage_root;
use crate::storage::{StorageError, StorageManager};
use crate::util::unix_secs;
use crate::vault::Vault;

pub const DEFAULT_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const MIN_CACHE_BYTES: usize = 1024 * 1024;
pub const MAX_CACHE_BYTES: usize = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_STORAGE_OPS: usize = 2;
pub const MIN_MAX_STORAGE_OPS: usize = 1;
pub const MAX_MAX_STORAGE_OPS: usize = 32;
pub const DEFAULT_MAX_TRANSCODE_JOBS: usize = 1;
pub const MIN_MAX_TRANSCODE_JOBS: usize = 1;
pub const MAX_MAX_TRANSCODE_JOBS: usize = 4;
pub const DEFAULT_MAX_UPLOAD_SIZE_BYTES: u64 = 0; // 0 = unlimited
pub const UPLOAD_TTL_SECS: i64 = 24 * 3600;
pub const MAX_ACTIVE_TRANSCODES: usize = 4;
pub const UPLOAD_LOCK_SHARDS: usize = 64;

#[derive(Debug, Clone)]
pub struct EffectiveSettings {
    pub cache_bytes: usize,
    pub max_storage_ops: usize,
    pub max_transcode_jobs: usize,
    pub default_chunk_size: u32,
    pub max_upload_size_bytes: u64,
    pub transcoding_enabled: bool,
    pub ffmpeg_path: String,
    pub ffprobe_path: String,
    pub bind_address: String,
}

impl EffectiveSettings {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams::DEFAULT
    }
}

/// Parse a persisted numeric setting, falling back to a default if the row is
/// missing or corrupted (startup should never fail due to a bad setting).
pub async fn setting_i64(pool: &SqlitePool, key: &str, default: i64) -> i64 {
    match crate::db::get_setting(pool, key).await {
        Ok(Some(v)) => v.trim().parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

pub async fn setting_u64(pool: &SqlitePool, key: &str, default: u64) -> u64 {
    match crate::db::get_setting(pool, key).await {
        Ok(Some(v)) => v.trim().parse::<u64>().unwrap_or(default),
        _ => default,
    }
}

pub async fn setting_bool(pool: &SqlitePool, key: &str, default: bool) -> bool {
    match crate::db::get_setting(pool, key).await {
        Ok(Some(v)) => match v.trim() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => default,
        },
        _ => default,
    }
}

pub async fn setting_string(pool: &SqlitePool, key: &str, default: String) -> String {
    match crate::db::get_setting(pool, key).await {
        Ok(Some(v)) => v,
        _ => default,
    }
}

pub fn clamp_chunk_size(value: i64) -> u32 {
    if value < MIN_CHUNK_SIZE as i64 {
        MIN_CHUNK_SIZE
    } else if value > MAX_CHUNK_SIZE as i64 {
        MAX_CHUNK_SIZE
    } else {
        value as u32
    }
}

pub fn clamp_cache_bytes(value: i64) -> usize {
    if value < MIN_CACHE_BYTES as i64 {
        MIN_CACHE_BYTES
    } else if value > MAX_CACHE_BYTES as i64 {
        MAX_CACHE_BYTES
    } else {
        value as usize
    }
}

pub fn clamp_storage_ops(value: i64) -> usize {
    if value < MIN_MAX_STORAGE_OPS as i64 {
        MIN_MAX_STORAGE_OPS
    } else if value > MAX_MAX_STORAGE_OPS as i64 {
        MAX_MAX_STORAGE_OPS
    } else {
        value as usize
    }
}

pub fn clamp_transcode_jobs(value: i64) -> usize {
    if value < MIN_MAX_TRANSCODE_JOBS as i64 {
        MIN_MAX_TRANSCODE_JOBS
    } else if value > MAX_MAX_TRANSCODE_JOBS as i64 {
        MAX_MAX_TRANSCODE_JOBS
    } else {
        value as usize
    }
}

pub async fn load_effective_settings(pool: &SqlitePool, config: &AppConfig) -> EffectiveSettings {
    let cache_bytes =
        clamp_cache_bytes(setting_i64(pool, "chunk_cache_bytes", DEFAULT_CACHE_BYTES as i64).await);
    let max_storage_ops = clamp_storage_ops(
        setting_i64(
            pool,
            "max_concurrent_storage_ops",
            DEFAULT_MAX_STORAGE_OPS as i64,
        )
        .await,
    );
    let max_transcode_jobs = clamp_transcode_jobs(
        setting_i64(
            pool,
            "max_transcode_jobs",
            DEFAULT_MAX_TRANSCODE_JOBS as i64,
        )
        .await,
    );
    let default_chunk_size =
        clamp_chunk_size(setting_i64(pool, "default_chunk_size", DEFAULT_CHUNK_SIZE as i64).await);
    let max_upload_size_bytes =
        setting_u64(pool, "max_upload_size_bytes", DEFAULT_MAX_UPLOAD_SIZE_BYTES).await;
    let transcoding_enabled = setting_bool(pool, "transcoding_enabled", false).await;
    let ffmpeg_path = setting_string(pool, "ffmpeg_path", String::new()).await;
    let ffprobe_path = setting_string(pool, "ffprobe_path", String::new()).await;
    let bind_address = setting_string(pool, "bind_address", config.bind_default.clone()).await;
    EffectiveSettings {
        cache_bytes,
        max_storage_ops,
        max_transcode_jobs,
        default_chunk_size,
        max_upload_size_bytes,
        transcoding_enabled,
        ffmpeg_path,
        ffprobe_path,
        bind_address,
    }
}

pub struct AppState {
    pub pool: SqlitePool,
    /// Serializes in-place conversions so at most N run at once.
    pub inplace_semaphore: Arc<tokio::sync::Semaphore>,
    pub conversion_registry: crate::inplace::ConversionRegistry,
    pub vault: Arc<Vault>,
    pub storage: Arc<StorageManager>,
    pub media: Arc<MediaEngine>,
    pub config: Arc<AppConfig>,
    pub login_limiter: AttemptLimiter,
    pub recovery_limiter: AttemptLimiter,
    /// Serializes administrative key/security mutations against requests that
    /// decrypt metadata or unwrap file DEKs.
    pub key_lock: Arc<RwLock<()>>,
    pub active_streams: Arc<AtomicUsize>,
    pub active_transcodes: Arc<AtomicUsize>,
    pub active_uploads: Arc<AtomicUsize>,
    pub upload_lock_shards: Vec<Mutex<()>>,
    /// Per-disk lock serializing mount/unmount/resize/delete.
    pub disk_locks: Arc<crate::virtual_disks::DiskLocks>,
    pub started_at: i64,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("storage_root", &self.storage.root())
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Acquire the per-upload sharded lock (bounds memory for active uploads).
    pub fn upload_shard(&self, upload_id: &str) -> &Mutex<()> {
        let mut hash = 0usize;
        for b in upload_id.as_bytes() {
            hash = hash.wrapping_mul(131).wrapping_add(*b as usize);
        }
        &self.upload_lock_shards[hash % self.upload_lock_shards.len()]
    }
}

/// Build the complete application state: open SQLite, initialize/relocate
/// storage layout, apply persisted limits, reconcile crash leftovers, and
/// construct the locked vault.
pub async fn build_state(config: AppConfig) -> Result<Arc<AppState>, AppError> {
    let pool = crate::db::connect(&config.data_dir).await?;
    let effective = load_effective_settings(&pool, &config).await;

    let storage_root = resolve_storage_root(&config.data_dir, &config.storage_dir_initial);
    let storage = Arc::new(
        StorageManager::new(
            storage_root,
            effective.cache_bytes,
            effective.max_storage_ops,
        )
        .map_err(|e| AppError::internal("initialize storage manager", e))?,
    );

    // Reconcile only at real startup (not in unit tests that create partially
    // broken state deliberately). Tests can opt out via AMO_VAULT_NO_RECONCILE.
    if std::env::var("AMO_VAULT_SKIP_RECONCILE").is_err() {
        let known: HashSet<String> =
            sqlx::query_scalar::<_, String>("SELECT storage_id FROM files")
                .fetch_all(&pool)
                .await?
                .into_iter()
                .collect();
        let keep_uploads: HashSet<String> =
            sqlx::query_scalar::<_, String>("SELECT id FROM upload_sessions")
                .fetch_all(&pool)
                .await?
                .into_iter()
                .collect();
        let mgr = Arc::clone(&storage);
        let (removed_staging, removed_blobs) = storage
            .run_bounded(move || mgr.reconcile(&known, &keep_uploads))
            .await
            .map_err(storage_error)?;
        if removed_staging > 0 || removed_blobs > 0 {
            tracing::info!(
                removed_staging,
                removed_blobs,
                "storage reconciliation completed"
            );
        }
    }

    let vault = Arc::new(Vault::new());
    let media = Arc::new(MediaEngine::new(
        Arc::clone(&storage),
        Arc::new(config.clone()),
        effective.max_transcode_jobs,
    ));

    // Keep config's kdf params aligned with production defaults (for_tests uses
    // fast params explicitly).
    let _ = effective.kdf_params();

    let upload_lock_shards = (0..UPLOAD_LOCK_SHARDS)
        .map(|_| Mutex::new(()))
        .collect::<Vec<_>>();

    let inplace_limit = effective.max_storage_ops.max(1) as u32;
    Ok(Arc::new(AppState {
        inplace_semaphore: Arc::new(tokio::sync::Semaphore::new(inplace_limit as usize)),
        conversion_registry: crate::inplace::ConversionRegistry::new(),
        pool,
        vault,
        storage,
        media,
        config: Arc::new(config),
        login_limiter: AttemptLimiter::new(10, std::time::Duration::from_secs(15 * 60)),
        recovery_limiter: AttemptLimiter::new(8, std::time::Duration::from_secs(15 * 60)),
        key_lock: Arc::new(RwLock::new(())),
        active_streams: Arc::new(AtomicUsize::new(0)),
        active_transcodes: Arc::new(AtomicUsize::new(0)),
        active_uploads: Arc::new(AtomicUsize::new(0)),
        upload_lock_shards,
        disk_locks: Arc::new(crate::virtual_disks::DiskLocks::new()),
        started_at: unix_secs(),
    }))
}

/// Translate a StorageError into AppError using the project's mapping.
pub fn storage_error(e: StorageError) -> AppError {
    AppError::from(e)
}
