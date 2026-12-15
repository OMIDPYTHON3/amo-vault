//! Resumable chunked upload API with encrypted staging, two-phase finalize,
//! and crash recovery.
//!
//! Uploads that target an external library are staged as an encrypted v1
//! container inside that library (`<library>/.amo-vault-tmp/up_<id>.part`) and
//! atomically renamed to their final location there. App-managed folders keep
//! using the legacy encrypted blob directory.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::api::files::try_enter;
use crate::api::json_response;
use crate::crypto::keys::{generate_dek, wrap_dek};
use crate::crypto::{random_array, random_hex};
use crate::error::AppError;
use crate::library::{assert_name_available, decrypt_row_name, encrypt_row_name, get_file_item};
use crate::models::{
    detect_type_from_name, optional_id, validate_id, validate_name, MessageResponse,
};
use crate::pipeline::{file_id_bytes, process_media_file};
use crate::state::{setting_i64, setting_u64, storage_error, AppState, UPLOAD_TTL_SECS};
use crate::storage::engine::seal_chunk;
use crate::storage::format::{FileHeader, FORMAT_VERSION, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use crate::storage::{EncryptedReader, StorageManager};
use crate::upload_staging;
use crate::util::unix_secs;

#[derive(Deserialize)]
pub struct InitUploadRequest {
    pub folder_id: Option<String>,
    /// Optional library root target when no folder is selected.
    pub library_id: Option<String>,
    pub name: String,
    pub size_bytes: i64,
    pub chunk_size: Option<u32>,
}

#[derive(Serialize)]
pub struct InitUploadResponse {
    pub upload_id: String,
    pub file_id: String,
    pub library_id: Option<String>,
    pub chunk_size: u32,
    pub total_chunks: u64,
    pub total_size: u64,
    pub mime_type: String,
    pub media_kind: String,
    pub expires_at: i64,
}

fn header_for_upload(
    file_id: &str,
    total_size: u64,
    chunk_size: u32,
    nonce_base: &[u8],
    expected_total_chunks: u64,
) -> Result<FileHeader, AppError> {
    let id_bytes = file_id_bytes(file_id)?;
    let nonce: [u8; 24] = nonce_base
        .try_into()
        .map_err(|_| AppError::internal("upload nonce", "invalid nonce length"))?;
    let header = FileHeader::new(id_bytes, total_size, chunk_size, nonce)
        .map_err(|e| AppError::internal("upload header", e))?;
    if header.total_chunks != expected_total_chunks {
        return Err(AppError::internal("upload header", "chunk count mismatch"));
    }
    Ok(header)
}

pub async fn init_upload(
    State(state): State<Arc<AppState>>,
    Json(req): Json<InitUploadRequest>,
) -> Result<Response, AppError> {
    validate_name(&req.name)?;
    if req.size_bytes < 0 {
        return Err(AppError::BadRequest(
            "File size must not be negative.".into(),
        ));
    }
    let total_size = req.size_bytes as u64;
    let max_upload = setting_u64(&state.pool, "max_upload_size_bytes", 0).await;
    if max_upload > 0 && total_size > max_upload {
        return Err(AppError::PayloadTooLarge);
    }
    let default_chunk_size = setting_i64(
        &state.pool,
        "default_chunk_size",
        crate::storage::format::DEFAULT_CHUNK_SIZE as i64,
    )
    .await;
    let chunk_size = req
        .chunk_size
        .unwrap_or(default_chunk_size.clamp(MIN_CHUNK_SIZE as i64, MAX_CHUNK_SIZE as i64) as u32);
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(AppError::BadRequest(format!(
            "Chunk size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes."
        )));
    }
    let folder_id = optional_id(req.folder_id.as_deref())?.map(str::to_owned);
    crate::library::require_folder(&state.pool, folder_id.as_deref()).await?;
    let library_id = optional_id(req.library_id.as_deref())?.map(str::to_owned);
    if library_id.is_some() && folder_id.is_some() {
        return Err(AppError::BadRequest(
            "Choose either a folder or a library root for an upload, not both.".into(),
        ));
    }
    if let Some(lib) = library_id.as_deref() {
        // Validate it exists and is enabled before creating any staging state.
        let master_for_check = state.vault.master_key()?;
        crate::libraries::get_library(&state.pool, &master_for_check, lib).await?;
        crate::libraries::enabled_library_root(&state.pool, lib).await?;
    }

    let master = state.vault.master_key()?;
    assert_name_available(&state.pool, &master, folder_id.as_deref(), &req.name, None).await?;

    // Reject a second active upload with the same name in the same folder so
    // resuming is unambiguous.
    let now_check = unix_secs();
    let sibling_uploads = match folder_id.as_deref() {
        Some(fid) => {
            sqlx::query(
                "SELECT file_id, name_enc FROM upload_sessions WHERE folder_id = ? AND expires_at > ?",
            )
            .bind(fid)
            .bind(now_check)
            .fetch_all(&state.pool)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT file_id, name_enc FROM upload_sessions WHERE folder_id IS NULL AND expires_at > ?",
            )
            .bind(now_check)
            .fetch_all(&state.pool)
            .await?
        }
    };
    for row in sibling_uploads {
        let existing_file_id: String = row.try_get("file_id")?;
        let enc: Vec<u8> = row.try_get("name_enc")?;
        let existing_name = decrypt_row_name(&master, "file", &existing_file_id, &enc).await?;
        if existing_name == req.name {
            return Err(AppError::Conflict(
                "An active upload with that name already exists in this folder. Resume or cancel it in Upload Manager."
                    .into(),
            ));
        }
    }

    let upload_id = random_hex(16)?;
    let file_id = random_hex(16)?;
    let storage_id = random_hex(16)?;
    let nonce_base = random_array::<24>()?;
    let header = FileHeader::new(file_id_bytes(&file_id)?, total_size, chunk_size, nonce_base)
        .map_err(|e| AppError::internal("create upload header", e))?;
    let (mime_type, media_kind) = detect_type_from_name(&req.name);
    let media_kind = media_kind.to_string();

    let dek = generate_dek().map_err(|e| AppError::internal("generate upload DEK", e))?;
    let wrapped_dek =
        wrap_dek(&master, &file_id, &dek).map_err(|e| AppError::internal("wrap upload DEK", e))?;
    let name_enc = encrypt_row_name(&master, "file", &file_id, &req.name).await?;
    let key_version: i64 =
        sqlx::query_scalar("SELECT key_version FROM encryption_config WHERE id = 1")
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::SetupRequired)?;

    // Resolve where the bytes are staged: inside the destination library when
    // one is targeted, otherwise the legacy app-managed blob directory.
    let target = upload_staging::resolve_target(
        &state,
        &master,
        &upload_id,
        &file_id,
        folder_id.as_deref(),
        library_id.as_deref(),
        &req.name,
    )
    .await?;

    if let Some(staging) = target.staging_path.clone() {
        upload_staging::create_staging(staging, header.clone()).await?;
    } else {
        state
            .storage
            .create_staging_async(upload_id.clone(), header.clone())
            .await?;
    }

    let now = unix_secs();
    let expires_at = now + UPLOAD_TTL_SECS;
    let insert = sqlx::query(
        "INSERT INTO upload_sessions
         (id, folder_id, file_id, storage_id, name_enc, total_size, chunk_size, nonce_base,
          total_chunks, next_chunk_index, received_bytes, mime_type, media_kind,
          wrapped_dek, key_version, staging_id, status, created_at, updated_at, expires_at,
          library_id, disk_path_enc, disk_path_hash, staging_path_enc, managed_physical)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, ?, 'uploading', ?, ?, ?,
                 ?, ?, ?, ?, ?)",
    )
    .bind(&upload_id)
    .bind(&folder_id)
    .bind(&file_id)
    .bind(&storage_id)
    .bind(&name_enc)
    .bind(total_size as i64)
    .bind(chunk_size as i64)
    .bind(nonce_base.to_vec())
    .bind(header.total_chunks as i64)
    .bind(&mime_type)
    .bind(&media_kind)
    .bind(&wrapped_dek)
    .bind(key_version)
    .bind(&upload_id)
    .bind(now)
    .bind(now)
    .bind(expires_at)
    .bind(&target.library_id)
    .bind(&target.dest_enc)
    .bind(&target.dest_hash)
    .bind(&target.staging_enc)
    .bind(if target.managed { 1i64 } else { 0 })
    .execute(&state.pool)
    .await;
    if let Err(e) = insert {
        if let Some(staging) = target.staging_path {
            upload_staging::remove_staging(staging).await;
        } else {
            let id_clone = upload_id.clone();
            let storage = Arc::clone(&state.storage);
            let storage_for_task = Arc::clone(&storage);
            let _ = storage
                .run_bounded(move || {
                    let _ = storage_for_task.discard_staging(&id_clone);
                    Ok(())
                })
                .await;
        }
        return Err(AppError::from(e));
    }

    Ok(json_response(
        StatusCode::CREATED,
        &InitUploadResponse {
            upload_id,
            file_id,
            library_id: target.library_id,
            chunk_size,
            total_chunks: header.total_chunks,
            total_size,
            mime_type,
            media_kind,
            expires_at,
        },
    ))
}

struct UploadRow {
    id: String,
    folder_id: Option<String>,
    file_id: String,
    storage_id: String,
    name_enc: Vec<u8>,
    total_size: u64,
    chunk_size: u32,
    nonce_base: Vec<u8>,
    total_chunks: u64,
    next_chunk_index: u64,
    received_bytes: u64,
    mime_type: String,
    media_kind: String,
    wrapped_dek: Vec<u8>,
    key_version: i64,
    status: String,
    created_at: i64,
    updated_at: i64,
    expires_at: i64,
    library_id: Option<String>,
    disk_path_enc: Option<Vec<u8>>,
    disk_path_hash: Option<Vec<u8>>,
    staging_path_enc: Option<Vec<u8>>,
    managed_physical: i64,
}

impl UploadRow {
    fn from_sql_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.try_get("id")?,
            folder_id: row.try_get("folder_id")?,
            file_id: row.try_get("file_id")?,
            storage_id: row.try_get("storage_id")?,
            name_enc: row.try_get("name_enc")?,
            total_size: row.try_get::<i64, _>("total_size")? as u64,
            chunk_size: row.try_get::<i64, _>("chunk_size")? as u32,
            nonce_base: row.try_get("nonce_base")?,
            total_chunks: row.try_get::<i64, _>("total_chunks")? as u64,
            next_chunk_index: row.try_get::<i64, _>("next_chunk_index")? as u64,
            received_bytes: row.try_get::<i64, _>("received_bytes")? as u64,
            mime_type: row.try_get("mime_type")?,
            media_kind: row.try_get("media_kind")?,
            wrapped_dek: row.try_get("wrapped_dek")?,
            key_version: row.try_get("key_version")?,
            status: row.try_get("status")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            expires_at: row.try_get("expires_at")?,
            library_id: row.try_get("library_id").unwrap_or(None),
            disk_path_enc: row.try_get("disk_path_enc").unwrap_or(None),
            disk_path_hash: row.try_get("disk_path_hash").unwrap_or(None),
            staging_path_enc: row.try_get("staging_path_enc").unwrap_or(None),
            managed_physical: row.try_get("managed_physical").unwrap_or(0),
        })
    }

    fn header(&self) -> Result<FileHeader, AppError> {
        header_for_upload(
            &self.file_id,
            self.total_size,
            self.chunk_size,
            &self.nonce_base,
            self.total_chunks,
        )
    }
}

impl UploadRow {
    /// Absolute, validated staging path for a library-backed upload.
    async fn library_staging(
        &self,
        state: &Arc<AppState>,
        master: &[u8; 32],
    ) -> Result<Option<std::path::PathBuf>, AppError> {
        let (Some(library_id), Some(enc)) =
            (self.library_id.as_deref(), self.staging_path_enc.as_deref())
        else {
            return Ok(None);
        };
        Ok(Some(
            upload_staging::open_recorded_staging(state, master, &self.id, library_id, enc).await?,
        ))
    }
}

async fn load_upload_row(pool: &SqlitePool, upload_id: &str) -> Result<UploadRow, AppError> {
    let row = sqlx::query("SELECT * FROM upload_sessions WHERE id = ?")
        .bind(upload_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    UploadRow::from_sql_row(&row)
}

#[derive(Serialize)]
pub struct UploadSessionDto {
    pub id: String,
    pub file_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub size_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u64,
    pub next_chunk_index: u64,
    pub received_bytes: u64,
    pub mime_type: String,
    pub media_kind: String,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: i64,
}

async fn upload_dto(master: &[u8; 32], row: &UploadRow) -> Result<UploadSessionDto, AppError> {
    let name = decrypt_row_name(master, "file", &row.file_id, &row.name_enc).await?;
    Ok(UploadSessionDto {
        id: row.id.clone(),
        file_id: row.file_id.clone(),
        folder_id: row.folder_id.clone(),
        name,
        size_bytes: row.total_size,
        chunk_size: row.chunk_size,
        total_chunks: row.total_chunks,
        next_chunk_index: row.next_chunk_index,
        received_bytes: row.received_bytes,
        mime_type: row.mime_type.clone(),
        media_kind: row.media_kind.clone(),
        status: row.status.clone(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        expires_at: row.expires_at,
    })
}

#[derive(Serialize)]
pub struct UploadListResponse {
    pub items: Vec<UploadSessionDto>,
}

pub async fn list_uploads(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let now = unix_secs();
    let master = state.vault.master_key()?;
    let rows =
        sqlx::query("SELECT * FROM upload_sessions WHERE expires_at > ? ORDER BY created_at DESC")
            .bind(now)
            .fetch_all(&state.pool)
            .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let row = UploadRow::from_sql_row(&row)?;
        items.push(upload_dto(&master, &row).await?);
    }
    Ok(json_response(StatusCode::OK, &UploadListResponse { items }))
}

pub async fn get_upload(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let row = load_upload_row(&state.pool, &id).await?;
    let dto = upload_dto(&master, &row).await?;
    Ok(json_response(StatusCode::OK, &dto))
}

#[derive(Serialize)]
pub struct ChunkUploadResponse {
    pub upload_id: String,
    pub next_chunk_index: u64,
    pub received_bytes: u64,
    pub total_chunks: u64,
    pub total_size: u64,
    pub complete: bool,
    pub already_received: bool,
}

pub async fn upload_chunk(
    State(state): State<Arc<AppState>>,
    Path((id, index)): Path<(String, u64)>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let body = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge
        } else {
            AppError::BadRequest("Invalid upload chunk request body.".into())
        }
    })?;
    let max_uploads = setting_i64(&state.pool, "max_concurrent_uploads", 2)
        .await
        .clamp(1, 16) as usize;
    let _slot = try_enter(&state.active_uploads, max_uploads)?;
    let shard = state.upload_shard(&id);
    let _shard_guard = shard.lock().await;
    let row = load_upload_row(&state.pool, &id).await?;
    let now = unix_secs();
    if row.status != "uploading" {
        return Err(AppError::Conflict(
            "Upload session is already being finalized.".into(),
        ));
    }
    if now >= row.expires_at {
        return Err(AppError::Conflict(
            "Upload session has expired. Start a new upload.".into(),
        ));
    }
    let header = row.header()?;
    if index >= row.total_chunks {
        return Err(AppError::BadRequest(
            "Chunk index is out of range for this upload.".into(),
        ));
    }
    let expected_plain = header
        .chunk_plaintext_len(index)
        .map_err(|e| AppError::internal("chunk length", e))?;
    if body.len() as u64 != expected_plain {
        return Err(AppError::BadRequest(format!(
            "Chunk {index} must contain exactly {expected_plain} bytes; received {}.",
            body.len()
        )));
    }
    if index < row.next_chunk_index {
        // Idempotent retry after a lost acknowledgement: do not rewrite data.
        return Ok(json_response(
            StatusCode::OK,
            &ChunkUploadResponse {
                upload_id: row.id.clone(),
                next_chunk_index: row.next_chunk_index,
                received_bytes: row.received_bytes,
                total_chunks: row.total_chunks,
                total_size: row.total_size,
                complete: row.next_chunk_index == row.total_chunks,
                already_received: true,
            },
        ));
    }
    if index > row.next_chunk_index {
        return Err(AppError::Conflict(format!(
            "Chunk {index} arrived out of order; expected chunk {}.",
            row.next_chunk_index
        )));
    }

    let master = state.vault.master_key()?;
    let dek = crate::crypto::keys::unwrap_dek(&master, &row.file_id, &row.wrapped_dek)
        .map_err(|e| AppError::internal("unwrap upload DEK", e))?;
    let ciphertext = seal_chunk(&dek, &header, index, &body)
        .map_err(|e| AppError::internal("seal upload chunk", e))?;
    let offset = header
        .chunk_offset(index)
        .map_err(|e| AppError::internal("chunk offset", e))?;
    match row.library_staging(&state, &master).await? {
        Some(staging) => upload_staging::write_chunk(staging, offset, ciphertext).await?,
        None => {
            state
                .storage
                .write_staging_chunk_async(row.id.clone(), offset, ciphertext)
                .await?;
        }
    }

    let new_next = index + 1;
    let new_received = row.received_bytes + body.len() as u64;
    let new_expires = now + UPLOAD_TTL_SECS;
    let update = sqlx::query(
        "UPDATE upload_sessions
         SET next_chunk_index = ?, received_bytes = ?, updated_at = ?, expires_at = ?
         WHERE id = ? AND next_chunk_index = ? AND status = 'uploading'",
    )
    .bind(new_next as i64)
    .bind(new_received as i64)
    .bind(now)
    .bind(new_expires)
    .bind(&row.id)
    .bind(row.next_chunk_index as i64)
    .execute(&state.pool)
    .await?;
    if update.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "Upload progress changed concurrently. Refresh upload status.".into(),
        ));
    }
    Ok(json_response(
        StatusCode::OK,
        &ChunkUploadResponse {
            upload_id: row.id.clone(),
            next_chunk_index: new_next,
            received_bytes: new_received,
            total_chunks: row.total_chunks,
            total_size: row.total_size,
            complete: new_next == row.total_chunks,
            already_received: false,
        },
    ))
}

async fn storage_staging_exists(
    storage: &Arc<StorageManager>,
    upload_id: String,
) -> Result<bool, AppError> {
    let mgr = Arc::clone(storage);
    storage
        .run_bounded(move || mgr.staging_exists(&upload_id))
        .await
        .map_err(storage_error)
}

async fn storage_blob_exists(
    storage: &Arc<StorageManager>,
    storage_id: String,
) -> Result<bool, AppError> {
    let mgr = Arc::clone(storage);
    storage
        .run_bounded(move || mgr.blob_exists(&storage_id))
        .await
        .map_err(storage_error)
}

/// Finish an upload whose metadata is already committed. Handles both staging
/// layouts idempotently: an encrypted container inside a library is renamed to
/// its final library path, while an app-managed upload is moved into the legacy
/// blob directory.
async fn finish_finalizing(
    state: &Arc<AppState>,
    master: &[u8; 32],
    row: &UploadRow,
    expected_encrypted_len: u64,
) -> Result<(), AppError> {
    let staging = row.library_staging(state, master).await?;
    let Some(staging) = staging else {
        // Legacy app-managed upload: staging id is the upload id.
        return finish_finalizing_raw(
            &state.pool,
            &state.storage,
            &row.id,
            &row.storage_id,
            expected_encrypted_len,
        )
        .await;
    };
    let library_id = row
        .library_id
        .as_deref()
        .ok_or_else(|| AppError::internal("finalize upload", "library upload has no library"))?;
    let dest_enc = row.disk_path_enc.as_deref().ok_or_else(|| {
        AppError::internal("finalize upload", "library upload has no target path")
    })?;
    let dest = std::path::PathBuf::from(crate::libraryfs::decrypt_path_value(
        master,
        "file-path",
        &row.file_id,
        dest_enc,
    )?);
    let root = crate::libraries::enabled_library_root(&state.pool, library_id).await?;

    let staging_present = upload_staging::staging_exists_sync(&staging);
    let dest_present = std::fs::symlink_metadata(&dest)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if dest_present && staging_present {
        return Err(AppError::Conflict(
            "A file with that name appeared in the library while the upload was finishing. The upload was kept so you can choose a different name.".into(),
        ));
    }
    if !dest_present {
        if !staging_present {
            return Err(AppError::internal(
                "finalize upload",
                "both staging and destination file are missing",
            ));
        }
        upload_staging::finalize(root, staging, dest).await?;
    } else if staging_present {
        upload_staging::remove_staging(staging).await;
    }
    sqlx::query("DELETE FROM upload_sessions WHERE id = ?")
        .bind(&row.id)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Move staging bytes into the final blob location (idempotent) and remove the
/// upload session row. Used by complete and crash recovery.
async fn finish_finalizing_raw(
    pool: &SqlitePool,
    storage: &Arc<StorageManager>,
    upload_id: &str,
    storage_id: &str,
    expected_encrypted_len: u64,
) -> Result<(), AppError> {
    let staging_exists = storage_staging_exists(storage, upload_id.to_string()).await?;
    let blob_exists = storage_blob_exists(storage, storage_id.to_string()).await?;
    if blob_exists {
        if staging_exists {
            storage
                .discard_staging_async(upload_id.to_string())
                .await
                .map_err(storage_error)?;
        }
    } else if staging_exists {
        storage
            .finalize_staging_async(
                upload_id.to_string(),
                storage_id.to_string(),
                expected_encrypted_len,
            )
            .await
            .map_err(storage_error)?;
    } else {
        return Err(AppError::internal(
            "finalize upload",
            "both staging and finalized blob are missing",
        ));
    }
    sqlx::query("DELETE FROM upload_sessions WHERE id = ?")
        .bind(upload_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn complete_upload(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let max_uploads = setting_i64(&state.pool, "max_concurrent_uploads", 2)
        .await
        .clamp(1, 16) as usize;
    let _slot = try_enter(&state.active_uploads, max_uploads)?;
    let shard = state.upload_shard(&id);
    let _shard_guard = shard.lock().await;
    let row = load_upload_row(&state.pool, &id).await?;
    let now = unix_secs();
    let master = state.vault.master_key()?;

    if row.status == "uploading" {
        if now >= row.expires_at {
            return Err(AppError::Conflict(
                "Upload session has expired. Start a new upload.".into(),
            ));
        }
        if row.next_chunk_index != row.total_chunks {
            return Err(AppError::Conflict(format!(
                "Upload is incomplete: received {} of {} chunks.",
                row.next_chunk_index, row.total_chunks
            )));
        }
        let header = row.header()?;
        let expected_encrypted_len = header
            .expected_blob_len()
            .map_err(|e| AppError::internal("expected encrypted length", e))?;
        let name = decrypt_row_name(&master, "file", &row.file_id, &row.name_enc).await?;
        assert_name_available(&state.pool, &master, row.folder_id.as_deref(), &name, None).await?;

        // Make sure every staged byte is durable before the metadata commit.
        if let Some(staging) = row.library_staging(&state, &master).await? {
            upload_staging::sync_staging(staging).await?;
        }

        // Phase A: atomically insert the file metadata and wrapped DEK, and
        // mark the upload session finalizing. The encrypted bytes remain in
        // staging until phase B so either state is crash-recoverable.
        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "INSERT INTO files
             (id, folder_id, name_enc, size_bytes, mime_type, media_kind, storage_id,
              chunk_size, encrypted_size, format_version, created_at, updated_at,
              library_id, disk_path_enc, disk_path_hash, encryption_state,
              managed_physical, name_encrypted, missing, physical_style)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'encrypted', ?, ?, 0, ?)",
        )
        .bind(&row.file_id)
        .bind(&row.folder_id)
        .bind(&row.name_enc)
        .bind(row.total_size as i64)
        .bind(&row.mime_type)
        .bind(&row.media_kind)
        .bind(&row.storage_id)
        .bind(row.chunk_size as i64)
        .bind(expected_encrypted_len as i64)
        .bind(FORMAT_VERSION as i64)
        .bind(now)
        .bind(now)
        .bind(&row.library_id)
        .bind(&row.disk_path_enc)
        .bind(&row.disk_path_hash)
        .bind(row.managed_physical)
        .bind(if row.managed_physical != 0 {
            0i64
        } else {
            1i64
        })
        .bind(if row.managed_physical != 0 {
            "managed".to_string()
        } else {
            "original".to_string()
        })
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO file_keys (file_id, wrapped_dek, key_version, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&row.file_id)
        .bind(&row.wrapped_dek)
        .bind(row.key_version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let updated = sqlx::query(
            "UPDATE upload_sessions SET status = 'finalizing', updated_at = ?
             WHERE id = ? AND status = 'uploading'",
        )
        .bind(now)
        .bind(&row.id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(AppError::Conflict(
                "Upload session state changed concurrently.".into(),
            ));
        }
        tx.commit().await?;

        // Phase B: atomically rename encrypted staging to its final location
        // (library file or legacy blob) and remove the upload session row.
        finish_finalizing(&state, &master, &row, expected_encrypted_len).await?;
    } else if row.status == "finalizing" {
        // Recovery path for a retried complete after a crash.
        let files_row = sqlx::query("SELECT encrypted_size FROM files WHERE id = ?")
            .bind(&row.file_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| {
                AppError::internal("finalize upload", "file row missing for finalizing upload")
            })?;
        let expected_encrypted_len: i64 = files_row.try_get("encrypted_size")?;
        finish_finalizing(&state, &master, &row, expected_encrypted_len as u64).await?;
    } else {
        return Err(AppError::Conflict("Unknown upload state.".into()));
    }

    // Best-effort metadata/poster extraction after commit; failures never
    // invalidate a successfully stored encrypted file.
    if let Err(e) = process_media_file(&state, &master, &row.file_id).await {
        tracing::warn!(file_id = %row.file_id, error = %e, "post-upload media processing failed");
        let _ = e;
    }
    let item = get_file_item(&state.pool, &master, &row.file_id).await?;
    Ok(json_response(StatusCode::OK, &item))
}

pub async fn cancel_upload(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let shard = state.upload_shard(&id);
    let _shard_guard = shard.lock().await;
    let row = load_upload_row(&state.pool, &id).await?;
    if row.status == "finalizing" {
        return Err(AppError::Conflict(
            "Upload is already finalizing and cannot be cancelled.".into(),
        ));
    }
    let master = state.vault.master_key()?;
    match row.library_staging(&state, &master).await? {
        Some(staging) => upload_staging::remove_staging(staging).await,
        None => {
            state.storage.discard_staging_async(row.id.clone()).await?;
        }
    }
    sqlx::query("DELETE FROM upload_sessions WHERE id = ? AND status = 'uploading'")
        .bind(&row.id)
        .execute(&state.pool)
        .await?;
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Upload cancelled."),
    ))
}

/// Recover uploads that committed phase A but crashed before finishing phase B.
/// Called during startup, after unlocking, and by the maintenance loop.
/// Library-backed finalizes need the master key, so they are skipped while the
/// vault is locked and retried on the next pass.
pub async fn recover_finalizing_uploads(state: &Arc<AppState>) -> Result<(), AppError> {
    let pool = &state.pool;
    let storage = &state.storage;
    let rows = sqlx::query(
        "SELECT * FROM upload_sessions WHERE status = 'finalizing' ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    let master = if state.vault.is_unlocked() {
        Some(state.vault.master_key()?)
    } else {
        None
    };
    for row in rows {
        let upload = UploadRow::from_sql_row(&row)?;
        if upload.library_id.is_some() && master.is_none() {
            tracing::debug!(upload_id = %upload.id, "deferring library upload recovery until unlock");
            continue;
        }
        let files_row = sqlx::query("SELECT encrypted_size FROM files WHERE id = ?")
            .bind(&upload.file_id)
            .fetch_optional(pool)
            .await?;
        let Some(files_row) = files_row else { continue };
        let encrypted_size: i64 = files_row.try_get("encrypted_size")?;
        if encrypted_size < 0 {
            tracing::warn!(upload_id = %upload.id, "finalizing upload has invalid encrypted size");
            continue;
        }
        let result = match master.as_ref() {
            Some(master) => finish_finalizing(state, master, &upload, encrypted_size as u64).await,
            None => {
                finish_finalizing_raw(
                    pool,
                    storage,
                    &upload.id,
                    &upload.storage_id,
                    encrypted_size as u64,
                )
                .await
            }
        };
        match result {
            Ok(()) => tracing::info!(upload_id = %upload.id, "recovered finalizing upload"),
            Err(e) => {
                tracing::error!(upload_id = %upload.id, error = %e, "failed to recover finalizing upload");
            }
        }
    }
    // Also repair any finalizing session whose file row is missing (should not
    // happen under normal operation; drop the stale session so it does not
    // block uploads forever).
    sqlx::query(
        "DELETE FROM upload_sessions
         WHERE status = 'finalizing'
           AND NOT EXISTS (SELECT 1 FROM files f WHERE f.id = upload_sessions.file_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete expired uploading sessions and their staging files, and recover any
/// interrupted finalizations.
pub async fn cleanup_expired_uploads(state: &Arc<AppState>) -> Result<(usize, usize), AppError> {
    recover_finalizing_uploads(state).await?;
    let now = unix_secs();
    let rows = sqlx::query(
        "SELECT id FROM upload_sessions WHERE expires_at <= ? AND status = 'uploading'",
    )
    .bind(now)
    .fetch_all(&state.pool)
    .await?;
    let mut removed_sessions = 0usize;
    let mut removed_staging = 0usize;
    for row in rows {
        let id: String = row.try_get("id")?;
        let shard = state.upload_shard(&id);
        let _guard = shard.lock().await;
        let upload = load_upload_row(&state.pool, &id).await.ok();
        let library_staging = match (&upload, state.vault.is_unlocked()) {
            (Some(upload), true) => {
                let master = state.vault.master_key()?;
                upload.library_staging(state, &master).await.ok().flatten()
            }
            _ => None,
        };
        if let Some(staging) = library_staging {
            if upload_staging::staging_exists_sync(&staging) {
                upload_staging::remove_staging(staging).await;
                removed_staging += 1;
            }
        } else {
            let mgr = Arc::clone(&state.storage);
            let id_for_discard = id.clone();
            match state
                .storage
                .run_bounded(move || mgr.discard_staging(&id_for_discard))
                .await
            {
                Ok(true) => removed_staging += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "failed to discard expired staging file"),
            }
        }
        let result = sqlx::query(
            "DELETE FROM upload_sessions WHERE id = ? AND status = 'uploading' AND expires_at <= ?",
        )
        .bind(&id)
        .bind(unix_secs())
        .execute(&state.pool)
        .await?;
        if result.rows_affected() > 0 {
            removed_sessions += 1;
        }
    }
    Ok((removed_sessions, removed_staging))
}

// needed for readers in helper signatures not directly used here
#[allow(dead_code)]
type _ReaderAlias = EncryptedReader;
#[allow(dead_code)]
fn _ordering_marker() -> Ordering {
    Ordering::Relaxed
}
#[allow(dead_code)]
fn _into_response_marker() {
    let _ = |r: Response| r.into_response();
}
