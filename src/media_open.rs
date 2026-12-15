//! Resolve a file row to a bounded plaintext [`MediaSource`].
//!
//! Three storage layouts are supported and all stream through the same
//! random-access path:
//!
//! * `managed_physical = 1` — legacy app-managed encrypted blob under the
//!   storage root (`blobs/<id>.amov`). Uploads still land here.
//! * external library, `encryption_state = 'encrypted'` — a v1 encrypted blob
//!   stored in place at the file's original location inside its library root.
//! * external library, `encryption_state = 'plaintext'` — the original
//!   unmodified media file, read directly.
//!
//! Every filesystem access revalidates library-root containment and rejects
//! symlinked components so a manipulated database or path cannot escape a
//! configured library.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::library::FileRow;
use crate::libraryfs::{decrypt_path_value, resolve_existing_file};
use crate::pipeline::file_id_bytes;
use crate::state::AppState;
use crate::storage::MediaSource;

/// Library root path for a library row (server-side configuration value).
pub async fn library_root(state: &Arc<AppState>, library_id: &str) -> Result<PathBuf, AppError> {
    let root: Option<String> = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
        .bind(library_id)
        .fetch_optional(&state.pool)
        .await?;
    root.map(PathBuf::from).ok_or(AppError::NotFound)
}

/// Decrypt and validate a file's recorded physical path inside its library.
pub async fn resolve_file_path(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    row: &FileRow,
) -> Result<PathBuf, AppError> {
    let library_id = row.library_id.as_deref().ok_or_else(|| {
        AppError::Conflict("This file is not part of an external library.".into())
    })?;
    let enc = row.disk_path_enc.as_deref().ok_or_else(|| {
        AppError::Conflict("This file has no recorded path. Rescan its library.".into())
    })?;
    let path = decrypt_path_value(master, "file-path", &row.id, enc)?;
    let root = library_root(state, library_id).await?;
    let root = Path::new(&root).to_path_buf();
    resolve_existing_file(&root, Path::new(&path))
}

/// Open the plaintext stream for a row, honoring its storage layout.
pub async fn open_media_source(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    row: &FileRow,
) -> Result<MediaSource, AppError> {
    if row.encryption_state == "encrypting" || row.encryption_state == "decrypting" {
        return Err(AppError::Conflict(
            "This file is being converted in place. Try again when the operation finishes.".into(),
        ));
    }
    if row.missing != 0 {
        return Err(AppError::Conflict(
            "The source file is missing on disk. Rescan its library.".into(),
        ));
    }
    if row.library_id.is_some() && row.disk_path_enc.is_some() {
        let path = resolve_file_path(state, master, row).await?;
        if row.encryption_state == "encrypted" {
            let dek = crate::library::unwrap_file_dek(&state.pool, master, &row.id).await?;
            let expected = file_id_bytes(&row.id)?;
            let cache = state.storage.cache();
            let source = MediaSource::open_encrypted(&path, &dek, Some(&expected), Some(cache))
                .map_err(|e| match e {
                    crate::storage::engine::EngineError::Io(io_err)
                        if io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        AppError::NotFound
                    }
                    other => AppError::from(other),
                })?;
            return Ok(source);
        }
        let source = MediaSource::open_plain(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound
            } else {
                AppError::internal("open library media file", e)
            }
        })?;
        if source.plaintext_len() != row.size_bytes.max(0) as u64 {
            tracing::warn!(
                file_id = %row.id,
                "library file size differs from scanned metadata"
            );
        }
        return Ok(source);
    }
    // Legacy managed encrypted blob.
    let dek = crate::library::unwrap_file_dek(&state.pool, master, &row.id).await?;
    let reader = state
        .storage
        .open_reader(row.storage_id.clone(), dek, Some(file_id_bytes(&row.id)?))
        .await
        .map_err(|e| match e {
            crate::storage::StorageError::NotFound(_) => AppError::NotFound,
            other => AppError::from(other),
        })?;
    Ok(MediaSource::from_arc_encrypted(reader))
}
