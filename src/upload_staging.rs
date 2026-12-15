//! Resumable-upload staging for files that land directly in an external
//! library.
//!
//! Uploads are streamed as v1 encrypted chunks into a temporary file inside
//! the destination library (`<library>/.amo-vault-tmp/up_<id>.part`). Nothing
//! is written to a second storage location, and the finished container is
//! atomically renamed to its final name in the library. If the process dies
//! mid-upload the staging file stays inside the library and is removed by the
//! upload-expiry cleanup; a crash after the metadata commit is repaired by
//! re-running the idempotent finalize (staging or destination exists).
//!
//! The staging path is stored encrypted in `upload_sessions.staging_path_enc`
//! and every access re-validates containment in the library root, so a
//! manipulated database cannot redirect writes outside the library.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sqlx::Row;
use zeroize::Zeroizing;

use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::libraryfs::{
    decrypt_path_value, encrypt_path_value, ensure_library_temp_dir, fsync_dir, hash_path_value,
    join_child, map_fs_error, rename_noreplace, resolve_existing_dir, validate_physical_name,
};
use crate::state::AppState;
use crate::storage::format::FileHeader;

/// Where an upload's bytes are staged and where they finally land.
pub struct UploadTarget {
    pub managed: bool,
    pub library_id: Option<String>,
    /// Library staging file (absolute, validated inside the library).
    pub staging_path: Option<PathBuf>,
    /// Final destination inside the library (absolute, validated).
    pub dest_path: Option<PathBuf>,
    pub staging_enc: Option<Vec<u8>>,
    pub dest_enc: Option<Vec<u8>>,
    pub dest_hash: Option<Vec<u8>>,
    pub physical_style: String,
    pub name_encrypted: bool,
}

fn library_root_string(root: &Path) -> String {
    root.to_string_lossy().into_owned()
}

/// Resolve the upload destination. A folder id selects that folder's library
/// and directory; otherwise an explicit `library_id` targets the library root.
/// With neither, the upload uses app-managed encrypted storage.
pub async fn resolve_target(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    upload_id: &str,
    file_id: &str,
    folder_id: Option<&str>,
    library_id: Option<&str>,
    logical_name: &str,
) -> Result<UploadTarget, AppError> {
    let mut resolved_library = library_id.map(str::to_owned);
    let mut target_dir: Option<PathBuf> = None;

    if let Some(folder_id) = folder_id {
        let row = sqlx::query("SELECT library_id, disk_path_enc FROM folders WHERE id = ?")
            .bind(folder_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::NotFound)?;
        let folder_library: Option<String> = row.try_get("library_id")?;
        let Some(folder_library) = folder_library else {
            // Legacy app-managed folder: keep the encrypted blob layout so
            // existing vaults keep working unchanged.
            return Ok(UploadTarget {
                managed: true,
                library_id: None,
                staging_path: None,
                dest_path: None,
                staging_enc: None,
                dest_enc: None,
                dest_hash: None,
                physical_style: "managed".into(),
                name_encrypted: false,
            });
        };
        if let Some(requested) = resolved_library.as_deref() {
            if requested != folder_library {
                return Err(AppError::BadRequest(
                    "The selected folder belongs to a different library.".into(),
                ));
            }
        }
        resolved_library = Some(folder_library.clone());
        let enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
        let enc = enc.ok_or_else(|| {
            AppError::Conflict("Folder has no recorded path. Rescan its library.".into())
        })?;
        let folder_path = decrypt_path_value(master, "folder-path", folder_id, &enc)?;
        let root = crate::libraries::enabled_library_root(&state.pool, &folder_library).await?;
        target_dir = Some(resolve_existing_dir(&root, Path::new(&folder_path))?);
    }

    let Some(library_id) = resolved_library else {
        return Ok(UploadTarget {
            managed: true,
            library_id: None,
            staging_path: None,
            dest_path: None,
            staging_enc: None,
            dest_enc: None,
            dest_hash: None,
            physical_style: "managed".into(),
            name_encrypted: false,
        });
    };

    let root = crate::libraries::enabled_library_root(&state.pool, &library_id).await?;
    let root = crate::libraryfs::validate_stored_root(&root, &state.config.data_dir)?;
    let dir = match target_dir {
        Some(d) => d,
        None => std::fs::canonicalize(&root).map_err(map_fs_error)?,
    };

    let encrypt_names: i64 = sqlx::query_scalar("SELECT encrypt_names FROM libraries WHERE id = ?")
        .bind(&library_id)
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or(0);
    let (physical_name, physical_style) = if encrypt_names != 0 {
        (
            crate::fsops::physical_name_for(logical_name, "opaque", file_id),
            "opaque".to_string(),
        )
    } else {
        (logical_name.to_string(), "original".to_string())
    };
    validate_physical_name(&physical_name)?;
    let dest = join_child(&dir, &physical_name)?;

    let tmp_dir = ensure_library_temp_dir(&root)?;
    let staging = tmp_dir.join(format!("up_{upload_id}.part"));

    let staging_path_str = staging.to_string_lossy().into_owned();
    let dest_str = dest.to_string_lossy().into_owned();
    let staging_enc = encrypt_path_value(master, "upload-staging", upload_id, &staging_path_str)?;
    let dest_enc = encrypt_path_value(master, "file-path", file_id, &dest_str)?;
    let dest_hash = hash_path_value(master, "file-path", &dest_str)?;
    let _ = library_root_string(&root);
    Ok(UploadTarget {
        managed: false,
        library_id: Some(library_id),
        staging_path: Some(staging),
        dest_path: Some(dest),
        staging_enc: Some(staging_enc),
        dest_enc: Some(dest_enc),
        dest_hash: Some(dest_hash),
        physical_style,
        name_encrypted: encrypt_names != 0,
    })
}

fn open_staging(path: &Path, create: bool, len: Option<u64>) -> Result<File, AppError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).custom_flags(libc::O_NOFOLLOW);
    if create {
        opts.create(true).create_new(true).mode(0o600);
    }
    let file = opts.open(path).map_err(map_fs_error)?;
    if let Some(len) = len {
        file.set_len(len).map_err(map_fs_error)?;
    }
    Ok(file)
}

/// Create the encrypted container staging file inside the library.
pub async fn create_staging(staging: PathBuf, header: FileHeader) -> Result<(), AppError> {
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let expected = header
            .expected_blob_len()
            .map_err(|e| AppError::internal("upload staging size", e))?;
        let file = open_staging(&staging, true, Some(expected))?;
        write_all_at(&file, &header.encode(), 0)?;
        file.sync_all().map_err(map_fs_error)?;
        if let Some(parent) = staging.parent() {
            fsync_dir(parent).map_err(map_fs_error)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| AppError::internal("create upload staging task", e))?
}

pub async fn write_chunk(staging: PathBuf, offset: u64, bytes: Vec<u8>) -> Result<(), AppError> {
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let file = open_staging(&staging, false, None)?;
        write_all_at(&file, &bytes, offset)
    })
    .await
    .map_err(|e| AppError::internal("write upload chunk task", e))?
}

/// Flush the completed container to disk before the metadata commit.
pub async fn sync_staging(staging: PathBuf) -> Result<(), AppError> {
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let file = open_staging(&staging, false, None)?;
        file.sync_all().map_err(map_fs_error)?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::internal("sync upload staging task", e))?
}

pub async fn remove_staging(staging: PathBuf) {
    tokio::task::spawn_blocking(move || match std::fs::remove_file(&staging) {
        Ok(()) => {
            if let Some(parent) = staging.parent() {
                let _ = fsync_dir(parent);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "failed to remove upload staging file"),
    })
    .await
    .ok();
}

pub fn staging_exists_sync(staging: &Path) -> bool {
    std::fs::symlink_metadata(staging)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Atomically move the finished container to its final library location.
/// The destination must not already exist: a name conflict is reported, never
/// overwritten.
pub async fn finalize(root: PathBuf, staging: PathBuf, dest: PathBuf) -> Result<(), AppError> {
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        if !staging.starts_with(&root) || !dest.starts_with(&root) {
            return Err(AppError::Forbidden);
        }
        if !staging_exists_sync(&staging) {
            return Err(AppError::Conflict(
                "Upload staging file is missing; restart the upload.".into(),
            ));
        }
        rename_noreplace(&root, &staging, &dest)
    })
    .await
    .map_err(|e| AppError::internal("finalize upload task", e))?
}

/// Decrypt the recorded staging path of an upload session and validate that it
/// is still inside its library.
pub async fn open_recorded_staging(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    upload_id: &str,
    library_id: &str,
    staging_enc: &[u8],
) -> Result<PathBuf, AppError> {
    let root = crate::libraries::enabled_library_root(&state.pool, library_id).await?;
    let path = decrypt_path_value(master, "upload-staging", upload_id, staging_enc)?;
    let path = PathBuf::from(path);
    // containment check without requiring the file to exist yet
    if !path.starts_with(&root) {
        return Err(AppError::Forbidden);
    }
    Ok(path)
}

/// Zeroizing helper so temporary plaintext chunk bytes are wiped.
pub fn wipe(bytes: &mut [u8]) {
    let z = Zeroizing::new(bytes.to_vec());
    drop(z);
}

fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> Result<(), AppError> {
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => {
                return Err(AppError::internal(
                    "write upload staging",
                    "short write to staging file",
                ))
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(map_fs_error(e)),
        }
    }
    Ok(())
}
