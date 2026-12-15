//! Filesystem-affecting file/folder operations for external libraries.
//!
//! Renames and moves rename the *physical* files inside their library so the
//! on-disk layout always matches the metadata. Deletes remove the physical
//! file. All operations:
//!
//! * resolve every path through the library root (no traversal),
//! * reject symlinked components,
//! * never overwrite an existing target (`renameat2(RENAME_NOREPLACE)`),
//! * update the database only after the filesystem change succeeded,
//! * remain repairable by a later scan: a rename that completes on disk but
//!   not in the database is detected by inode and adopted on the next scan.
//!
//! Encrypted in-place files are moved/renamed as opaque ciphertext; they are
//! never decrypted for a rename.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sqlx::Row;

use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::libraryfs::{
    decrypt_path_value, encrypt_path_value, hash_path_value, join_child, map_fs_error,
    rename_noreplace, resolve_existing_dir, validate_physical_name,
};
use crate::state::AppState;
use crate::util::unix_secs;

/// The name a file should have on disk. When physical name encryption is on for
/// the file, a stable opaque token is used instead of the plaintext name so the
/// filename itself leaks nothing.
pub fn physical_name_for(row_name: &str, physical_style: &str, file_id: &str) -> String {
    if physical_style == "opaque" || physical_style == "opaque_dir" {
        let ext = row_name
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| {
                !e.is_empty() && e.len() <= 16 && e.chars().all(|c| c.is_ascii_alphanumeric())
            })
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        // Content is opaque, so the extension is informational only; keep it to
        // preserve the encrypted container's suffix convention.
        format!("amo_{file_id}{ext}")
    } else {
        row_name.to_string()
    }
}

/// Fetch the on-disk directory of a library folder (root when `folder_id` is
/// None) after validating it exists.
pub async fn folder_dir(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    library_id: &str,
    folder_id: Option<&str>,
) -> Result<PathBuf, AppError> {
    let root: String = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
        .bind(library_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let root = PathBuf::from(root);
    let Some(folder_id) = folder_id else {
        let canonical = std::fs::canonicalize(&root).map_err(map_fs_error)?;
        return Ok(canonical);
    };
    let row = sqlx::query("SELECT disk_path_enc, library_id FROM folders WHERE id = ?")
        .bind(folder_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let row_library: Option<String> = row.try_get("library_id")?;
    if row_library.as_deref() != Some(library_id) {
        return Err(AppError::BadRequest(
            "Target folder belongs to a different library.".into(),
        ));
    }
    let enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
    let enc = enc.ok_or_else(|| {
        AppError::Conflict("Folder has no recorded path. Rescan its library.".into())
    })?;
    let path = decrypt_path_value(master, "folder-path", folder_id, &enc)?;
    resolve_existing_dir(&root, Path::new(&path))
}

fn file_physical_path(
    master: &[u8; KEY_LEN],
    file_id: &str,
    disk_path_enc: &[u8],
) -> Result<PathBuf, AppError> {
    let path = decrypt_path_value(master, "file-path", file_id, disk_path_enc)?;
    Ok(PathBuf::from(path))
}

struct FilePhysicalRow {
    library_id: String,
    name_enc: Vec<u8>,
    disk_path_enc: Vec<u8>,
    physical_style: String,
    encryption_state: String,
}

async fn load_file_physical_row(
    state: &Arc<AppState>,
    file_id: &str,
) -> Result<FilePhysicalRow, AppError> {
    let row = sqlx::query(
        "SELECT id, library_id, name_enc, disk_path_enc, physical_style, encryption_state
         FROM files WHERE id = ?",
    )
    .bind(file_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let library_id: Option<String> = row.try_get("library_id")?;
    let library_id = library_id.ok_or_else(|| {
        AppError::Conflict("This file is not part of an external library.".into())
    })?;
    let disk_path_enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
    let disk_path_enc = disk_path_enc.ok_or_else(|| {
        AppError::Conflict("File has no recorded path. Rescan its library.".into())
    })?;
    Ok(FilePhysicalRow {
        library_id,
        name_enc: row.try_get("name_enc")?,
        disk_path_enc,
        physical_style: row
            .try_get("physical_style")
            .unwrap_or_else(|_| "original".into()),
        encryption_state: row.try_get("encryption_state")?,
    })
}

fn ensure_not_converting(state_name: &str) -> Result<(), AppError> {
    if state_name == "encrypting" || state_name == "decrypting" {
        return Err(AppError::Conflict(
            "This file is being converted in place. Wait for it to finish.".into(),
        ));
    }
    Ok(())
}

/// Move/rename one file on disk and update its metadata. `target_folder_id` is
/// None for the library root. `new_name` defaults to the current logical name.
pub async fn move_file(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
    target_folder_id: Option<&str>,
    new_name: Option<&str>,
) -> Result<(), AppError> {
    let row = load_file_physical_row(state, file_id).await?;
    ensure_not_converting(&row.encryption_state)?;
    let current_name =
        crate::library::decrypt_row_name(master, "file", file_id, &row.name_enc).await?;
    let logical_name = new_name.unwrap_or(&current_name).to_string();
    crate::models::validate_name(&logical_name)?;
    let target_dir = folder_dir(state, master, &row.library_id, target_folder_id).await?;
    let disk_name = physical_name_for(&logical_name, &row.physical_style, file_id);
    validate_physical_name(&disk_name)?;
    let src = file_physical_path(master, file_id, &row.disk_path_enc)?;
    let dst = join_child(&target_dir, &disk_name)?;
    let dst_str = dst.to_string_lossy().into_owned();
    let changed_name = logical_name != current_name;

    if src != dst {
        let root: String = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
            .bind(&row.library_id)
            .fetch_one(&state.pool)
            .await?;
        rename_noreplace(Path::new(&root), &src, &dst)?;
    }

    let name_enc = crate::library::encrypt_row_name(master, "file", file_id, &logical_name).await?;
    let path_enc = encrypt_path_value(master, "file-path", file_id, &dst_str)?;
    let path_hash = hash_path_value(master, "file-path", &dst_str)?;
    sqlx::query(
        "UPDATE files SET folder_id = ?, name_enc = ?, disk_path_enc = ?, disk_path_hash = ?,
            missing = 0, updated_at = ? WHERE id = ?",
    )
    .bind(target_folder_id)
    .bind(&name_enc)
    .bind(&path_enc)
    .bind(&path_hash)
    .bind(unix_secs())
    .bind(file_id)
    .execute(&state.pool)
    .await?;
    tracing::info!(
        file_id = %file_id,
        renamed = changed_name,
        "file moved within its library"
    );
    Ok(())
}

/// Rename a file in place (same folder, new logical name).
pub async fn rename_file(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
    new_name: &str,
) -> Result<(), AppError> {
    let folder_id: Option<String> = sqlx::query_scalar("SELECT folder_id FROM files WHERE id = ?")
        .bind(file_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    move_file(state, master, file_id, folder_id.as_deref(), Some(new_name)).await
}

/// Collect a folder subtree (root first, then depth-first) with disk paths.
struct FolderNode {
    id: String,
    disk_path: PathBuf,
}

async fn collect_folder_tree(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    root_folder_id: &str,
) -> Result<Vec<FolderNode>, AppError> {
    let mut out = Vec::new();
    let mut stack = vec![root_folder_id.to_string()];
    while let Some(id) = stack.pop() {
        if out.len() > 100_000 {
            return Err(AppError::Conflict("Folder tree is too large.".into()));
        }
        let row = sqlx::query("SELECT id, disk_path_enc FROM folders WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::NotFound)?;
        let enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
        let disk_path = match enc {
            Some(enc) => PathBuf::from(decrypt_path_value(master, "folder-path", &id, &enc)?),
            None => continue,
        };
        out.push(FolderNode {
            id: id.clone(),
            disk_path,
        });
        let children: Vec<(String,)> = sqlx::query_as("SELECT id FROM folders WHERE parent_id = ?")
            .bind(&id)
            .fetch_all(&state.pool)
            .await?;
        for (child,) in children {
            stack.push(child);
        }
    }
    Ok(out)
}

/// Rename and/or move a folder, renaming its directory on disk and rewriting
/// every descendant's recorded physical path.
pub async fn move_folder(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    folder_id: &str,
    target_parent_id: Option<&str>,
    new_name: Option<&str>,
) -> Result<(), AppError> {
    let row = sqlx::query(
        "SELECT parent_id, name_enc, library_id, disk_path_enc, physical_style FROM folders WHERE id = ?",
    )
    .bind(folder_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let library_id: Option<String> = row.try_get("library_id")?;
    let library_id = library_id.ok_or_else(|| {
        AppError::Conflict("This folder is not part of an external library.".into())
    })?;
    let current_parent: Option<String> = row.try_get("parent_id")?;
    let name_enc: Vec<u8> = row.try_get("name_enc")?;
    let current_name =
        crate::library::decrypt_row_name(master, "folder", folder_id, &name_enc).await?;
    let logical_name = new_name.unwrap_or(&current_name).to_string();
    crate::models::validate_name(&logical_name)?;
    let physical_style: String = row
        .try_get("physical_style")
        .unwrap_or_else(|_| "original".into());
    let disk_path_enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
    let src = match disk_path_enc {
        Some(enc) => PathBuf::from(decrypt_path_value(master, "folder-path", folder_id, &enc)?),
        None => return Err(AppError::Conflict("Folder has no recorded path.".into())),
    };

    let target_dir = folder_dir(state, master, &library_id, target_parent_id).await?;
    let disk_name = if physical_style == "opaque" || physical_style == "opaque_dir" {
        format!("amo_{folder_id}")
    } else {
        logical_name.clone()
    };
    validate_physical_name(&disk_name)?;
    let dst = join_child(&target_dir, &disk_name)?;

    let tree = collect_folder_tree(state, master, folder_id).await?;
    let root: String = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
        .bind(&library_id)
        .fetch_one(&state.pool)
        .await?;
    let root_path = PathBuf::from(&root);

    if src != dst {
        rename_noreplace(&root_path, &src, &dst)?;
    }

    // Rewrite descendant paths: replace the old prefix with the new one.
    let mut tx = state.pool.begin().await?;
    let now = unix_secs();
    for node in &tree {
        let new_path = if node.id == folder_id {
            dst.clone()
        } else {
            match node.disk_path.strip_prefix(&src) {
                Ok(rel) => dst.join(rel),
                Err(_) => continue,
            }
        };
        let new_path_str = new_path.to_string_lossy().into_owned();
        let path_enc = encrypt_path_value(master, "folder-path", &node.id, &new_path_str)?;
        let path_hash = hash_path_value(master, "folder-path", &new_path_str)?;
        sqlx::query(
            "UPDATE folders SET disk_path_enc = ?, disk_path_hash = ?, missing = 0, updated_at = ?
             WHERE id = ?",
        )
        .bind(&path_enc)
        .bind(&path_hash)
        .bind(now)
        .bind(&node.id)
        .execute(&mut *tx)
        .await?;

        // Files directly in this folder follow the folder's new location.
        let files = sqlx::query("SELECT id, disk_path_enc FROM files WHERE folder_id = ?")
            .bind(&node.id)
            .fetch_all(&mut *tx)
            .await?;
        for file in files {
            let file_id: String = file.try_get("id")?;
            let enc: Option<Vec<u8>> = file.try_get("disk_path_enc")?;
            let Some(enc) = enc else { continue };
            let old_file_path =
                PathBuf::from(decrypt_path_value(master, "file-path", &file_id, &enc)?);
            let file_name = match old_file_path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            let new_file_path = new_path.join(&file_name);
            let new_file_str = new_file_path.to_string_lossy().into_owned();
            let file_path_enc = encrypt_path_value(master, "file-path", &file_id, &new_file_str)?;
            let file_hash = hash_path_value(master, "file-path", &new_file_str)?;
            sqlx::query(
                "UPDATE files SET disk_path_enc = ?, disk_path_hash = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&file_path_enc)
            .bind(&file_hash)
            .bind(now)
            .bind(&file_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    let new_name_enc =
        crate::library::encrypt_row_name(master, "folder", folder_id, &logical_name).await?;
    sqlx::query("UPDATE folders SET parent_id = ?, name_enc = ?, updated_at = ? WHERE id = ?")
        .bind(target_parent_id)
        .bind(&new_name_enc)
        .bind(now)
        .bind(folder_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let _ = (current_parent,);
    tracing::info!(folder_id = %folder_id, "folder moved within its library");
    Ok(())
}

pub async fn rename_folder(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    folder_id: &str,
    new_name: &str,
) -> Result<(), AppError> {
    let parent_id: Option<String> =
        sqlx::query_scalar("SELECT parent_id FROM folders WHERE id = ?")
            .bind(folder_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::NotFound)?;
    move_folder(
        state,
        master,
        folder_id,
        parent_id.as_deref(),
        Some(new_name),
    )
    .await
}

/// Remove a single library file from disk after its row is confirmed. Missing
/// files are treated as success (the desired end state already holds).
pub async fn remove_physical_file(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<(), AppError> {
    let row = load_file_physical_row(state, file_id).await?;
    ensure_not_converting(&row.encryption_state)?;
    let path = file_physical_path(master, file_id, &row.disk_path_enc)?;
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(map_fs_error(e)),
    }
    if let Some(parent) = path.parent() {
        let _ = crate::libraryfs::fsync_dir(parent);
    }
    Ok(())
}

/// Remove a folder directory from disk only if it is empty (used after its rows
/// are gone and no files remain inside).
pub fn remove_empty_directory(dir: &Path) -> Result<(), AppError> {
    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOTEMPTY) => Ok(()),
        Err(e) => Err(map_fs_error(e)),
    }
}

// ---------------------------------------------------------------------------
// Deletion
// ---------------------------------------------------------------------------

/// Result of deleting a file: which legacy blob (if any) must be removed from
/// the application storage root after the transaction commits.
pub struct DeletedFile {
    pub storage_id: Option<String>,
}

/// Delete one file. Library files are removed from disk first (so ciphertext or
/// plaintext never lingers after the row is gone); app-managed files return
/// their blob id for deletion after the row is removed.
pub async fn delete_file(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<DeletedFile, AppError> {
    let row = sqlx::query(
        "SELECT library_id, disk_path_enc, encryption_state, managed_physical, storage_id
         FROM files WHERE id = ?",
    )
    .bind(file_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let library_id: Option<String> = row.try_get("library_id")?;
    let encryption_state: String = row.try_get("encryption_state")?;
    ensure_not_converting(&encryption_state)?;
    if library_id.is_some() {
        if let Some(enc) = row.try_get::<Option<Vec<u8>>, _>("disk_path_enc")? {
            let path = PathBuf::from(decrypt_path_value(master, "file-path", file_id, &enc)?);
            let library_id = library_id.clone().unwrap_or_default();
            let root: String = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
                .bind(&library_id)
                .fetch_optional(&state.pool)
                .await?
                .unwrap_or_default();
            if !root.is_empty() && path.starts_with(Path::new(&root)) {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        if let Some(parent) = path.parent() {
                            let _ = crate::libraryfs::fsync_dir(parent);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(map_fs_error(e)),
                }
            }
        }
        sqlx::query("DELETE FROM files WHERE id = ?")
            .bind(file_id)
            .execute(&state.pool)
            .await?;
        return Ok(DeletedFile { storage_id: None });
    }
    let storage_id: String = row.try_get("storage_id")?;
    sqlx::query("DELETE FROM files WHERE id = ?")
        .bind(file_id)
        .execute(&state.pool)
        .await?;
    Ok(DeletedFile {
        storage_id: Some(storage_id),
    })
}

/// Delete a folder tree. Library files are removed from disk; directories are
/// removed deepest-first only when empty. Returns legacy blob ids and upload
/// staging ids to clean up after the database commit.
pub async fn delete_folder_tree(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    root_folder_id: &str,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    let root_row = sqlx::query("SELECT library_id, disk_path_enc FROM folders WHERE id = ?")
        .bind(root_folder_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let library_id: Option<String> = root_row.try_get("library_id")?;

    // Collect the folder subtree.
    let mut folders: Vec<String> = vec![root_folder_id.to_owned()];
    let mut idx = 0usize;
    while idx < folders.len() {
        let parent = folders[idx].clone();
        let children: Vec<(String,)> = sqlx::query_as("SELECT id FROM folders WHERE parent_id = ?")
            .bind(&parent)
            .fetch_all(&state.pool)
            .await?;
        for (child,) in children {
            folders.push(child);
        }
        idx += 1;
        if folders.len() > 100_000 {
            return Err(AppError::Conflict(
                "Folder tree is too large to delete in one operation.".into(),
            ));
        }
    }

    let mut blob_ids = Vec::new();
    let mut staging_ids = Vec::new();
    let mut dirs_to_remove: Vec<PathBuf> = Vec::new();
    for folder in &folders {
        if let Ok(Some(enc)) = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT disk_path_enc FROM folders WHERE id = ?",
        )
        .bind(folder)
        .fetch_optional(&state.pool)
        .await
        .map(|v| v.flatten())
        {
            if let Ok(path) = decrypt_path_value(master, "folder-path", folder, &enc) {
                dirs_to_remove.push(PathBuf::from(path));
            }
        }
        let file_rows = sqlx::query(
            "SELECT id, library_id, managed_physical, storage_id FROM files WHERE folder_id = ?",
        )
        .bind(folder)
        .fetch_all(&state.pool)
        .await?;
        for f in file_rows {
            let file_id: String = f.try_get("id")?;
            let file_library: Option<String> = f.try_get("library_id")?;
            if file_library.is_some() {
                let deleted = delete_file(state, master, &file_id).await?;
                if let Some(blob) = deleted.storage_id {
                    blob_ids.push(blob);
                }
            } else {
                // Not part of a library: the bytes live in the app-managed
                // encrypted blob directory, so the blob must go with the row.
                let storage_id: String = f.try_get("storage_id")?;
                sqlx::query("DELETE FROM files WHERE id = ?")
                    .bind(&file_id)
                    .execute(&state.pool)
                    .await?;
                blob_ids.push(storage_id);
            }
        }
        // Discard any upload sessions targeting this folder.
        let uploads: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM upload_sessions WHERE folder_id = ?")
                .bind(folder)
                .fetch_all(&state.pool)
                .await?;
        for (upload_id,) in uploads {
            sqlx::query("DELETE FROM upload_sessions WHERE id = ?")
                .bind(&upload_id)
                .execute(&state.pool)
                .await?;
            staging_ids.push(upload_id);
        }
    }
    let mut tx = state.pool.begin().await?;
    for folder in folders.iter().rev() {
        sqlx::query("DELETE FROM folders WHERE id = ?")
            .bind(folder)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    if library_id.is_some() {
        // Deepest directories first (they sort later in the traversal order).
        dirs_to_remove.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for dir in dirs_to_remove {
            remove_empty_directory(&dir)?;
        }
    }
    Ok((blob_ids, staging_ids))
}
