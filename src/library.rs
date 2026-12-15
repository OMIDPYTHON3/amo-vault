//! Library helpers shared by API handlers: encrypted name access, file/folder
//! DTO construction, library classification, and file DEK unwrapping.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::crypto::keys::{decrypt_name, encrypt_name, unwrap_dek};
use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::models::{classify_library, media_stream_url, parse_episode};
use crate::util::unix_secs;

pub async fn decrypt_row_name(
    master: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    encrypted: &[u8],
) -> Result<String, AppError> {
    decrypt_name(master, kind, row_id, encrypted).map_err(|e| AppError::internal("decrypt name", e))
}

pub async fn encrypt_row_name(
    master: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    name: &str,
) -> Result<Vec<u8>, AppError> {
    encrypt_name(master, kind, row_id, name).map_err(|e| AppError::internal("encrypt name", e))
}

/// Walk a folder's ancestors and return decrypted folder names root -> leaf.
/// Bounded to 128 levels to defend against corrupted cycles.
pub async fn folder_path_names(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    folder_id: Option<&str>,
) -> Result<Vec<String>, AppError> {
    let mut names = Vec::new();
    let mut current = folder_id.map(|s| s.to_owned());
    let mut depth = 0usize;
    while let Some(id) = current {
        depth += 1;
        if depth > 128 {
            return Err(AppError::internal("folder path too deep", "cycle detected"));
        }
        let row = sqlx::query("SELECT parent_id, name_enc FROM folders WHERE id = ?")
            .bind(&id)
            .fetch_optional(pool)
            .await?;
        let Some(row) = row else {
            return Err(AppError::NotFound);
        };
        let parent_id: Option<String> = row.try_get("parent_id")?;
        let name_enc: Vec<u8> = row.try_get("name_enc")?;
        let name = decrypt_row_name(master, "folder", &id, &name_enc).await?;
        names.push(name);
        current = parent_id;
    }
    names.reverse();
    Ok(names)
}

pub async fn folder_exists(pool: &SqlitePool, folder_id: Option<&str>) -> Result<bool, AppError> {
    match folder_id {
        None => Ok(true),
        Some(id) => {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE id = ?")
                .bind(id)
                .fetch_one(pool)
                .await?;
            Ok(count > 0)
        }
    }
}

/// Ensure a target folder exists (None means root, always valid).
pub async fn require_folder(pool: &SqlitePool, folder_id: Option<&str>) -> Result<(), AppError> {
    if folder_exists(pool, folder_id).await? {
        Ok(())
    } else {
        Err(AppError::NotFound)
    }
}

/// Verify `name` is unique among sibling folders and files in `folder_id`.
/// `exclude` allows excluding the row being renamed/moved: (kind, id).
pub async fn assert_name_available(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    folder_id: Option<&str>,
    name: &str,
    exclude: Option<(&str, &str)>,
) -> Result<(), AppError> {
    let folder_rows = match folder_id {
        Some(fid) => {
            sqlx::query("SELECT id, name_enc FROM folders WHERE parent_id = ?")
                .bind(fid)
                .fetch_all(pool)
                .await?
        }
        None => {
            sqlx::query("SELECT id, name_enc FROM folders WHERE parent_id IS NULL")
                .fetch_all(pool)
                .await?
        }
    };
    for row in folder_rows {
        let id: String = row.try_get("id")?;
        if matches!(exclude, Some(("folder", ex_id)) if ex_id == id) {
            continue;
        }
        let enc: Vec<u8> = row.try_get("name_enc")?;
        let existing = decrypt_row_name(master, "folder", &id, &enc).await?;
        if existing == name {
            return Err(AppError::Conflict(
                "An item with that name already exists here.".into(),
            ));
        }
    }
    let file_rows = match folder_id {
        Some(fid) => {
            sqlx::query("SELECT id, name_enc FROM files WHERE folder_id = ?")
                .bind(fid)
                .fetch_all(pool)
                .await?
        }
        None => {
            sqlx::query("SELECT id, name_enc FROM files WHERE folder_id IS NULL")
                .fetch_all(pool)
                .await?
        }
    };
    for row in file_rows {
        let id: String = row.try_get("id")?;
        if matches!(exclude, Some(("file", ex_id)) if ex_id == id) {
            continue;
        }
        let enc: Vec<u8> = row.try_get("name_enc")?;
        let existing = decrypt_row_name(master, "file", &id, &enc).await?;
        if existing == name {
            return Err(AppError::Conflict(
                "An item with that name already exists here.".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FileRow {
    pub id: String,
    pub folder_id: Option<String>,
    pub name_enc: Vec<u8>,
    pub size_bytes: i64,
    pub mime_type: String,
    pub media_kind: String,
    pub storage_id: String,
    pub chunk_size: i64,
    pub encrypted_size: i64,
    pub format_version: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub duration_ms: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub browser_compatible: Option<i64>,
    pub compatibility_reason: Option<String>,
    pub position_ms: Option<i64>,
    pub last_played_at: Option<i64>,
    pub is_favorite: i64,
    pub library_id: Option<String>,
    pub disk_path_enc: Option<Vec<u8>>,
    pub disk_path_hash: Option<Vec<u8>>,
    pub encryption_state: String,
    pub managed_physical: i64,
    pub name_encrypted: i64,
    pub missing: i64,
    pub source_inode: Option<i64>,
    pub source_dev: Option<i64>,
    pub source_mtime: Option<i64>,
}

pub const FILE_SELECT_SQL: &str =
    "SELECT f.id, f.folder_id, f.name_enc, f.size_bytes, f.mime_type, f.media_kind,
            f.storage_id, f.chunk_size, f.encrypted_size, f.format_version,
            f.width, f.height, f.duration_ms, f.created_at, f.updated_at,
            f.library_id AS library_id, f.disk_path_enc AS disk_path_enc,
            f.disk_path_hash AS disk_path_hash, f.encryption_state AS encryption_state,
            f.source_inode AS source_inode, f.source_dev AS source_dev,
            f.source_mtime AS source_mtime, f.managed_physical AS managed_physical,
            f.name_encrypted AS name_encrypted, f.missing AS missing,
            mm.browser_compatible AS browser_compatible,
            mm.compatibility_reason AS compatibility_reason,
            p.position_ms AS position_ms,
            h.last_played_at AS last_played_at,
            CASE WHEN fav.file_id IS NOT NULL THEN 1 ELSE 0 END AS is_favorite
     FROM files f
     LEFT JOIN media_metadata mm ON mm.file_id = f.id
     LEFT JOIN playback_positions p ON p.file_id = f.id
     LEFT JOIN playback_history h ON h.file_id = f.id
     LEFT JOIN favorites fav ON fav.file_id = f.id";

impl FileRow {
    pub fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.try_get("id")?,
            folder_id: row.try_get("folder_id")?,
            name_enc: row.try_get("name_enc")?,
            size_bytes: row.try_get("size_bytes")?,
            mime_type: row.try_get("mime_type")?,
            media_kind: row.try_get("media_kind")?,
            storage_id: row.try_get("storage_id")?,
            chunk_size: row.try_get("chunk_size")?,
            encrypted_size: row.try_get("encrypted_size")?,
            format_version: row.try_get("format_version")?,
            width: row.try_get("width")?,
            height: row.try_get("height")?,
            duration_ms: row.try_get("duration_ms")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            browser_compatible: row.try_get("browser_compatible").unwrap_or(None),
            compatibility_reason: row.try_get("compatibility_reason").unwrap_or(None),
            position_ms: row.try_get("position_ms").unwrap_or(None),
            last_played_at: row.try_get("last_played_at").unwrap_or(None),
            is_favorite: row.try_get::<i64, _>("is_favorite").unwrap_or(0),
            library_id: row.try_get("library_id").unwrap_or(None),
            disk_path_enc: row.try_get("disk_path_enc").unwrap_or(None),
            disk_path_hash: row.try_get("disk_path_hash").unwrap_or(None),
            encryption_state: row
                .try_get("encryption_state")
                .unwrap_or_else(|_| "encrypted".to_string()),
            source_inode: row.try_get("source_inode").unwrap_or(None),
            source_dev: row.try_get("source_dev").unwrap_or(None),
            source_mtime: row.try_get("source_mtime").unwrap_or(None),
            managed_physical: row.try_get("managed_physical").unwrap_or(0),
            name_encrypted: row.try_get("name_encrypted").unwrap_or(0),
            missing: row.try_get("missing").unwrap_or(0),
        })
    }
}

pub async fn get_file_row(pool: &SqlitePool, file_id: &str) -> Result<FileRow, AppError> {
    let row = sqlx::query(&format!("{FILE_SELECT_SQL} WHERE f.id = ?"))
        .bind(file_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    FileRow::from_row(&row)
}

pub async fn list_folder_file_rows(
    pool: &SqlitePool,
    folder_id: Option<&str>,
) -> Result<Vec<FileRow>, AppError> {
    list_folder_file_rows_scoped(pool, folder_id, None).await
}

pub async fn list_folder_file_rows_scoped(
    pool: &SqlitePool,
    folder_id: Option<&str>,
    library_id: Option<&str>,
) -> Result<Vec<FileRow>, AppError> {
    let rows = match (folder_id, library_id) {
        (Some(fid), _) => {
            sqlx::query(&format!("{FILE_SELECT_SQL} WHERE f.folder_id = ? ORDER BY f.created_at DESC"))
                .bind(fid)
                .fetch_all(pool)
                .await?
        }
        (None, Some(lib)) => {
            sqlx::query(&format!("{FILE_SELECT_SQL} WHERE f.folder_id IS NULL AND f.library_id = ? ORDER BY f.created_at DESC"))
                .bind(lib)
                .fetch_all(pool)
                .await?
        }
        (None, None) => {
            // The root listing shows every top-level entry of every library:
            // library-backed files live in a library root with `folder_id`
            // NULL, so filtering on `library_id IS NULL` (as this used to)
            // hid every file that was not part of a subfolder.
            sqlx::query(&format!(
                "{FILE_SELECT_SQL} WHERE f.folder_id IS NULL ORDER BY f.created_at DESC"
            ))
            .fetch_all(pool)
            .await?
        }
    };
    rows.iter().map(FileRow::from_row).collect()
}

pub async fn list_all_file_rows(pool: &SqlitePool) -> Result<Vec<FileRow>, AppError> {
    let rows = sqlx::query(&format!("{FILE_SELECT_SQL} ORDER BY f.created_at DESC"))
        .fetch_all(pool)
        .await?;
    rows.iter().map(FileRow::from_row).collect()
}

pub async fn list_favorite_file_rows(pool: &SqlitePool) -> Result<Vec<FileRow>, AppError> {
    let rows = sqlx::query(&format!(
        "{FILE_SELECT_SQL} WHERE fav.file_id IS NOT NULL ORDER BY fav.created_at DESC"
    ))
    .fetch_all(pool)
    .await?;
    rows.iter().map(FileRow::from_row).collect()
}

pub async fn list_recent_file_rows(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<FileRow>, AppError> {
    let rows = sqlx::query(&format!(
        "{FILE_SELECT_SQL} WHERE h.last_played_at IS NOT NULL ORDER BY h.last_played_at DESC LIMIT ?"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter().map(FileRow::from_row).collect()
}

#[derive(Debug, Serialize, Clone)]
pub struct FileItem {
    pub id: String,
    pub name: String,
    pub folder_id: Option<String>,
    pub size_bytes: i64,
    pub mime_type: String,
    pub media_kind: String,
    pub library: String,
    pub is_favorite: bool,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub duration_ms: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub season: Option<u32>,
    pub episode: Option<u32>,
    pub browser_compatible: Option<bool>,
    pub compatibility_reason: Option<String>,
    pub progress_ms: Option<i64>,
    pub last_played_at: Option<i64>,
    pub stream_url: String,
    pub thumbnail_url: Option<String>,
    pub download_url: String,
    pub library_id: Option<String>,
    pub encryption_state: String,
    pub encrypted: bool,
    pub missing: bool,
    pub name_encrypted: bool,
}

pub struct FolderCache {
    map: HashMap<Option<String>, Vec<String>>,
}

impl Default for FolderCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FolderCache {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub async fn names_for(
        &mut self,
        pool: &SqlitePool,
        master: &[u8; KEY_LEN],
        folder_id: Option<&str>,
    ) -> Result<&Vec<String>, AppError> {
        let key = folder_id.map(|s| s.to_owned());
        if !self.map.contains_key(&key) {
            let names = folder_path_names(pool, master, folder_id).await?;
            self.map.insert(key.clone(), names);
        }
        Ok(self.map.get(&key).expect("inserted above"))
    }
}

pub async fn build_file_item(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    row: &FileRow,
    folder_cache: &mut FolderCache,
) -> Result<FileItem, AppError> {
    let name = decrypt_row_name(master, "file", &row.id, &row.name_enc).await?;
    let folder_names = folder_cache
        .names_for(pool, master, row.folder_id.as_deref())
        .await?
        .clone();
    let library = classify_library(&row.media_kind, &folder_names, &name, row.duration_ms);
    let episode_info = if row.media_kind == "video" {
        parse_episode(&name)
    } else {
        None
    };
    let (season, episode) = match episode_info {
        Some((s, e)) => (Some(s), Some(e)),
        None => (None, None),
    };
    let thumb = if row.media_kind == "video" || row.media_kind == "image" {
        Some(format!("/api/files/{}/thumbnail", row.id))
    } else {
        None
    };
    Ok(FileItem {
        id: row.id.clone(),
        name,
        folder_id: row.folder_id.clone(),
        size_bytes: row.size_bytes,
        mime_type: row.mime_type.clone(),
        media_kind: row.media_kind.clone(),
        library: library.to_string(),
        is_favorite: row.is_favorite != 0,
        width: row.width,
        height: row.height,
        duration_ms: row.duration_ms,
        created_at: row.created_at,
        updated_at: row.updated_at,
        season,
        episode,
        browser_compatible: row.browser_compatible.map(|v| v != 0),
        compatibility_reason: row.compatibility_reason.clone(),
        progress_ms: row.position_ms,
        last_played_at: row.last_played_at,
        stream_url: media_stream_url(&row.id),
        thumbnail_url: thumb,
        download_url: format!("/api/files/{}/stream?download=1", row.id),
        library_id: row.library_id.clone(),
        encryption_state: row.encryption_state.clone(),
        encrypted: row.encryption_state == "encrypted",
        missing: row.missing != 0,
        name_encrypted: row.name_encrypted != 0,
    })
}

pub async fn build_file_items(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    rows: &[FileRow],
) -> Result<Vec<FileItem>, AppError> {
    let mut cache = FolderCache::new();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(build_file_item(pool, master, row, &mut cache).await?);
    }
    Ok(out)
}

pub async fn get_file_item(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<FileItem, AppError> {
    let row = get_file_row(pool, file_id).await?;
    let mut cache = FolderCache::new();
    build_file_item(pool, master, &row, &mut cache).await
}

#[derive(Debug, Serialize, Clone)]
pub struct FolderItem {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub library_id: Option<String>,
    pub encryption_state: String,
    pub missing: bool,
}

pub async fn list_child_folders(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    parent_id: Option<&str>,
) -> Result<Vec<FolderItem>, AppError> {
    list_child_folders_scoped(pool, master, parent_id, None).await
}

pub async fn list_child_folders_scoped(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    parent_id: Option<&str>,
    library_id: Option<&str>,
) -> Result<Vec<FolderItem>, AppError> {
    // Scope root listings by library (legacy virtual folders have NULL).
    let effective_library = match parent_id {
        Some(pid) => {
            let lib: Option<String> =
                sqlx::query_scalar("SELECT library_id FROM folders WHERE id = ?")
                    .bind(pid)
                    .fetch_optional(pool)
                    .await?
                    .flatten();
            lib
        }
        None => library_id.map(str::to_owned),
    };
    let rows = match (parent_id, effective_library.as_deref()) {
        (Some(pid), _) => {
            sqlx::query("SELECT id, parent_id, name_enc, created_at, updated_at, library_id, encryption_state, missing FROM folders WHERE parent_id = ? ORDER BY created_at ASC")
                .bind(pid)
                .fetch_all(pool)
                .await?
        }
        (None, Some(lib)) => {
            sqlx::query("SELECT id, parent_id, name_enc, created_at, updated_at, library_id, encryption_state, missing FROM folders WHERE parent_id IS NULL AND library_id = ? ORDER BY created_at ASC")
                .bind(lib)
                .fetch_all(pool)
                .await?
        }
        (None, None) => {
            // Same reasoning as the file listing above: a library's top-level
            // folders have `parent_id` NULL and a non-NULL `library_id`, so the
            // root listing must include them or whole library trees vanish.
            sqlx::query("SELECT id, parent_id, name_enc, created_at, updated_at, library_id, encryption_state, missing FROM folders WHERE parent_id IS NULL ORDER BY created_at ASC")
                .fetch_all(pool)
                .await?
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id")?;
        let enc: Vec<u8> = row.try_get("name_enc")?;
        let name = decrypt_row_name(master, "folder", &id, &enc).await?;
        out.push(FolderItem {
            id,
            name,
            parent_id: row.try_get("parent_id")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            library_id: row.try_get("library_id").unwrap_or(None),
            encryption_state: row
                .try_get("encryption_state")
                .unwrap_or_else(|_| "plaintext".into()),
            missing: row.try_get::<i64, _>("missing").unwrap_or(0) != 0,
        });
    }
    Ok(out)
}

/// Return decrypted breadcrumb entries from root to the target folder (empty
/// for root). Each entry is `(folder_id, name)`.
pub async fn folder_breadcrumbs(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    folder_id: Option<&str>,
) -> Result<Vec<(String, String)>, AppError> {
    let mut chain: Vec<(String, String)> = Vec::new();
    let mut current = folder_id.map(|s| s.to_owned());
    let mut depth = 0usize;
    while let Some(id) = current {
        depth += 1;
        if depth > 128 {
            return Err(AppError::internal(
                "folder breadcrumb depth",
                "cycle detected",
            ));
        }
        let row = sqlx::query("SELECT parent_id, name_enc FROM folders WHERE id = ?")
            .bind(&id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
        let enc: Vec<u8> = row.try_get("name_enc")?;
        let name = decrypt_row_name(master, "folder", &id, &enc).await?;
        chain.push((id.clone(), name));
        current = row.try_get("parent_id")?;
    }
    chain.reverse();
    Ok(chain)
}

/// Unwrap a file's Data Encryption Key with the current master key.
pub async fn unwrap_file_dek(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    let row = sqlx::query("SELECT wrapped_dek FROM file_keys WHERE file_id = ?")
        .bind(file_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let wrapped: Vec<u8> = row.try_get("wrapped_dek")?;
    unwrap_dek(master, file_id, &wrapped).map_err(|e| AppError::internal("unwrap file key", e))
}

/// Check whether `folder_id` is `candidate_ancestor` or a descendant of it.
/// Used to prevent moving a folder into itself.
pub async fn folder_is_descendant_of(
    pool: &SqlitePool,
    folder_id: &str,
    candidate_parent: &str,
) -> Result<bool, AppError> {
    // True when `candidate_parent` is `folder_id` itself or lies below it.
    let mut current = Some(candidate_parent.to_owned());
    let mut depth = 0usize;
    while let Some(id) = current {
        if id == folder_id {
            return Ok(true);
        }
        depth += 1;
        if depth > 128 {
            return Err(AppError::internal("folder cycle check", "cycle detected"));
        }
        let row = sqlx::query("SELECT parent_id FROM folders WHERE id = ?")
            .bind(&id)
            .fetch_optional(pool)
            .await?;
        current = match row {
            Some(r) => r.try_get("parent_id")?,
            None => None,
        };
    }
    Ok(false)
}

/// Delete a folder tree (folders + file rows) transactionally and return the
/// storage IDs of files whose blobs should be removed after commit and the IDs
/// of upload staging files that must be discarded.
pub async fn delete_folder_tree(
    pool: &SqlitePool,
    root_folder_id: &str,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE id = ?")
        .bind(root_folder_id)
        .fetch_one(pool)
        .await?;
    if exists == 0 {
        return Err(AppError::NotFound);
    }
    let mut tx = pool.begin().await?;
    // Collect descendants iteratively inside the transaction.
    let mut all_folders = vec![root_folder_id.to_owned()];
    let mut idx = 0usize;
    while idx < all_folders.len() {
        let parent = all_folders[idx].clone();
        let children: Vec<(String,)> = sqlx::query_as("SELECT id FROM folders WHERE parent_id = ?")
            .bind(&parent)
            .fetch_all(&mut *tx)
            .await?;
        for (child,) in children {
            all_folders.push(child);
        }
        idx += 1;
        if all_folders.len() > 100_000 {
            return Err(AppError::Conflict(
                "Folder tree is too large to delete in one operation.".into(),
            ));
        }
    }
    let mut storage_ids = Vec::new();
    let mut staging_ids = Vec::new();
    // Delete files and upload sessions for every folder in the subtree before
    // removing any folder rows. Removing a parent folder cascades to child
    // folder rows and would SET NULL on child files, orphaning them.
    for fid in &all_folders {
        let uploads: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM upload_sessions WHERE folder_id = ?")
                .bind(fid)
                .fetch_all(&mut *tx)
                .await?;
        for (id,) in uploads {
            sqlx::query("DELETE FROM upload_sessions WHERE folder_id = ?")
                .bind(fid)
                .execute(&mut *tx)
                .await?;
            staging_ids.push(id);
        }
        let files: Vec<(String, String)> =
            sqlx::query_as("SELECT id, storage_id FROM files WHERE folder_id = ?")
                .bind(fid)
                .fetch_all(&mut *tx)
                .await?;
        for (id, storage_id) in files {
            sqlx::query("DELETE FROM files WHERE id = ?")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            storage_ids.push(storage_id);
        }
    }
    // Delete deepest folders first so foreign-key cascades never skip rows.
    for fid in all_folders.iter().rev() {
        sqlx::query("DELETE FROM folders WHERE id = ?")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((storage_ids, staging_ids))
}

/// Delete a single file row and return its storage id.
pub async fn delete_file_row(pool: &SqlitePool, file_id: &str) -> Result<String, AppError> {
    let row = sqlx::query("SELECT storage_id FROM files WHERE id = ?")
        .bind(file_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let storage_id: String = row.try_get("storage_id")?;
    sqlx::query("DELETE FROM files WHERE id = ?")
        .bind(file_id)
        .execute(pool)
        .await?;
    Ok(storage_id)
}

/// Record/update playback position and history for a file.
pub async fn record_playback(
    pool: &SqlitePool,
    file_id: &str,
    position_ms: i64,
    duration_ms: i64,
) -> Result<(), AppError> {
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE id = ?")
        .bind(file_id)
        .fetch_one(pool)
        .await?;
    if exists == 0 {
        return Err(AppError::NotFound);
    }
    let now = unix_secs();
    let duration = duration_ms.max(0);
    let position = position_ms.clamp(0, if duration > 0 { duration } else { i64::MAX });
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO playback_positions (file_id, position_ms, duration_ms, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(file_id) DO UPDATE SET
           position_ms = excluded.position_ms,
           duration_ms = excluded.duration_ms,
           updated_at = excluded.updated_at",
    )
    .bind(file_id)
    .bind(position)
    .bind(duration)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // Mark as watched at the very end so resume restarts from zero; callers
    // can still query progress_ms (we keep position near duration; frontend
    // treats >=95% as completed).
    // Count a new "play" session only after a 30-minute gap; progress updates
    // within an active session just refresh the timestamp and position.
    let session_gap_cutoff = now - 1800;
    sqlx::query(
        "INSERT INTO playback_history (file_id, last_played_at, play_count, last_position_ms, duration_ms)
         VALUES (?, ?, 1, ?, ?)
         ON CONFLICT(file_id) DO UPDATE SET
           last_played_at = excluded.last_played_at,
           play_count = CASE WHEN playback_history.last_played_at < ? THEN playback_history.play_count + 1 ELSE playback_history.play_count END,
           last_position_ms = excluded.last_position_ms,
           duration_ms = excluded.duration_ms",
    )
    .bind(file_id)
    .bind(now)
    .bind(position)
    .bind(duration)
    .bind(session_gap_cutoff)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
