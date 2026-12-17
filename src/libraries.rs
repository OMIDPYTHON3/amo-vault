//! External library management: add/list/update/remove configured server-side
//! media directories and scan them read-only.
//!
//! Adding a library never encrypts, renames, moves, or deletes media. Scans are
//! read-only: they record logical names (AEAD-encrypted, bound to row IDs) and
//! the physical path (also encrypted) plus POSIX change-detection metadata.
//! Files that disappear are marked missing, never deleted from disk.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::crypto::keys::{generate_dek, wrap_dek};
use crate::crypto::random_hex;
use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::library::{encrypt_row_name, unwrap_file_dek};
use crate::libraryfs::{
    decrypt_library_name, decrypt_path_value, encrypt_library_name, encrypt_path_value,
    ensure_library_temp_dir, file_stat, fsync_dir, hash_path_value, join_child, map_fs_error,
    resolve_existing_dir, validate_library_root, validate_physical_name, FileStat,
};
use crate::models::{detect_type_from_name, validate_name};
use crate::state::AppState;
use crate::util::unix_secs;

/// Hard bound on entries collected in one scan pass (protects RAM on a Pi).
pub const MAX_SCAN_ENTRIES: usize = 200_000;
pub const MAX_SCAN_DEPTH: usize = 64;
/// Files larger than this are recorded but skipped for probe/thumbnail work.
pub const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct LibraryDto {
    pub id: String,
    pub name: String,
    pub root_path: String,
    pub enabled: bool,
    pub available: bool,
    pub encrypt_names: bool,
    pub file_count: i64,
    pub folder_count: i64,
    pub total_bytes: i64,
    pub last_scan_at: Option<i64>,
    pub scan_status: String,
    pub scan_error: Option<String>,
    pub scan_total: i64,
    pub scan_processed: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

struct LibraryRow {
    id: String,
    name_enc: Vec<u8>,
    root_path: String,
    enabled: i64,
    available: i64,
    encrypt_names: i64,
    file_count: i64,
    folder_count: i64,
    total_bytes: i64,
    last_scan_at: Option<i64>,
    scan_status: String,
    scan_error: Option<String>,
    scan_total: i64,
    scan_processed: i64,
    created_at: i64,
    updated_at: i64,
}

impl LibraryRow {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.try_get("id")?,
            name_enc: row.try_get("name_enc")?,
            root_path: row.try_get("root_path")?,
            enabled: row.try_get("enabled")?,
            available: row.try_get("available")?,
            encrypt_names: row.try_get("encrypt_names")?,
            file_count: row.try_get("file_count")?,
            folder_count: row.try_get("folder_count")?,
            total_bytes: row.try_get("total_bytes")?,
            last_scan_at: row.try_get("last_scan_at")?,
            scan_status: row.try_get("scan_status")?,
            scan_error: row.try_get("scan_error")?,
            scan_total: row.try_get("scan_total")?,
            scan_processed: row.try_get("scan_processed")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    fn dto(&self, master: &[u8; KEY_LEN]) -> Result<LibraryDto, AppError> {
        let name = decrypt_library_name(master, &self.id, &self.name_enc)?;
        Ok(LibraryDto {
            id: self.id.clone(),
            name,
            root_path: self.root_path.clone(),
            enabled: self.enabled != 0,
            available: self.available != 0,
            encrypt_names: self.encrypt_names != 0,
            file_count: self.file_count,
            folder_count: self.folder_count,
            total_bytes: self.total_bytes,
            last_scan_at: self.last_scan_at,
            scan_status: self.scan_status.clone(),
            scan_error: self.scan_error.clone(),
            scan_total: self.scan_total,
            scan_processed: self.scan_processed,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

async fn load_library_row(pool: &SqlitePool, id: &str) -> Result<LibraryRow, AppError> {
    let row = sqlx::query("SELECT * FROM libraries WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    LibraryRow::from_row(&row)
}

pub async fn list_libraries(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
) -> Result<Vec<LibraryDto>, AppError> {
    let rows = sqlx::query("SELECT * FROM libraries ORDER BY created_at ASC")
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(LibraryRow::from_row(&row)?.dto(master)?);
    }
    Ok(out)
}

pub async fn get_library(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    id: &str,
) -> Result<LibraryDto, AppError> {
    load_library_row(pool, id).await?.dto(master)
}

/// Ensure a library exists and is enabled, returning its canonical root path.
pub async fn enabled_library_root(
    pool: &SqlitePool,
    library_id: &str,
) -> Result<PathBuf, AppError> {
    let row = load_library_row(pool, library_id).await?;
    if row.enabled == 0 {
        return Err(AppError::Conflict(
            "This library is disabled. Enable it in Settings first.".into(),
        ));
    }
    Ok(PathBuf::from(row.root_path))
}

/// Roots the server itself owns and may expose as libraries even though they
/// live under the data directory: the virtual disk mount root. Each virtual
/// disk mount point is a direct child of this directory.
pub fn app_owned_roots(config: &crate::config::AppConfig) -> Vec<PathBuf> {
    vec![config.mounts_dir.clone()]
}

/// Re-validate a stored library root, allowing the app-owned virtual disk mount
/// root. Use this everywhere a library root comes back from the database.
pub fn validate_library_root_stored(state: &AppState, root: &Path) -> Result<PathBuf, AppError> {
    let allowed = app_owned_roots(&state.config);
    let allowed_refs: Vec<&Path> = allowed.iter().map(PathBuf::as_path).collect();
    crate::libraryfs::validate_stored_root_with_allow(root, &state.config.data_dir, &allowed_refs)
}

pub async fn add_library(
    state: &Arc<AppState>,
    name: &str,
    root_path: &str,
    encrypt_names: bool,
) -> Result<LibraryDto, AppError> {
    validate_name(name)?;
    let master = state.vault.master_key()?;
    let canonical = validate_library_root(root_path, &state.config.data_dir)?;
    let canonical_str = canonical
        .to_str()
        .ok_or_else(|| AppError::BadRequest("Library path is not valid UTF-8.".into()))?
        .to_string();
    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM libraries WHERE root_path = ?")
            .bind(&canonical_str)
            .fetch_optional(&state.pool)
            .await?;
    if existing.is_some() {
        return Err(AppError::Conflict(
            "That directory is already configured as a library.".into(),
        ));
    }
    // Refuse overlapping roots (a library inside another library would create
    // ambiguous ownership and double-indexing).
    let roots: Vec<String> = sqlx::query_scalar("SELECT root_path FROM libraries")
        .fetch_all(&state.pool)
        .await?;
    for other in roots {
        let other = PathBuf::from(other);
        if canonical.starts_with(&other) || other.starts_with(&canonical) {
            return Err(AppError::Conflict(
                "That directory overlaps an existing library. Use separate, non-nested roots."
                    .into(),
            ));
        }
    }
    let id = random_hex(16)?;
    let name_enc = encrypt_library_name(&master, &id, name)?;
    let now = unix_secs();
    sqlx::query(
        "INSERT INTO libraries
         (id, name_enc, root_path, enabled, available, encrypt_names, created_at, updated_at,
          scan_status, scan_total, scan_processed, file_count, folder_count, total_bytes)
         VALUES (?, ?, ?, 1, 1, ?, ?, ?, 'idle', 0, 0, 0, 0, 0)",
    )
    .bind(&id)
    .bind(&name_enc)
    .bind(&canonical_str)
    .bind(if encrypt_names { 1i64 } else { 0 })
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;
    tracing::info!(library_id = %id, "external library configured (read-only, no media modified)");
    get_library(&state.pool, &master, &id).await
}

#[derive(Debug, Deserialize)]
pub struct LibraryUpdate {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub encrypt_names: Option<bool>,
}

pub async fn update_library(
    state: &Arc<AppState>,
    id: &str,
    update: LibraryUpdate,
) -> Result<LibraryDto, AppError> {
    let master = state.vault.master_key()?;
    let row = load_library_row(&state.pool, id).await?;
    if let Some(name) = update.name.as_deref() {
        validate_name(name)?;
        let name_enc = encrypt_library_name(&master, id, name)?;
        sqlx::query("UPDATE libraries SET name_enc = ?, updated_at = ? WHERE id = ?")
            .bind(&name_enc)
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(enabled) = update.enabled {
        sqlx::query("UPDATE libraries SET enabled = ?, updated_at = ? WHERE id = ?")
            .bind(if enabled { 1i64 } else { 0 })
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(encrypt_names) = update.encrypt_names {
        if encrypt_names && row.encrypt_names == 0 {
            tracing::info!(
                library_id = %id,
                "physical name encryption enabled for future in-place encryptions"
            );
        }
        sqlx::query("UPDATE libraries SET encrypt_names = ?, updated_at = ? WHERE id = ?")
            .bind(if encrypt_names { 1i64 } else { 0 })
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
    }
    get_library(&state.pool, &master, id).await
}

/// Remove a library configuration. Media files on disk are never touched.
/// Refuses while any file in the library is encrypted in place, because the
/// database rows hold the only wrapped file keys.
pub async fn remove_library(state: &Arc<AppState>, id: &str) -> Result<(), AppError> {
    let row = load_library_row(&state.pool, id).await?;
    let encrypted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM files WHERE library_id = ? AND encryption_state = 'encrypted'",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;
    if encrypted > 0 {
        return Err(AppError::Conflict(format!(
            "{encrypted} file(s) in this library are encrypted in place. Decrypt them before removing the library, otherwise their keys would be lost."
        )));
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM inplace_operations WHERE library_id = ? AND state IN ('preparing','copying','prepared')",
    )
    .bind(id)
    .fetch_one(&state.pool)
    .await?;
    if pending > 0 {
        return Err(AppError::Conflict(
            "A conversion is still running in this library. Wait for it to finish.".into(),
        ));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM files WHERE library_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM folders WHERE library_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM libraries WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let root = PathBuf::from(row.root_path);
    let tmp = root.join(crate::libraryfs::TMP_DIR_NAME);
    let _ = std::fs::remove_dir(&tmp);
    tracing::info!(library_id = %id, "external library configuration removed (media untouched)");
    Ok(())
}

// ---------------------------------------------------------------------------
// Directory browsing (admin-only, directories only, never file contents)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct BrowseEntry {
    pub name: String,
    pub path: String,
}

#[derive(Serialize)]
pub struct BrowseResponse {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<BrowseEntry>,
    pub writable: bool,
}

/// List immediate subdirectories of a server-side path. Used only by the
/// authenticated library picker; file names are not listed and no file content
/// is read. Symlinks are skipped entirely.
pub fn browse_directories(path: &str) -> Result<BrowseResponse, AppError> {
    let trimmed = path.trim();
    let start = if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        if !trimmed.starts_with('/') {
            return Err(AppError::BadRequest("Browse path must be absolute.".into()));
        }
        PathBuf::from(trimmed)
    };
    let meta = std::fs::symlink_metadata(&start)
        .map_err(|_| AppError::BadRequest("Directory does not exist.".into()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AppError::BadRequest(
            "Path is not a readable directory.".into(),
        ));
    }
    let canonical = std::fs::canonicalize(&start)
        .map_err(|e| AppError::BadRequest(format!("Cannot resolve directory: {e}")))?;
    let mut entries = Vec::new();
    let read = std::fs::read_dir(&canonical)
        .map_err(|e| AppError::BadRequest(format!("Cannot read directory: {e}")))?;
    for entry in read.flatten().take(2000) {
        let name = entry.file_name();
        let name = match name.to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name.starts_with('.') {
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        entries.push(BrowseEntry {
            name,
            path: canonical
                .join(entry.file_name())
                .to_string_lossy()
                .into_owned(),
        });
    }
    entries.sort_by_key(|a| a.name.to_lowercase());
    let parent = canonical
        .parent()
        .filter(|p| *p != canonical)
        .map(|p| p.to_string_lossy().into_owned());
    let writable = std::fs::metadata(&canonical)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o200 != 0
        })
        .unwrap_or(false);
    Ok(BrowseResponse {
        path: canonical.to_string_lossy().into_owned(),
        parent,
        entries,
        writable,
    })
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

struct ScannedEntry {
    path: PathBuf,
    rel: String,
    stat: FileStat,
}

/// Walk a library root without following symlinks. Returns folders and files in
/// deterministic order, bounded by entry count and depth.
fn walk_library(root: &Path) -> Result<(Vec<ScannedEntry>, Vec<ScannedEntry>), AppError> {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    let mut visited = 0usize;
    while let Some((dir, rel, depth)) = stack.pop() {
        if depth > MAX_SCAN_DEPTH {
            tracing::warn!("library scan depth limit reached; subtree skipped");
            continue;
        }
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read library directory during scan");
                continue;
            }
        };
        let mut children: Vec<(PathBuf, String, bool)> = Vec::new();
        for entry in read.flatten() {
            visited += 1;
            if visited > MAX_SCAN_ENTRIES {
                return Err(AppError::Conflict(
                    "Library has too many entries to scan safely in one pass.".into(),
                ));
            }
            let name = match entry.file_name().to_str() {
                Some(n) => n.to_string(),
                None => continue,
            };
            if name.starts_with('.') {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if file_type.is_symlink() {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let child_path = dir.join(&name);
            if file_type.is_dir() {
                children.push((child_path, child_rel, true));
            } else if file_type.is_file() {
                children.push((child_path, child_rel, false));
            }
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));
        for (child_path, child_rel, is_dir) in children {
            let meta = match std::fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let entry = ScannedEntry {
                stat: file_stat(&meta),
                path: child_path.clone(),
                rel: child_rel.clone(),
            };
            if is_dir {
                folders.push(entry);
                stack.push((child_path, child_rel, depth + 1));
            } else {
                files.push(entry);
            }
        }
    }
    Ok((folders, files))
}

fn rel_display(rel: &str) -> String {
    rel.replace('/', std::path::MAIN_SEPARATOR_STR)
}

#[derive(Clone)]
struct ExistingFile {
    id: String,
    disk_path_hash: Vec<u8>,
    encryption_state: String,
}

/// Scan one library. Read-only with respect to media files. Progress is
/// reported through the library row so the UI can poll it.
pub async fn scan_library(state: Arc<AppState>, library_id: String) -> Result<(), AppError> {
    let master = state.vault.master_key()?;
    // Claim the scan (single concurrent scan per library).
    let claimed = sqlx::query(
        "UPDATE libraries SET scan_status = 'scanning', scan_error = NULL,
            scan_processed = 0, scan_total = 0, updated_at = ?
         WHERE id = ? AND scan_status != 'scanning'",
    )
    .bind(unix_secs())
    .bind(&library_id)
    .execute(&state.pool)
    .await?;
    if claimed.rows_affected() == 0 {
        return Err(AppError::Conflict(
            "A scan is already running for this library.".into(),
        ));
    }
    let result = scan_library_inner(&state, &master, &library_id).await;
    match &result {
        Ok(()) => {
            sqlx::query(
                "UPDATE libraries SET scan_status = 'idle', available = 1, last_scan_at = ?,
                    scan_error = NULL, updated_at = ? WHERE id = ?",
            )
            .bind(unix_secs())
            .bind(unix_secs())
            .bind(&library_id)
            .execute(&state.pool)
            .await?;
        }
        Err(e) => {
            let message = match e {
                AppError::Conflict(m) | AppError::BadRequest(m) => m.clone(),
                AppError::NotFound => "Library directory is unavailable.".to_string(),
                AppError::Forbidden => "Permission denied while scanning.".to_string(),
                _ => "Scan failed unexpectedly.".to_string(),
            };
            tracing::warn!(library_id = %library_id, error = %e, "library scan failed");
            sqlx::query(
                "UPDATE libraries SET scan_status = 'error', scan_error = ?,
                    available = 0, updated_at = ? WHERE id = ?",
            )
            .bind(&message)
            .bind(unix_secs())
            .bind(&library_id)
            .execute(&state.pool)
            .await?;
        }
    }
    result
}

async fn scan_library_inner(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    library_id: &str,
) -> Result<(), AppError> {
    let row = load_library_row(&state.pool, library_id).await?;
    // The stored path is re-validated on every scan: a row from an older build,
    // a manual edit, or a restored backup must never let a scan walk a system
    // directory or the application data directory.
    let root = validate_library_root_stored(state, Path::new(&row.root_path))?;
    ensure_library_temp_dir(&root)?;

    let root_for_walk = root.clone();
    let (folders, files) = tokio::task::spawn_blocking(move || walk_library(&root_for_walk))
        .await
        .map_err(|e| AppError::internal("library scan task", e))??;

    let total = (folders.len() + files.len()) as i64;
    sqlx::query("UPDATE libraries SET scan_total = ?, updated_at = ? WHERE id = ?")
        .bind(total)
        .bind(unix_secs())
        .bind(library_id)
        .execute(&state.pool)
        .await?;

    // Existing rows, keyed by keyed path hash.
    let existing_rows = sqlx::query(
        "SELECT id, disk_path_hash, source_inode, source_dev, encryption_state
         FROM files WHERE library_id = ?",
    )
    .bind(library_id)
    .fetch_all(&state.pool)
    .await?;
    let mut existing: HashMap<Vec<u8>, ExistingFile> = HashMap::new();
    let mut by_inode: HashMap<(i64, i64), ExistingFile> = HashMap::new();
    for r in existing_rows {
        let hash: Option<Vec<u8>> = r.try_get("disk_path_hash")?;
        let Some(hash) = hash else { continue };
        let inode: Option<i64> = r.try_get("source_inode")?;
        let dev: Option<i64> = r.try_get("source_dev")?;
        let entry = ExistingFile {
            id: r.try_get("id")?,
            disk_path_hash: hash.clone(),
            encryption_state: r.try_get("encryption_state")?,
        };
        if let (Some(i), Some(d)) = (inode, dev) {
            by_inode.insert((i, d), entry.clone());
        }
        existing.insert(hash, entry);
    }

    let existing_folder_rows =
        sqlx::query("SELECT id, disk_path_hash, disk_path_enc FROM folders WHERE library_id = ?")
            .bind(library_id)
            .fetch_all(&state.pool)
            .await?;
    let mut existing_folders: HashMap<Vec<u8>, String> = HashMap::new();
    for r in existing_folder_rows {
        if let Some(hash) = r.try_get::<Option<Vec<u8>>, _>("disk_path_hash")? {
            existing_folders.insert(hash, r.try_get("id")?);
        }
    }

    let now = unix_secs();
    let mut folder_ids: HashMap<String, String> = HashMap::new();
    let mut new_files: Vec<String> = Vec::new();
    let mut processed = 0i64;

    // Folders first, shallowest first so parents exist before children.
    let folder_count_walked = folders.len();
    let mut folder_entries = folders;
    folder_entries.sort_by_key(|e| e.rel.matches('/').count());
    let mut tx = state.pool.begin().await?;
    for entry in &folder_entries {
        processed += 1;
        let abs = entry.path.to_string_lossy().into_owned();
        let hash = hash_path_value(master, "folder-path", &abs)?;
        let name = entry
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("folder")
            .to_string();
        let parent_rel = entry.rel.rsplit_once('/').map(|(p, _)| p.to_string());
        let parent_id = match parent_rel {
            Some(p) => folder_ids.get(&p).cloned(),
            None => None,
        };
        if let Some(folder_id) = existing_folders.get(&hash).cloned() {
            sqlx::query(
                "UPDATE folders SET missing = 0, parent_id = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&parent_id)
            .bind(now)
            .bind(&folder_id)
            .execute(&mut *tx)
            .await?;
            folder_ids.insert(entry.rel.clone(), folder_id);
            continue;
        }
        let folder_id = random_hex(16)?;
        let name_enc = encrypt_row_name(master, "folder", &folder_id, &name).await?;
        let path_enc = encrypt_path_value(master, "folder-path", &folder_id, &abs)?;
        sqlx::query(
            "INSERT INTO folders
             (id, parent_id, name_enc, created_at, updated_at, library_id, disk_path_enc,
              disk_path_hash, encryption_state, managed_physical, name_encrypted, missing,
              physical_style)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'plaintext', 0, 0, 0, 'original')",
        )
        .bind(&folder_id)
        .bind(&parent_id)
        .bind(&name_enc)
        .bind(now)
        .bind(now)
        .bind(library_id)
        .bind(&path_enc)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        folder_ids.insert(entry.rel.clone(), folder_id);
    }

    for entry in &files {
        processed += 1;
        let abs = entry.path.to_string_lossy().into_owned();
        let hash = hash_path_value(master, "file-path", &abs)?;
        let name = entry
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        if validate_physical_name(&name).is_err() {
            continue;
        }
        let parent_rel = entry.rel.rsplit_once('/').map(|(p, _)| p.to_string());
        let folder_id = match parent_rel {
            Some(p) => folder_ids.get(&p).cloned(),
            None => None,
        };
        let matched = existing.get(&hash).cloned().or_else(|| {
            by_inode
                .get(&(entry.stat.inode, entry.stat.dev))
                .filter(|e| e.encryption_state != "encrypting")
                .cloned()
        });
        if let Some(found) = matched {
            // Existing row: refresh stat metadata, mark present. Never touch
            // encryption fields for encrypted files.
            let moved = found.disk_path_hash != hash;
            if moved {
                let path_enc = encrypt_path_value(master, "file-path", &found.id, &abs)?;
                sqlx::query(
                    "UPDATE files SET disk_path_enc = ?, disk_path_hash = ?, folder_id = ?,
                        source_inode = ?, source_dev = ?, source_mtime = ?, missing = 0,
                        updated_at = ? WHERE id = ?",
                )
                .bind(&path_enc)
                .bind(&hash)
                .bind(&folder_id)
                .bind(entry.stat.inode)
                .bind(entry.stat.dev)
                .bind(entry.stat.mtime)
                .bind(now)
                .bind(&found.id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE files SET folder_id = ?, source_inode = ?, source_dev = ?,
                        source_mtime = ?, missing = 0, updated_at = ? WHERE id = ?",
                )
                .bind(&folder_id)
                .bind(entry.stat.inode)
                .bind(entry.stat.dev)
                .bind(entry.stat.mtime)
                .bind(now)
                .bind(&found.id)
                .execute(&mut *tx)
                .await?;
            }
            if found.encryption_state != "encrypted" {
                sqlx::query("UPDATE files SET size_bytes = ? WHERE id = ? AND encryption_state = 'plaintext'")
                    .bind(entry.stat.size as i64)
                    .bind(&found.id)
                    .execute(&mut *tx)
                    .await?;
            }
            continue;
        }
        // New file.
        let (mime_type, media_kind) = detect_type_from_name(&name);
        let file_id = random_hex(16)?;
        let storage_id = random_hex(16)?;
        let name_enc = encrypt_row_name(master, "file", &file_id, &name).await?;
        let path_enc = encrypt_path_value(master, "file-path", &file_id, &abs)?;
        let chunk_size = crate::state::clamp_chunk_size(
            crate::state::setting_i64(
                &state.pool,
                "default_chunk_size",
                crate::storage::format::DEFAULT_CHUNK_SIZE as i64,
            )
            .await,
        );
        sqlx::query(
            "INSERT INTO files
             (id, folder_id, name_enc, size_bytes, mime_type, media_kind, storage_id,
              chunk_size, encrypted_size, format_version, created_at, updated_at,
              library_id, disk_path_enc, disk_path_hash, encryption_state, managed_physical,
              name_encrypted, missing, source_inode, source_dev, source_mtime, physical_style)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, 'plaintext', 0, 0, 0, ?, ?, ?, 'original')",
        )
        .bind(&file_id)
        .bind(&folder_id)
        .bind(&name_enc)
        .bind(entry.stat.size as i64)
        .bind(&mime_type)
        .bind(media_kind)
        .bind(&storage_id)
        .bind(chunk_size as i64)
        .bind(entry.stat.size as i64)
        .bind(now)
        .bind(now)
        .bind(library_id)
        .bind(&path_enc)
        .bind(&hash)
        .bind(entry.stat.inode)
        .bind(entry.stat.dev)
        .bind(entry.stat.mtime)
        .execute(&mut *tx)
        .await?;
        // A per-file DEK is created now so thumbnails can be encrypted and a
        // later in-place encryption can reuse it.
        let dek = generate_dek().map_err(|e| AppError::internal("generate file key", e))?;
        let wrapped =
            wrap_dek(master, &file_id, &dek).map_err(|e| AppError::internal("wrap file key", e))?;
        let key_version: i64 =
            sqlx::query_scalar("SELECT key_version FROM encryption_config WHERE id = 1")
                .fetch_optional(&mut *tx)
                .await?
                .unwrap_or(1);
        sqlx::query(
            "INSERT INTO file_keys (file_id, wrapped_dek, key_version, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&file_id)
        .bind(&wrapped)
        .bind(key_version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        new_files.push(file_id);
    }

    // Mark rows that no longer exist on disk. Encrypted rows are kept (their
    // keys must survive a temporarily disconnected disk).
    let seen_hashes: HashSet<Vec<u8>> = {
        let mut set = HashSet::new();
        for entry in &files {
            let abs = entry.path.to_string_lossy().into_owned();
            if let Ok(h) = hash_path_value(master, "file-path", &abs) {
                set.insert(h);
            }
        }
        set
    };
    for (hash, found) in existing.iter() {
        if seen_hashes.contains(hash) {
            continue;
        }
        sqlx::query("UPDATE files SET missing = 1, updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(&found.id)
            .execute(&mut *tx)
            .await?;
    }
    let seen_folder_hashes: HashSet<Vec<u8>> = {
        let mut set = HashSet::new();
        for entry in &folder_entries {
            let abs = entry.path.to_string_lossy().into_owned();
            if let Ok(h) = hash_path_value(master, "folder-path", &abs) {
                set.insert(h);
            }
        }
        set
    };
    for (hash, id) in existing_folders.iter() {
        if seen_folder_hashes.contains(hash) {
            continue;
        }
        sqlx::query("UPDATE folders SET missing = 1, updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }

    // Aggregate counts and sizes.
    let file_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE library_id = ? AND missing = 0")
            .bind(library_id)
            .fetch_one(&mut *tx)
            .await?;
    let folder_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE library_id = ? AND missing = 0")
            .bind(library_id)
            .fetch_one(&mut *tx)
            .await?;
    let total_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE library_id = ? AND missing = 0",
    )
    .bind(library_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE libraries SET file_count = ?, folder_count = ?, total_bytes = ?,
            scan_processed = ?, updated_at = ? WHERE id = ?",
    )
    .bind(file_count)
    .bind(folder_count)
    .bind(total_bytes)
    .bind(processed)
    .bind(now)
    .bind(library_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    tracing::info!(
        library_id = %library_id,
        files = files.len(),
        folders = folder_count_walked,
        new_files = new_files.len(),
        "library scan complete (read-only)"
    );

    // Best-effort metadata/thumbnail processing for new files, bounded by the
    // media job limit. No plaintext is written to disk.
    let master_copy = Zeroizing::new(*master);
    for file_id in new_files.into_iter().take(64) {
        let state_clone = Arc::clone(state);
        let master_for_task = Zeroizing::new(*master_copy);
        let _ = tokio::task::spawn(async move {
            if let Err(e) =
                crate::pipeline::process_media_file(&state_clone, &master_for_task, &file_id).await
            {
                tracing::debug!(error = %e, "post-scan media processing skipped");
            }
        })
        .await;
    }
    Ok(())
}

/// Cheap availability probe used by the UI list (does not scan).
pub fn probe_library_availability(root: &str) -> bool {
    match std::fs::symlink_metadata(root) {
        Ok(meta) => meta.is_dir() && !meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

/// Compute the physical path for a logical child inside a library folder.
pub fn child_path(dir: &Path, name: &str) -> Result<PathBuf, AppError> {
    join_child(dir, name)
}

/// Validate an existing directory strictly inside a library root.
pub fn checked_dir(root: &Path, dir: &Path) -> Result<PathBuf, AppError> {
    resolve_existing_dir(root, dir)
}

/// Ensure a library directory can be synced after metadata-only operations.
pub fn sync_dir(dir: &Path) -> Result<(), AppError> {
    fsync_dir(dir).map_err(map_fs_error)
}

/// Helper used by API handlers to report a stable relative display path.
pub fn display_rel(rel: &str) -> String {
    rel_display(rel)
}

/// Wrapped DEK for a file (used by tests and diagnostics; never logged).
pub async fn file_dek(
    pool: &SqlitePool,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    unwrap_file_dek(pool, master, file_id).await
}

#[allow(dead_code)]
fn _path_decrypt_marker(
    master: &[u8; KEY_LEN],
    kind: &str,
    id: &str,
    enc: &[u8],
) -> Result<String, AppError> {
    decrypt_path_value(master, kind, id, enc)
}
