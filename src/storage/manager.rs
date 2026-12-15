//! Crash-safe encrypted blob storage manager.
//!
//! Layout under the configured storage root:
//!   blobs/<aa>/<bb>/<32hex>.amov   finalized encrypted blobs
//!   tmp/uploads/<32hex>.part       encrypted staging files for upload sessions
//!   tmp/cleanup/                   reserved scratch directory (no plaintext)
//!
//! The manager never accepts user-controlled paths. All identifiers are
//! server-generated 32-char lowercase hex strings validated here.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use zeroize::Zeroizing;

use crate::crypto::KEY_LEN;
use crate::limit::ResizableSemaphore;
use crate::storage::cache::{CachedChunk, ChunkCache};
use crate::storage::engine::{write_all_at, EncryptedReader, EngineError};
use crate::storage::format::FileHeader;

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Engine(EngineError),
    InvalidId(&'static str),
    InvalidPath(String),
    AlreadyExists(String),
    NotFound(String),
    Conflict(String),
    TaskJoin(String),
    SemaphoreClosed,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Io(e) => write!(f, "storage I/O error: {e}"),
            StorageError::Engine(e) => write!(f, "storage engine error: {e}"),
            StorageError::InvalidId(kind) => write!(f, "invalid {kind} identifier"),
            StorageError::InvalidPath(msg) => write!(f, "invalid storage path: {msg}"),
            StorageError::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            StorageError::NotFound(msg) => write!(f, "not found: {msg}"),
            StorageError::Conflict(msg) => write!(f, "conflict: {msg}"),
            StorageError::TaskJoin(msg) => write!(f, "storage task failed: {msg}"),
            StorageError::SemaphoreClosed => write!(f, "storage concurrency limiter closed"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        StorageError::Io(e)
    }
}
impl From<EngineError> for StorageError {
    fn from(e: EngineError) -> Self {
        StorageError::Engine(e)
    }
}

/// Validate a server-generated 32-char lowercase hex ID.
pub fn is_valid_hex_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn secure_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn fsync_dir(path: &Path) -> io::Result<()> {
    let dir = File::open(path)?;
    dir.sync_all()
}

fn open_nofollow_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn open_nofollow_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn create_nofollow_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn validate_or_err(id: &str, kind: &'static str) -> Result<(), StorageError> {
    if !is_valid_hex_id(id) {
        return Err(StorageError::InvalidId(kind));
    }
    Ok(())
}

pub struct StorageManager {
    root: RwLock<PathBuf>,
    cache: Arc<Mutex<ChunkCache>>,
    ops_semaphore: ResizableSemaphore,
}

impl std::fmt::Debug for StorageManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageManager")
            .field("root", &self.root())
            .field("max_concurrent_ops", &self.max_concurrent_ops())
            .finish_non_exhaustive()
    }
}

impl StorageManager {
    /// Initialize the storage directory layout (creating it if needed with
    /// 0700 permissions) and construct a manager with bounded cache/ops.
    pub fn new(
        root: PathBuf,
        cache_bytes: usize,
        max_concurrent_ops: usize,
    ) -> Result<Self, StorageError> {
        let root = init_layout(&root)?;
        let cache = Arc::new(Mutex::new(ChunkCache::new(cache_bytes)));
        Ok(Self {
            root: RwLock::new(root),
            cache,
            ops_semaphore: ResizableSemaphore::new(max_concurrent_ops),
        })
    }

    pub fn root(&self) -> PathBuf {
        self.root.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn cache(&self) -> Arc<Mutex<ChunkCache>> {
        Arc::clone(&self.cache)
    }

    pub fn cache_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_bytes()
    }

    pub fn set_cache_bytes(&self, bytes: usize) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_max_bytes(bytes);
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn max_concurrent_ops(&self) -> usize {
        self.ops_semaphore.limit()
    }

    pub fn set_max_concurrent_ops(&self, value: usize) {
        self.ops_semaphore.set_limit(value);
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root().join("blobs")
    }

    pub fn uploads_tmp_dir(&self) -> PathBuf {
        self.root().join("tmp").join("uploads")
    }

    pub fn blob_path(&self, storage_id: &str) -> Result<PathBuf, StorageError> {
        validate_or_err(storage_id, "storage")?;
        let root = self.root();
        Ok(root
            .join("blobs")
            .join(&storage_id[0..2])
            .join(&storage_id[2..4])
            .join(format!("{storage_id}.amov")))
    }

    pub fn staging_path(&self, upload_id: &str) -> Result<PathBuf, StorageError> {
        validate_or_err(upload_id, "upload")?;
        let root = self.root();
        Ok(root
            .join("tmp")
            .join("uploads")
            .join(format!("{upload_id}.part")))
    }

    /// Create a new staging file containing the encrypted blob header and fsync
    /// it. Fails if a staging file with this upload ID already exists.
    pub fn create_staging(&self, upload_id: &str, header: &FileHeader) -> Result<(), StorageError> {
        let path = self.staging_path(upload_id)?;
        let parent = path.parent().expect("staging path has parent");
        secure_dir(parent)?;
        let mut file = create_nofollow_new(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StorageError::AlreadyExists("upload staging file".into())
            } else {
                StorageError::Io(e)
            }
        })?;
        file.write_all(&header.encode())?;
        file.sync_data()?;
        fsync_dir(parent)?;
        Ok(())
    }

    /// Append/seal another chunk? Not needed: uploads write each sealed chunk
    /// at its deterministic offset and fsync before acknowledging. `ciphertext`
    /// is already encrypted by the caller (or via `seal_chunk`).
    pub fn write_staging_chunk(
        &self,
        upload_id: &str,
        offset: u64,
        ciphertext: &[u8],
    ) -> Result<(), StorageError> {
        let path = self.staging_path(upload_id)?;
        let file = open_nofollow_rw(&path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => StorageError::NotFound("upload staging file".into()),
            _ => StorageError::Io(e),
        })?;
        write_all_at(&file, ciphertext, offset)?;
        file.sync_data()?;
        Ok(())
    }

    /// Read back a range of staging bytes (used for verification/resume checks).
    pub fn read_staging_range(
        &self,
        upload_id: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, StorageError> {
        use std::os::unix::fs::FileExt;
        let path = self.staging_path(upload_id)?;
        let file = open_nofollow_read(&path)?;
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let n = file.read_at(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of staging file",
                )));
            }
            done += n;
        }
        Ok(buf)
    }

    pub fn staging_len(&self, upload_id: &str) -> Result<u64, StorageError> {
        let path = self.staging_path(upload_id)?;
        let meta = fs::metadata(&path)?;
        Ok(meta.len())
    }

    /// Return whether the encrypted upload staging file exists.
    pub fn staging_exists(&self, upload_id: &str) -> Result<bool, StorageError> {
        let path = self.staging_path(upload_id)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Return whether a finalized encrypted blob exists.
    pub fn blob_exists(&self, storage_id: &str) -> Result<bool, StorageError> {
        let path = self.blob_path(storage_id)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Remove a staging file. Missing staging files are reported as `false`.
    pub fn discard_staging(&self, upload_id: &str) -> Result<bool, StorageError> {
        let path = self.staging_path(upload_id)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = fsync_dir(parent);
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Finalize a staged upload into its permanent encrypted blob location:
    /// trim to exact expected length (removing any garbage from retried partial
    /// writes), fsync data, atomically rename into `blobs/`, and fsync
    /// directories. Returns the final blob path.
    pub fn finalize_staging(
        &self,
        upload_id: &str,
        storage_id: &str,
        expected_encrypted_len: u64,
    ) -> Result<PathBuf, StorageError> {
        let staging = self.staging_path(upload_id)?;
        let dest = self.blob_path(storage_id)?;
        let staging_file = open_nofollow_rw(&staging).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => StorageError::NotFound("upload staging file".into()),
            _ => StorageError::Io(e),
        })?;
        let actual = staging_file.metadata()?.len();
        if actual < expected_encrypted_len {
            return Err(StorageError::Engine(EngineError::IncompleteWrite {
                expected: expected_encrypted_len,
                written: actual,
            }));
        }
        staging_file.set_len(expected_encrypted_len)?;
        staging_file.sync_all()?;
        drop(staging_file);

        let shard = dest.parent().expect("blob path has parent");
        secure_dir(&self.blobs_dir())?;
        secure_dir(shard)?;
        if dest.exists() {
            return Err(StorageError::AlreadyExists("encrypted blob".into()));
        }
        fs::rename(&staging, &dest)?;
        fsync_dir(shard)?;
        if let Some(uploads_dir) = staging.parent() {
            let _ = fsync_dir(uploads_dir);
        }
        Ok(dest)
    }

    /// Delete a finalized blob. Returns `false` if it was already missing.
    pub fn delete_blob(&self, storage_id: &str) -> Result<bool, StorageError> {
        let path = self.blob_path(storage_id)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = fsync_dir(parent);
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Synchronous bounded reader open (cache + concurrency handled by caller
    /// when used through async methods).
    pub fn open_reader_sync(
        &self,
        storage_id: &str,
        dek: &[u8; KEY_LEN],
        expected_file_id: Option<&[u8; 16]>,
    ) -> Result<EncryptedReader, StorageError> {
        let path = self.blob_path(storage_id)?;
        let cache = Arc::clone(&self.cache);
        EncryptedReader::open(&path, dek, expected_file_id, Some(cache)).map_err(|e| match e {
            EngineError::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                StorageError::NotFound("encrypted blob".into())
            }
            other => StorageError::Engine(other),
        })
    }

    /// Run a blocking storage operation under the concurrency semaphore.
    pub async fn run_bounded<F, T>(self: &Arc<Self>, f: F) -> Result<T, StorageError>
    where
        F: FnOnce() -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let permit = self
            .ops_semaphore
            .acquire()
            .await
            .ok_or(StorageError::SemaphoreClosed)?;
        let join = tokio::task::spawn_blocking(move || {
            let res = f();
            drop(permit);
            res
        })
        .await;
        join.map_err(|e| StorageError::TaskJoin(e.to_string()))?
    }

    /// Open an encrypted blob reader inside spawn_blocking, holding a
    /// concurrency permit. The DEK is moved into the reader and zeroized on
    /// drop.
    pub async fn open_reader(
        self: &Arc<Self>,
        storage_id: String,
        dek: Zeroizing<[u8; KEY_LEN]>,
        expected_file_id: Option<[u8; 16]>,
    ) -> Result<Arc<EncryptedReader>, StorageError> {
        let mgr = Arc::clone(self);
        let reader = self
            .run_bounded(move || {
                validate_or_err(&storage_id, "storage")?;
                let path = mgr.blob_path(&storage_id)?;
                let cache = mgr.cache();
                EncryptedReader::open(&path, &dek, expected_file_id.as_ref(), Some(cache)).map_err(
                    |e| match e {
                        EngineError::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                            StorageError::NotFound("encrypted blob".into())
                        }
                        other => StorageError::Engine(other),
                    },
                )
            })
            .await?;
        Ok(Arc::new(reader))
    }

    /// Read/authenticate one chunk on a blocking thread under the semaphore.
    pub async fn read_chunk(
        self: &Arc<Self>,
        reader: Arc<EncryptedReader>,
        index: u64,
    ) -> Result<CachedChunk, StorageError> {
        self.run_bounded(move || reader.read_chunk(index).map_err(StorageError::from))
            .await
    }

    /// Decrypt a small plaintext range (bounded by caller) on a blocking thread.
    pub async fn read_range(
        self: &Arc<Self>,
        reader: Arc<EncryptedReader>,
        start: u64,
        len: u64,
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        self.run_bounded(move || reader.read_range(start, len).map_err(StorageError::from))
            .await
    }

    /// Initialize a new staging upload file with header.
    pub async fn create_staging_async(
        self: &Arc<Self>,
        upload_id: String,
        header: FileHeader,
    ) -> Result<(), StorageError> {
        let this = Arc::clone(self);
        self.run_bounded(move || this.create_staging(&upload_id, &header))
            .await
    }

    /// Write and fsync one sealed chunk into an upload staging file.
    pub async fn write_staging_chunk_async(
        self: &Arc<Self>,
        upload_id: String,
        offset: u64,
        ciphertext: Vec<u8>,
    ) -> Result<(), StorageError> {
        let this = Arc::clone(self);
        self.run_bounded(move || this.write_staging_chunk(&upload_id, offset, &ciphertext))
            .await
    }

    /// Finalize a staging upload into its permanent blob location.
    pub async fn finalize_staging_async(
        self: &Arc<Self>,
        upload_id: String,
        storage_id: String,
        expected_encrypted_len: u64,
    ) -> Result<PathBuf, StorageError> {
        let this = Arc::clone(self);
        self.run_bounded(move || {
            this.finalize_staging(&upload_id, &storage_id, expected_encrypted_len)
        })
        .await
    }

    /// Discard a staging upload file.
    pub async fn discard_staging_async(
        self: &Arc<Self>,
        upload_id: String,
    ) -> Result<bool, StorageError> {
        let this = Arc::clone(self);
        self.run_bounded(move || this.discard_staging(&upload_id))
            .await
    }

    /// Get the current staging file length in bytes.
    pub async fn staging_len_async(
        self: &Arc<Self>,
        upload_id: String,
    ) -> Result<u64, StorageError> {
        let this = Arc::clone(self);
        self.run_bounded(move || this.staging_len(&upload_id)).await
    }

    /// List all blob IDs present on disk (expects layout blobs/aa/bb/id.amov).
    pub fn list_blob_ids(&self) -> Result<HashSet<String>, StorageError> {
        let mut found = HashSet::new();
        let blobs = self.blobs_dir();
        let level1 = match fs::read_dir(&blobs) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(StorageError::Io(e)),
        };
        for a in level1 {
            let a = a?;
            if !a.file_type()?.is_dir() {
                continue;
            }
            for b in fs::read_dir(a.path())? {
                let b = b?;
                if !b.file_type()?.is_dir() {
                    continue;
                }
                for f in fs::read_dir(b.path())? {
                    let f = f?;
                    if !f.file_type()?.is_file() {
                        continue;
                    }
                    let name = f.file_name();
                    let name = name.to_string_lossy();
                    if let Some(stem) = name.strip_suffix(".amov") {
                        if is_valid_hex_id(stem) {
                            found.insert(stem.to_owned());
                        }
                    }
                }
            }
        }
        Ok(found)
    }

    /// List upload staging IDs (filenames `<id>.part`) currently present.
    pub fn list_staging_ids(&self) -> Result<HashSet<String>, StorageError> {
        let mut found = HashSet::new();
        let uploads = self.uploads_tmp_dir();
        let entries = match fs::read_dir(&uploads) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(StorageError::Io(e)),
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(stem) = name.strip_suffix(".part") {
                if is_valid_hex_id(stem) {
                    found.insert(stem.to_owned());
                }
            }
        }
        Ok(found)
    }

    /// Remove staging files whose upload IDs are not in `keep_ids`, remove
    /// orphan blob files whose IDs are not in `known_storage_ids`, and clear
    /// leftover scratch files in `tmp/cleanup`. Runs at startup before serving
    /// requests. Returns counts (removed_staging, removed_orphan_blobs).
    pub fn reconcile(
        &self,
        known_storage_ids: &HashSet<String>,
        keep_upload_ids: &HashSet<String>,
    ) -> Result<(usize, usize), StorageError> {
        let mut removed_staging = 0usize;
        let uploads = self.uploads_tmp_dir();
        if let Ok(entries) = fs::read_dir(&uploads) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let keep = name
                    .strip_suffix(".part")
                    .map(|id| keep_upload_ids.contains(id))
                    .unwrap_or(false);
                if !keep && fs::remove_file(&path).is_ok() {
                    removed_staging += 1;
                }
            }
        }
        let mut removed_blobs = 0usize;
        for id in self.list_blob_ids()? {
            if !known_storage_ids.contains(&id) {
                let path = self.blob_path(&id)?;
                if fs::remove_file(&path).is_ok() {
                    if let Some(parent) = path.parent() {
                        let _ = fsync_dir(parent);
                    }
                    removed_blobs += 1;
                }
            }
        }
        let cleanup = self.root().join("tmp").join("cleanup");
        if let Ok(entries) = fs::read_dir(&cleanup) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Ok((removed_staging, removed_blobs))
    }

    /// Copy/rename encrypted blobs and staging files to a new storage root,
    /// update the in-memory root, and return old root. Used by the Settings
    /// "storage location" relocation flow. The caller must ensure no active
    /// uploads or streams are using the old root before calling.
    pub fn relocate_root(&self, new_root: &Path) -> Result<PathBuf, StorageError> {
        let new_root = init_layout(new_root)?;
        let old_root = self.root();
        if old_root == new_root {
            return Ok(old_root);
        }
        let src_blobs = old_root.join("blobs");
        let dst_blobs = new_root.join("blobs");
        // Copy/move every existing blob preserving shard layout. Prefer rename
        // per file (fast on same filesystem), fall back to copy+fsync+remove
        // across filesystems. If anything fails, leave old root untouched and
        // clean up copied files in the new root.
        let mut moved: Vec<PathBuf> = Vec::new();
        if src_blobs.exists() {
            for id in self.list_blob_ids()? {
                let rel = Path::new("blobs")
                    .join(&id[0..2])
                    .join(&id[2..4])
                    .join(format!("{id}.amov"));
                let src = old_root.join(&rel);
                let dst = new_root.join(&rel);
                if let Some(parent) = dst.parent() {
                    secure_dir(parent)?;
                }
                if let Err(e) = move_file_durable(&src, &dst) {
                    for p in moved.iter().rev() {
                        let rel = p.strip_prefix(&new_root).unwrap_or(p);
                        let back = old_root.join(rel);
                        let _ = move_file_durable(p, &back);
                    }
                    return Err(e);
                }
                moved.push(dst);
            }
        }
        // Move staging files so resumable uploads can continue across restart
        // if relocation is performed while idle.
        let src_uploads = old_root.join("tmp").join("uploads");
        let dst_uploads = new_root.join("tmp").join("uploads");
        secure_dir(&dst_uploads)?;
        if let Ok(entries) = fs::read_dir(&src_uploads) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let dst = dst_uploads.join(entry.file_name());
                    move_file_durable(&entry.path(), &dst)?;
                }
            }
        }
        fsync_dir(&dst_blobs)?;
        fsync_dir(&dst_uploads)?;
        // Remove now-empty shard directories from the old root so relocation
        // leaves no stale encrypted-media layout behind.
        if let Ok(level1) = fs::read_dir(&src_blobs) {
            for a in level1.flatten() {
                if let Ok(level2) = fs::read_dir(a.path()) {
                    for b in level2.flatten() {
                        let _ = fs::remove_dir(b.path());
                    }
                }
                let _ = fs::remove_dir(a.path());
            }
        }
        let mut guard = self.root.write().unwrap_or_else(|e| e.into_inner());
        *guard = new_root;
        Ok(old_root)
    }

    /// Compute total bytes and file count of finalized blobs on disk.
    pub fn disk_usage(&self) -> Result<(u64, usize), StorageError> {
        let mut total = 0u64;
        let mut count = 0usize;
        for id in self.list_blob_ids()? {
            let path = self.blob_path(&id)?;
            let meta = fs::metadata(&path)?;
            total = total.saturating_add(meta.len());
            count += 1;
        }
        Ok((total, count))
    }
}

fn init_layout(root: &Path) -> Result<PathBuf, StorageError> {
    if root.as_os_str().is_empty() {
        return Err(StorageError::InvalidPath("storage root is empty".into()));
    }
    secure_dir(root)?;
    secure_dir(&root.join("blobs"))?;
    secure_dir(&root.join("tmp"))?;
    secure_dir(&root.join("tmp").join("uploads"))?;
    secure_dir(&root.join("tmp").join("cleanup"))?;
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let meta = fs::metadata(&canonical)?;
    if !meta.is_dir() {
        return Err(StorageError::InvalidPath(
            "storage root is not a directory".into(),
        ));
    }
    // Reject symlinked storage root itself? canonicalize resolves it; we store
    // the canonical real path and operate only below it.
    Ok(canonical)
}

fn move_file_durable(src: &Path, dst: &Path) -> Result<(), StorageError> {
    if let Some(parent) = dst.parent() {
        secure_dir(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => {
            if let Some(parent) = dst.parent() {
                let _ = fsync_dir(parent);
            }
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            // Cross-filesystem: streamed copy (encrypted bytes only) + fsync +
            // atomic rename + unlink source.
            let tmp = dst.with_extension("relocating");
            let mut input = open_nofollow_read(src)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            let mut buf = [0u8; 128 * 1024];
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                output.write_all(&buf[..n])?;
            }
            output.sync_all()?;
            drop(output);
            fs::rename(&tmp, dst)?;
            if let Some(parent) = dst.parent() {
                fsync_dir(parent)?;
            }
            fs::remove_file(src)?;
            Ok(())
        }
        Err(e) => Err(StorageError::Io(e)),
    }
}

/// Resolve the active storage root for a data directory. A `storage-root`
/// pointer file (written by relocation) takes precedence over the initial
/// default path from configuration/environment.
pub fn resolve_storage_root(data_dir: &Path, initial: &Path) -> PathBuf {
    let pointer = data_dir.join("storage-root");
    if let Ok(contents) = fs::read_to_string(&pointer) {
        let trimmed = contents.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    initial.to_path_buf()
}

/// Atomically persist the active storage root pointer in the data directory.
pub fn persist_storage_root(data_dir: &Path, root: &Path) -> io::Result<()> {
    secure_dir(data_dir)?;
    let pointer = data_dir.join("storage-root");
    let tmp = data_dir.join("storage-root.tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(root.to_string_lossy().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &pointer)?;
    fsync_dir(data_dir)?;
    Ok(())
}

// (No placeholder helpers remain.)
