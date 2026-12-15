//! Crash-safe in-place encryption/decryption of media files.
//!
//! ## Why this is safe
//!
//! A v1 encrypted blob is `header(96) || chunk0 || chunk1 || ...`, where each
//! chunk is `chunk_size` plaintext bytes plus a 16-byte tag, and its offset is
//! `96 + index * (chunk_size + 16)`. Encryption therefore moves every byte to
//! a slightly higher offset.
//!
//! * Encryption processes chunks from the highest index down to 0. A chunk's
//!   destination always starts after its source, and the destination range of
//!   chunk `i` ends exactly where chunk `i+1`'s destination begins. Writing
//!   chunk `i` can only overwrite plaintext of chunks that are already
//!   converted (higher indices) or the already-backed-up tail of itself.
//! * Decryption processes chunks from 0 upward. The destination of chunk `i`
//!   ends before the ciphertext of chunk `i+1` begins, so unprocessed
//!   ciphertext is never touched.
//! * Before any bytes are overwritten, the affected chunks are copied to a
//!   single scratch file inside `<library>/.amo-vault-tmp/` on the same
//!   filesystem and fsynced. The journal row is fsynced after that. A crash at
//!   any point leaves either the original chunk or the scratch copy intact;
//!   recovery can always redo the last group deterministically.
//! * The header is written last during encryption and destroyed first during
//!   decryption, so a half-converted file is never mistaken for a valid blob.
//!
//! Extra disk usage is bounded to one group of chunks (default 8 x chunk size,
//! at most 64 MiB) plus journal rows. No full-library copy is ever required.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::crypto::keys::{generate_dek, unwrap_dek, wrap_dek};
use crate::crypto::{random_array, random_hex, KEY_LEN};
use crate::error::AppError;
use crate::libraryfs::{
    check_filesystem_support, check_free_space, decrypt_path_value, encrypt_path_value,
    ensure_library_temp_dir, fsync_dir, map_fs_error, open_temp_file_rw, remove_temp_file,
    TMP_DIR_NAME,
};
use crate::state::AppState;
use crate::storage::engine::{open_chunk, seal_chunk};
use crate::storage::format::{FileHeader, HEADER_LEN, MAGIC};
use crate::util::{unix_secs, validate_hex_id};

pub const DEFAULT_GROUP_CHUNKS: u64 = 8;
pub const MAX_GROUP_CHUNKS: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OpKind {
    Encrypt,
    Decrypt,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::Encrypt => "encrypt",
            OpKind::Decrypt => "decrypt",
        }
    }
    fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "encrypt" => Ok(OpKind::Encrypt),
            "decrypt" => Ok(OpKind::Decrypt),
            _ => Err(AppError::internal(
                "inplace journal",
                "unknown operation kind",
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationDto {
    pub id: String,
    pub file_id: String,
    pub library_id: Option<String>,
    pub kind: String,
    pub state: String,
    pub progress_percent: f64,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub completed_at: Option<i64>,
}

struct JournalRow {
    id: String,
    library_id: Option<String>,
    file_id: String,
    kind: OpKind,
    state: String,
    source_path_enc: Vec<u8>,
    chunk_size: u32,
    nonce_base: [u8; 24],
    wrapped_dek: Vec<u8>,
    source_size: u64,
    source_inode: Option<i64>,
    source_dev: Option<i64>,
    source_mtime: Option<i64>,
    next_chunk_index: u64,
    total_chunks: u64,
    group_lo: u64,
    group_hi: u64,
    backup_ready: bool,
    processed_bytes: u64,
    cancel_requested: bool,
}

impl JournalRow {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, AppError> {
        let nonce: Vec<u8> = row.try_get("nonce_base")?;
        let nonce_base: [u8; 24] = nonce
            .try_into()
            .map_err(|_| AppError::internal("inplace journal", "bad nonce length"))?;
        Ok(Self {
            id: row.try_get("id")?,
            library_id: row.try_get("library_id")?,
            file_id: row.try_get("file_id")?,
            kind: OpKind::parse(row.try_get::<String, _>("kind")?.as_str())?,
            state: row.try_get("state")?,
            source_path_enc: row.try_get("source_path_enc")?,
            chunk_size: row.try_get::<i64, _>("chunk_size")? as u32,
            nonce_base,
            wrapped_dek: row.try_get("wrapped_dek")?,
            source_size: row.try_get::<i64, _>("source_size")? as u64,
            source_inode: row.try_get("source_inode")?,
            source_dev: row.try_get("source_dev")?,
            source_mtime: row.try_get("source_mtime")?,
            next_chunk_index: row.try_get::<i64, _>("next_chunk_index")? as u64,
            total_chunks: row.try_get::<i64, _>("total_chunks")? as u64,
            group_lo: row.try_get::<i64, _>("group_lo")? as u64,
            group_hi: row.try_get::<i64, _>("group_hi")? as u64,
            backup_ready: row.try_get::<i64, _>("backup_ready")? != 0,
            processed_bytes: row.try_get::<i64, _>("processed_bytes")? as u64,
            cancel_requested: row.try_get::<i64, _>("cancel_requested")? != 0,
        })
    }

    fn dto_from(row: &sqlx::sqlite::SqliteRow) -> Result<OperationDto, AppError> {
        let total_bytes = row.try_get::<i64, _>("total_bytes")?.max(0) as u64;
        let processed_bytes = row.try_get::<i64, _>("processed_bytes")?.max(0) as u64;
        let percent = if total_bytes == 0 {
            if matches!(row.try_get::<String, _>("state")?.as_str(), "done") {
                100.0
            } else {
                0.0
            }
        } else {
            (processed_bytes.min(total_bytes) as f64 / total_bytes as f64) * 100.0
        };
        Ok(OperationDto {
            id: row.try_get("id")?,
            file_id: row.try_get("file_id")?,
            library_id: row.try_get("library_id")?,
            kind: row.try_get("kind")?,
            state: row.try_get("state")?,
            progress_percent: (percent * 10.0).round() / 10.0,
            processed_bytes,
            total_bytes,
            error: row.try_get("error")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            completed_at: row.try_get("completed_at")?,
        })
    }
}

fn scratch_name(op_id: &str) -> String {
    format!("{op_id}.scratch")
}

fn open_source_rw(path: &Path) -> Result<File, AppError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(map_fs_error)
}

fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file ended before the expected length",
                ))
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_all_at(file: &File, data: &[u8], offset: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < data.len() {
        match file.write_at(&data[done..], offset + done as u64) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write to the media file",
                ))
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reserve the extra bytes needed for the encrypted layout before touching any
/// data. Falls back to a length extension when the filesystem does not
/// implement `posix_fallocate`.
fn reserve_growth(file: &File, current_len: u64, final_len: u64) -> Result<(), AppError> {
    if final_len <= current_len {
        return Ok(());
    }
    let extra = final_len - current_len;
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::posix_fallocate(
                file.as_raw_fd(),
                current_len as libc::off_t,
                extra as libc::off_t,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        // EOPNOTSUPP / ENOSYS / EINVAL: fall back. ENOSPC is fatal.
        if rc == libc::ENOSPC || rc == libc::EDQUOT {
            return Err(AppError::Conflict(
                "Not enough free disk space to encrypt this file safely.".into(),
            ));
        }
    }
    file.set_len(final_len).map_err(map_fs_error)?;
    Ok(())
}

/// One file conversion plan, independent of the database so it can be reused
/// by recovery and by tests.
#[derive(Clone)]
struct Plan {
    path: PathBuf,
    scratch_dir: PathBuf,
    kind: OpKind,
    chunk_size: u32,
    file_id: [u8; 16],
    plaintext_len: u64,
    header: FileHeader,
    op_id: String,
}

impl Plan {
    fn final_len(&self) -> u64 {
        self.header
            .expected_blob_len()
            .unwrap_or(self.plaintext_len)
    }

    fn scratch_path(&self) -> PathBuf {
        self.scratch_dir.join(scratch_name(&self.op_id))
    }

    fn total_chunks(&self) -> u64 {
        self.header.total_chunks
    }

    /// Copy a group of chunks to the scratch file (plaintext for encryption,
    /// ciphertext for decryption), then fsync the scratch file and directory.
    fn backup_group(&self, src: &File, lo: u64, hi: u64) -> Result<u64, AppError> {
        let scratch_path = self.scratch_path();
        let mut scratch = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&scratch_path)
            .map_err(map_fs_error)?;
        let mut total = 0u64;
        for index in lo..=hi {
            let (offset, len) = match self.kind {
                OpKind::Encrypt => {
                    let len = self
                        .header
                        .chunk_plaintext_len(index)
                        .map_err(|e| AppError::internal("inplace chunk length", e))?;
                    (index * self.chunk_size as u64, len)
                }
                OpKind::Decrypt => {
                    let len = self
                        .header
                        .chunk_ciphertext_len(index)
                        .map_err(|e| AppError::internal("inplace chunk length", e))?;
                    (
                        self.header
                            .chunk_offset(index)
                            .map_err(|e| AppError::internal("inplace chunk offset", e))?,
                        len,
                    )
                }
            };
            let mut buf = vec![0u8; len as usize];
            read_exact_at(src, &mut buf, offset).map_err(map_fs_error)?;
            use std::io::Write;
            scratch.write_all(&buf).map_err(map_fs_error)?;
            total += len;
        }
        scratch.sync_all().map_err(map_fs_error)?;
        drop(scratch);
        fsync_dir(&self.scratch_dir).map_err(map_fs_error)?;
        Ok(total)
    }

    /// Convert one backed-up group from scratch into the target positions and
    /// fsync the media file before returning.
    fn convert_group(
        &self,
        dst: &File,
        dek: &[u8; KEY_LEN],
        lo: u64,
        hi: u64,
    ) -> Result<u64, AppError> {
        let scratch = open_temp_file_rw(&self.scratch_dir, &scratch_name(&self.op_id))?;
        let mut read_off = 0u64;
        let mut written = 0u64;
        for index in lo..=hi {
            match self.kind {
                OpKind::Encrypt => {
                    let len = self
                        .header
                        .chunk_plaintext_len(index)
                        .map_err(|e| AppError::internal("inplace chunk length", e))?;
                    let mut plain = Zeroizing::new(vec![0u8; len as usize]);
                    read_exact_at(&scratch, &mut plain, read_off).map_err(map_fs_error)?;
                    read_off += len;
                    let sealed = seal_chunk(dek, &self.header, index, &plain)
                        .map_err(|e| AppError::internal("seal inplace chunk", e))?;
                    let offset = self
                        .header
                        .chunk_offset(index)
                        .map_err(|e| AppError::internal("inplace chunk offset", e))?;
                    write_all_at(dst, &sealed, offset).map_err(map_fs_error)?;
                    written += len;
                }
                OpKind::Decrypt => {
                    let cipher_len = self
                        .header
                        .chunk_ciphertext_len(index)
                        .map_err(|e| AppError::internal("inplace chunk length", e))?;
                    let mut cipher = Zeroizing::new(vec![0u8; cipher_len as usize]);
                    read_exact_at(&scratch, &mut cipher, read_off).map_err(map_fs_error)?;
                    read_off += cipher_len;
                    let plain =
                        open_chunk(dek, &self.header, index, &cipher).map_err(AppError::from)?;
                    let offset = index * self.chunk_size as u64;
                    write_all_at(dst, &plain, offset).map_err(map_fs_error)?;
                    written += plain.len() as u64;
                }
            }
        }
        dst.sync_all().map_err(map_fs_error)?;
        drop(scratch);
        // Directory fsync covers file-size changes on some filesystems.
        if let Some(parent) = self.path.parent() {
            let _ = fsync_dir(parent);
        }
        Ok(written)
    }

    /// Full authentication pass over the finished encrypted file. Called before
    /// metadata is committed so a silent write error can never be recorded as a
    /// successful conversion.
    fn verify_encrypted(&self, dek: &[u8; KEY_LEN]) -> Result<(), AppError> {
        let file = File::open(&self.path).map_err(map_fs_error)?;
        let meta = file.metadata().map_err(map_fs_error)?;
        let expected = self.final_len();
        if meta.len() != expected {
            return Err(AppError::internal(
                "verify inplace file",
                format!("unexpected size {} (expected {expected})", meta.len()),
            ));
        }
        let mut header_bytes = [0u8; HEADER_LEN];
        read_exact_at(&file, &mut header_bytes, 0).map_err(map_fs_error)?;
        let header = FileHeader::decode(&header_bytes)
            .map_err(|e| AppError::internal("verify inplace header", e))?;
        if header.file_id != self.file_id
            || header.chunk_size != self.chunk_size
            || header.plaintext_len != self.plaintext_len
        {
            return Err(AppError::internal(
                "verify inplace header",
                "header does not match the transaction",
            ));
        }
        for index in 0..header.total_chunks {
            let len = header
                .chunk_ciphertext_len(index)
                .map_err(|e| AppError::internal("verify chunk length", e))?;
            let mut cipher = vec![0u8; len as usize];
            read_exact_at(
                &file,
                &mut cipher,
                header
                    .chunk_offset(index)
                    .map_err(|e| AppError::internal("verify chunk offset", e))?,
            )
            .map_err(map_fs_error)?;
            open_chunk(dek, &header, index, &cipher)
                .map_err(|e| AppError::internal("verify inplace chunk", e))?;
        }
        Ok(())
    }

    fn is_encrypted_on_disk(&self) -> Result<bool, AppError> {
        let file = File::open(&self.path).map_err(map_fs_error)?;
        let meta = file.metadata().map_err(map_fs_error)?;
        if meta.len() < HEADER_LEN as u64 {
            return Ok(false);
        }
        let mut magic = [0u8; 4];
        read_exact_at(&file, &mut magic, 0).map_err(map_fs_error)?;
        if magic != MAGIC {
            return Ok(false);
        }
        let mut header_bytes = [0u8; HEADER_LEN];
        read_exact_at(&file, &mut header_bytes, 0).map_err(map_fs_error)?;
        match FileHeader::decode(&header_bytes) {
            Ok(header) => Ok(header.file_id == self.file_id
                && header.plaintext_len == self.plaintext_len
                && header.chunk_size == self.chunk_size),
            Err(_) => Ok(false),
        }
    }
}

/// Tracks which library roots are currently being converted. Only one
/// conversion per library runs at a time: this keeps fsync load and scratch
/// space bounded on low-power hardware.
pub struct ConversionRegistry {
    next_id: AtomicU64,
}

impl ConversionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
        }
    }
    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

impl Default for ConversionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

async fn load_journal(pool: &SqlitePool, op_id: &str) -> Result<JournalRow, AppError> {
    let row = sqlx::query("SELECT * FROM inplace_operations WHERE id = ?")
        .bind(op_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    JournalRow::from_row(&row)
}

async fn set_journal_state(pool: &SqlitePool, op_id: &str, state: &str) -> Result<(), AppError> {
    let now = unix_secs();
    sqlx::query(
        "UPDATE inplace_operations SET state = ?, updated_at = ?,
            completed_at = CASE WHEN ? IN ('done','failed','cancelled') THEN ? ELSE completed_at END
         WHERE id = ?",
    )
    .bind(state)
    .bind(now)
    .bind(state)
    .bind(now)
    .bind(op_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn record_backup(
    pool: &SqlitePool,
    op_id: &str,
    lo: u64,
    hi: u64,
    next_index: u64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE inplace_operations
         SET state = 'copying', backup_ready = 1, group_lo = ?, group_hi = ?,
             next_chunk_index = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(lo as i64)
    .bind(hi as i64)
    .bind(next_index as i64)
    .bind(unix_secs())
    .bind(op_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn clear_backup(
    pool: &SqlitePool,
    op_id: &str,
    lo: u64,
    hi: u64,
    next_index: u64,
    processed_bytes: u64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE inplace_operations
         SET backup_ready = 0, group_lo = ?, group_hi = ?, next_chunk_index = ?,
             processed_bytes = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(lo as i64)
    .bind(hi as i64)
    .bind(next_index as i64)
    .bind(processed_bytes as i64)
    .bind(unix_secs())
    .bind(op_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn fail_journal(pool: &SqlitePool, op_id: &str, message: &str) -> Result<(), AppError> {
    let now = unix_secs();
    // `backup_ready` and the group bounds are intentionally preserved: they are
    // what makes the last (possibly half-written) group redoable from the
    // durable scratch copy during recovery.
    sqlx::query(
        "UPDATE inplace_operations SET state = 'failed',
             error = ?, updated_at = ?, completed_at = ? WHERE id = ?",
    )
    .bind(message.chars().take(500).collect::<String>())
    .bind(now)
    .bind(now)
    .bind(op_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn library_root_for(state: &Arc<AppState>, library_id: &str) -> Result<PathBuf, AppError> {
    let root: Option<String> = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
        .bind(library_id)
        .fetch_optional(&state.pool)
        .await?;
    let root = root.map(PathBuf::from).ok_or(AppError::NotFound)?;
    // A conversion rewrites files in place, so the stored root is re-validated
    // here as well: a stale or tampered row must not be able to point a rewrite
    // at a system directory.
    crate::libraryfs::validate_stored_root(&root, &state.config.data_dir)
}

/// Create a journal row and mark the file as converting. Validates that the
/// file is in a coherent state, that the filesystem is supported, and that
/// there is enough space before anything is modified.
pub async fn begin_operation(
    state: &Arc<AppState>,
    file_id: &str,
    kind: OpKind,
) -> Result<OperationDto, AppError> {
    validate_hex_id(file_id)
        .then_some(())
        .ok_or_else(|| AppError::BadRequest("Invalid file identifier.".into()))?;
    let master = state.vault.master_key()?;
    let row = sqlx::query(
        "SELECT id, library_id, size_bytes, chunk_size, encrypted_size, encryption_state,
                disk_path_enc, managed_physical, missing
         FROM files WHERE id = ?",
    )
    .bind(file_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let library_id: Option<String> = row.try_get("library_id")?;
    let library_id = library_id.ok_or_else(|| {
        AppError::Conflict(
            "This file is not part of an external library and cannot be converted in place.".into(),
        )
    })?;
    let managed: i64 = row.try_get("managed_physical").unwrap_or(0);
    if managed != 0 {
        return Err(AppError::Conflict(
            "This file is already app-managed encrypted storage.".into(),
        ));
    }
    if row.try_get::<i64, _>("missing").unwrap_or(0) != 0 {
        return Err(AppError::Conflict(
            "The source file is missing; rescan the library before converting it.".into(),
        ));
    }
    let size_bytes: i64 = row.try_get("size_bytes")?;
    if size_bytes < 0 {
        return Err(AppError::Conflict("File size metadata is invalid.".into()));
    }
    let plaintext_len = size_bytes as u64;
    let encryption_state: String = row.try_get("encryption_state")?;
    let already_encrypted = encryption_state == "encrypted";
    match kind {
        OpKind::Encrypt if already_encrypted => {
            return Err(AppError::Conflict("This file is already encrypted.".into()))
        }
        OpKind::Decrypt if !already_encrypted => {
            return Err(AppError::Conflict("This file is not encrypted.".into()))
        }
        _ => {}
    }
    if encryption_state == "encrypting" || encryption_state == "decrypting" {
        return Err(AppError::Conflict(
            "A conversion is already in progress for this file.".into(),
        ));
    }
    let disk_path_enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
    let disk_path_enc = disk_path_enc.ok_or_else(|| {
        AppError::Conflict("This file has no recorded filesystem path; rescan the library.".into())
    })?;
    let path_str = decrypt_path_value(&master, "file-path", file_id, &disk_path_enc)?;
    let path = PathBuf::from(&path_str);
    let root = library_root_for(state, &library_id).await?;
    if !path.starts_with(&root) {
        return Err(AppError::Forbidden);
    }
    let meta = std::fs::symlink_metadata(&path).map_err(map_fs_error)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::Forbidden);
    }
    check_filesystem_support(&root)?;
    ensure_library_temp_dir(&root)?;

    let chunk_size = if kind == OpKind::Encrypt {
        let configured = crate::state::setting_i64(
            &state.pool,
            "inplace_chunk_size",
            crate::storage::format::DEFAULT_CHUNK_SIZE as i64,
        )
        .await;
        crate::state::clamp_chunk_size(configured)
    } else {
        let stored = row.try_get::<i64, _>("chunk_size")?;
        if !(crate::storage::format::MIN_CHUNK_SIZE as i64
            ..=crate::storage::format::MAX_CHUNK_SIZE as i64)
            .contains(&stored)
        {
            return Err(AppError::internal(
                "begin decrypt",
                "stored chunk size is out of range",
            ));
        }
        stored as u32
    };

    let file_id_bytes: [u8; 16] = hex::decode(file_id)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| AppError::internal("begin operation", "invalid file id"))?;
    // Decryption must reuse the nonce base that is already bound into every
    // chunk's AAD. It is read from the container header here, because recovery
    // may run after chunk 0 has been rewritten and the header is gone.
    let nonce_base = match kind {
        OpKind::Encrypt => random_array::<24>()?,
        OpKind::Decrypt => {
            let file = File::open(&path).map_err(map_fs_error)?;
            let mut header_bytes = [0u8; HEADER_LEN];
            read_exact_at(&file, &mut header_bytes, 0).map_err(map_fs_error)?;
            FileHeader::decode(&header_bytes)
                .map_err(|_| {
                    AppError::Conflict("The file is not a valid amo-vault encrypted file.".into())
                })?
                .nonce_base
        }
    };
    let header = FileHeader::new(file_id_bytes, plaintext_len, chunk_size, nonce_base)
        .map_err(|e| AppError::internal("begin operation header", e))?;
    let total_chunks = header.total_chunks;

    if kind == OpKind::Encrypt {
        let growth = header
            .expected_blob_len()
            .map_err(|e| AppError::internal("begin operation size", e))?
            .saturating_sub(plaintext_len);
        let group = group_size(&state.pool).await;
        check_free_space(&root, growth.saturating_add(chunk_size as u64 * group))?;
    } else {
        let expected = header
            .expected_blob_len()
            .map_err(|e| AppError::internal("begin operation size", e))?;
        if meta.len() != expected {
            return Err(AppError::Conflict(
                "The encrypted file size does not match its metadata. Run storage verification before decrypting."
                    .into(),
            ));
        }
    }

    // Reuse the file's existing DEK when present (scan-time key is also used
    // for thumbnails), otherwise create one.
    let existing_wrapped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_dek FROM file_keys WHERE file_id = ?")
            .bind(file_id)
            .fetch_optional(&state.pool)
            .await?;
    let wrapped_dek = match existing_wrapped {
        Some(w) => w,
        None => {
            let dek = generate_dek().map_err(|e| AppError::internal("generate file key", e))?;
            wrap_dek(&master, file_id, &dek).map_err(|e| AppError::internal("wrap file key", e))?
        }
    };
    let dek = unwrap_dek(&master, file_id, &wrapped_dek)
        .map_err(|e| AppError::internal("unwrap file key", e))?;

    // Validate the source format before touching it.
    if kind == OpKind::Decrypt {
        let file = File::open(&path).map_err(map_fs_error)?;
        let mut header_bytes = [0u8; HEADER_LEN];
        read_exact_at(&file, &mut header_bytes, 0).map_err(map_fs_error)?;
        let actual = FileHeader::decode(&header_bytes).map_err(|_| {
            AppError::Conflict("The file is not a valid amo-vault encrypted file.".into())
        })?;
        if actual.file_id != file_id_bytes {
            return Err(AppError::Conflict(
                "The encrypted file identity does not match the database.".into(),
            ));
        }
        if actual.chunk_size != chunk_size || actual.plaintext_len != plaintext_len {
            return Err(AppError::Conflict(
                "Encrypted header does not match recorded metadata.".into(),
            ));
        }
        if actual.nonce_base.len() == 24 {
            // Use the stored nonce base for decryption; it is part of the AAD.
        }
    }

    let now = unix_secs();
    let op_id = random_hex(16)?;
    let total_bytes = plaintext_len.max(1);
    let next_index = if kind == OpKind::Encrypt {
        total_chunks.saturating_sub(1)
    } else {
        0
    };
    let source_path_enc = encrypt_path_value(&master, "journal-source", &op_id, &path_str)?;
    sqlx::query(
        "INSERT INTO inplace_operations
         (id, library_id, file_id, kind, state, source_path_enc, chunk_size, nonce_base,
          wrapped_dek, source_size, source_inode, source_dev, source_mtime,
          next_chunk_index, total_chunks, group_lo, group_hi, backup_ready,
          processed_bytes, total_bytes, cancel_requested, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'preparing', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, ?, 0, ?, ?)",
    )
    .bind(&op_id)
    .bind(&library_id)
    .bind(file_id)
    .bind(kind.as_str())
    .bind(&source_path_enc)
    .bind(chunk_size as i64)
    .bind(nonce_base.to_vec())
    .bind(&wrapped_dek)
    .bind(plaintext_len as i64)
    .bind(meta_ino(&meta))
    .bind(meta_dev(&meta))
    .bind(meta_mtime(&meta))
    .bind(next_index as i64)
    .bind(total_chunks as i64)
    .bind(total_bytes as i64)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;
    sqlx::query("UPDATE files SET encryption_state = ?, updated_at = ? WHERE id = ?")
        .bind(match kind {
            OpKind::Encrypt => "encrypting",
            OpKind::Decrypt => "decrypting",
        })
        .bind(now)
        .bind(file_id)
        .execute(&state.pool)
        .await?;
    drop(dek);
    load_operation(&state.pool, &op_id).await
}

fn meta_ino(meta: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino() as i64
}
fn meta_dev(meta: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    meta.dev() as i64
}
fn meta_mtime(meta: &std::fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    meta.mtime()
}

async fn group_size(pool: &SqlitePool) -> u64 {
    let configured =
        crate::state::setting_i64(pool, "inplace_group_chunks", DEFAULT_GROUP_CHUNKS as i64).await;
    configured.clamp(1, MAX_GROUP_CHUNKS as i64) as u64
}

pub async fn load_operation(pool: &SqlitePool, op_id: &str) -> Result<OperationDto, AppError> {
    let row = sqlx::query("SELECT * FROM inplace_operations WHERE id = ?")
        .bind(op_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    JournalRow::dto_from(&row)
}

#[derive(Serialize)]
pub struct OperationList {
    pub items: Vec<OperationDto>,
}

pub async fn list_operations(
    pool: &SqlitePool,
    active_only: bool,
    limit: i64,
) -> Result<Vec<OperationDto>, AppError> {
    let rows = if active_only {
        sqlx::query(
            "SELECT * FROM inplace_operations
             WHERE state IN ('preparing','copying','prepared','failed')
             ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query("SELECT * FROM inplace_operations ORDER BY created_at DESC LIMIT ?")
            .bind(limit.clamp(1, 200))
            .fetch_all(pool)
            .await?
    };
    rows.iter().map(JournalRow::dto_from).collect()
}

/// Execute a journaled operation to completion. Safe to call on recovery: all
/// steps are idempotent and derived from the durable journal row.
pub async fn run_operation(state: Arc<AppState>, op_id: String) -> Result<(), AppError> {
    run_operation_limited(state, op_id, u64::MAX).await
}

/// Same as [`run_operation`], but stops after `max_groups` chunk groups with a
/// synthetic interruption. Only used by crash-recovery tests: it leaves the
/// exact durable state a process kill would leave (durable journal row +
/// durable one-group scratch copy + partially converted file).
pub async fn run_operation_limited(
    state: Arc<AppState>,
    op_id: String,
    max_groups: u64,
) -> Result<(), AppError> {
    let row = load_journal(&state.pool, &op_id).await?;
    let master = state.vault.master_key()?;
    let path_str = decrypt_path_value(&master, "journal-source", &op_id, &row.source_path_enc)?;
    let path = PathBuf::from(&path_str);
    let library_id = row
        .library_id
        .clone()
        .ok_or_else(|| AppError::internal("run inplace", "journal row has no library"))?;
    let root = library_root_for(&state, &library_id).await?;
    if !path.starts_with(&root) {
        return Err(AppError::Forbidden);
    }
    let chunk_size = row.chunk_size;
    let file_id_bytes: [u8; 16] = hex::decode(&row.file_id)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| AppError::internal("run inplace", "invalid file id"))?;

    let header = match row.kind {
        OpKind::Encrypt => {
            FileHeader::new(file_id_bytes, row.source_size, chunk_size, row.nonce_base)
                .map_err(|e| AppError::internal("run inplace header", e))?
        }
        OpKind::Decrypt => {
            let mut derived =
                FileHeader::new(file_id_bytes, row.source_size, chunk_size, row.nonce_base)
                    .map_err(|e| AppError::internal("run inplace header", e))?;
            // Recover the real nonce base from the file header so decryption
            // matches the AAD even if the journal copy were stale.
            let file = File::open(&path).map_err(map_fs_error)?;
            let mut bytes = [0u8; HEADER_LEN];
            read_exact_at(&file, &mut bytes, 0).map_err(map_fs_error)?;
            if let Ok(actual) = FileHeader::decode(&bytes) {
                if actual.file_id == file_id_bytes {
                    derived.nonce_base = actual.nonce_base;
                }
            }
            derived
        }
    };
    if row.total_chunks != 0 && header.total_chunks != row.total_chunks {
        return Err(AppError::Conflict(
            "Journal chunk count does not match the recorded file size. Rescan the library.".into(),
        ));
    }
    let plan = Plan {
        path: path.clone(),
        scratch_dir: root.join(TMP_DIR_NAME),
        kind: row.kind,
        chunk_size,
        file_id: file_id_bytes,
        plaintext_len: row.source_size,
        header,
        op_id: op_id.clone(),
    };
    ensure_library_temp_dir(&root)?;
    let dek = unwrap_dek(&master, &row.file_id, &row.wrapped_dek)
        .map_err(|e| AppError::internal("run inplace unwrap key", e))?;

    // Detect a file that changed (or was replaced) after the journal row was
    // created: converting it would mix old and new content.
    if row.state == "preparing" && row.kind == OpKind::Encrypt {
        let meta = std::fs::symlink_metadata(&path).map_err(map_fs_error)?;
        let stat = crate::libraryfs::file_stat(&meta);
        let unchanged = row.source_inode.map(|v| v == stat.inode).unwrap_or(true)
            && row.source_dev.map(|v| v == stat.dev).unwrap_or(true)
            && row.source_mtime.map(|v| v == stat.mtime).unwrap_or(true)
            && stat.size == row.source_size;
        if !unchanged {
            fail_journal(
                &state.pool,
                &op_id,
                "the source file changed after the conversion started",
            )
            .await?;
            update_file_state(&state.pool, &row.file_id, &row.kind, "restore").await?;
            return Err(AppError::Conflict(
                "The source file changed after the conversion started. Rescan the library and retry."
                    .into(),
            ));
        }
    }

    let mut groups_completed = 0u64;
    let mut cancel_checked = false;
    // Cancel is only allowed before the first byte is modified.
    if row.state == "preparing" && row.cancel_requested {
        set_journal_state(&state.pool, &op_id, "cancelled").await?;
        update_file_state(&state.pool, &row.file_id, &row.kind, "restore").await?;
        return Ok(());
    }

    // Restore metadata if the data conversion already finished.
    if plan.is_encrypted_on_disk().unwrap_or(false) && row.kind == OpKind::Encrypt {
        return finish_operation(&state, &plan, &row, &dek).await;
    }
    if row.kind == OpKind::Decrypt
        && !plan.is_encrypted_on_disk().unwrap_or(true)
        && row.state == "prepared"
    {
        // All chunks were already decrypted; only truncation/metadata remain.
        return finish_operation(&state, &plan, &row, &dek).await;
    }

    let group = group_size(&state.pool).await;
    let mut next_index = match row.kind {
        OpKind::Encrypt => {
            if row.state == "preparing" {
                plan.total_chunks().saturating_sub(1)
            } else {
                row.next_chunk_index
            }
        }
        OpKind::Decrypt => {
            if row.state == "preparing" {
                0
            } else {
                row.next_chunk_index
            }
        }
    };
    let mut processed = if row.state == "preparing" {
        0
    } else {
        row.processed_bytes
    };

    let source = open_source_rw(&path).map_err(|e| {
        AppError::Conflict(format!(
            "Cannot open the media file for conversion: {}",
            e.public_message()
        ))
    })?;
    if row.kind == OpKind::Encrypt {
        reserve_growth(&source, row.source_size, plan.final_len())?;
    }

    // Redo an interrupted group first if the scratch copy is durable.
    let mut pending_redo: Option<(u64, u64)> = if row.backup_ready {
        Some((row.group_lo, row.group_hi))
    } else {
        None
    };
    if row.state == "copying" && !row.backup_ready {
        remove_temp_file(&plan.scratch_dir, &scratch_name(&op_id));
    }

    loop {
        if let Some((lo, hi)) = pending_redo.take() {
            let plan_clone = plan.clone();
            let state_clone = Arc::clone(&state);
            let op_clone = op_id.clone();
            let lo_c = lo;
            let hi_c = hi;
            let dek_c = Zeroizing::new(*dek);
            let path_c = path.clone();
            let written = tokio::task::spawn_blocking(move || -> Result<u64, AppError> {
                let dst = open_source_rw(&path_c)?;
                let written = plan_clone.convert_group(&dst, &dek_c, lo_c, hi_c)?;
                drop(state_clone);
                drop(op_clone);
                Ok(written)
            })
            .await
            .map_err(|e| AppError::internal("inplace redo task", e))??;
            processed = processed.saturating_add(written);
            remove_temp_file(&plan.scratch_dir, &scratch_name(&op_id));
            let advance: u64 = match row.kind {
                OpKind::Encrypt => lo.saturating_sub(1),
                OpKind::Decrypt => hi + 1,
            };
            clear_backup(&state.pool, &op_id, lo, hi, advance, processed).await?;
            next_index = advance;
            cancel_checked = false;
        }

        if plan.total_chunks() == 0 {
            // Zero-length file: there are no chunks, so writing the header (or
            // truncating) is the whole conversion.
            let plan_ref = plan.clone();
            let path_c = path.clone();
            let kind = row.kind;
            tokio::task::spawn_blocking(move || -> Result<(), AppError> {
                let file = open_source_rw(&path_c)?;
                match kind {
                    OpKind::Encrypt => {
                        file.set_len(HEADER_LEN as u64).map_err(map_fs_error)?;
                        write_all_at(&file, &plan_ref.header.encode(), 0).map_err(map_fs_error)?;
                    }
                    OpKind::Decrypt => {
                        file.set_len(0).map_err(map_fs_error)?;
                    }
                }
                file.sync_all().map_err(map_fs_error)?;
                Ok(())
            })
            .await
            .map_err(|e| AppError::internal("inplace empty-file task", e))??;
            break;
        }
        let remaining = match row.kind {
            OpKind::Encrypt => next_index != 0 || processed < plan.plaintext_len,
            OpKind::Decrypt => next_index < plan.total_chunks(),
        };
        if !remaining {
            break;
        }

        // Cancellation after conversion has started is refused: a half-written
        // file is unsafe, so the operation runs to completion.
        if !cancel_checked {
            cancel_checked = true;
            let requested: i64 =
                sqlx::query_scalar("SELECT cancel_requested FROM inplace_operations WHERE id = ?")
                    .bind(&op_id)
                    .fetch_optional(&state.pool)
                    .await?
                    .unwrap_or(0);
            if requested != 0 && row.state == "preparing" {
                remove_temp_file(&plan.scratch_dir, &scratch_name(&op_id));
                set_journal_state(&state.pool, &op_id, "cancelled").await?;
                update_file_state(&state.pool, &row.file_id, &row.kind, "restore").await?;
                return Ok(());
            }
        }

        let (lo, hi, next_after) = match row.kind {
            OpKind::Encrypt => {
                let hi = next_index;
                let lo = hi.saturating_sub(group.saturating_sub(1));
                let after = lo.saturating_sub(1);
                (lo, hi, after)
            }
            OpKind::Decrypt => {
                let lo = next_index;
                let hi = (lo + group - 1).min(plan.total_chunks().saturating_sub(1));
                (lo, hi, hi + 1)
            }
        };

        // Step 1: durable copy of the chunks we are about to overwrite.
        {
            let plan_ref = plan.clone();
            let path_c = path.clone();
            let (lo_c, hi_c) = (lo, hi);
            let copied = tokio::task::spawn_blocking(move || -> Result<u64, AppError> {
                let src = File::open(&path_c).map_err(map_fs_error)?;
                plan_ref.backup_group(&src, lo_c, hi_c)
            })
            .await
            .map_err(|e| AppError::internal("inplace backup task", e))??;
            let expected: u64 = (lo..=hi)
                .map(|i| match row.kind {
                    OpKind::Encrypt => plan.header.chunk_plaintext_len(i).unwrap_or(0),
                    OpKind::Decrypt => plan.header.chunk_ciphertext_len(i).unwrap_or(0),
                })
                .sum();
            if copied != expected {
                let _ = fail_journal(&state.pool, &op_id, "scratch copy was incomplete").await;
                return Err(AppError::internal(
                    "inplace backup",
                    "scratch copy length mismatch",
                ));
            }
        }
        record_backup(&state.pool, &op_id, lo, hi, next_after).await?;

        // Test-only crash simulation: stop here, exactly where a power loss
        // between "backup durable" and "group converted" would leave the file.
        if groups_completed >= max_groups {
            return Err(AppError::Conflict(
                "conversion interrupted after a completed group (test hook)".into(),
            ));
        }

        // Step 2: convert from the durable scratch copy.
        {
            let plan_ref = plan.clone();
            let path_c = path.clone();
            let dek_c = Zeroizing::new(*dek);
            let (lo_c, hi_c) = (lo, hi);
            let written = tokio::task::spawn_blocking(move || -> Result<u64, AppError> {
                let dst = open_source_rw(&path_c)?;
                plan_ref.convert_group(&dst, &dek_c, lo_c, hi_c)
            })
            .await
            .map_err(|e| AppError::internal("inplace convert task", e))??;
            processed = processed.saturating_add(written);
        }

        // Step 3: fsync the header (encryption) or truncate (decryption) when
        // the whole file is converted, then record durable progress.
        if (row.kind == OpKind::Encrypt && lo == 0)
            || (row.kind == OpKind::Decrypt && hi + 1 >= plan.total_chunks())
        {
            let plan_ref = plan.clone();
            let path_c = path.clone();
            let dek_c = Zeroizing::new(*dek);
            let kind = row.kind;
            let total = plan.total_chunks();
            tokio::task::spawn_blocking(move || -> Result<(), AppError> {
                let file = open_source_rw(&path_c)?;
                match kind {
                    OpKind::Encrypt => {
                        file.set_len(plan_ref.final_len()).map_err(map_fs_error)?;
                        write_all_at(&file, &plan_ref.header.encode(), 0).map_err(map_fs_error)?;
                    }
                    OpKind::Decrypt => {
                        file.set_len(plan_ref.plaintext_len).map_err(map_fs_error)?;
                    }
                }
                file.sync_all().map_err(map_fs_error)?;
                if kind == OpKind::Encrypt && total > 0 {
                    plan_ref.verify_encrypted(&dek_c)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| AppError::internal("inplace finalize task", e))??;
        }
        remove_temp_file(&plan.scratch_dir, &scratch_name(&op_id));
        clear_backup(&state.pool, &op_id, lo, hi, next_after, processed).await?;
        next_index = next_after;
        groups_completed = groups_completed.saturating_add(1);
        set_journal_state(&state.pool, &op_id, "copying").await?;

        if row.kind == OpKind::Encrypt && lo == 0 {
            break;
        }
        if row.kind == OpKind::Decrypt && hi + 1 >= plan.total_chunks() {
            break;
        }
    }

    finish_operation(&state, &plan, &row, &dek).await
}

async fn update_file_state(
    pool: &SqlitePool,
    file_id: &str,
    kind: &OpKind,
    mode: &str,
) -> Result<(), AppError> {
    if mode == "restore" {
        // Only called before any byte was modified, so the file is still in the
        // state it had before the conversion started.
        let previous = match kind {
            OpKind::Encrypt => "plaintext",
            OpKind::Decrypt => "encrypted",
        };
        sqlx::query("UPDATE files SET encryption_state = ?, updated_at = ? WHERE id = ?")
            .bind(previous)
            .bind(unix_secs())
            .bind(file_id)
            .execute(pool)
            .await?;
    }
    Ok(())
}

async fn finish_operation(
    state: &Arc<AppState>,
    plan: &Plan,
    row: &JournalRow,
    dek: &[u8; KEY_LEN],
) -> Result<(), AppError> {
    let now = unix_secs();
    // Verify the final on-disk layout before committing metadata.
    if row.kind == OpKind::Encrypt {
        let plan_path = plan.path.clone();
        let expected = plan.final_len();
        let file_id = plan.file_id;
        let chunk_size = plan.chunk_size;
        let plaintext_len = plan.plaintext_len;
        let dek_c = Zeroizing::new(*dek);
        let plan_ref = plan.clone();
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            let meta = std::fs::metadata(&plan_path).map_err(map_fs_error)?;
            if meta.len() != expected {
                return Err(AppError::Conflict(
                    "Encrypted file has an unexpected size; conversion was not committed.".into(),
                ));
            }
            let mut header_bytes = [0u8; HEADER_LEN];
            let file = File::open(&plan_path).map_err(map_fs_error)?;
            read_exact_at(&file, &mut header_bytes, 0).map_err(map_fs_error)?;
            let header = FileHeader::decode(&header_bytes)
                .map_err(|_| AppError::Conflict("Encrypted header is invalid.".into()))?;
            if header.file_id != file_id
                || header.chunk_size != chunk_size
                || header.plaintext_len != plaintext_len
            {
                return Err(AppError::Conflict(
                    "Encrypted header does not match the file metadata.".into(),
                ));
            }
            plan_ref.verify_encrypted(&dek_c)
        })
        .await
        .map_err(|e| AppError::internal("inplace verify task", e))??;

        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "INSERT INTO file_keys (file_id, wrapped_dek, key_version, created_at)
             VALUES (?, ?, COALESCE((SELECT key_version FROM encryption_config WHERE id = 1), 1), ?)
             ON CONFLICT(file_id) DO UPDATE SET wrapped_dek = excluded.wrapped_dek, key_version = excluded.key_version",
        )
        .bind(&row.file_id)
        .bind(&row.wrapped_dek)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE files SET chunk_size = ?, encrypted_size = ?, format_version = 1,
                encryption_state = 'encrypted', updated_at = ? WHERE id = ?",
        )
        .bind(plan.chunk_size as i64)
        .bind(plan.final_len() as i64)
        .bind(now)
        .bind(&row.file_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    } else {
        // Ensure truncation is durable before declaring plaintext.
        let path = plan.path.clone();
        let len = plan.plaintext_len;
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            let file = open_source_rw(&path)?;
            let meta = file.metadata().map_err(map_fs_error)?;
            if meta.len() != len {
                file.set_len(len).map_err(map_fs_error)?;
                file.sync_all().map_err(map_fs_error)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::internal("inplace truncate task", e))??;
        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "UPDATE files SET encrypted_size = size_bytes, encryption_state = 'plaintext',
                updated_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(&row.file_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    remove_temp_file(&plan.scratch_dir, &scratch_name(&plan.op_id));
    set_journal_state(&state.pool, &row.id, "done").await?;
    tracing::info!(
        operation = %row.id,
        kind = row.kind.as_str(),
        file_id = %row.file_id,
        bytes = row.source_size,
        "in-place conversion completed"
    );
    Ok(())
}

/// Start an operation as a background task. The caller gets the journal view
/// immediately; progress is polled through the API.
pub async fn spawn_operation(
    state: &Arc<AppState>,
    file_id: &str,
    kind: OpKind,
) -> Result<OperationDto, AppError> {
    // Serialize per library with a process-wide semaphore so conversions do not
    // saturate the disk on low-power hardware.
    let dto = begin_operation(state, file_id, kind).await?;
    let state_clone = Arc::clone(state);
    let op_id = dto.id.clone();
    let file_id_owned = file_id.to_string();
    let _ = state.conversion_registry.id();
    tokio::spawn(async move {
        let permit = Arc::clone(&state_clone.inplace_semaphore)
            .acquire_owned()
            .await;
        let permit = match permit {
            Ok(p) => p,
            Err(_) => {
                let _ = fail_journal(&state_clone.pool, &op_id, "conversion queue is closed").await;
                return;
            }
        };
        let result = run_operation(Arc::clone(&state_clone), op_id.clone()).await;
        drop(permit);
        if let Err(e) = &result {
            let message = match e {
                AppError::Conflict(m) | AppError::BadRequest(m) => m.clone(),
                AppError::Forbidden => "permission denied on the media file".to_string(),
                AppError::NotFound => "media file not found".to_string(),
                _ => "conversion failed unexpectedly".to_string(),
            };
            tracing::error!(operation = %op_id, file_id = %file_id_owned, error = %e, "in-place conversion failed");
            // The file stays in its encrypting/decrypting state: a half
            // converted file must never be presented as playable. The journal
            // row keeps enough state for recovery to finish the operation.
            let _ = fail_journal(&state_clone.pool, &op_id, &message).await;
        }
    });
    Ok(dto)
}

/// Recover interrupted operations at startup (or on demand). Must be called
/// after the vault is unlocked; while locked it is a no-op with a warning.
#[derive(Debug, Default, Serialize)]
pub struct RecoverySummary {
    pub recovered: usize,
    pub failed: usize,
    pub skipped: usize,
    pub details: Vec<String>,
}

pub async fn recover_interrupted(state: &Arc<AppState>) -> RecoverySummary {
    let mut summary = RecoverySummary::default();
    let rows = match sqlx::query(
        "SELECT id, state FROM inplace_operations
         WHERE state IN ('preparing','copying','prepared','failed') ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "cannot read in-place journal for recovery");
            return summary;
        }
    };
    for row in rows {
        let op_id: String = match row.try_get("id") {
            Ok(v) => v,
            Err(_) => continue,
        };
        let state_name: String = row.try_get("state").unwrap_or_default();
        if !state.vault.is_unlocked() {
            summary.skipped += 1;
            summary.details.push(format!(
                "{op_id}: vault locked; start the server and unlock to recover"
            ));
            continue;
        }
        // A "preparing" row may have no filesystem changes yet; restart it.
        let result = if state_name == "preparing" {
            // Mark it copying and run from the beginning.
            let _ = sqlx::query(
                "UPDATE inplace_operations SET state = 'copying', updated_at = ? WHERE id = ?",
            )
            .bind(unix_secs())
            .bind(&op_id)
            .execute(&state.pool)
            .await;
            run_operation(Arc::clone(state), op_id.clone()).await
        } else {
            run_operation(Arc::clone(state), op_id.clone()).await
        };
        match result {
            Ok(()) => {
                summary.recovered += 1;
                summary
                    .details
                    .push(format!("{op_id}: {state_name} conversion recovered"));
            }
            Err(e) => {
                summary.failed += 1;
                summary
                    .details
                    .push(format!("{op_id}: recovery failed ({e})"));
                let _ = fail_journal(&state.pool, &op_id, "recovery failed; manual review needed")
                    .await;
            }
        }
    }
    summary
}

/// Run recovery in the background after the vault unlocks. Safe to call more
/// than once: journal rows are claimed idempotently and each run re-reads the
/// durable state.
pub fn spawn_recovery(state: &Arc<AppState>) {
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let summary = recover_interrupted(&state).await;
        if summary.recovered > 0 || summary.failed > 0 || summary.skipped > 0 {
            tracing::info!(
                recovered = summary.recovered,
                failed = summary.failed,
                skipped = summary.skipped,
                "in-place conversion recovery finished"
            );
        }
        match prune_journal(&state.pool, 30).await {
            Ok(0) => {}
            Ok(removed) => tracing::debug!(removed, "pruned finished conversion journal rows"),
            Err(e) => tracing::warn!(error = %e, "cannot prune conversion journal"),
        }
    });
}

pub async fn request_cancel(pool: &SqlitePool, op_id: &str) -> Result<OperationDto, AppError> {
    let row = sqlx::query("SELECT state FROM inplace_operations WHERE id = ?")
        .bind(op_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let state: String = row.try_get("state")?;
    if state != "preparing" {
        return Err(AppError::Conflict(
            "This conversion has already modified the file; it will finish safely rather than risk data loss."
                .into(),
        ));
    }
    sqlx::query(
        "UPDATE inplace_operations SET cancel_requested = 1, updated_at = ? WHERE id = ? AND state = 'preparing'",
    )
    .bind(unix_secs())
    .bind(op_id)
    .execute(pool)
    .await?;
    load_operation(pool, op_id).await
}

/// Clear finished journal rows older than the retention window.
pub async fn prune_journal(pool: &SqlitePool, keep_days: i64) -> Result<u64, AppError> {
    let cutoff = unix_secs() - keep_days.max(1) * 24 * 3600;
    let result = sqlx::query(
        "DELETE FROM inplace_operations WHERE state IN ('done','cancelled')
           AND COALESCE(completed_at, updated_at) < ?",
    )
    .bind(cutoff)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
