//! Unified random-access plaintext source for both v1-encrypted blobs (which
//! may live in-place inside an external library or in the legacy blob layout)
//! and plaintext files in external libraries. Plaintext bytes are only held in
//! bounded, zeroizing buffers and are never written to temporary files.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::storage::cache::CachedChunk;
use crate::storage::engine::{open_chunk, EncryptedReader, EngineError};
use crate::storage::format::{FileHeader, TAG_LEN};

/// Fixed block size used for uncached random-access reads of plaintext files
/// already stored unencrypted in an external library.
pub const PLAIN_BLOCK_SIZE: u64 = 256 * 1024;

pub enum MediaSource {
    Encrypted(Arc<EncryptedReader>),
    Plain { file: Arc<File>, len: u64 },
}

impl std::fmt::Debug for MediaSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MediaSource::Encrypted(r) => f
                .debug_struct("MediaSource::Encrypted")
                .field("plaintext_len", &r.plaintext_len())
                .finish(),
            MediaSource::Plain { len, .. } => f
                .debug_struct("MediaSource::Plain")
                .field("plaintext_len", len)
                .finish(),
        }
    }
}

impl MediaSource {
    pub fn open_plain(path: &Path) -> Result<Self, io::Error> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "media path is not a regular file",
            ));
        }
        Ok(MediaSource::Plain {
            file: Arc::new(file),
            len: meta.len(),
        })
    }

    pub fn from_encrypted(reader: EncryptedReader) -> Self {
        MediaSource::Encrypted(Arc::new(reader))
    }

    pub fn from_arc_encrypted(reader: Arc<EncryptedReader>) -> Self {
        MediaSource::Encrypted(reader)
    }

    pub fn open_encrypted(
        path: &Path,
        dek: &[u8; crate::crypto::KEY_LEN],
        expected_file_id: Option<&[u8; 16]>,
        cache: Option<Arc<std::sync::Mutex<crate::storage::cache::ChunkCache>>>,
    ) -> Result<Self, EngineError> {
        let reader = EncryptedReader::open(path, dek, expected_file_id, cache)?;
        Ok(MediaSource::Encrypted(Arc::new(reader)))
    }

    /// Path of the underlying opened plaintext file (diagnostics only; never
    /// logged with library paths in plaintext).
    pub fn plain_inode(&self) -> Option<(u64, u64)> {
        match self {
            MediaSource::Encrypted(_) => None,
            MediaSource::Plain { file, .. } => {
                use std::os::unix::fs::MetadataExt;
                file.metadata().ok().map(|m| (m.ino(), m.dev()))
            }
        }
    }

    pub fn plaintext_len(&self) -> u64 {
        match self {
            MediaSource::Encrypted(r) => r.plaintext_len(),
            MediaSource::Plain { len, .. } => *len,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self, MediaSource::Encrypted(_))
    }

    pub fn block_size(&self) -> u64 {
        match self {
            MediaSource::Encrypted(r) => r.header().chunk_size as u64,
            MediaSource::Plain { .. } => PLAIN_BLOCK_SIZE,
        }
    }

    pub fn header(&self) -> Option<&FileHeader> {
        match self {
            MediaSource::Encrypted(r) => Some(r.header()),
            MediaSource::Plain { .. } => None,
        }
    }

    /// Read one plaintext block/chunk (authenticated and decrypted for
    /// encrypted sources; direct pread for plaintext sources).
    pub fn read_block(&self, index: u64) -> Result<CachedChunk, EngineError> {
        match self {
            MediaSource::Encrypted(reader) => reader.read_chunk(index),
            MediaSource::Plain { file, len } => {
                let bs = PLAIN_BLOCK_SIZE;
                let start = index.checked_mul(bs).ok_or(EngineError::InvalidRange {
                    start: index,
                    len: bs,
                    total: *len,
                })?;
                if start >= *len {
                    return Err(EngineError::InvalidRange {
                        start,
                        len: 0,
                        total: *len,
                    });
                }
                let count = ((*len - start).min(bs)) as usize;
                let mut buf = Zeroizing::new(vec![0u8; count]);
                let mut done = 0usize;
                while done < count {
                    match file.read_at(&mut buf[done..], start + done as u64) {
                        Ok(0) => {
                            return Err(EngineError::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "plaintext media file was truncated",
                            )))
                        }
                        Ok(n) => done += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(EngineError::Io(e)),
                    }
                }
                Ok(Arc::new(buf))
            }
        }
    }

    /// Read an authenticated plaintext range (bounded by the caller).
    pub fn read_range(&self, start: u64, len: u64) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let total = self.plaintext_len();
        let end = start
            .checked_add(len)
            .ok_or(EngineError::InvalidRange { start, len, total })?;
        if end > total {
            return Err(EngineError::InvalidRange { start, len, total });
        }
        if len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let bs = self.block_size();
        let first = start / bs;
        let last = (end - 1) / bs;
        let mut out = Zeroizing::new(Vec::with_capacity(len as usize));
        for index in first..=last {
            let block = self.read_block(index)?;
            let block_start = index * bs;
            let block_end = block_start + block.len() as u64;
            let from = (start.max(block_start) - block_start) as usize;
            let to = (end.min(block_end) - block_start) as usize;
            out.extend_from_slice(&block[from..to]);
        }
        Ok(out)
    }

    /// Verify every chunk; for plaintext files confirms the file is still
    /// readable at its recorded length (there are no authentication tags).
    pub fn verify_all(&self) -> Result<(), EngineError> {
        match self {
            MediaSource::Encrypted(reader) => reader.verify_all_chunks(),
            MediaSource::Plain { .. } => {
                let total = self.plaintext_len();
                let bs = self.block_size();
                let blocks = if total == 0 {
                    0
                } else {
                    total / bs + u64::from(total % bs != 0)
                };
                for idx in 0..blocks {
                    let block = self.read_block(idx)?;
                    let start = idx * bs;
                    let expected = (total - start).min(bs) as usize;
                    if block.len() != expected {
                        return Err(EngineError::LengthMismatch {
                            expected: expected as u64,
                            actual: block.len() as u64,
                        });
                    }
                }
                Ok(())
            }
        }
    }

    pub fn verify_encrypted_chunk(&self, index: u64) -> Result<(), EngineError> {
        match self {
            MediaSource::Encrypted(_) => self.read_block(index).map(|_| ()),
            MediaSource::Plain { .. } => Ok(()),
        }
    }
}

/// Decrypt/read one file chunk from arbitrary encrypted bytes with a parsed
/// header (used by crash-recovery validation without reopening the source).
#[allow(dead_code)]
pub fn decrypt_chunk_from_header(
    file: &File,
    header: &FileHeader,
    dek: &[u8; crate::crypto::KEY_LEN],
    index: u64,
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    let plain_len = header.chunk_plaintext_len(index)?;
    let cipher_len = plain_len + TAG_LEN as u64;
    let offset = header.chunk_offset(index)?;
    let mut ciphertext = vec![0u8; cipher_len as usize];
    let mut done = 0usize;
    while done < ciphertext.len() {
        match file.read_at(&mut ciphertext[done..], offset + done as u64) {
            Ok(0) => {
                return Err(EngineError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of encrypted file",
                )))
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(EngineError::Io(e)),
        }
    }
    open_chunk(dek, header, index, &ciphertext)
}
