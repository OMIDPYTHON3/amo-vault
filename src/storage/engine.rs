//! Streaming encryption writer and random-access decrypting reader.
//!
//! Both operate in bounded memory: the writer buffers at most one plaintext
//! chunk; the reader decrypts only the requested chunks (one at a time),
//! validates every AEAD tag before releasing bytes, and optionally shares a
//! bounded LRU chunk cache.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{aead_open, aead_seal, CryptoError, KEY_LEN};
use crate::storage::cache::{CachedChunk, ChunkCache};
use crate::storage::format::{FileHeader, FormatError, HEADER_LEN, TAG_LEN};

#[derive(Debug)]
pub enum EngineError {
    Io(io::Error),
    Crypto(CryptoError),
    Format(FormatError),
    ChunkAuthenticationFailed { index: u64 },
    InvalidRange { start: u64, len: u64, total: u64 },
    FileIdMismatch,
    LengthMismatch { expected: u64, actual: u64 },
    WriterFinished,
    WriteBeyondDeclaredLength,
    IncompleteWrite { expected: u64, written: u64 },
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Io(e) => write!(f, "storage I/O error: {e}"),
            EngineError::Crypto(e) => write!(f, "crypto error: {e}"),
            EngineError::Format(e) => write!(f, "format error: {e}"),
            EngineError::ChunkAuthenticationFailed { index } => {
                write!(f, "chunk {index} failed authentication")
            }
            EngineError::InvalidRange { start, len, total } => {
                write!(f, "invalid range start={start} len={len} total={total}")
            }
            EngineError::FileIdMismatch => write!(f, "blob file id does not match metadata"),
            EngineError::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "blob length mismatch (expected {expected}, got {actual})"
                )
            }
            EngineError::WriterFinished => write!(f, "writer already finished"),
            EngineError::WriteBeyondDeclaredLength => {
                write!(f, "write exceeds declared plaintext length")
            }
            EngineError::IncompleteWrite { expected, written } => {
                write!(
                    f,
                    "incomplete plaintext write (expected {expected}, wrote {written})"
                )
            }
        }
    }
}

impl std::error::Error for EngineError {}

impl From<io::Error> for EngineError {
    fn from(e: io::Error) -> Self {
        EngineError::Io(e)
    }
}
impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        EngineError::Crypto(e)
    }
}
impl From<FormatError> for EngineError {
    fn from(e: FormatError) -> Self {
        EngineError::Format(e)
    }
}

/// Encrypt one plaintext chunk, validating its index and exact expected
/// length. Returns ciphertext with tag appended.
pub fn seal_chunk(
    dek: &[u8; KEY_LEN],
    header: &FileHeader,
    index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let expected = header.chunk_plaintext_len(index)?;
    if plaintext.len() as u64 != expected {
        return Err(FormatError::InvalidChunkLength {
            index,
            expected,
            actual: plaintext.len() as u64,
        }
        .into());
    }
    let nonce = header.chunk_nonce(index);
    let aad = header.chunk_aad(index);
    let ct = aead_seal(dek, &nonce, &aad, plaintext)?;
    debug_assert_eq!(ct.len() as u64, expected + TAG_LEN as u64);
    Ok(ct)
}

/// Authenticate and decrypt one chunk. Rejects wrong lengths before touching
/// the cipher, and maps any tag failure to a chunk-authentication error without
/// exposing plaintext.
pub fn open_chunk(
    dek: &[u8; KEY_LEN],
    header: &FileHeader,
    index: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    let expected_plain = header.chunk_plaintext_len(index)?;
    let expected_cipher = expected_plain + TAG_LEN as u64;
    if ciphertext.len() as u64 != expected_cipher {
        return Err(FormatError::InvalidChunkLength {
            index,
            expected: expected_cipher,
            actual: ciphertext.len() as u64,
        }
        .into());
    }
    let nonce = header.chunk_nonce(index);
    let aad = header.chunk_aad(index);
    let plain = aead_open(dek, &nonce, &aad, ciphertext).map_err(|e| match e {
        CryptoError::Decrypt => EngineError::ChunkAuthenticationFailed { index },
        other => EngineError::Crypto(other),
    })?;
    if plain.len() as u64 != expected_plain {
        return Err(FormatError::InvalidChunkLength {
            index,
            expected: expected_plain,
            actual: plain.len() as u64,
        }
        .into());
    }
    Ok(plain)
}

/// Streaming synchronous encrypted writer.
///
/// Writes the header on construction then seals full chunks as they fill. Only
/// one chunk of plaintext (bounded by `header.chunk_size`) is buffered.
/// `finish()` must be called to seal the final partial chunk, verify the total
/// declared length was written, and flush the underlying writer.
pub struct EncryptedWriter<W: Write> {
    writer: Option<W>,
    header: FileHeader,
    dek: Zeroizing<[u8; KEY_LEN]>,
    chunk_buf: Zeroizing<Vec<u8>>,
    next_index: u64,
    written_total: u64,
    finished: bool,
}

impl<W: Write> EncryptedWriter<W> {
    pub fn new(
        mut writer: W,
        dek: &[u8; KEY_LEN],
        header: FileHeader,
    ) -> Result<Self, EngineError> {
        writer.write_all(&header.encode())?;
        Ok(Self {
            writer: Some(writer),
            dek: Zeroizing::new(*dek),
            chunk_buf: Zeroizing::new(Vec::with_capacity(header.chunk_size as usize)),
            header,
            next_index: 0,
            written_total: 0,
            finished: false,
        })
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    pub fn written_bytes(&self) -> u64 {
        self.written_total
    }

    fn wipe_buffer(&mut self) {
        self.chunk_buf.as_mut_slice().zeroize();
        self.chunk_buf.clear();
    }

    fn flush_full_chunk(&mut self) -> Result<(), EngineError> {
        let writer = self.writer.as_mut().ok_or(EngineError::WriterFinished)?;
        let ct = seal_chunk(&self.dek, &self.header, self.next_index, &self.chunk_buf)?;
        writer.write_all(&ct)?;
        self.next_index += 1;
        self.written_total += self.chunk_buf.len() as u64;
        self.wipe_buffer();
        Ok(())
    }

    /// Finish writing, sealing any final partial chunk and flushing the
    /// underlying writer. Returns the underlying writer so the caller can
    /// fsync it.
    pub fn finish(mut self) -> Result<W, EngineError> {
        if self.finished {
            return Err(EngineError::WriterFinished);
        }
        if !self.chunk_buf.is_empty() || self.written_total < self.header.plaintext_len {
            let writer = self.writer.as_mut().ok_or(EngineError::WriterFinished)?;
            let remaining = self.header.plaintext_len - self.written_total;
            if self.chunk_buf.len() as u64 != remaining {
                return Err(EngineError::IncompleteWrite {
                    expected: self.header.plaintext_len,
                    written: self.written_total + self.chunk_buf.len() as u64,
                });
            }
            let ct = seal_chunk(&self.dek, &self.header, self.next_index, &self.chunk_buf)?;
            writer.write_all(&ct)?;
            self.next_index += 1;
            self.written_total += self.chunk_buf.len() as u64;
            self.wipe_buffer();
        }
        if self.written_total != self.header.plaintext_len {
            return Err(EngineError::IncompleteWrite {
                expected: self.header.plaintext_len,
                written: self.written_total,
            });
        }
        if self.next_index != self.header.total_chunks {
            return Err(EngineError::IncompleteWrite {
                expected: self.header.total_chunks,
                written: self.next_index,
            });
        }
        let mut writer = self.writer.take().ok_or(EngineError::WriterFinished)?;
        writer.flush()?;
        self.finished = true;
        Ok(writer)
    }

    /// Flush the underlying writer without finishing encryption. Partial
    /// chunks remain buffered and are not written until full or `finish()`.
    pub fn flush_underlying(&mut self) -> Result<(), EngineError> {
        if let Some(w) = self.writer.as_mut() {
            w.flush()?;
        }
        Ok(())
    }
}

impl<W: Write> Write for EncryptedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "writer already finished",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining_total = self
            .header
            .plaintext_len
            .checked_sub(self.written_total + self.chunk_buf.len() as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "write exceeds declared length")
            })?;
        if remaining_total == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write exceeds declared length",
            ));
        }
        let to_consume = (buf.len() as u64).min(remaining_total) as usize;
        let mut consumed = 0usize;
        let chunk_size = self.header.chunk_size as usize;
        while consumed < to_consume {
            let space = chunk_size - self.chunk_buf.len();
            let take = space.min(to_consume - consumed);
            self.chunk_buf
                .extend_from_slice(&buf[consumed..consumed + take]);
            consumed += take;
            if self.chunk_buf.len() == chunk_size {
                self.flush_full_chunk().map_err(io::Error::other)?;
            }
        }
        Ok(consumed)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Random-access decrypting reader for a single encrypted blob.
///
/// The reader validates the header and total file length at open. Each chunk
/// read authenticates before returning plaintext. It holds at most one chunk
/// buffer at a time plus optional references into the shared bounded cache.
pub struct EncryptedReader {
    file: Arc<File>,
    header: FileHeader,
    dek: Zeroizing<[u8; KEY_LEN]>,
    cache: Option<Arc<std::sync::Mutex<ChunkCache>>>,
    cache_key: String,
}

impl std::fmt::Debug for EncryptedReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedReader")
            .field("file_id", &hex::encode(self.header.file_id))
            .field("plaintext_len", &self.header.plaintext_len)
            .field("chunk_size", &self.header.chunk_size)
            .finish_non_exhaustive()
    }
}

impl EncryptedReader {
    /// Open a blob from a path, validating header, key, expected file ID, and
    /// exact blob length (detecting truncation/trailing data).
    pub fn open(
        path: &Path,
        dek: &[u8; KEY_LEN],
        expected_file_id: Option<&[u8; 16]>,
        cache: Option<Arc<std::sync::Mutex<ChunkCache>>>,
    ) -> Result<Self, EngineError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        Self::from_file(Arc::new(file), dek, expected_file_id, cache)
    }

    pub fn from_file(
        file: Arc<File>,
        dek: &[u8; KEY_LEN],
        expected_file_id: Option<&[u8; 16]>,
        cache: Option<Arc<std::sync::Mutex<ChunkCache>>>,
    ) -> Result<Self, EngineError> {
        let mut header_bytes = [0u8; HEADER_LEN];
        read_exact_at_checked(&file, &mut header_bytes, 0)?;
        let header = FileHeader::decode(&header_bytes)?;
        if let Some(expected) = expected_file_id {
            if &header.file_id != expected {
                return Err(EngineError::FileIdMismatch);
            }
        }
        let metadata = file.metadata()?;
        let actual_len = metadata.len();
        let expected_len = header.expected_blob_len()?;
        if actual_len < expected_len {
            return Err(EngineError::Format(FormatError::Truncated {
                expected: expected_len,
                actual: actual_len,
            }));
        }
        if actual_len > expected_len {
            return Err(EngineError::Format(FormatError::TrailingData {
                expected: expected_len,
                actual: actual_len,
            }));
        }
        let cache_key = hex::encode(header.file_id);
        Ok(Self {
            file,
            header,
            dek: Zeroizing::new(*dek),
            cache,
            cache_key,
        })
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    pub fn plaintext_len(&self) -> u64 {
        self.header.plaintext_len
    }

    /// Read and authenticate chunk `index`, using the bounded cache if
    /// configured. Returns a shared zeroizing buffer. The caller must not
    /// retain it beyond the response lifetime.
    pub fn read_chunk(&self, index: u64) -> Result<CachedChunk, EngineError> {
        if let Some(cache) = &self.cache {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = guard.get(&self.cache_key, index) {
                return Ok(hit);
            }
        }
        let expected_plain = self.header.chunk_plaintext_len(index)?;
        let cipher_len = expected_plain + TAG_LEN as u64;
        let offset = self.header.chunk_offset(index)?;
        let mut ciphertext = vec![0u8; cipher_len as usize];
        let file = Arc::clone(&self.file);
        // Synchronous read; callers in async contexts invoke this inside
        // spawn_blocking via the storage manager.
        read_exact_at_checked(&file, &mut ciphertext, offset)?;
        let plain = open_chunk(&self.dek, &self.header, index, &ciphertext)?;
        let data: CachedChunk = Arc::new(plain);
        if let Some(cache) = &self.cache {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(&self.cache_key, index, Arc::clone(&data));
        }
        Ok(data)
    }

    /// Decrypt a plaintext range [start, start+len). Bounds are checked before
    /// any I/O. Only chunks intersecting the range are read. Intended for
    /// bounded ranges (tests, small metadata, thumbnails); large streaming uses
    /// chunk-by-chunk iteration.
    pub fn read_range(&self, start: u64, len: u64) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let total = self.header.plaintext_len;
        let end = start
            .checked_add(len)
            .ok_or(EngineError::InvalidRange { start, len, total })?;
        if end > total {
            return Err(EngineError::InvalidRange { start, len, total });
        }
        if len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let chunk_size = self.header.chunk_size as u64;
        let first_chunk = start / chunk_size;
        let last_chunk = (end - 1) / chunk_size;
        let mut out = Zeroizing::new(Vec::with_capacity(len as usize));
        for index in first_chunk..=last_chunk {
            let chunk = self.read_chunk(index)?;
            let chunk_start = index * chunk_size;
            let chunk_plain_len = self.header.chunk_plaintext_len(index)?;
            let chunk_end = chunk_start + chunk_plain_len;
            let copy_start = start.max(chunk_start);
            let copy_end = end.min(chunk_end);
            let from = (copy_start - chunk_start) as usize;
            let to = (copy_end - chunk_start) as usize;
            out.extend_from_slice(&chunk[from..to]);
        }
        Ok(out)
    }

    /// Decrypt and verify every chunk sequentially without retaining plaintext.
    /// Used by optional deep consistency checks. Detects any modified chunk.
    pub fn verify_all_chunks(&self) -> Result<(), EngineError> {
        for index in 0..self.header.total_chunks {
            let expected_plain = self.header.chunk_plaintext_len(index)?;
            let cipher_len = expected_plain + TAG_LEN as u64;
            let offset = self.header.chunk_offset(index)?;
            let mut ciphertext = vec![0u8; cipher_len as usize];
            read_exact_at_checked(&self.file, &mut ciphertext, offset)?;
            let plain = open_chunk(&self.dek, &self.header, index, &ciphertext)?;
            drop(plain);
        }
        Ok(())
    }
}

fn read_exact_at_checked(file: &File, buf: &mut [u8], offset: u64) -> Result<(), EngineError> {
    let total = buf.len();
    let mut done = 0usize;
    while done < total {
        let pos = offset
            .checked_add(done as u64)
            .ok_or(EngineError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offset overflow",
            )))?;
        match file.read_at(&mut buf[done..], pos) {
            Ok(0) => {
                return Err(EngineError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of encrypted blob",
                )))
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(EngineError::Io(e)),
        }
    }
    Ok(())
}

/// Convenience helper used by tests and small utilities: encrypt all bytes from
/// a reader into a writer with bounded memory. Returns the header.
pub fn encrypt_stream<R: Read, W: Write>(
    mut input: R,
    writer: W,
    dek: &[u8; KEY_LEN],
    header: FileHeader,
) -> Result<W, EngineError> {
    let mut enc = EncryptedWriter::new(writer, dek, header)?;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        enc.write_all(&buf[..n])?;
    }
    enc.finish()
}

/// Convenience helper: write bytes at an offset in a file (used by uploads).
pub fn write_all_at(file: &File, data: &[u8], offset: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < data.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        match file.write_at(&data[done..], pos) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write data to encrypted blob",
                ))
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
