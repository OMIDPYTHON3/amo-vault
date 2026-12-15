//! Plaintext streaming helpers and HTTP Range parsing.
//!
//! `plaintext_range_stream` decrypts only the chunks intersecting the requested
//! range, one chunk at a time, and terminates as soon as the consumer drops the
//! stream (client disconnect / seek cancellation). It is shared by the main
//! streaming endpoint and the job-scoped loopback input used by FFmpeg.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::Stream;
use tokio::task::JoinHandle;

use crate::storage::{EncryptedReader, MediaSource, StorageManager};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end_inclusive: u64,
}

impl ByteRange {
    // A parsed range is always non-empty: `parse_range_header` rejects
    // `start > end_inclusive`, so there is deliberately no `is_empty()`.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.end_inclusive - self.start + 1
    }

    pub fn content_range_header(&self, total: u64) -> String {
        format!("bytes {}-{}/{}", self.start, self.end_inclusive, total)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParseError {
    InvalidSyntax,
    Unsatisfiable,
}

/// Parse a single HTTP `Range: bytes=...` header. Only one range is supported;
/// multi-range requests are rejected as invalid (the handler returns 416).
pub fn parse_range_header(value: &str, total: u64) -> Result<ByteRange, RangeParseError> {
    let trimmed = value.trim();
    let (unit, spec) = trimmed
        .split_once('=')
        .ok_or(RangeParseError::InvalidSyntax)?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Err(RangeParseError::InvalidSyntax);
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return Err(RangeParseError::InvalidSyntax);
    }
    if total == 0 {
        return Err(RangeParseError::Unsatisfiable);
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(RangeParseError::InvalidSyntax)?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        if end_s.is_empty() || !end_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RangeParseError::InvalidSyntax);
        }
        let suffix: u64 = end_s.parse().map_err(|_| RangeParseError::InvalidSyntax)?;
        if suffix == 0 {
            return Err(RangeParseError::Unsatisfiable);
        }
        let start = total.saturating_sub(suffix);
        return Ok(ByteRange {
            start,
            end_inclusive: total - 1,
        });
    }
    if !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeParseError::InvalidSyntax);
    }
    let start: u64 = start_s
        .parse()
        .map_err(|_| RangeParseError::InvalidSyntax)?;
    if start >= total {
        return Err(RangeParseError::Unsatisfiable);
    }
    if end_s.is_empty() {
        return Ok(ByteRange {
            start,
            end_inclusive: total - 1,
        });
    }
    if !end_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeParseError::InvalidSyntax);
    }
    let end: u64 = end_s.parse().map_err(|_| RangeParseError::InvalidSyntax)?;
    if end < start {
        return Err(RangeParseError::InvalidSyntax);
    }
    let end_inclusive = end.min(total - 1);
    Ok(ByteRange {
        start,
        end_inclusive,
    })
}

/// Stream plaintext bytes `[start, start+len)` from an encrypted reader.
/// Each chunk is fetched/authenticated through the bounded storage manager.
/// The stream yields at most one decrypted chunk at a time and stops when
/// dropped.
pub fn plaintext_range_stream(
    storage: Arc<StorageManager>,
    reader: Arc<EncryptedReader>,
    start: u64,
    len: u64,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static {
    async_stream::try_stream! {
        if len == 0 {
            return;
        }
        let header = reader.header().clone();
        let total = header.plaintext_len;
        let end = start
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range overflow"))?;
        if end > total {
            Err(io::Error::new(io::ErrorKind::InvalidInput, "range out of bounds"))?;
        }
        let chunk_size = header.chunk_size as u64;
        let mut pos = start;
        while pos < end {
            let index = pos / chunk_size;
            let chunk = storage
                .read_chunk(Arc::clone(&reader), index)
                .await
                .map_err(|e| {
                    tracing::error!(chunk_index = index, error = %e, "streaming chunk read failed");
                    io::Error::other("encrypted storage read failed")
                })?;
            let chunk_start = index * chunk_size;
            let chunk_len = chunk.len() as u64;
            let chunk_end = chunk_start + chunk_len;
            let copy_end = end.min(chunk_end);
            if copy_end <= pos {
                Err(io::Error::other("invalid chunk layout"))?;
            }
            let from = (pos - chunk_start) as usize;
            let to = (copy_end - chunk_start) as usize;
            let bytes = Bytes::copy_from_slice(&chunk[from..to]);
            let n = bytes.len() as u64;
            yield bytes;
            pos += n;
        }
    }
}

/// Stream plaintext bytes from any MediaSource (in-place encrypted file,
/// in-place plaintext library file, or legacy blob) with bounded memory.
pub fn source_range_stream(
    source: Arc<MediaSource>,
    start: u64,
    len: u64,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static {
    async_stream::try_stream! {
        if len == 0 {
            return;
        }
        let total = source.plaintext_len();
        let end = start
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range overflow"))?;
        if end > total {
            Err(io::Error::new(io::ErrorKind::InvalidInput, "range out of bounds"))?;
        }
        let block_size = source.block_size().max(1);
        let mut pos = start;
        while pos < end {
            let index = pos / block_size;
            let block = {
                let source = Arc::clone(&source);
                tokio::task::spawn_blocking(move || source.read_block(index))
                .await
                .map_err(|e| io::Error::other(e.to_string()))?
                .map_err(|e| {
                    tracing::error!(block_index = index, error = %e, "streaming block read failed");
                    io::Error::other("encrypted storage read failed")
                })?
            };
            let block_start = index * block_size;
            let block_end = block_start + block.len() as u64;
            let copy_end = end.min(block_end);
            if copy_end <= pos {
                Err(io::Error::other("invalid block layout"))?;
            }
            let from = (pos - block_start) as usize;
            let to = (copy_end - block_start) as usize;
            let bytes = Bytes::copy_from_slice(&block[from..to]);
            let n = bytes.len() as u64;
            yield bytes;
            pos += n;
        }
    }
}

/// Spawn a background task that awaits a JoinHandle and logs failures without
/// leaking sensitive data. Used for FFmpeg child reaping.
pub fn spawn_reap(task: JoinHandle<()>, context: &'static str) {
    tokio::spawn(async move {
        if let Err(e) = task.await {
            tracing::warn!(context = context, error = %e, "background task failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing_cases() {
        assert_eq!(
            parse_range_header("bytes=0-99", 1000).unwrap(),
            ByteRange {
                start: 0,
                end_inclusive: 99
            }
        );
        assert_eq!(
            parse_range_header("bytes=500-", 1000).unwrap(),
            ByteRange {
                start: 500,
                end_inclusive: 999
            }
        );
        assert_eq!(
            parse_range_header("bytes=-100", 1000).unwrap(),
            ByteRange {
                start: 900,
                end_inclusive: 999
            }
        );
        assert_eq!(
            parse_range_header("bytes=-5000", 1000).unwrap(),
            ByteRange {
                start: 0,
                end_inclusive: 999
            }
        );
        assert_eq!(
            parse_range_header("bytes=900-5000", 1000).unwrap(),
            ByteRange {
                start: 900,
                end_inclusive: 999
            }
        );
        assert_eq!(
            parse_range_header("bytes=0-0", 1000).unwrap(),
            ByteRange {
                start: 0,
                end_inclusive: 0
            }
        );
    }

    #[test]
    fn range_parsing_rejects_bad_and_unsatisfiable() {
        assert_eq!(
            parse_range_header("bytes=1000-", 1000),
            Err(RangeParseError::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=10-5", 1000),
            Err(RangeParseError::InvalidSyntax)
        );
        assert_eq!(
            parse_range_header("bytes=0-1,3-4", 1000),
            Err(RangeParseError::InvalidSyntax)
        );
        assert_eq!(
            parse_range_header("items=0-5", 1000),
            Err(RangeParseError::InvalidSyntax)
        );
        assert_eq!(
            parse_range_header("bytes=abc-def", 1000),
            Err(RangeParseError::InvalidSyntax)
        );
        assert_eq!(
            parse_range_header("bytes=0-5", 0),
            Err(RangeParseError::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=-0", 1000),
            Err(RangeParseError::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=0-18446744073709551615", 1000).unwrap(),
            ByteRange {
                start: 0,
                end_inclusive: 999
            }
        );
    }
}
