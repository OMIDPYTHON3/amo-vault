//! Versioned encrypted blob header and chunk addressing (format version 1).
//!
//! Layout and cryptographic binding are specified in `ENCRYPTION_FORMAT.md`.

use crate::crypto::NONCE_LEN;
pub use crate::crypto::TAG_LEN;

pub const HEADER_LEN: usize = 96;
pub const MAGIC: [u8; 4] = *b"AMOV";
pub const FORMAT_VERSION: u16 = 1;
pub const CIPHER_XCHACHA20_POLY1305: u16 = 1;
pub const MIN_CHUNK_SIZE: u32 = 16 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 8 * 1024 * 1024;
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u16),
    UnsupportedCipher(u16),
    BadHeaderLength(u16),
    UnsupportedFlags(u16),
    ReservedNotZero,
    InvalidChunkSize(u32),
    InvalidChunkCount,
    SizeOverflow,
    InvalidChunkIndex {
        index: u64,
        total: u64,
    },
    InvalidChunkLength {
        index: u64,
        expected: u64,
        actual: u64,
    },
    TrailingData {
        expected: u64,
        actual: u64,
    },
    Truncated {
        expected: u64,
        actual: u64,
    },
}

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormatError::TooShort => write!(f, "encrypted header is truncated"),
            FormatError::BadMagic => write!(f, "not an amo-vault encrypted blob"),
            FormatError::UnsupportedVersion(v) => {
                write!(f, "unsupported encryption format version {v}")
            }
            FormatError::UnsupportedCipher(c) => write!(f, "unsupported cipher id {c}"),
            FormatError::BadHeaderLength(n) => write!(f, "invalid header length {n}"),
            FormatError::UnsupportedFlags(fl) => write!(f, "unsupported header flags {fl:#x}"),
            FormatError::ReservedNotZero => write!(f, "reserved header bytes are not zero"),
            FormatError::InvalidChunkSize(n) => write!(f, "invalid chunk size {n}"),
            FormatError::InvalidChunkCount => write!(f, "inconsistent chunk count"),
            FormatError::SizeOverflow => write!(f, "encrypted size overflow"),
            FormatError::InvalidChunkIndex { index, total } => {
                write!(f, "chunk index {index} out of range (total {total})")
            }
            FormatError::InvalidChunkLength {
                index,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "chunk {index} has invalid length (expected {expected}, got {actual})"
                )
            }
            FormatError::TrailingData { expected, actual } => {
                write!(
                    f,
                    "encrypted blob has trailing data (expected {expected}, got {actual})"
                )
            }
            FormatError::Truncated { expected, actual } => {
                write!(
                    f,
                    "encrypted blob is truncated (expected {expected}, got {actual})"
                )
            }
        }
    }
}

impl std::error::Error for FormatError {}

/// Parsed and validated version-1 blob header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub chunk_size: u32,
    pub plaintext_len: u64,
    pub total_chunks: u64,
    pub file_id: [u8; 16],
    pub nonce_base: [u8; NONCE_LEN],
}

impl FileHeader {
    /// Construct a new v1 header with the given parameters, validating bounds
    /// and computing `total_chunks`.
    pub fn new(
        file_id: [u8; 16],
        plaintext_len: u64,
        chunk_size: u32,
        nonce_base: [u8; NONCE_LEN],
    ) -> Result<Self, FormatError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(FormatError::InvalidChunkSize(chunk_size));
        }
        let total_chunks = expected_chunk_count(plaintext_len, chunk_size)?;
        let header = Self {
            chunk_size,
            plaintext_len,
            total_chunks,
            file_id,
            nonce_base,
        };
        // Verify all size arithmetic fits in u64.
        header.expected_blob_len()?;
        Ok(header)
    }

    /// Serialize the canonical 96-byte header. This exact encoding is used as
    /// associated data for every chunk.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&CIPHER_XCHACHA20_POLY1305.to_le_bytes());
        out[8..10].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        out[10..12].copy_from_slice(&0u16.to_le_bytes());
        out[12..16].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.plaintext_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.total_chunks.to_le_bytes());
        out[32..48].copy_from_slice(&self.file_id);
        out[48..72].copy_from_slice(&self.nonce_base);
        out
    }

    /// Parse and strictly validate a header. Future versions are rejected
    /// explicitly rather than misinterpreted.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < HEADER_LEN {
            return Err(FormatError::TooShort);
        }
        let bytes = &bytes[..HEADER_LEN];
        if bytes[0..4] != MAGIC {
            return Err(FormatError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let cipher = u16::from_le_bytes([bytes[6], bytes[7]]);
        if cipher != CIPHER_XCHACHA20_POLY1305 {
            return Err(FormatError::UnsupportedCipher(cipher));
        }
        let header_len = u16::from_le_bytes([bytes[8], bytes[9]]);
        if header_len as usize != HEADER_LEN {
            return Err(FormatError::BadHeaderLength(header_len));
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        if flags != 0 {
            return Err(FormatError::UnsupportedFlags(flags));
        }
        if bytes[72..96].iter().any(|b| *b != 0) {
            return Err(FormatError::ReservedNotZero);
        }
        let chunk_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(FormatError::InvalidChunkSize(chunk_size));
        }
        let plaintext_len =
            u64::from_le_bytes(bytes[16..24].try_into().expect("slice length checked"));
        let total_chunks =
            u64::from_le_bytes(bytes[24..32].try_into().expect("slice length checked"));
        let expected_chunks = expected_chunk_count(plaintext_len, chunk_size)?;
        if total_chunks != expected_chunks {
            return Err(FormatError::InvalidChunkCount);
        }
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&bytes[32..48]);
        let mut nonce_base = [0u8; NONCE_LEN];
        nonce_base.copy_from_slice(&bytes[48..72]);
        let header = Self {
            chunk_size,
            plaintext_len,
            total_chunks,
            file_id,
            nonce_base,
        };
        header.expected_blob_len()?;
        Ok(header)
    }

    /// Expected total encrypted blob length (header + tags + plaintext).
    pub fn expected_blob_len(&self) -> Result<u64, FormatError> {
        let tags = self
            .total_chunks
            .checked_mul(TAG_LEN as u64)
            .ok_or(FormatError::SizeOverflow)?;
        (HEADER_LEN as u64)
            .checked_add(self.plaintext_len)
            .and_then(|v| v.checked_add(tags))
            .ok_or(FormatError::SizeOverflow)
    }

    /// Plaintext byte length of chunk `index` (for a valid index).
    pub fn chunk_plaintext_len(&self, index: u64) -> Result<u64, FormatError> {
        if index >= self.total_chunks {
            return Err(FormatError::InvalidChunkIndex {
                index,
                total: self.total_chunks,
            });
        }
        if index < self.total_chunks - 1 {
            Ok(self.chunk_size as u64)
        } else {
            let rem = self.plaintext_len % self.chunk_size as u64;
            if rem == 0 {
                Ok(self.chunk_size as u64)
            } else {
                Ok(rem)
            }
        }
    }

    /// Encrypted byte length of chunk `index`, including tag.
    pub fn chunk_ciphertext_len(&self, index: u64) -> Result<u64, FormatError> {
        Ok(self.chunk_plaintext_len(index)? + TAG_LEN as u64)
    }

    /// Byte offset of chunk `index` in the blob. Every chunk before a valid
    /// index is full-sized, so this is O(1).
    pub fn chunk_offset(&self, index: u64) -> Result<u64, FormatError> {
        if index >= self.total_chunks {
            return Err(FormatError::InvalidChunkIndex {
                index,
                total: self.total_chunks,
            });
        }
        let stride = self.chunk_size as u64 + TAG_LEN as u64;
        (HEADER_LEN as u64)
            .checked_add(index.checked_mul(stride).ok_or(FormatError::SizeOverflow)?)
            .ok_or(FormatError::SizeOverflow)
    }

    /// 24-byte nonce for chunk `index`: nonce_base with its last 8 bytes XORed
    /// with the little-endian chunk index. Distinct indices produce distinct
    /// nonces for any nonce_base.
    pub fn chunk_nonce(&self, index: u64) -> [u8; NONCE_LEN] {
        let mut nonce = self.nonce_base;
        let counter = index.to_le_bytes();
        for (n, c) in nonce[NONCE_LEN - 8..].iter_mut().zip(counter.iter()) {
            *n ^= *c;
        }
        nonce
    }

    /// Associated data for chunk `index`: canonical header bytes || LE64(index).
    pub fn chunk_aad(&self, index: u64) -> Vec<u8> {
        let encoded = self.encode();
        let mut aad = Vec::with_capacity(HEADER_LEN + 8);
        aad.extend_from_slice(&encoded);
        aad.extend_from_slice(&index.to_le_bytes());
        aad
    }
}

/// Number of chunks required for `plaintext_len` with `chunk_size`.
pub fn expected_chunk_count(plaintext_len: u64, chunk_size: u32) -> Result<u64, FormatError> {
    if chunk_size == 0 {
        return Err(FormatError::InvalidChunkSize(chunk_size));
    }
    if plaintext_len == 0 {
        return Ok(0);
    }
    let cs = chunk_size as u64;
    let full = plaintext_len / cs;
    let rem = plaintext_len % cs;
    full.checked_add(u64::from(rem != 0))
        .ok_or(FormatError::SizeOverflow)
}

/// Chunk index containing plaintext byte `offset` (requires offset < plaintext_len).
pub fn chunk_index_for_offset(header: &FileHeader, offset: u64) -> Result<u64, FormatError> {
    if offset >= header.plaintext_len {
        return Err(FormatError::InvalidChunkIndex {
            index: offset,
            total: header.plaintext_len,
        });
    }
    Ok(offset / header.chunk_size as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> FileHeader {
        FileHeader::new(
            [7u8; 16],
            3 * 1024 * 1024 + 123,
            DEFAULT_CHUNK_SIZE,
            [9u8; 24],
        )
        .unwrap()
    }

    #[test]
    fn header_roundtrip() {
        let h = sample_header();
        let encoded = h.encode();
        assert_eq!(encoded.len(), HEADER_LEN);
        let decoded = FileHeader::decode(&encoded).unwrap();
        assert_eq!(h, decoded);
    }

    #[test]
    fn chunk_layout_is_consistent() {
        let h = sample_header();
        assert_eq!(h.total_chunks, 4);
        assert_eq!(h.chunk_plaintext_len(0).unwrap(), 1024 * 1024);
        assert_eq!(h.chunk_plaintext_len(3).unwrap(), 123);
        assert_eq!(h.chunk_offset(0).unwrap(), 96);
        assert_eq!(h.chunk_offset(1).unwrap(), 96 + 1024 * 1024 + 16);
        assert_eq!(
            h.expected_blob_len().unwrap(),
            96 + h.plaintext_len + 4 * 16
        );
        let last = h.chunk_offset(3).unwrap();
        assert_eq!(
            last + h.chunk_ciphertext_len(3).unwrap(),
            h.expected_blob_len().unwrap()
        );
    }

    #[test]
    fn empty_file_has_zero_chunks() {
        let h = FileHeader::new([1u8; 16], 0, MIN_CHUNK_SIZE, [2u8; 24]).unwrap();
        assert_eq!(h.total_chunks, 0);
        assert_eq!(h.expected_blob_len().unwrap(), HEADER_LEN as u64);
        assert!(h.chunk_offset(0).is_err());
    }

    #[test]
    fn nonces_are_unique_and_deterministic() {
        let h = sample_header();
        let mut seen = std::collections::HashSet::new();
        for i in 0..10_000u64 {
            assert!(seen.insert(h.chunk_nonce(i)));
        }
        assert_eq!(h.chunk_nonce(5), h.chunk_nonce(5));
    }

    #[test]
    fn decode_rejects_tampering() {
        let encoded = sample_header().encode();

        let mut bad = encoded;
        bad[0] = b'X';
        assert!(matches!(
            FileHeader::decode(&bad),
            Err(FormatError::BadMagic)
        ));

        let mut bad = encoded;
        bad[4] = 2;
        assert!(matches!(
            FileHeader::decode(&bad),
            Err(FormatError::UnsupportedVersion(2))
        ));

        let mut bad = encoded;
        bad[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            FileHeader::decode(&bad),
            Err(FormatError::InvalidChunkSize(0))
        ));

        let mut bad = encoded;
        bad[24] ^= 1;
        assert!(matches!(
            FileHeader::decode(&bad),
            Err(FormatError::InvalidChunkCount)
        ));

        let mut bad = encoded;
        bad[80] = 1;
        assert!(matches!(
            FileHeader::decode(&bad),
            Err(FormatError::ReservedNotZero)
        ));

        assert!(matches!(
            FileHeader::decode(&encoded[..40]),
            Err(FormatError::TooShort)
        ));
    }
}
