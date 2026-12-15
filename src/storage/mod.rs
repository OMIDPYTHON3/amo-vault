//! Encrypted storage subsystem: versioned format, streaming engine, bounded
//! cache, and crash-safe blob manager.

pub mod cache;
pub mod engine;
pub mod format;
pub mod manager;
pub mod source;

pub use cache::ChunkCache;
pub use engine::{open_chunk, seal_chunk, EncryptedReader, EncryptedWriter, EngineError};
pub use format::{
    FileHeader, FormatError, DEFAULT_CHUNK_SIZE, HEADER_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
    TAG_LEN,
};
pub use manager::{StorageError, StorageManager};
pub use source::MediaSource;
