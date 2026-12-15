-- amo-vault initial schema (SQLite)
-- Plaintext filenames/folder names are never stored: only AEAD ciphertexts in
-- *_enc columns bound to row IDs by AAD. Keys are stored only wrapped.

PRAGMA foreign_keys = ON;

CREATE TABLE users (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL
);

CREATE TABLE encryption_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL,
    vault_id TEXT NOT NULL,
    kdf_opslimit INTEGER NOT NULL,
    kdf_memlimit INTEGER NOT NULL,
    password_salt BLOB NOT NULL,
    password_wrapped_master BLOB NOT NULL,
    recovery_salt BLOB NOT NULL,
    recovery_wrapped_master BLOB NOT NULL,
    key_check BLOB NOT NULL,
    key_version INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL DEFAULT 1 REFERENCES users(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    idle_expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    user_agent TEXT
);
CREATE INDEX idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE folders (
    id TEXT PRIMARY KEY,
    parent_id TEXT REFERENCES folders(id) ON DELETE CASCADE,
    name_enc BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX idx_folders_parent ON folders(parent_id);

CREATE TABLE files (
    id TEXT PRIMARY KEY,
    folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
    name_enc BLOB NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    mime_type TEXT NOT NULL,
    media_kind TEXT NOT NULL CHECK (media_kind IN ('video','audio','image','subtitle','other')),
    storage_id TEXT NOT NULL UNIQUE,
    chunk_size INTEGER NOT NULL,
    encrypted_size INTEGER NOT NULL,
    format_version INTEGER NOT NULL,
    width INTEGER,
    height INTEGER,
    duration_ms INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX idx_files_folder ON files(folder_id);
CREATE INDEX idx_files_kind ON files(media_kind);
CREATE INDEX idx_files_created ON files(created_at DESC);

CREATE TABLE file_keys (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    wrapped_dek BLOB NOT NULL,
    key_version INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE media_metadata (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    container TEXT,
    video_codec TEXT,
    audio_codec TEXT,
    duration_ms INTEGER,
    width INTEGER,
    height INTEGER,
    bit_rate INTEGER,
    video_streams_json TEXT NOT NULL DEFAULT '[]',
    audio_streams_json TEXT NOT NULL DEFAULT '[]',
    subtitle_streams_json TEXT NOT NULL DEFAULT '[]',
    browser_compatible INTEGER NOT NULL DEFAULT 0,
    compatibility_reason TEXT,
    probed_at INTEGER NOT NULL
);

CREATE TABLE thumbnails (
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    encrypted BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (file_id, kind)
);

CREATE TABLE playback_positions (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    position_ms INTEGER NOT NULL CHECK (position_ms >= 0),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    updated_at INTEGER NOT NULL
);

CREATE TABLE playback_history (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    last_played_at INTEGER NOT NULL,
    play_count INTEGER NOT NULL DEFAULT 1,
    last_position_ms INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_playback_history_last ON playback_history(last_played_at DESC);

CREATE TABLE favorites (
    file_id TEXT PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL
);

CREATE TABLE upload_sessions (
    id TEXT PRIMARY KEY,
    folder_id TEXT REFERENCES folders(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL UNIQUE,
    storage_id TEXT NOT NULL UNIQUE,
    name_enc BLOB NOT NULL,
    total_size INTEGER NOT NULL CHECK (total_size >= 0),
    chunk_size INTEGER NOT NULL,
    nonce_base BLOB NOT NULL,
    total_chunks INTEGER NOT NULL,
    next_chunk_index INTEGER NOT NULL DEFAULT 0,
    received_bytes INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL,
    media_kind TEXT NOT NULL CHECK (media_kind IN ('video','audio','image','subtitle','other')),
    wrapped_dek BLOB NOT NULL,
    key_version INTEGER NOT NULL,
    staging_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading','finalizing')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_uploads_expires ON upload_sessions(expires_at);
CREATE INDEX idx_uploads_folder ON upload_sessions(folder_id);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
