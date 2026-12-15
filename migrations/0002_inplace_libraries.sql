-- External media libraries and crash-safe in-place encryption metadata.
--
-- Media stays in the user's original directories. The filesystem path
-- mapping is stored encrypted (disk_path_enc) and bound to the row id by AAD;
-- only the library root itself is stored as a server-side configuration path.
-- Adding a library never modifies, renames, moves, or deletes its files.

CREATE TABLE libraries (
    id TEXT PRIMARY KEY,
    name_enc BLOB NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_scan_at INTEGER,
    scan_status TEXT NOT NULL DEFAULT 'idle',
    scan_error TEXT,
    scan_total INTEGER NOT NULL DEFAULT 0,
    scan_processed INTEGER NOT NULL DEFAULT 0,
    available INTEGER NOT NULL DEFAULT 1,
    encrypt_names INTEGER NOT NULL DEFAULT 0,
    file_count INTEGER NOT NULL DEFAULT 0,
    folder_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0
);

ALTER TABLE folders ADD COLUMN library_id TEXT REFERENCES libraries(id) ON DELETE CASCADE;
ALTER TABLE folders ADD COLUMN disk_path_enc BLOB;
ALTER TABLE folders ADD COLUMN disk_path_hash BLOB;
ALTER TABLE folders ADD COLUMN encryption_state TEXT NOT NULL DEFAULT 'plaintext';
ALTER TABLE folders ADD COLUMN managed_physical INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folders ADD COLUMN name_encrypted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folders ADD COLUMN missing INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folders ADD COLUMN physical_style TEXT NOT NULL DEFAULT 'managed';

ALTER TABLE files ADD COLUMN library_id TEXT REFERENCES libraries(id) ON DELETE CASCADE;
ALTER TABLE files ADD COLUMN disk_path_enc BLOB;
ALTER TABLE files ADD COLUMN disk_path_hash BLOB;
ALTER TABLE files ADD COLUMN encryption_state TEXT NOT NULL DEFAULT 'encrypted';
ALTER TABLE files ADD COLUMN managed_physical INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN name_encrypted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN missing INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN source_inode INTEGER;
ALTER TABLE files ADD COLUMN source_dev INTEGER;
ALTER TABLE files ADD COLUMN source_mtime INTEGER;
-- Physical name scheme for files that live in an external library:
-- `original` keeps the scanned name in place; `opaque` is the library-local
-- encrypted-name token (e.g. `amo_<hex>.amo`) chosen when name encryption is
-- enabled for a file/library. Plaintext is never used as the on-disk token
-- when encryption is on.
ALTER TABLE files ADD COLUMN physical_style TEXT NOT NULL DEFAULT 'managed';

UPDATE files SET managed_physical = 1 WHERE library_id IS NULL;

CREATE INDEX idx_files_library ON files(library_id);
CREATE INDEX idx_files_library_hash ON files(library_id, disk_path_hash);
CREATE INDEX idx_folders_library ON folders(library_id);
CREATE INDEX idx_folders_library_hash ON folders(library_id, disk_path_hash);

-- Uploads are staged temporarily inside the destination library directory
-- and atomically renamed to their final encrypted file there. There is no
-- permanent application blob directory.
ALTER TABLE upload_sessions ADD COLUMN library_id TEXT REFERENCES libraries(id) ON DELETE CASCADE;
ALTER TABLE upload_sessions ADD COLUMN disk_path_enc BLOB;
ALTER TABLE upload_sessions ADD COLUMN disk_path_hash BLOB;
ALTER TABLE upload_sessions ADD COLUMN staging_path_enc BLOB;
ALTER TABLE upload_sessions ADD COLUMN managed_physical INTEGER NOT NULL DEFAULT 0;

UPDATE upload_sessions SET managed_physical = 1 WHERE library_id IS NULL;

-- Persistent journal for in-place encrypt/decrypt transactions. Paths are
-- encrypted with the master-derived key. A row is only removed after the
-- filesystem and database agree. `next_chunk_index` is the chunk currently
-- being converted (encrypt: highest remaining, decrypt: lowest remaining) and
-- `backup_ready` means the one-chunk rollback/redo copy is durable.
CREATE TABLE inplace_operations (
    id TEXT PRIMARY KEY,
    library_id TEXT REFERENCES libraries(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('encrypt','decrypt')),
    state TEXT NOT NULL CHECK (state IN ('preparing','copying','prepared','done','failed','cancelled')),
    source_path_enc BLOB NOT NULL,
    target_path_enc BLOB,
    chunk_size INTEGER NOT NULL,
    nonce_base BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL,
    source_size INTEGER NOT NULL,
    source_inode INTEGER,
    source_dev INTEGER,
    source_mtime INTEGER,
    next_chunk_index INTEGER NOT NULL DEFAULT 0,
    total_chunks INTEGER NOT NULL DEFAULT 0,
    group_lo INTEGER NOT NULL DEFAULT 0,
    group_hi INTEGER NOT NULL DEFAULT 0,
    backup_ready INTEGER NOT NULL DEFAULT 0,
    processed_bytes INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    completed_at INTEGER
);
CREATE INDEX idx_inplace_state ON inplace_operations(state);
CREATE INDEX idx_inplace_created ON inplace_operations(created_at DESC);
CREATE UNIQUE INDEX idx_inplace_active_file ON inplace_operations(file_id)
    WHERE state IN ('preparing','copying','prepared');
