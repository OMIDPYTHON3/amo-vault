-- Virtual disk images: a loop-mounted ext4 filesystem stored as a single file
-- on the host (works on exFAT/NTFS/ext4 hosts alike) and exposed to amo-vault
-- as a normal media library.
--
-- Only server-side configuration paths live in plaintext here (the image path
-- and the mount point), exactly like `libraries.root_path`. The display name is
-- AEAD-encrypted and bound to the row id, like every other name in the vault.

CREATE TABLE virtual_disks (
    id TEXT PRIMARY KEY,
    name_enc BLOB NOT NULL,
    -- Absolute, canonical image file. UNIQUE prevents two disks from sharing
    -- (and therefore corrupting) the same image.
    image_path TEXT NOT NULL UNIQUE,
    -- Mount point reserved for this disk (inside the app's mount root). Kept
    -- so the helper can be given an exact path instead of a derived one.
    mount_path TEXT NOT NULL UNIQUE,
    -- Requested image capacity in bytes (the filesystem total is read back from
    -- the ext4 superblock and can be a little smaller).
    capacity_bytes INTEGER NOT NULL CHECK (capacity_bytes > 0),
    -- 'full'   : the whole capacity is allocated up front on the host.
    -- 'sparse' : the file starts small and grows as data is written.
    allocation TEXT NOT NULL DEFAULT 'sparse' CHECK (allocation IN ('sparse','full')),
    filesystem TEXT NOT NULL DEFAULT 'ext4',
    -- ready    : image exists, formatted, not mounted
    -- mounted  : attached to a loop device and mounted
    -- creating : image is being created/formatted right now
    -- error    : last operation failed; `error` explains why
    state TEXT NOT NULL DEFAULT 'creating' CHECK (state IN ('creating','ready','mounted','error')),
    loop_device TEXT,
    library_id TEXT REFERENCES libraries(id) ON DELETE SET NULL,
    -- Mount this disk automatically when the server starts.
    auto_mount INTEGER NOT NULL DEFAULT 1,
    error TEXT,
    last_mounted_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_virtual_disks_state ON virtual_disks(state);
CREATE INDEX idx_virtual_disks_library ON virtual_disks(library_id);
