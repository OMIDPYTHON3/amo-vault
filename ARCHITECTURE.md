# amo-vault Architecture

amo-vault is a self-hosted, single-admin encrypted media library and streaming server
designed for native installation on Raspberry Pi 4 (ARM64) and standard x86_64 Linux. It
uses a Rust/Axum backend, SQLite via SQLx, libsodium for all cryptography, a Vite/React/
TypeScript frontend, and optional FFmpeg/FFprobe integration. Docker is not required.

## 1. Process Model

One `amo-vault` process (`src/main.rs`) started by systemd or manually:

1. Loads configuration from environment variables and the data directory.
2. Creates/opens the data directory (`0700`) and storage directory pointer.
3. Initializes libsodium, opens SQLite with WAL + foreign keys, and runs embedded SQLx
   migrations.
4. Initializes the bounded chunk cache, concurrency semaphores, and storage reconciler
   (removes expires/orphan upload staging files and unreferenced blobs safely before
   accepting requests).
5. Starts an Axum/Tokio HTTP server bound to the configured address. The vault starts
   **locked**: the master key exists only after a successful password/recovery unlock.
6. Serves the REST API under `/api/*` and the frontend for all other routes. The built
   `web/dist` is embedded into the executable at compile time by `build.rs` and served by
   `src/webassets.rs` (SPA fallback, hashed-asset caching, traversal rejection); setting
   `AMO_VAULT_WEB_DIR` overrides it with a directory on disk.

Heavy operations use bounded blocking/spawned tasks and cancellation-safe streams:
Argon2id runs in `spawn_blocking`; file I/O and FFmpeg jobs run off the async reactor;
streaming responses decrypt one chunk at a time and stop promptly when the client
disconnects.

## 2. Module Layout

```
src/
  main.rs            process startup, config, maintenance tasks, graceful shutdown
  lib.rs             library crate root (lets integration tests use internals)
  config.rs          environment configuration and defaults (ARM64-friendly)
  error.rs           typed API errors, safe client messages, structured logging
  state.rs           AppState: pool, vault, storage, limits, key lock, semaphores
  secret.rs          zeroizing secret-string wrapper
  util.rs            small shared helpers (hex, time, ids)
  limit.rs           resizable semaphore used for bounded concurrency
  auth.rs            sessions, CSRF tokens, password hashing, lockout/rate limiting
  crypto/
    mod.rs           libsodium FFI: init, RNG, Argon2id, XChaCha20-Poly1305, BLAKE2b
    keys.rs          master/recovery key wrapping, DEK wrapping, name encryption, KDF params
  vault.rs           locked/unlocked state, key slots, rotation, recovery, metadata backup
  db.rs              SQLite pool, PRAGMAs, embedded migrations, settings helpers
  models.rs          shared API/domain types (no secrets in serialization)
  storage/
    format.rs        versioned 96-byte header, chunk offsets, AAD, nonce derivation
    engine.rs        streaming encryptor, random-access decryptor, chunk seal/open
    cache.rs         bounded plaintext chunk cache with zeroization
    manager.rs       blob path mapping, staging, atomic finalize, deletion, reconciliation
    source.rs        MediaSource: uniform plaintext read over encrypted or plain files
  stream.rs          HTTP Range parsing and bounded plaintext response streams
  webassets.rs       embedded frontend assets, SPA fallback, traversal-safe lookup
  library.rs         file/folder rows, encrypted names, listings, playback state
  libraries.rs       external libraries: CRUD, read-only scanner, scan progress, DTOs
  libraryfs.rs       path safety, filesystem capability + free-space checks, fsync helpers
  inplace.rs         journaled in-place encrypt/decrypt engine and crash recovery
  media_open.rs      single entry point to open any of the three storage layouts
  upload_staging.rs  upload staging inside a library plus atomic no-replace finalize
  fsops.rs           physical rename/move/delete for library files
  consistency.rs     per-layout storage verification report
  pipeline.rs        post-scan media processing orchestration
  media/
    mod.rs           classification, probe normalization, compatibility, SRT→VTT
    ffmpeg.rs        optional FFprobe/FFmpeg jobs over a bounded plaintext loopback
  api/
    mod.rs           router composition, auth/CSRF middleware, security headers, SPA
    auth_handlers.rs setup/login/sessions/logout/password/recovery/rotation/backup
    files.rs         folders/files CRUD, listing, rename/move/delete, media endpoints
    uploads.rs       resumable chunked uploads (app storage and direct-to-library)
    libraries.rs     library CRUD, scanning, in-place encryption operations
    settings.rs      settings, sessions, storage usage/relocation/verification, about
migrations/        SQLx SQL migrations (embedded, run at startup)
tests/             integration tests against real crypto/storage/API stacks
web/               Vite + React + TypeScript + Tailwind frontend
build.rs           embeds web/dist into the binary for a self-contained release
deploy/            systemd unit, env template, install/uninstall/backup/restore scripts
```

Top-level docs: `README.md`, `INSTALLATION.md`, `BACKUP_RESTORE.md`, `DEVELOPMENT.md`,
`API.md`, `ARCHITECTURE.md`, `SECURITY.md`, `ENCRYPTION_FORMAT.md`, `TASKS.md`.

## 3. Data Directories

```
DATA_DIR/                     (0700, env AMO_VAULT_DATA_DIR; default ./data)
  amo-vault.db                SQLite database (WAL mode, foreign keys ON)
  amo-vault.db-wal / -shm
  .storage_location           Pointer to active blobs directory
  keys/                       Reserved for metadata export artifacts (not plaintext keys)
STORAGE_DIR/                  (0700, default DATA_DIR/storage; changeable in Settings)
  blobs/<aa>/<bb>/<id>.amov   Encrypted app-managed blobs, named by random storage ID
  tmp/uploads/<upload_id>.part  Encrypted staging files for in-progress uploads
  tmp/cleanup/                Temp files during safe relocation/cleanup

<library root>/               any existing media directory the user points at
  Movies/…                    original files, untouched until the user encrypts them
  .amo-vault-tmp/             durable scratch copies during in-place conversion

/srv/amo-vault/images/        default folder for virtual disk image files (env AMO_VAULT_DISKS_DIR)
  vault.img                   ext4 filesystem inside a single ordinary file
/srv/amo-vault/disks/         mount root (env AMO_VAULT_MOUNTS_DIR)
  vd-<disk-id>/               one direct child per virtual disk, the mounted ext4 root
/run/amo-vault/disk-helper.sock   unix socket of the privileged disk helper
```

Virtual disk images may live on any writable filesystem (exFAT/NTFS included); only the
mount points are confined to the mount root. Each mounted disk is an ext4 filesystem that
the kernel exposes under `disks/vd-<id>/`; the matching library row points there.

Library roots are validated once on add (absolute, real directory, not `/`, not
overlapping the data directory, not a symlink) and every path derived from a library row
is re-checked for containment before use. All app-managed blob paths are derived from
server-generated 128-bit random IDs validated against a strict lowercase-hex pattern.
Clients never supply storage paths or blob IDs.
User-visible names and folder hierarchy are encrypted in SQLite; only random IDs, sizes,
technical media metadata, and wrapped keys are stored in plaintext columns.

## 4. Encrypted Storage Engine

- **Upload:** the client creates an upload session with folder ID, encrypted name, total
  size, and detected MIME/type. The server writes the authenticated 96-byte header to an
  encrypted staging file and returns the effective chunk size. The client sends encrypted
  chunk `i` as a raw request part (one chunk per part); the server streams the body into a
  bounded buffer, seals the chunk with the file DEK and unique nonce/AAD, writes it at the
  deterministic offset, fsyncs, and only then advances `received_bytes` in SQLite. A retry
  of the same chunk overwrites the same offset and is idempotent. On completion the file is
  truncated to the exact expected encrypted size, fsync'd, atomically renamed into
  `blobs/`, and the file metadata + wrapped DEK are committed in one SQLite transaction.
- **Read/stream:** open validates the 96-byte header against expected metadata, computes
  the chunks intersecting the requested byte range, and emits decrypted plaintext chunks
  in order. Full chunks are looked up/inserted into the bounded cache; only requested
  chunks are decrypted. Authentication is always verified before bytes are released.
- **Concurrency & memory:** configurable semaphore limits concurrent storage operations;
  cache size is bounded in bytes (default 16 MiB, configurable); upload bodies per part are
  limited to `chunk_size`; streaming uses a small channel buffer (one or two chunks).
- **Crash safety:** staging writes use deterministic offsets and DB progress is recorded
  only after data is durable. Finalization renames then commits metadata; startup
  reconciliation removes orphan blobs/staging files not referenced by committed metadata
  before requests are served. Deletions remove metadata then unlink the blob (orphans are
  reclaimed by reconciliation). SQLite uses WAL + foreign keys + transactions.
- **Integrity checks:** a consistency endpoint scans DB rows vs blob headers/lengths,
  detects missing/truncated/corrupt-header blobs, orphan blob files, and stale upload
  sessions, and removes safe temporary leftovers on request.

## 4a. In-Place Encryption Engine (`src/inplace.rs`)

The primary way media gets encrypted is *in place*: the file keeps its path, its
directory and its name, and is rewritten as a v1 container where it already sits.

**Three layouts coexist**, distinguished per row:

| Layout | Marker | Read path |
|---|---|---|
| App-managed blob (legacy) | `managed_physical = 1` | `blobs/<aa>/<bb>/<id>.amov` |
| Library file, encrypted | `encryption_state = 'encrypted'` | v1 container at the original path |
| Library file, plaintext | `encryption_state = 'plaintext'` | the original file, read directly |

`media_open::open_media_source` is the only reader; it dispatches on those markers and
returns `409` for `encrypting`, `decrypting` and `missing`, so a half-converted file is
never streamed.

**Conversion is journaled and crash-safe:**

1. A journal row is written (`preparing`) with the source path (encrypted), chunk size,
   plaintext length, nonce base and target format.
2. Chunks are processed in groups (`inplace_group_chunks`, default 8, max 16). Before a
   group is overwritten, its current bytes are copied to a durable scratch file in
   `<library>/.amo-vault-tmp/`, and both the scratch file and the journal row are fsync'd.
   Only then are the group's chunks rewritten in the original file.
3. Encryption walks chunk indices from highest to lowest; decryption walks 0 upward.
   Overwriting a group can therefore never destroy data that has not been read yet.
4. The header is written **last** when encrypting and destroyed **first** when decrypting,
   so an interrupted file always fails closed.
5. `finish_operation` re-reads the resulting container (length, header, and a chunk
   authentication check) before committing metadata.

**Recovery** (`recover_interrupted`, run at startup and on unlock) replays any journal row
that is not terminally done, redoing the durable group from the scratch copy. It is
idempotent and safe to run repeatedly. A failed conversion keeps its journal row and
scratch copy so the operator can diagnose it; the file is never silently dropped or
presented as playable.

**Cancellation** is only accepted while the journal is still `preparing`. After the first
modified byte, cancel is refused and the operation runs to completion — aborting there
would risk the only good copy.

**Filesystem preflight:** conversion is refused (`409`) on filesystems outside the
allowlist (ext2/3/4, XFS, Btrfs, F2FS, tmpfs, overlayfs, ZFS) and when free space is
insufficient for the expected growth plus one scratch group.

## 5. Key Management

See `ENCRYPTION_FORMAT.md`. In brief:

- First run creates a random 256-bit vault master key and a random 256-bit recovery key.
- The master key is wrapped under an Argon2id-derived KEK from the password and under a
  separate Argon2id-derived KEK from the recovery key. Only wrappers/salts are stored.
- Per-file random 256-bit DEKs are wrapped under the master key with AAD binding file ID.
- On login/recovery, the wrapper is unwrapped in memory and the master key is kept in
  `Zeroizing` memory inside the vault state. A server restart relocks the vault; existing
  cookie sessions are not sufficient to unlock it.
- Password change rewraps the master key only. Recovery key regeneration issues a new key.
- Master key rotation re-wraps all DEKs and re-encrypts names transactionally without
  touching media blobs, then returns a new recovery key once.

## 6. Media Processing

FFmpeg/FFprobe are optional; when absent the vault still stores, streams, and plays
browser-compatible media. When available:

- **Probe:** FFprobe runs against a transient loopback-only plaintext stream server bound
  to `127.0.0.1:0` with a one-time 256-bit capability URL that exists only for the job
  duration. It reads decrypted chunks via the storage engine's range reader with bounded
  concurrency; no plaintext file is created. Only technical stream data (codecs,
  dimensions, duration, sample rate, channels, language) is stored; container tags/titles
  are discarded.
- **Thumbnails:** FFmpeg extracts a poster frame through the same mechanism and outputs
  image bytes over stdout. The thumbnail is encrypted under the file DEK and stored in
  SQLite (`thumbnails` table); responses decrypt in memory on demand. Video preview
  frames are generated on demand (`?t=seconds`) with bounded concurrency and are not
  persisted.
- **Subtitles:** sidecar `.srt`/`.vtt` files are stored as encrypted blobs like any other
  file; listing converts SRT to WebVTT in memory (or streams conversion on request).
  Embedded text subtitle tracks are extracted on demand to WebVTT via FFmpeg through a
  loopback plaintext stream and streamed to the player; no plaintext subtitle files are
  written.
- **Transcoding:** optional and disabled by default (suitable for Raspberry Pi 4). When
  enabled, on-demand fragmented MP4 output is piped from FFmpeg stdout to the HTTP
  response with configurable thread count, preset, CRF, and resolution cap. Input is
  decrypted through the job-scoped loopback stream so FFmpeg can seek via Range requests.
  Only one/few transcode jobs are allowed by a semaphore. No plaintext intermediate files
  are used. Direct streaming is preferred whenever the browser can play the original.

## 7. Authentication, Sessions & HTTP Security

- Single-admin account created by a first-run setup endpoint only when the database has no
  user; the response displays the recovery key once with an explicit confirmation step.
- Passwords never stored; verification is AEAD unwrap of the master key wrapper.
- Login creates a random 256-bit session token stored hashed (BLAKE2b) in SQLite and sent
  as an `HttpOnly`, `SameSite=Strict`, `Path=/` cookie (Secure when behind HTTPS; the app
  honors `X-Forwarded-Proto` only if configured? see SECURITY.md). Sessions have absolute
  expiry and sliding idle expiry, are revocable individually/all, and are re-validated on
  every request.
- CSRF: every state-changing API request requires an `X-CSRF-Token` header matching the
  session's random CSRF token, which is returned only to the authenticated client via
  `/api/auth/me`/login. SameSite=Strict cookie is a second layer.
- Rate limiting on login/setup/recovery endpoints (per client IP, in-memory, with lockout),
  body size limits, strict input validation (names, sizes, IDs, ranges), and generic error
  responses with internal structured logs that never contain secrets/names.
- Security headers on all responses: strict CSP (self-only scripts/styles/media/connect,
  `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, `X-Frame-Options: DENY`, no-store for API responses. CORS is not
  enabled; same-origin only.
- SQLite is only accessed by the backend through parameterized SQLx queries; no SQL is
  constructed from user input.

## 8. Streaming & Player

- `GET /api/files/{id}/stream` supports `Range: bytes=...` (single range), returns `206`
  with accurate `Content-Range`, `Content-Length`, `Accept-Ranges: bytes`, and streams
  decrypted chunks via a bounded channel whose producer stops on drop/disconnect.
  Invalid/unsatisfiable ranges return `416` with `Content-Range: bytes */size`.
- The frontend uses **Video.js** for video playback, streaming directly from the
  authenticated endpoint, with resume positions persisted via playback APIs, subtitle
  tracks (`<track>` WebVTT), audio track selection (direct switch when supported, otherwise
  optional transcode stream with the selected audio map), timeline preview thumbnails from
  the on-demand preview endpoint, PiP, fullscreen, speed, keyboard shortcuts, buffering and
  error states, and touch-friendly controls.
- Browser compatibility is evaluated from probed container/codecs. Compatible files use
  direct Range streaming; incompatible files offer on-demand transcode when FFmpeg is
  enabled/available, with clear messaging when transcode is disabled.
- Music uses an HTML5 audio player with playlist/library context and persisted progress;
  photos use a lazy grid and lightbox; other files support download.

## 9. Frontend

React 19 + TypeScript (strict) + Vite + Tailwind CSS v4 + shadcn/ui-style components
(built on Radix primitives where needed) + Lucide icons. Dark-first theme with a light
option and system preference. Responsive sidebar on desktop, touch-friendly top/bottom
navigation on mobile, drag-and-drop uploads, optimistic-free server-confirmed state.

Main views: Home, Movies, TV Shows, Videos, Music, Photos, Files, Favorites, Recently
Played, Uploads, Settings. Library categories are inferred from folder ancestry
(Movies/TV/Music/Photos directories, case-insensitive, decrypted server-side) or media
kind (video/audio/image), with SxxExx filename patterns classified as TV episodes.
Every visible control maps to a real backend feature.

## 10. Deployment

Native build on Ubuntu 24.04 ARM64/x86_64. The root `install.sh` (also reachable through
the thin wrapper `deploy/install.sh`) is the one-command installer. From an extracted
release bundle or a checkout it uses the build already present; otherwise it downloads
the matching release asset through the GitHub API and verifies its `.sha256`. It creates a
dedicated `amo-vault` system user and directories, installs the binary, web assets and a
one-time environment file, writes `ReadWritePaths` drop-ins for the chosen media
folders, provisions the vault through `amo-vault --init --if-needed` (generated password,
recovery key printed once), scans the libraries, starts the hardened systemd unit, waits
for `/api/health` and prints the URL, password and recovery key. Re-running it upgrades
the binary and frontend without touching data, configuration, password or media. Without
systemd it falls back to a background `nohup` server. Uninstall/backup/restore scripts
are idempotent. Development in this repository did not modify system configuration;
local toolchains live in `.tools/`.

## 11. Performance Approach (Raspberry Pi 4)

- Bounded cache bytes (16 MiB default), small chunk size (1 MiB default), max concurrent
  storage ops (4 default), small streaming channel, single-writer SQLite WAL with indexes.
- No polling loops, no background workers, no periodic thumbnailing/transcoding; all
  media processing is on-demand and cancellable.
- Transcoding disabled by default; when enabled, uses configurable low thread count and
  presets appropriate for Pi 4, and runs at most `transcode.max_concurrent` jobs.
- Release profile uses LTO, codegen-units=1, strip, panic=abort for a smaller binary and
  lower memory; frontend production build minifies and avoids heavy UI dependency bloat.
