# amo-vault Security

## 1. Security Goals & Assumptions

- All media contents and user-visible filenames/folder names are encrypted at rest with
  libsodium XChaCha20-Poly1305 using per-file random DEKs wrapped by a vault master key.
- The master key is never stored unwrapped on disk. It is protected by Argon2id-derived
  password and recovery KEKs; the server starts locked and keeps the unwrapped key only in
  zeroizing process memory after an unlock.
- Blob names are random server-generated IDs; database columns containing user names are
  AEAD ciphertexts bound to their row IDs. Directory structure is parent-ID relationships,
  not plaintext paths.
- An attacker with read access to data/storage files at rest learns sizes, timestamps,
  technical media metadata (e.g., duration/codecs), and graph structure, but not contents,
  filenames, folder names, or encryption keys. An attacker able to modify files cannot
  forge, reorder, or truncate chunks without authentication failure.
- External libraries are **read-only until you explicitly encrypt**. Adding a library and
  scanning it never modifies media: no content writes, no renames, no timestamp changes.
  Files are only rewritten by an explicit, confirmed in-place operation.
- The application is intended to run as a dedicated unprivileged user behind a TLS
  terminating reverse proxy (or on a trusted local network). Transport encryption (HTTPS)
  is required to protect passwords, session cookies, and plaintext media in transit; the
  server does not terminate TLS by itself.

### Out of scope / limitations

- A compromised host while the vault is unlocked (malware, root, memory inspection of the
  running process) can access plaintext and keys in memory.
- Secure erasure on flash storage/SSD cannot be guaranteed due to wear leveling; deleting a
  blob removes the file logically and unlinks it, but physical remnants are outside the
  software's control.
- Size/timing metadata and the folder graph are not hidden.
- **Physical filenames in external libraries are visible on disk.** In-place encryption
  keeps each file at its original path so your media layout keeps working, which means the
  *file name* (e.g. `Some Movie (2019).mkv`) remains readable by anyone who can list the
  directory, even though the contents are encrypted. Library directories are normally only
  readable by the service user and the machine's administrators. Enabling `encrypt_names`
  on a library makes new uploads use opaque `amo_<id><ext>` names, but existing files are
  not renamed automatically (renaming user media is a destructive, opt-in action).
- **In-place conversion temporarily has both forms on disk.** During an operation, a
  group of chunks exists as plaintext in the durable scratch copy in
  `<library>/.amo-vault-tmp/` until the group commits. That directory is mode-restricted
  and its files are removed as soon as the group is durable, but an attacker reading the
  disk during an active conversion can observe that window. This is the price of never
  destroying the only good copy.
- **Library size and file count are inferable** from directory listings, independent of
  the database.
- The optional loopback FFmpeg input stream carries decrypted media over `127.0.0.1` to a
  child process during a media job, protected by a one-time random capability URL and job
  lifetime; no plaintext file is ever created on disk. Root/process-level attackers during
  an active job are outside the threat model (root can read process memory anyway).
- Argon2id parameters are tuned for low-power ARM64 (interactive: 2 iterations, 64 MiB).
  Choose a strong, unique vault password; offline guessing resistance depends on password
  entropy.

## 2. Cryptography

- Library: system **libsodium** (Ubuntu 24.04 package `libsodium23`, headers from
  `libsodium-dev` for building). No custom ciphers/KDFs.
- KDF: libsodium `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13`, 16-byte random salt
  per password/recovery slot.
- AEAD: libsodium `crypto_aead_xchacha20poly1305_ietf_*` (24-byte nonce, 16-byte tag).
- Hashing/subkeys: libsodium `crypto_generichash` (BLAKE2b) with domain separation.
- Randomness: libsodium `randombytes_buf` (OS CSPRNG).
- Format details: `ENCRYPTION_FORMAT.md`.

### Key handling rules enforced in code

- Unwrapped keys live only in `Zeroizing` buffers or zeroizing structs; temporary KEK, DEK,
  plaintext chunk buffers, and password strings are zeroized on drop.
- API response/request types never contain unwrapped key material. The only key returned to
  a client is a newly generated recovery key at explicit generation/setup/rotation time,
  shown once, never stored plaintext server-side or logged.
- Logs include request method/path/status, file/upload IDs, byte counts, and generic error
  categories. They never include passwords, recovery keys, session tokens, CSRF tokens,
  encryption keys, plaintext names, plaintext media metadata, or file contents.
- Errors returned to clients are sanitized generic messages (no paths, SQL, stack traces,
  or crypto internals).

## 3. Authentication & Session Security

- Single admin account. Setup (`POST /api/auth/setup`) is allowed only while the database
  has no user/config and sets a random master key + recovery key. Password must be ≥ 12
  characters (configurable validation constant) and is never stored.
- Password verification unwraps the stored master-key wrapper with Argon2id; wrong
  passwords fail AEAD authentication.
- Session tokens: 32 random bytes, base64url, delivered in `HttpOnly`, `SameSite=Strict`
  cookie (`Secure` flag honored via `AMO_VAULT_COOKIE_SECURE=1` recommended behind HTTPS).
  Only a BLAKE2b hash of the token is stored in SQLite.
- Sessions have absolute expiry (default 7 days) and idle expiry (default 24 hours),
  updated at most once per 5 minutes to limit writes. Every request validates session
  existence, revocation, expiry, and that the vault is unlocked.
- Logout revokes the current session. Session management lists active sessions (id,
  timestamps, truncated user agent, current flag) and revokes one or all others.
  Password change and recovery reset revoke all other sessions; master key rotation
  revokes all other sessions.
- Locked state: after process restart the vault is locked until password/recovery unlock,
  even if an unexpired session cookie exists.
- Rate limiting: login/setup/recovery endpoints are rate-limited per source IP with an
  in-memory sliding window/lockout; uploads/body sizes and streaming ranges are bounded.
- CSRF: state-changing requests require `X-CSRF-Token` equal to the session's random CSRF
  token. SameSite=Strict cookies provide defense in depth. Login returns a fresh token.
- CORS is not enabled (same-origin only). The Vite dev server proxies `/api` for local
  development.

## 4. HTTP Hardening

Applied to all responses via middleware:

- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'
  'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self';
  font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';
  form-action 'self'` (Video.js injects inline styles, hence style-src unsafe-inline).
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy` disabling camera/microphone/
  geolocation, `Cross-Origin-Resource-Policy: same-origin`.
- API responses use `Cache-Control: no-store`; media streams may be cached privately only
  by the browser as needed for playback (no shared proxy caching).
- Request body limits: JSON ≤ 1 MiB, upload chunk parts ≤ configured chunk size + overhead,
  enforced before buffering more than bounded memory.

## 5. Path & Input Safety

- Clients never provide filesystem paths, storage IDs, or blob paths. All file accesses
  resolve IDs through parameterized SQLite queries; the storage manager only accepts
  strict server-generated lowercase-hex IDs and staging IDs.
- Storage/data directories are fixed at startup and resolved from configuration/pointer
  file, created 0700. Blob paths are `blobs/<2>/<2>/<32hex>.amov`; staging paths are
  `tmp/uploads/<32hex>.part`. No user-controlled string reaches a filesystem path.
- Upload part bodies are length-checked against the exact expected chunk length before
  writing; range headers are parsed strictly (single `bytes` range, bounds checked,
  overflow-safe) and invalid ranges return 416.
- Folder moves prevent cycles (walking ancestors in a transaction); deleting a folder is
  transactional over metadata and removes blobs after commit.
- Names are validated for length, non-empty, no `/`, NUL, or control characters, and
  generated display/download `Content-Disposition` filenames are sanitized/encoded.

## 5a. Virtual Disk Security

Virtual disks add a privileged operation (loop attach + `mount(2)`) without granting the
main service more privileges:

- **Privilege separation.** `amo-vault` keeps an empty capability set and its systemd
  hardening. A separate `amo-vault-disk-helper` daemon holds only
  `CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_MKNOD`, runs with
  `NoNewPrivileges`, `ProtectSystem=strict`, a `@system-service` syscall filter and
  `RestrictAddressFamilies=AF_UNIX`. It is the only unit with `PrivateMounts=no`, because
  mounts have to be visible to the server and the host; its socket is `0660` inside
  `/run/amo-vault` (created 0750).
- **Fixed protocol.** The helper speaks newline-delimited JSON over the unix socket with
  five actions (`ping`, `status`, `mount`, `unmount`, `detach`). It never invokes a
  shell; `mkfs.ext4`, `resize2fs`, `e2fsck` receive fixed argv vectors and validated
  absolute paths. Request bodies are capped at 8 KiB.
- **Path allowlists.** `mount_path` must be a direct child of one of
  `AMO_VAULT_HELPER_MOUNT_ROOTS` (canonicalized), cannot be `/`, cannot traverse, and is
  rejected if already mounted. `image_path` is opened with `O_NOFOLLOW`, must be a regular
  file ending in `.img`, and cannot be inside a system directory (`/etc`, `/usr`, `/proc`,
  `/dev`, `/boot`, …) or the application data directory. Mount points are generated by the
  server (`vd-<id>`), never taken from the client.
- **Privilege does not follow the request.** The uid/gid that receives each mounted
  filesystem comes from the helper's own environment (`AMO_VAULT_HELPER_UID/GID`); uid 0
  is refused. The helper never accepts an owner or mode from the request.
- **Image safety.** Creation uses `O_CREAT|O_EXCL` so an existing user file can never be
  overwritten. Before mounting, the image is checked for the ext4 magic and with
  `e2fsck -fn`; after an unclean shutdown the ext4 journal is replayed with `e2fsck -p`
  (offline, unmounted) before attach.
- **Lifecycle safety.** Mount/unmount/resize/delete are serialized per disk. Unmount uses a
  normal `umount2` so a busy filesystem fails cleanly; lazy unmount is only used at
  shutdown when no upload/stream/conversion is active. The disk state and loop device are
  recorded in the database so a crash is recovered on the next start.

## 6. Recovery & Backup Security

- Recovery key: 32 random bytes encoded base64url, displayed once at setup, regeneration,
  or master-key rotation. Only the Argon2id-wrapped master key under the recovery KEK is
  stored. Regenerating invalidates the old key.
- Forgot password: while locked, `POST /api/auth/recovery/reset` accepts recovery key +
  new password, verifies unwrap, rewraps master key with new password KEK, revokes
  sessions, and unlocks. The old password stops working immediately.
- Encryption metadata backup: `GET /api/security/metadata-backup` exports only salts,
  KDF parameters, wrapped master-key slots, key check, and version info (no unwrapped
  keys). Store it offline with full backups.
- Full backups (`deploy/backup.sh`) archive the SQLite database (including WAL) and
  storage directory while the service is stopped, producing encrypted-at-rest blobs + key
  wrappers. Restoring requires the original password or recovery key. Losing both the
  password and recovery key makes all media permanently unrecoverable; there is no vendor
  backdoor or hidden key.
- Metadata backup restore helper is implemented in the vault key-management layer and
  documented in `BACKUP_RESTORE.md`.

## 7. Configuration Security

- No hardcoded credentials or keys. Vault master key and recovery key are generated by
  CSPRNG at setup.
- Environment secrets (none required by default) live in a root/service-owned env file with
  restricted permissions when installed. `AMO_VAULT_COOKIE_SECURE=1` enables Secure cookies
  behind HTTPS.
- The service runs as an unprivileged `amo-vault` user under systemd with `NoNewPrivileges`,
  `PrivateTmp`, `ProtectSystem=strict`, explicit read-write paths for data/storage, and
  capability restrictions. Installer never runs the server as root.
- Optional FFmpeg jobs use fixed argument vectors (no shell), bounded time/concurrency, and
  only server-generated inputs.
