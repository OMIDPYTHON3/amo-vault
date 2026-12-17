# amo-vault — Task Tracker

Status legend: `[x]` completed and verified by an executed check, `[~]` implemented but
verification is partial, `[ ]` not done.

Last verification run: 2026-12-17, Ubuntu 24.04 aarch64 (4 vCPU), native ARM64 — **not**
Raspberry Pi 4 hardware. Version 1.0.0 adds the embedded frontend (single self-contained
binary) and a gated release pipeline.

## Verification summary (all executed)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean (Rust 1.91.0) |
| `cargo test --workspace -- --test-threads=1` | 30 lib + 6 API + 13 in-place + 26 virtual disk = **75 passed** |
| `cargo build --release --locked --bins` | success (aarch64, native host): `amo-vault` 7.7 MB, helper 453 KB |
| Release bundle packaging (same steps as CI) | `amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz` 4.0 MB, `sha256sum -c` OK, extracted binary runs `--version` → `amo-vault 1.0.0` |
| `npx tsc --noEmit` | clean (strict, `noUncheckedIndexedAccess`) |
| `npx eslint . --ext .ts,.tsx --max-warnings 0` | clean |
| `npx vitest run` | **43 passed** |
| `npm run build` | success (CSS 81.64 kB, JS 1,077.21 kB) |
| Embedded SPA served without `AMO_VAULT_WEB_DIR` | `/`, hashed JS asset (correct content type), `/settings` deep route, JSON 404 for unknown `/api/*`, encoded traversal falls back to the shell |
| Live instance on `0.0.0.0:8080` (v0.2.0 run) | health, SPA, scan, encrypt, decrypt, range stream, verify all checked |
| FFmpeg paths (real binaries) | probe, poster, preview frame, subtitle→VTT, transcode all executed |
| `install.sh` end-to-end | extracted bundle → install → systemd-less start → login with the printed password → files listed → SPA served → re-run keeps password and data → uninstall/reinstall |

## Phase 0 — Environment & Setup
- [x] Inspect hardware, OS, RAM, disk, available tools
- [x] Project-local toolchain area (`.tools/`, gitignored); no system modification
- [x] `TASKS.md`, architecture, security and format documentation

## Phase 1 — Encryption Engine & Key Management
- [x] libsodium wrapper: Argon2id, XChaCha20-Poly1305, CSPRNG, subkey derivation
- [x] Master key / recovery key wrapping, password change, rotation (DEK re-wrap, no media re-encryption)
- [x] Encrypted names bound to row id; encrypted physical paths
- [x] Cryptography tests (executed)
- [x] Key rotation, recovery, metadata backup/import tests (executed)
- [x] Zeroization of keys, plaintext buffers and password strings

## Phase 2 — Encrypted Storage Engine
- [x] Versioned header parser/writer, chunk addressing, AAD binds file id + index + version
- [x] Streaming encrypted writer, random-access reader, bounded chunk cache
- [x] Bounded concurrency (stream + conversion semaphores)
- [x] Atomic file ops: staging, fsync, atomic rename (`RENAME_NOREPLACE`), cleanup, reconciliation
- [x] Storage tests: interrupted upload, resumable parts, crash recovery, consistency (executed)
- [x] Tamper / truncation / chunk reordering detection (executed)

## Phase 3 — Database, Auth & API
- [x] SQLx migrations (all tables, indexes, constraints; in-place + library schema)
- [x] Setup, login, sessions, logout, revocation, CSRF, rate limiting, lockout
- [x] Password change, recovery reset, master key rotation, metadata backup/import
- [x] Media/folder management, search, favorites, playback history/positions
- [x] Resumable chunked upload API (legacy storage + direct-to-library)
- [x] Storage consistency check + settings API
- [x] Authenticated streaming with HTTP Range, bounded cache, cancellation
- [x] Range/seek/concurrent streaming/interrupted connection tests (executed)

## Phase 4 — In-place encryption (core product requirement)
- [x] External libraries: add/remove, path validation, overlap and symlink rejection
- [x] Read-only scanner: no symlink following, bounded depth/entries, idempotent upsert, missing marking
- [x] Filesystem capability allowlist + free-space preflight
- [x] Journaled in-place conversion (encrypt and decrypt), durable scratch copy, header last/first
- [x] Crash recovery at startup and on unlock; idempotent replay; failure keeps evidence
- [x] Cancellation only before the first modified byte
- [x] Per-file state machine surfaced to the UI (`plaintext`/`encrypting`/`encrypted`/`decrypting`)
- [x] Physical rename/move/delete for library files with containment checks
- [x] Upload directly into a library with atomic no-replace finalize
- [x] In-place functional tests: round trip, ranges, integrity, crash recovery, path safety, scan, upload, tampered-root revalidation (executed)

## Phase 5 — Media Processing
- [x] FFprobe metadata through the bounded plaintext loopback
- [x] Encrypted thumbnails (video poster, image thumb) and on-demand preview frames
- [x] Subtitle listing, SRT→WebVTT conversion, embedded track extraction (mkv/srt, mp4/mov_text)
- [x] Optional on-demand transcoding with fallback
- **Executed against real binaries** with locally staged ARM64 FFmpeg 7.0.2 and FFprobe
  (in gitignored `.tools/ffmpeg/bin`, selected via `AMO_VAULT_FFMPEG`/`AMO_VAULT_FFPROBE`;
  no host install). Observed on the live instance: a 640×360 H.264/AAC clip probed as
  `640x360 / 8000 ms`; a stored JPEG poster served as `image/jpeg` (640×360); a preview
  frame at `t=4` returned a JPEG; embedded `subrip` and `mov_text` tracks listed and
  converted to a valid `WEBVTT` body; `/transcode` refused with 409 while disabled, then
  returned a real 492 KB H.264/AAC MP4 once enabled.

## Phase 6 — Frontend
- [x] React 18 + TS strict + Vite 5 + Tailwind 3 + shadcn-style primitives + Lucide
- [x] Setup / lock / login / recovery-key acknowledgement screens
- [x] Home, Movies, TV Shows, Videos, Music, Photos, Files, Favorites, Recently Played, Uploads, Libraries, Encryption, Settings
- [x] Drag-and-drop resumable upload manager with per-file progress and pause/resume
- [x] Video.js player: resume, subtitles, PiP, speed, keyboard + touch, progress reporting, error panel, transcode fallback
- [x] File manager: grid/list, breadcrumbs, search, sort, multi-select, context menus, bulk ops
- [x] Library management UI with live scan progress; encryption controls with progress and cancel
- [x] Responsive desktop/mobile navigation, dark-first theme with optional light
- [x] Settings: security, key version, recovery, theme, streaming/storage, transcoding, storage health, sessions, about
- [x] Frontend tests (43, executed): utils, API client, UI primitives, auth flows

## Phase 7 — Deployment & Documentation
- [x] Hardened systemd unit (unprivileged user, `ProtectSystem=strict`, empty caps, syscall filter)
- [x] One-command installer (`install.sh`): binary + frontend, service, vault provisioning with a generated password, library scan, printed URL/password/recovery key
- [x] Non-interactive provisioning (`amo-vault --init [--if-needed]`) with a machine-readable summary
- [x] Idempotent re-runs: upgrades the binary, never resets the password, recovery key or media
- [x] Idempotent `install.sh`, `uninstall.sh`, `backup.sh`, `restore.sh`
- [x] README, INSTALLATION, BACKUP_RESTORE, DEVELOPMENT, API, ARCHITECTURE, SECURITY, ENCRYPTION_FORMAT
- [x] Live test instance on `0.0.0.0:8080` with real functional checks
- [ ] Benchmarks on Raspberry Pi 4 hardware (not available here)
- [ ] TLS reverse proxy exercised with a real certificate

## Phase 8 — Virtual Disk Storage

- [x] `virtual_disks` migration (0003) with image/mount paths, allocation mode, state,
      loop device, library link, auto-mount flag
- [x] Shell-free primitives (`src/diskops.rs`): path validation, sparse/full allocation,
      `mkfs.ext4`, ext4 superblock parsing, loop ioctls, `mount(2)`/`umount2`, `resize2fs`,
      `e2fsck`, mount ownership (chown + 0770)
- [x] Privileged helper `amo-vault-disk-helper` (unix socket, 5 fixed actions, mount-root
      allowlist, uid/gid from config) + client with direct fallback
- [x] Core lifecycle (`src/virtual_disks.rs`): create, list/get, mount (idempotent,
      e2fsck recovery), unmount (busy-aware), resize (grow + safe shrink with
      confirmation), delete (with optional image removal and library cleanup), startup
      recovery, shutdown unmount
- [x] Per-disk locking (`DiskLocks`) and active-work checks
- [x] Library integration: every disk is a library pointing at its mount point;
      `validate_stored_root_with_allow` exempts only the app-owned mount root
- [x] REST API under `/api/virtual-disks` (auth + CSRF, confirmations on resize/delete)
- [x] UI page with create dialog (name, path, capacity, sparse/full, auto-mount), capacity
      and usage bars, mount/unmount/resize/delete with confirmations, helper banner
- [x] systemd units (`amo-vault-disk-helper.service`), env/compute updates, installer
      support (dirs, helper binary, drop-in with uid/gid and loop devices), release
      workflow builds the helper
- [x] Tests: 26 functional tests (real ext4 images, sparse/full, capacity rounding,
      overwrite protection, path/symlink/system-dir rejection, duplicate paths, resize
      grow/shrink, delete with/without image, missing image, unprivileged mount message,
      startup recovery, shutdown no-op, API auth/list) + 10 `diskops` unit tests
- [x] Gates: `cargo fmt --check`, `cargo check`, `cargo clippy -D warnings`, `cargo test`
      (all suites), `tsc --noEmit`, `eslint --max-warnings 0`, `vitest`, `vite build`
- [~] Real loop attach + mount + unmount verified on hardware — **not possible in this
      sandbox** (no `CAP_SYS_ADMIN`, no `/dev/loop-control`, `/proc/filesystems`
      unreadable); covered by unit tests and code review, must be verified on a
      Raspberry Pi / Ubuntu 24.04 host
- [~] systemd helper unit and installer path verified — **not possible here** (no systemd);
      `bash -n install.sh` passes and the units are documented
- [ ] Multi-disk mount and restart/recovery with real mounts on Pi hardware
- [ ] Permission-isolation test as the real `amo-vault` service user on Pi hardware

## Phase 9 — v1.0.0 Release Finalization

- [x] Frontend embedded into the binary at compile time (`build.rs` + `src/webassets.rs`);
      `AMO_VAULT_WEB_DIR` still overrides it, tests can still serve a temp directory, and
      API-only builds compile with an empty asset table
- [x] Embedded asset serving: content-type map, immutable caching for hashed `assets/*`,
      `GET`/`HEAD` only (`405` otherwise), SPA fallback to `index.html`, JSON `404` for
      unknown `/api/*`, traversal/backslash/NUL rejection
- [x] Unit tests for path normalization and content types (`webassets`)
- [x] Version bumped to `1.0.0` (Cargo, lockfile, `web/package.json`, `package-lock.json`)
- [x] Declared MSRV corrected to Rust 1.85 (committed lockfile needs edition-2024 cargo)
- [x] Clippy `-D warnings` clean on Rust 1.91 (`statvfs` cast annotations for 32-bit)
- [x] Docs corrected: repository is public, downloads need no token, versions/tags updated
- [x] `RELEASE_NOTES.md` added and used verbatim as the GitHub Release body
- [x] Release workflow: new native `test` job (fmt, clippy, full Rust tests, frontend
      typecheck/lint/tests/build) gates `build`; `release` only runs on tag push or when
      `publish` is true
- [x] Release smoke test proves the **embedded** SPA (no `AMO_VAULT_WEB_DIR`): health,
      `/`, hashed asset + content type, `/settings` fallback, JSON 404 for unknown API
- [x] Native `cargo build --release --locked` on aarch64 Ubuntu 24.04 (glibc 2.39)
- [x] GitHub Actions run of the new workflow: `test` job green (fmt, clippy, 75 Rust
      tests, frontend typecheck/lint/43 tests/build); `build` job green, including the
      `qemu-user` smoke test proving the **embedded** SPA (`/`, hashed asset with content
      type, `/settings` fallback, JSON 404 for unknown API)
- [x] `v1.0.0` tag published; release assets built by CI, downloaded again and verified:
      `sha256sum -c` OK, extracted binary reports `amo-vault 1.0.0`, serves `/api/health`,
      the embedded SPA and an API 404
- [ ] Raspberry Pi 4 hardware run (unavailable in this environment)

## Known Limitations (honest)

- **FFmpeg must be installed by you.** The media paths (probe, thumbnails, previews,
  subtitles, transcode) were verified here with a locally staged static ARM64 build, but
  the shipped deployment scripts expect a system package (`apt install ffmpeg`) or the
  `ffmpeg_path`/`ffprobe_path` settings. Without a binary the server reports the tools as
  unavailable and the UI disables those actions instead of failing silently.
- **ARM64 native only.** All tests ran on aarch64 Ubuntu 24.04 (7 vCPU, ~7 GiB RAM).
  Raspberry Pi 4 performance and thermal behaviour are unmeasured.
- **Metadata is not hidden.** File sizes, mtimes, inode numbers, the folder graph, and
  technical media metadata (duration, codecs, dimensions) remain observable on disk and
  in the database. Contents, filenames and folder names are encrypted. See SECURITY.md.
- **Search is metadata-only.** Because names are encrypted at rest, full-text search
  cannot be done server-side over ciphertext without leaking a search index; the current
  search filters the decrypted listing for the authenticated caller.
- **Physical filenames stay readable by default.** In-place encryption does not rename
  files (that would break your existing media layout). Enabling `encrypt_names` on a
  library makes *new uploads* use opaque `amo_<id><ext>` names; existing files keep their
  original names.
- **No secure erase.** Deleting a file unlinks it; flash wear-levelling means physical
  remnants cannot be guaranteed gone.
- **Single-writer assumption.** One server process per data directory. There is no
  distributed locking across machines.
- **The release is public, so a single-line `curl | bash` is possible.** The installer
  still downloads the bundle itself when run outside a checkout (via the GitHub API,
  honouring `GITHUB_TOKEN`/`GH_TOKEN` for rate limits or forks), and the bundle ships
  `install.sh`, so the normal path is extract + `sudo ./install.sh`.
- **Virtual disk mount/unmount needs real hardware to confirm.** The sandbox has no
  `CAP_SYS_ADMIN` and no loop devices, so image creation, ext4 formatting, resizing and
  validation are tested for real, but attach + mount + the systemd helper are verified by
  unit tests and review only. Run the checked list on a Pi before relying on mounts.
  Virtual disk image files are ordinary files: anyone with host access to the image folder
  can read or copy the ext4 filesystem inside, just like any other library directory.
- **Generated passwords are shown once.** The installer prints the password and the
  recovery key to the terminal; it does not write them to a file, so if you close the
  terminal without saving them you must sign in with the recovery key and set a new one.
