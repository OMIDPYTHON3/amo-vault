# amo-vault v1.0.0

First stable release. One native Rust binary for Linux on ARM64 (aarch64 —
Raspberry Pi 4 / Ubuntu 24.04): encrypted media vault, HTTP Range streaming,
in-place file encryption and the built web UI, with **no Node.js, no Docker and
no external web server at runtime**.

## Highlights

- **Single self-contained executable.** The production frontend (`web/dist`) is
  embedded into the binary at compile time by `build.rs`. Running `amo-vault`
  serves both the API and the UI; `AMO_VAULT_WEB_DIR` can still override the
  embedded copy for frontend-only updates.
- **One native ARM64 binary per service.** `amo-vault` (HTTP server, never
  root) and `amo-vault-disk-helper` (narrowly scoped privileged helper for
  loop/mount/umount only, reached through a Unix socket).
- **Encrypted storage engine.** Per-file chunked encryption (AMOV format,
  XChaCha20-Poly1305 via libsodium), encrypted metadata in SQLite, key slots
  for password and recovery key, key rotation.
- **In-place library encryption.** Files are rewritten chunk by chunk with a
  crash-safe journal; the original filesystem layout, names and timestamps stay
  untouched until you press Encrypt.
- **Streaming built for Pi-class hardware.** HTTP Range requests decrypt only
  the chunks intersecting the requested byte range, one chunk at a time,
  bounded memory, no full plaintext temp copies. Seeking, resume, subtitles
  and optional FFmpeg transcoding work on top.
- **Web UI preserved.** React + Vite + Tailwind interface with Movies, TV,
  Videos, Music, Photos, Files, Favorites, Recent, Uploads, Libraries,
  Virtual Disks, Encryption, Settings and Watch.
- **Virtual disks** are loop-mounted ext4 image files registered as libraries,
  created/formatted/resized/mounted through the privileged helper. Note: these
  images are **not** dm-crypt/LUKS encrypted — they are ordinary files on the
  host, and media *inside* a library is protected by amo-vault's per-file
  encryption when you press Encrypt.
- **Hardened systemd units.** The server runs unprivileged with a minimal
  capability set; only the helper holds `CAP_SYS_ADMIN`, and only for
  loop/mount operations.

## Fixed since v0.2.1

- `README.md`, `INSTALLATION.md` and `TASKS.md` no longer claim the repository
  is private; release downloads work unauthenticated with `curl`/`gh`.
- Clippy `-D warnings` is clean on current stable Rust (the `statvfs` casts
  were annotated for 32/64-bit portability instead of triggering
  `unnecessary_cast`).
- Declared MSRV corrected to Rust 1.85 (required by the committed lockfile's
  edition-2024 dependencies).
- Release workflow hardened:
  - a new native `test` job gates every release on `cargo fmt --check`,
    `cargo clippy -- -D warnings`, the full Rust test suite, frontend
    typecheck/lint/unit tests and production build;
  - the `qemu-user` smoke test no longer sets `AMO_VAULT_WEB_DIR`, so it proves
    the released aarch64 binary serves the **embedded** SPA, a hashed asset
    with the correct content type, an SPA deep route, and a JSON 404 for
    unknown `/api/*` paths;
  - `workflow_dispatch` can build/test without publishing (`publish: false`).

## What is in the bundle

```
amo-vault-1.0.0-aarch64-unknown-linux-gnu/
  install.sh                             one-command installer
  target/release/amo-vault               server + storage engine + embedded web UI
  target/release/amo-vault-disk-helper   privileged loop/mount helper
  web/dist/                              built frontend (also embedded in the binary)
  deploy/                                systemd units, backup/restore/uninstall, env example
  *.md                                   documentation
  VERSION                                version, target and commit this bundle was built from
```

## Requirements

- Linux on aarch64 (Ubuntu 24.04 recommended); Raspberry Pi 4 (2 GB+)
- glibc only at runtime — libsodium and SQLite are linked in
- optional: `ffmpeg` for thumbnails, previews, subtitle extraction, transcoding

## Installation

```bash
# 1. Download and verify
curl -fLO https://github.com/OMIDPYTHON3/amo-vault/releases/download/v1.0.0/amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/OMIDPYTHON3/amo-vault/releases/download/v1.0.0/amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz.sha256
sha256sum -c amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz.sha256

# 2. Extract and install
tar -xzf amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz
cd amo-vault-1.0.0-aarch64-unknown-linux-gnu
sudo ./install.sh --library /path/to/your/media
```

The installer downloads nothing when run from the bundle. It installs into
`/opt/amo-vault`, creates the hardened `amo-vault` service and its disk helper,
generates a vault password, indexes the media folders you pass, starts
everything and prints the URL, the password and the recovery key. Re-running it
upgrades in place and never resets the password, the recovery key or your media.

Useful flags: `--port 8080`, `--bind 127.0.0.1` (behind a TLS proxy),
`--password VALUE`, `--from-file PATH`, `--uninstall [--purge]`, `--help`.

With the GitHub CLI:

```bash
gh release download v1.0.0 --repo OMIDPYTHON3/amo-vault --pattern '*aarch64*'
```

## Upgrading from 0.2.x

Run the new bundle's `install.sh` the same way. The binary, the helper and the
frontend are replaced; `/var/lib/amo-vault` (database, keys, encrypted storage)
and your media folders are untouched. No database migration is required for
this release.

## Verify the download

```bash
sha256sum -c amo-vault-1.0.0-aarch64-unknown-linux-gnu.tar.gz.sha256
./target/release/amo-vault --version   # amo-vault 1.0.0
```

## Known limitations

These are unchanged from 0.2.x and documented in full in `TASKS.md`:

- Real loop attach, mount/unmount and the privileged helper need
  `CAP_SYS_ADMIN` and loop devices; image creation, ext4 formatting, resizing
  and validation are tested for real, while attach + mount are covered by unit
  tests and code review in CI, not by hardware execution. Run the checklist in
  `TASKS.md` on a Pi before relying on mounts for important data.
- Virtual disk images are plain ext4 image files, not LUKS/dm-crypt encrypted;
  whoever can read the image file can copy it. Media encryption is per-file
  (AMOV format) and applies to library contents, not to the container image.
- Metadata (file sizes, mtimes, folder graph, technical media metadata) is not
  hidden; contents, filenames and folder names are encrypted.
- Virtual disk image files are ordinary host files; whoever can read the image
  file can copy it.
- Raspberry Pi 4 performance and thermals are not measured in CI.
- No secure erase; single-writer data directory; generated passwords are shown
  once and never written to disk.

## Built and tested by GitHub Actions

Every tag runs, on `ubuntu-22.04`:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`
3. `cargo test --workspace --locked -- --test-threads=1`
4. frontend: `npm ci`, `tsc --noEmit`, `eslint --max-warnings 0`, `vitest run`,
   `npm run build`
5. cross-compile `amo-vault` and `amo-vault-disk-helper` for
   `aarch64-unknown-linux-gnu` (release, `--locked`)
6. boot the aarch64 binary under `qemu-user`: `/api/health`, embedded `/`,
   hashed JS asset with content type, `/settings` SPA fallback, JSON 404 for
   unknown API routes
7. package the bundle, write the SHA-256 checksum and publish the GitHub
   Release assets
