# amo-vault

A self-hosted, encrypted media library. Keep your movies, shows, music and photos in
their normal folders on your own disk, and have amo-vault encrypt them **in place** —
same path, same size accounting, no second copy, no cloud.

- **In-place encryption.** Files are rewritten where they already are, chunk by chunk,
  with a crash-safe journal. A power cut never leaves you with an unreadable file.
- **Read-only libraries.** Point it at an existing media folder. Scanning never touches
  file contents, timestamps or names. Files are only rewritten when *you* press
  Encrypt in the UI.
- **Real streaming.** HTTP Range, seeking, resume, subtitles, PiP, playback speed,
  keyboard and touch controls, optional transcoding fallback.
- **Small footprint.** Rust + SQLite, ~40 MB idle RSS, tuned for ARM64 boxes and
  Raspberry Pi 4-class hardware.

Everything runs locally. There is no account, no telemetry, no outbound network call.

---

## Requirements

| | |
|---|---|
| OS | Linux (tested on Ubuntu 24.04, aarch64 and x86_64) |
| Runtime deps | glibc only — libsodium and SQLite are linked statically in release builds |
| Optional | `ffmpeg` + `ffprobe` for thumbnails, previews, subtitle extraction, transcoding |
| Build deps | Rust 1.80+, Node.js 20+ (frontend only) |

## Install (ARM64, one command)

Download the release bundle for your architecture, extract it, and run the installer:

```bash
tar -xzf amo-vault-*-aarch64-unknown-linux-gnu.tar.gz
cd amo-vault-*-aarch64-unknown-linux-gnu
sudo ./install.sh --library /path/to/your/media
```

That is the whole install. The script:

1. installs the binary and frontend under `/opt/amo-vault`,
2. creates a hardened systemd service and starts it,
3. creates the vault with a **generated password**,
4. adds and indexes the media folder you passed,
5. prints the URL, the password and the recovery key.

No browser setup wizard, no config file to edit, no `systemctl` commands to type.
Open the printed address, sign in with the printed password, and save the recovery key.

Re-running the installer is safe: it upgrades the binary in place and **never** resets
the password, the recovery key or your media.

```bash
sudo ./install.sh --help            # every option
sudo ./install.sh --library /mnt/media --library /mnt/music --port 8080
sudo ./install.sh --uninstall       # remove the program; data and media are kept
sudo ./install.sh --uninstall --purge   # also delete database, keys and app storage
```

FFmpeg is optional; when it is on `PATH` the installer reports it and thumbnails,
previews, subtitle extraction and transcoding are enabled automatically:

```bash
sudo apt-get install -y ffmpeg && sudo systemctl restart amo-vault
```

> The repository is private, so the release assets are not downloadable with a plain
> `curl` from an unauthenticated shell. Get the bundle from the release page in a
> browser, or download it through the API:
>
> ```bash
> gh release download v0.2.0 --repo OMIDPYTHON3/amo-vault --pattern '*aarch64*'
> ```

See [INSTALLATION.md](INSTALLATION.md) for source builds, custom paths, reverse proxy
and TLS.

## Quick start (from source)

```bash
# 1. Backend
cargo build --release

# 2. Frontend
cd web && npm install && npm run build && cd ..

# 3. Run it
export AMO_VAULT_DATA_DIR="$PWD/data"
export AMO_VAULT_WEB_DIR="$PWD/web/dist"
export AMO_VAULT_BIND=127.0.0.1:8090
./target/release/amo-vault
```

Open <http://127.0.0.1:8090>, create a password, and **save the recovery key** it shows
you once. Then add a library (Settings → Libraries, or the Libraries page) and press
Scan.

> The default bind is loopback only. For access from other devices, put a TLS reverse
> proxy in front of it — see [INSTALLATION.md](INSTALLATION.md).

## Operations

```bash
sudo ./install.sh                        # install or upgrade; keeps data and config
sudo ./deploy/backup.sh /backups         # consistent DB + storage + key metadata
sudo ./deploy/restore.sh /backups/amo-vault-*.tar.gz
sudo ./install.sh --uninstall [--purge]
```

The unit runs as an unprivileged user with `ProtectSystem=strict`, an empty capability
set and a `@system-service` syscall filter. Media libraries live outside the data
directory, so the installer writes them into a `ReadWritePaths` drop-in automatically.

Logs: `sudo journalctl -u amo-vault -f`.

## How encryption works

Files are encrypted in place as a chunked, authenticated container at their original
path (`AMOV` header, 96-byte header, XChaCha20-Poly1305 per chunk, AAD binds file id +
chunk index + format version). Chunk sizes are individually addressable, so seeking stays
cheap and memory stays bounded.

The conversion itself is journaled:

1. Read the chunks that are about to be overwritten into a durable scratch copy inside
   `<library>/.amo-vault-tmp/`, `fsync` it, and `fsync` the journal row.
2. Only then overwrite those chunks in the original file.
3. Delete the scratch copy after the journal row advances.
4. Write the header last when encrypting (destroy it first when decrypting), so a
   half-converted file is never mistakable for a good one.

If the process dies at any point, startup recovery replays the recorded group. The file
stays `encrypting`/`decrypting` in the UI — never presented as playable — until recovery
succeeds or fails loudly. Cancellation is only allowed before the first byte is written.

See [ENCRYPTION_FORMAT.md](ENCRYPTION_FORMAT.md) for the byte layout and
[SECURITY.md](SECURITY.md) for the threat model, including what metadata is **not**
hidden (sizes, timestamps, folder graph, media codecs).

## Documentation

| File | Contents |
|---|---|
| [INSTALLATION.md](INSTALLATION.md) | Bare-metal install, systemd, reverse proxy, libraries, FFmpeg |
| [BACKUP_RESTORE.md](BACKUP_RESTORE.md) | What to back up, how to restore, disaster scenarios |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Toolchain setup, running tests, project layout |
| [API.md](API.md) | HTTP API reference |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Module layout and design decisions |
| [SECURITY.md](SECURITY.md) | Threat model, cryptography, known limits |
| [ENCRYPTION_FORMAT.md](ENCRYPTION_FORMAT.md) | On-disk format specification |

## Tests

```bash
cargo test --workspace          # unit + API + in-place engine tests
cd web && npm test              # frontend tests
```

The in-place suite (`tests/inplace_functional.rs`) covers byte-identical
encrypt→decrypt round trips (empty, 1 byte, exact chunk, multi-chunk), random-access
ranges, tamper/truncate/reorder detection, simulated crash + recovery for both
directions, path traversal and symlink escape, rejection of system directories,
re-validation of a tampered database row before scan/upload/conversion, scan
idempotency, and a full upload → finalize → range-stream cycle. It only ever operates
on disposable temp directories.

## Status

Honest state of the build is tracked in [TASKS.md](TASKS.md). Unverified items are
marked as such there rather than assumed working.
