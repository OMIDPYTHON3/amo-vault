# Installation

Two supported paths: a systemd install from source (`deploy/install.sh`), or a manual
run for testing. Both assume Linux.

---

## 1. System packages

Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libsodium23 libsodium-dev \
                        ffmpeg sqlite3 curl
# Build-only:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
```

`ffmpeg` is optional but strongly recommended: without it, thumbnails, previews,
subtitle extraction and transcoding report as unavailable in the UI (everything else,
including streaming and in-place encryption, works fine).

## 2. Get a binary

### Option A — prebuilt release (ARM64, recommended for a Pi)

Every `v*` tag is built by GitHub Actions on an aarch64 cross toolchain and
published as a release asset. The archive mirrors the repository layout, so the
install script works directly from it.

```bash
VERSION=0.1.0
BASE=https://github.com/OMIDPYTHON3/amo-vault/releases/download/v$VERSION
curl -fLO "$BASE/amo-vault-$VERSION-aarch64-unknown-linux-gnu.tar.gz"
curl -fLO "$BASE/amo-vault-$VERSION-aarch64-unknown-linux-gnu.tar.gz.sha256"

sha256sum -c amo-vault-$VERSION-aarch64-unknown-linux-gnu.tar.gz.sha256
tar -xzf amo-vault-$VERSION-aarch64-unknown-linux-gnu.tar.gz
cd amo-vault-$VERSION-aarch64-unknown-linux-gnu
sudo ./deploy/install.sh
```

The release bundle contains `target/release/amo-vault`, `web/dist/`, `deploy/`,
the documentation, and a `VERSION` file recording the exact commit it was built
from. The binary links libsodium and SQLite statically; it needs only glibc.

### Option B — build from source

```bash
git clone <your-repo> amo-vault && cd amo-vault
cargo build --release
cd web && npm ci && npm run build && cd ..
```

Result: `target/release/amo-vault` and `web/dist/`.

The release workflow lives in `.github/workflows/release-aarch64.yml`. It builds
the frontend, cross-compiles the server for `aarch64-unknown-linux-gnu`, boots
the resulting binary under `qemu-user` and checks `/api/health` plus the SPA
before publishing, so a release is never uploaded without having run.

To publish manually: `git tag v0.1.0 && git push origin v0.1.0`, or run the
workflow from the Actions tab and pass a tag.

## 3. Install the service

```bash
sudo ./deploy/install.sh
```

It creates:

| Path | Purpose |
|---|---|
| `/opt/amo-vault/bin/amo-vault` | binary |
| `/opt/amo-vault/web/dist` | frontend |
| `/var/lib/amo-vault/data` | SQLite database, key slots, storage pointer |
| `/var/lib/amo-vault/storage` | app-managed encrypted blobs |
| `/etc/amo-vault/amo-vault.env` | configuration (created once, then left alone) |

and a hardened `amo-vault.service`. Re-running the script upgrades the binary and
frontend without touching data or configuration.

## 4. Configuration

`/etc/amo-vault/amo-vault.env`:

| Variable | Default | Meaning |
|---|---|---|
| `AMO_VAULT_DATA_DIR` | `/var/lib/amo-vault/data` | database + key material |
| `AMO_VAULT_STORAGE_DIR` | `/var/lib/amo-vault/storage` | initial blob root (relocatable from the UI) |
| `AMO_VAULT_WEB_DIR` | `/opt/amo-vault/web/dist` | built frontend; API-only if unset |
| `AMO_VAULT_BIND` | `127.0.0.1:8090` | listen address |
| `AMO_VAULT_COOKIE_SECURE` | `false` | set `true` when served over HTTPS |
| `AMO_VAULT_FFMPEG` / `AMO_VAULT_FFPROBE` | unset | explicit tool paths |
| `RUST_LOG` | `amo_vault=info,tower_http=warn` | log filter |

Apply changes with `sudo systemctl restart amo-vault`.

## 5. Media libraries

Libraries are ordinary directories on your disk. Two rules:

1. The service user needs **read + write** access to any library you plan to encrypt
   in place; read-only access is enough for browsing and streaming plaintext files.
2. Under `ProtectSystem=strict`, the path must be allow-listed:

```bash
sudo systemctl edit amo-vault
```

```ini
[Service]
ReadWritePaths=/srv/media /mnt/media
```

```bash
sudo systemctl restart amo-vault
```

Then add it in the UI: **Libraries → Add library → path**. Adding a library is
read-only and requires an explicit confirmation checkbox; scanning never modifies media.

> Nested libraries are rejected, as are symlinked roots, `/`, paths inside the data
> directory, and system directories (`/etc`, `/usr`, `/proc`, `/dev`, `/boot`, `/var/lib`,
> …). Use real directory paths under `/srv`, `/mnt`, `/media` or `/home`. The root is
> re-validated on every scan, upload and conversion, so a stale or edited database row
> cannot redirect a rewrite into a system directory.

Supported filesystems for in-place conversion: ext2/3/4, XFS, Btrfs, F2FS, tmpfs,
overlayfs, ZFS. Others are refused with HTTP 409 rather than risking a failed rewrite.

## 6. TLS reverse proxy

The server speaks plain HTTP and is meant to sit behind a proxy. Example with Caddy
(automatic certificates):

```caddyfile
vault.example.com {
    reverse_proxy 127.0.0.1:8090
}
```

nginx equivalent:

```nginx
server {
    listen 443 ssl http2;
    server_name vault.example.com;

    ssl_certificate     /etc/letsencrypt/live/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.com/privkey.pem;

    client_max_body_size 0;          # chunked uploads; size is enforced by the app

    location / {
        proxy_pass         http://127.0.0.1:8090;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
        proxy_buffering    off;      # streaming and Range need unbuffered responses
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
    }
}
```

Once HTTPS works, set `AMO_VAULT_COOKIE_SECURE=true` and restart. Without it the session
cookie is sent over plain HTTP, which is fine on loopback but wrong on a network.

### Trusted-network mode

If you deliberately run without TLS on a LAN, bind to the LAN interface
(`AMO_VAULT_BIND=0.0.0.0:8080`) and understand the trade-off: passwords, session
cookies and decrypted media travel in cleartext across that network. The app already
sends CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, a restrictive
`Permissions-Policy`, and same-origin-only CORS, so a hostile *web page* cannot drive
the API — but a network eavesdropper still can.

## 7. First run

1. Open the URL. The setup screen asks for a password.
2. **Write down the recovery key.** It is shown once and is the only way back in if you
   forget the password. It is never stored in plaintext and cannot be re-displayed.
3. Add a library, scan it, and play something.

## 8. Operations

```bash
systemctl status amo-vault
journalctl -u amo-vault -f
sudo systemctl restart amo-vault
```

Backups: see [BACKUP_RESTORE.md](BACKUP_RESTORE.md).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `409 Filesystem is not supported for in-place conversion` | library is on an unsupported FS; move it or keep files plaintext |
| `409 The file changed since it was scanned` | file was modified outside the app; re-scan |
| Thumbnails/previews missing, Settings shows FFmpeg unavailable | install `ffmpeg` or set `AMO_VAULT_FFMPEG`/`AMO_VAULT_FFPROBE` |
| Login "succeeds" but you are bounced back | `AMO_VAULT_COOKIE_SECURE=true` while browsing over plain HTTP |
| Upload fails immediately | destination library missing/unmounted, or disk full (the app checks free space first) |
| Service won't start after adding a library | path not in `ReadWritePaths` |
