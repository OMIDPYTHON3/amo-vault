# Installation

**The fast path is one command.** Download the release bundle, extract it, run
`install.sh`. It installs the service, creates the vault with a generated password,
indexes your media folder, starts everything and prints the URL and password.

```bash
tar -xzf amo-vault-*-aarch64-unknown-linux-gnu.tar.gz
cd amo-vault-*-aarch64-unknown-linux-gnu
sudo ./install.sh --library /path/to/your/media
```

That is the entire install; the rest of this document is for custom setups, source
builds, and operations. Both paths assume Linux.

| What the installer does | Path |
|---|---|
| binary | `/opt/amo-vault/bin/amo-vault` |
| frontend | `/opt/amo-vault/web/dist` |
| database + keys | `/var/lib/amo-vault/data` |
| app-managed blobs | `/var/lib/amo-vault/storage` |
| configuration | `/etc/amo-vault/amo-vault.env` (created once) |
| service | `amo-vault.service` (systemd, unprivileged user, hardened) |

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
published as a release asset. The archive mirrors the repository layout and
contains `install.sh` at its root, so installing is a single command.

The repository is private, so a bare `curl` cannot read the release. Either
download the asset from the release page in a browser, or use the GitHub CLI:

```bash
gh release download v0.2.1 --repo OMIDPYTHON3/amo-vault --pattern '*aarch64*'
sha256sum -c amo-vault-*-aarch64-unknown-linux-gnu.tar.gz.sha256

tar -xzf amo-vault-*-aarch64-unknown-linux-gnu.tar.gz
cd amo-vault-*-aarch64-unknown-linux-gnu
sudo ./install.sh --library /srv/media
```

Without `gh`, the same download through the API:

```bash
REPO=OMIDPYTHON3/amo-vault
TAG=v0.2.0
export GITHUB_TOKEN=...            # token with read access to the repo
ASSET_ID=$(curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
  "https://api.github.com/repos/$REPO/releases/tags/$TAG" \
  | python3 -c "import json,sys;d=json.load(sys.stdin);print(next(a['id'] for a in d['assets'] if a['name'].endswith('.tar.gz')))")
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/octet-stream" \
  -o amo-vault.tar.gz "https://api.github.com/repos/$REPO/releases/assets/$ASSET_ID"
```

The bundle contains `install.sh`, `target/release/amo-vault`, `web/dist/`,
`deploy/`, the documentation, and a `VERSION` file recording the exact commit it
was built from. The binary links libsodium and SQLite statically; it needs only glibc.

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

To publish manually: `git tag v0.2.0 && git push origin v0.2.0`, or run the
workflow from the Actions tab and pass a tag.

## 3. Install the service

```bash
sudo ./install.sh --library /srv/media
```

`deploy/install.sh` is kept as a thin wrapper around the same script, so older
instructions and scripts that call it keep working.

| Flag | Effect |
|---|---|
| `--library DIR` | media folder to index; repeatable. Created if missing. Default `/srv/amo-vault/media` |
| `--port PORT` | listen port (default `8090`) |
| `--bind ADDR` | listen address (default `0.0.0.0` so a phone on the LAN can reach it; use `127.0.0.1` behind a TLS proxy) |
| `--password VALUE` | use this vault password instead of a generated one |
| `--version VER` | release to fetch when the script downloads its own bundle |
| `--from-file PATH` | install from a local bundle instead of downloading |
| `--no-systemd` | install files only and run the server in the background |
| `--uninstall [--purge]` | remove program files; `--purge` also deletes database, keys and app storage |

What it does, in order: create the service user and directories, install the binary and
frontend, write the config once, provision the vault (`--init --if-needed`), scan the
libraries, install and start the systemd unit, wait for `/api/health`, then print the
address, password and recovery key.

Re-running it is safe and is the upgrade path: the binary and frontend are replaced,
data and configuration are untouched, and an existing vault is **never** re-provisioned,
so the password and recovery key do not change.

If systemd is not available the script still installs, starts the server in the
background with `nohup`, and prints the PID file and log path.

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
2. Under `ProtectSystem=strict`, the path must be allow-listed.

`install.sh` writes a drop-in at
`/etc/systemd/system/amo-vault.service.d/50-media.conf` containing the
`ReadWritePaths` entries, then reloads systemd. It gives the service user ownership of
media directories it creates (or finds empty) and of the directory entry of an existing
folder, but it **never** recursively `chown`s a folder that already holds your media —
that would change ownership of files the vault did not create. For a non-empty existing
folder the installer prints the exact `sudo chown -R amo-vault:amo-vault DIR` command if
you want in-place encryption and uploads there; browsing and streaming work without it.

To add a library later, re-run the installer with all your folders, or add it by hand:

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

If you used `install.sh`, the vault already exists: open the printed URL and sign in
with the printed password. **Write down the recovery key it printed** — it is shown
once and is the only way back in if you forget the password. It is never stored in
plaintext and cannot be re-displayed.

If you installed without provisioning (manual run, or `--no-systemd` on a host where
provisioning was skipped), the setup screen asks you to create a password instead.

Either way, add or confirm a library, scan it, and play something.

### Non-interactive provisioning

`install.sh` uses this; it is also useful for scripted installs:

```bash
amo-vault --init --library /srv/media            # generated password, printed once
amo-vault --init --password 'my long passphrase' --library /srv/media
amo-vault --init --if-needed                     # no-op if a vault already exists
```

It prints machine-readable lines on stdout (`PASSWORD=`, `RECOVERY_KEY=`,
`LIBRARY=name<TAB>path<TAB>files<TAB>folders<TAB>bytes`) and refuses to run twice
unless `--if-needed` is passed, so it can never silently replace a password.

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
| `install.sh` stops with "prebuilt binaries are aarch64" | the release is ARM64 only; build from source on x86_64 |
| Installer says "FFmpeg is not installed" | optional: `sudo apt-get install -y ffmpeg && sudo systemctl restart amo-vault` |
| Lost the generated password | sign in with the recovery key on the unlock screen, then set a new password |
| `409 Filesystem is not supported for in-place conversion` | library is on an unsupported FS; move it or keep files plaintext |
| `409 The file changed since it was scanned` | file was modified outside the app; re-scan |
| Thumbnails/previews missing, Settings shows FFmpeg unavailable | install `ffmpeg` or set `AMO_VAULT_FFMPEG`/`AMO_VAULT_FFPROBE` |
| Login "succeeds" but you are bounced back | `AMO_VAULT_COOKIE_SECURE=true` while browsing over plain HTTP |
| Upload fails immediately | destination library missing/unmounted, or disk full (the app checks free space first) |
| Service won't start after adding a library | path not in `ReadWritePaths` |
