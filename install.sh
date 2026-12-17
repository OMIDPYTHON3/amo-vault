#!/usr/bin/env bash
# amo-vault one-command installer.
#
# From an extracted release bundle or a git checkout:
#
#   sudo ./install.sh --library /path/to/your/media
#
# With no --library it indexes /srv/amo-vault/media (created if missing).
#
# The installer:
#   1. installs the binary and frontend under /opt/amo-vault,
#   2. creates and starts a hardened systemd service,
#   3. creates the vault with a generated password,
#   4. indexes the media folders you pass,
#   5. prints the URL, the password and the recovery key.
#
# No browser setup, no config file to edit, no manual systemctl commands.
# Re-running it upgrades in place and never resets the password, the recovery
# key or your media.
#
# Options:
#   --library DIR     media folder to index (repeatable; default
#                     /srv/amo-vault/media, created if missing)
#   --port PORT       listen port (default: 8090)
#   --bind ADDR       listen address (default: 0.0.0.0 so a phone on the same
#                     LAN can reach it; set 127.0.0.1 when using a TLS proxy)
#   --password VALUE  use this vault password instead of a generated one
#   --version VER     release version to fetch when this script has to download
#   --from-file PATH  install from a local release tarball (no download)
#   --no-systemd      install files only; run the server in the background
#   --uninstall       remove the service and program files (data kept)
#   --purge           with --uninstall: also delete database, keys and storage
#
# The repository is private, so downloading the release needs read access:
# export GITHUB_TOKEN (or GH_TOKEN), or be logged in with the gh CLI.
set -euo pipefail

REPO="${AMO_VAULT_REPO:-OMIDPYTHON3/amo-vault}"
INSTALL_ROOT="${INSTALL_ROOT:-/opt/amo-vault}"
DATA_ROOT="${DATA_ROOT:-/var/lib/amo-vault}"
CONFIG_DIR="${CONFIG_DIR:-/etc/amo-vault}"
SERVICE_USER="${SERVICE_USER:-amo-vault}"
UNIT_NAME="amo-vault.service"
HELPER_UNIT="amo-vault-disk-helper.service"
TARGET="aarch64-unknown-linux-gnu"

LIBRARIES=()
PORT=""
BIND=""
PASSWORD=""
VERSION=""
FROM_FILE=""
UNINSTALL=0
PURGE=0
NO_SYSTEMD=0

log() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
    # Print the leading comment block, whatever its length.
    awk 'NR==1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "$0"
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --library) LIBRARIES+=("${2:?--library needs a directory}"); shift 2 ;;
        --library=*) LIBRARIES+=("${1#*=}"); shift ;;
        --port) PORT="${2:?--port needs a number}"; shift 2 ;;
        --port=*) PORT="${1#*=}"; shift ;;
        --bind) BIND="${2:?--bind needs an address}"; shift 2 ;;
        --bind=*) BIND="${1#*=}"; shift ;;
        --password) PASSWORD="${2:?--password needs a value}"; shift 2 ;;
        --password=*) PASSWORD="${1#*=}"; shift ;;
        --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --from-file) FROM_FILE="${2:?--from-file needs a path}"; shift 2 ;;
        --from-file=*) FROM_FILE="${1#*=}"; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        --no-systemd) NO_SYSTEMD=1; shift ;;
        -h|--help) usage ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
[[ -d /run/systemd/system ]] || NO_SYSTEMD=1

# --- uninstall --------------------------------------------------------------
if [[ $UNINSTALL -eq 1 ]]; then
    if [[ $NO_SYSTEMD -eq 0 ]]; then
        log "stopping and disabling $UNIT_NAME"
        systemctl disable --now "$UNIT_NAME" 2>/dev/null || true
        systemctl disable --now "$HELPER_UNIT" 2>/dev/null || true
        rm -f "/etc/systemd/system/$UNIT_NAME" "/etc/systemd/system/$HELPER_UNIT"
        rm -rf "/etc/systemd/system/$UNIT_NAME.d" "/etc/systemd/system/$HELPER_UNIT.d"
        systemctl daemon-reload 2>/dev/null || true
    fi
    if [[ $PURGE -eq 1 ]]; then
        log "removing database, keys and app storage"
        rm -rf "$DATA_ROOT/data" "$DATA_ROOT/storage"
        rm -rf "$CONFIG_DIR"
        userdel "$SERVICE_USER" 2>/dev/null || true
    else
        log "keeping $DATA_ROOT and $CONFIG_DIR (use --purge to delete them)"
    fi
    rm -rf "$INSTALL_ROOT"
    ok "uninstalled. Media in your own library folders was never touched."
    exit 0
fi

# --- platform check ---------------------------------------------------------
ARCH="$(uname -m)"
[[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]] || die "prebuilt binaries are aarch64; this machine is $ARCH. Build from source instead (see INSTALLATION.md)."
command -v tar >/dev/null || die "tar is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

log "installing amo-vault for $ARCH"

# --- fetch the release bundle ----------------------------------------------
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BUNDLE_DIR=""

download_release() {
    local api="https://api.github.com/repos/$REPO"
    local auth=()
    # A private repo needs a token. Accept GITHUB_TOKEN or GH_TOKEN, or an
    # existing gh CLI login.
    local token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
    if [[ -z "$token" ]] && command -v gh >/dev/null 2>&1; then
        token="$(gh auth token 2>/dev/null || true)"
    fi
    [[ -n "$token" ]] && auth=(-H "Authorization: Bearer $token")

    local release_json
    if [[ -n "$VERSION" ]]; then
        release_json="$(curl -fsSL "${auth[@]}" "$api/releases/tags/v$VERSION")" \
            || die "cannot find release v$VERSION"
    else
        release_json="$(curl -fsSL "${auth[@]}" "$api/releases/latest")" \
            || die "cannot find a published release. Pass --from-file, or set GITHUB_TOKEN for a private repo."
        VERSION="$(printf '%s' "$release_json" | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -1)"
    fi
    [[ -n "$VERSION" ]] || die "could not determine the release version"

    local asset_name="amo-vault-$VERSION-$TARGET.tar.gz"
    local asset_id asset_sha
    asset_id="$(printf '%s' "$release_json" | python3 -c "
import json,sys
d=json.load(sys.stdin)
name='$asset_name'
for a in d.get('assets',[]):
    if a['name']==name: print(a['id']); break
" 2>/dev/null || true)"
    [[ -n "$asset_id" ]] || die "release v$VERSION has no asset $asset_name"

    log "downloading $asset_name"
    # Private-repo release assets must be fetched through the API with an
    # authenticated Accept header; public ones work through browser_download_url.
    if [[ ${#auth[@]} -gt 0 ]]; then
        curl -fsSL "${auth[@]}" -H "Accept: application/octet-stream" \
            -o "$TMP/$asset_name" "$api/releases/assets/$asset_id" \
            || die "download failed (is the token allowed to read this repository?)"
    else
        curl -fsSL -o "$TMP/$asset_name" \
            "https://github.com/$REPO/releases/download/v$VERSION/$asset_name" \
            || die "download failed"
    fi

    # Verify against the release's .sha256 asset when present.
    asset_sha="$(curl -fsSL "${auth[@]}" -H "Accept: application/octet-stream" \
        "$api/releases/assets/$(printf '%s' "$release_json" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for a in d.get('assets',[]):
    if a['name']=='$asset_name.sha256': print(a['id']); break
" 2>/dev/null || true)" 2>/dev/null || true)"
    if [[ -n "$asset_sha" ]]; then
        local expected actual
        expected="$(printf '%s' "$asset_sha" | awk '{print $1}')"
        actual="$(sha256sum "$TMP/$asset_name" | awk '{print $1}')"
        [[ "$expected" == "$actual" ]] || die "checksum mismatch for $asset_name"
        ok "checksum verified"
    fi

    tar -xzf "$TMP/$asset_name" -C "$TMP"
    BUNDLE_DIR="$(find "$TMP" -maxdepth 1 -type d -name "amo-vault-$VERSION-*" | head -1)"
    [[ -n "$BUNDLE_DIR" ]] || die "unexpected archive layout"
}

if [[ -n "${BINARY_SRC:-}" && -n "${WEB_SRC:-}" ]]; then
    # Legacy explicit paths (the pre-1.0 deploy/install.sh contract).
    [[ -f "$BINARY_SRC" ]] || die "BINARY_SRC does not exist: $BINARY_SRC"
    [[ -f "$WEB_SRC/index.html" ]] || die "WEB_SRC has no index.html: $WEB_SRC"
    BUNDLE_DIR=""
    log "using explicit BINARY_SRC/WEB_SRC"
elif [[ -n "$FROM_FILE" ]]; then
    [[ -f "$FROM_FILE" ]] || die "no such file: $FROM_FILE"
    log "using local bundle $FROM_FILE"
    tar -xzf "$FROM_FILE" -C "$TMP"
    BUNDLE_DIR="$(find "$TMP" -maxdepth 1 -mindepth 1 -type d | head -1)"
    [[ -n "$BUNDLE_DIR" ]] || die "unexpected archive layout"
else
    # A git checkout or an extracted release bundle already contains a build:
    # target/release/amo-vault and web/dist next to this script. When the script
    # arrives on stdin (`bash < install.sh`) there is no such directory, so fall
    # back to downloading.
    SELF_DIR=""
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    fi
    if [[ -n "$SELF_DIR" && -f "$SELF_DIR/target/release/amo-vault" \
        && -f "$SELF_DIR/web/dist/index.html" ]]; then
        BUNDLE_DIR="$SELF_DIR"
        log "using the build in $BUNDLE_DIR"
    else
        download_release
    fi
fi

if [[ -z "${BINARY_SRC:-}" || -z "${WEB_SRC:-}" ]]; then
    BINARY_SRC="$BUNDLE_DIR/target/release/amo-vault"
    WEB_SRC="$BUNDLE_DIR/web/dist"
fi
[[ -f "$BINARY_SRC" ]] || die "bundle has no binary at $BINARY_SRC"
[[ -f "$WEB_SRC/index.html" ]] || die "bundle has no frontend at $WEB_SRC"

# --- defaults ---------------------------------------------------------------
if [[ -z "$BIND" ]]; then
    BIND="0.0.0.0"
fi
if [[ -z "$PORT" ]]; then
    PORT="8090"
fi
BIND_ADDR="$BIND:$PORT"
if [[ ${#LIBRARIES[@]} -eq 0 ]]; then
    LIBRARIES=("/srv/amo-vault/media")
fi

# --- service account and directories ----------------------------------------
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "creating service user $SERVICE_USER"
    useradd --system --home-dir "$DATA_ROOT" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

log "creating directories"
install -d -m 0755 "$INSTALL_ROOT" "$INSTALL_ROOT/bin" "$INSTALL_ROOT/web"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT/data"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT/storage"
install -d -m 0750 "$CONFIG_DIR"

# --- binary and frontend ----------------------------------------------------
if [[ $NO_SYSTEMD -eq 0 ]] && systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    log "stopping the running service"
    systemctl stop "$UNIT_NAME"
fi

log "installing binary"
install -m 0755 -o root -g root "$BINARY_SRC" "$INSTALL_ROOT/bin/amo-vault"

# The privileged helper ships next to the server binary in the same release
# bundle. Without it virtual disks can be created but not mounted.
HELPER_SRC="${HELPER_SRC:-$(dirname "$BINARY_SRC")/amo-vault-disk-helper}"
if [[ -f "$HELPER_SRC" ]]; then
    install -m 0755 -o root -g root "$HELPER_SRC" "$INSTALL_ROOT/bin/amo-vault-disk-helper"
    HAVE_HELPER=1
else
    HAVE_HELPER=0
    warn "amo-vault-disk-helper not found next to the server binary; virtual disks will not mount"
fi

log "installing frontend"
rm -rf "$INSTALL_ROOT/web/dist.new"
cp -a "$WEB_SRC" "$INSTALL_ROOT/web/dist.new"
chown -R root:root "$INSTALL_ROOT/web/dist.new"
rm -rf "$INSTALL_ROOT/web/dist.old"
[[ -d "$INSTALL_ROOT/web/dist" ]] && mv "$INSTALL_ROOT/web/dist" "$INSTALL_ROOT/web/dist.old"
mv "$INSTALL_ROOT/web/dist.new" "$INSTALL_ROOT/web/dist"
rm -rf "$INSTALL_ROOT/web/dist.old"

# --- media directories ------------------------------------------------------
# Make each library directory readable/writable by the service user. A systemd
# unit with ProtectSystem=strict also needs it in ReadWritePaths, which is
# written into a drop-in below.
READ_WRITE_PATHS=()
NORMALIZED_LIBRARIES=()
PENDING_CHOWN=()
for dir in "${LIBRARIES[@]}"; do
    abs="$(realpath -m -- "$dir")"
    if [[ ! -d "$abs" ]]; then
        log "creating media directory $abs"
        install -d -m 0755 "$abs"
        # A directory we created is ours to hand over.
        chown -R "$SERVICE_USER:$SERVICE_USER" "$abs" 2>/dev/null || true
    elif [[ -z "$(ls -A "$abs" 2>/dev/null)" ]]; then
        # An existing but empty directory: safe to hand over too.
        chown "$SERVICE_USER:$SERVICE_USER" "$abs" 2>/dev/null || true
    else
        # Never recursively chown a folder full of the user's own media. That
        # would change ownership of files we did not create and can lock the
        # owner out of their own library. Give the service user access to the
        # directory itself and say exactly what else is needed.
        chown "$SERVICE_USER:$SERVICE_USER" "$abs" 2>/dev/null || true
        [[ "$SERVICE_USER" == "root" ]] || PENDING_CHOWN+=("$abs")
    fi
    READ_WRITE_PATHS+=("$abs")
    NORMALIZED_LIBRARIES+=("$abs")
done

# --- virtual disk directories -----------------------------------------------
# The mount root holds one subdirectory per virtual disk; images live in a
# separate folder that the UI offers as the default. Both belong to the service
# account so it can create mount points and image files.
MOUNTS_DIR="${MOUNTS_DIR:-/srv/amo-vault/disks}"
IMAGES_DIR="${IMAGES_DIR:-/srv/amo-vault/images}"
log "creating virtual disk directories"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" /srv/amo-vault
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$MOUNTS_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$IMAGES_DIR"
SERVICE_UID="$(id -u "$SERVICE_USER")"
SERVICE_GID="$(id -g "$SERVICE_USER")"

# --- configuration ----------------------------------------------------------
ENV_FILE="$CONFIG_DIR/amo-vault.env"
if [[ ! -f "$ENV_FILE" ]]; then
    log "writing $ENV_FILE"
    cat > "$ENV_FILE" <<EOF
# amo-vault runtime configuration (created by the installer).
AMO_VAULT_DATA_DIR=$DATA_ROOT/data
AMO_VAULT_STORAGE_DIR=$DATA_ROOT/storage
AMO_VAULT_WEB_DIR=$INSTALL_ROOT/web/dist
AMO_VAULT_BIND=$BIND_ADDR
AMO_VAULT_COOKIE_SECURE=false
AMO_VAULT_MOUNTS_DIR=$MOUNTS_DIR
AMO_VAULT_DISKS_DIR=$IMAGES_DIR
AMO_VAULT_DISK_HELPER_SOCKET=/run/amo-vault/disk-helper.sock
RUST_LOG=amo_vault=info,tower_http=warn
EOF
    chmod 0640 "$ENV_FILE"
else
    log "keeping existing $ENV_FILE"
    # Keep an upgraded install's existing data/storage/web paths but apply the
    # bind address the user just asked for.
    if grep -q '^AMO_VAULT_BIND=' "$ENV_FILE"; then
        sed -i "s|^AMO_VAULT_BIND=.*|AMO_VAULT_BIND=$BIND_ADDR|" "$ENV_FILE"
    else
        echo "AMO_VAULT_BIND=$BIND_ADDR" >> "$ENV_FILE"
    fi
    DATA_ROOT="$(grep -E '^AMO_VAULT_DATA_DIR=' "$ENV_FILE" | cut -d= -f2- | sed 's|/data$||' || echo "$DATA_ROOT")"
    # Add the virtual disk settings to an upgraded install (idempotent).
    grep -q '^AMO_VAULT_MOUNTS_DIR=' "$ENV_FILE" || echo "AMO_VAULT_MOUNTS_DIR=$MOUNTS_DIR" >> "$ENV_FILE"
    grep -q '^AMO_VAULT_DISKS_DIR=' "$ENV_FILE" || echo "AMO_VAULT_DISKS_DIR=$IMAGES_DIR" >> "$ENV_FILE"
    grep -q '^AMO_VAULT_DISK_HELPER_SOCKET=' "$ENV_FILE" || echo "AMO_VAULT_DISK_HELPER_SOCKET=/run/amo-vault/disk-helper.sock" >> "$ENV_FILE"
fi

# --- create the vault and scan libraries ------------------------------------
# Guard: an older binary that predates `--init` would treat the flag as an
# unknown argument and start serving, hanging the installer. Fail loudly instead.
if ! "$INSTALL_ROOT/bin/amo-vault" --help 2>/dev/null | grep -q -- '--init'; then
    die "this binary does not support --init; it is too old for this installer (upgrade the release bundle)"
fi

# `--init --if-needed` is a no-op on an upgraded install, so re-running this
# installer never overwrites the password or recovery key.
log "initializing the vault"
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
# Run provisioning as the service user so files it creates are owned by it.
INIT_ARGS=(--init --if-needed)
[[ -n "$PASSWORD" ]] && INIT_ARGS+=(--password "$PASSWORD")
for dir in "${NORMALIZED_LIBRARIES[@]}"; do
    INIT_ARGS+=(--library "$dir")
done
# A provisioning run should take seconds even on a large library; cap it so a
# wedged process cannot hang the install forever.
TIMEOUT_CMD=()
command -v timeout >/dev/null 2>&1 && TIMEOUT_CMD=(timeout 1800)
set +e
if [[ "$SERVICE_USER" != "root" ]] && command -v runuser >/dev/null 2>&1; then
    INIT_OUT="$(runuser -u "$SERVICE_USER" -- env AMO_VAULT_DATA_DIR="$AMO_VAULT_DATA_DIR" \
        AMO_VAULT_STORAGE_DIR="$AMO_VAULT_STORAGE_DIR" \
        "${TIMEOUT_CMD[@]}" "$INSTALL_ROOT/bin/amo-vault" "${INIT_ARGS[@]}" 2>&1)"
else
    INIT_OUT="$("${TIMEOUT_CMD[@]}" "$INSTALL_ROOT/bin/amo-vault" "${INIT_ARGS[@]}" 2>&1)"
fi
INIT_RC=$?
set -e
if [[ $INIT_RC -ne 0 ]]; then
    printf '%s\n' "$INIT_OUT" >&2
    die "vault initialization failed"
fi

# Anything that is not one of the machine-readable keys is a warning worth
# showing (for example "could not add library: path is inside the data dir").
while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    case "$line" in
        PASSWORD=*|RECOVERY_KEY=*|LIBRARY=*|ALREADY_INITIALIZED=*) ;;
        *) warn "$line" ;;
    esac
done <<< "$INIT_OUT"

GENERATED_PASSWORD="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^PASSWORD=//p' | head -1)"
RECOVERY_KEY="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^RECOVERY_KEY=//p' | head -1)"
ALREADY="$(printf '%s\n' "$INIT_OUT" | grep -c '^ALREADY_INITIALIZED=1' || true)"
# Format is: LIBRARY=<name>\t<path>\t<files>\t<folders>\t<bytes>
LIBRARY_SUMMARY="$(printf '%s\n' "$INIT_OUT" | sed -n 's/^LIBRARY=//p' || true)"

# --- systemd unit -----------------------------------------------------------
if [[ $NO_SYSTEMD -eq 0 ]]; then
    log "installing $UNIT_NAME"
    UNIT_SRC="${UNIT_SRC:-${BUNDLE_DIR:-}/deploy/amo-vault.service}"
    [[ -f "$UNIT_SRC" ]] || UNIT_SRC="${SELF_DIR:-}/deploy/amo-vault.service"
    [[ -f "$UNIT_SRC" ]] || die "cannot find amo-vault.service"
    install -m 0644 "$UNIT_SRC" "/etc/systemd/system/$UNIT_NAME"

    # ReadWritePaths for the media folders (the unit itself stays read-only).
    DROPIN_DIR="/etc/systemd/system/$UNIT_NAME.d"
    install -d -m 0755 "$DROPIN_DIR"
    {
        echo "[Service]"
        for path in "${READ_WRITE_PATHS[@]}"; do
            echo "ReadWritePaths=$path"
        done
    } > "$DROPIN_DIR/50-media.conf"
    chmod 0644 "$DROPIN_DIR/50-media.conf"

    # --- privileged disk helper --------------------------------------------
    if [[ $HAVE_HELPER -eq 1 ]]; then
        log "installing $HELPER_UNIT"
        HELPER_UNIT_SRC="${HELPER_UNIT_SRC:-${BUNDLE_DIR:-}/deploy/amo-vault-disk-helper.service}"
        [[ -f "$HELPER_UNIT_SRC" ]] || HELPER_UNIT_SRC="${SELF_DIR:-}/deploy/amo-vault-disk-helper.service"
        if [[ -f "$HELPER_UNIT_SRC" ]]; then
            install -m 0644 "$HELPER_UNIT_SRC" "/etc/systemd/system/$HELPER_UNIT"
            HELPER_DROPIN="/etc/systemd/system/$HELPER_UNIT.d"
            install -d -m 0755 "$HELPER_DROPIN"
            {
                echo "[Service]"
                echo "ReadWritePaths=$MOUNTS_DIR $IMAGES_DIR /run/amo-vault"
                echo "Environment=AMO_VAULT_HELPER_MOUNT_ROOTS=$MOUNTS_DIR"
                echo "Environment=AMO_VAULT_HELPER_UID=$SERVICE_UID"
                echo "Environment=AMO_VAULT_HELPER_GID=$SERVICE_GID"
                # Allow every loop device the kernel currently provides.
                for node in /dev/loop-control /dev/loop[0-9]*; do
                    [[ -e "$node" ]] || continue
                    echo "DeviceAllow=$node rw"
                done
            } > "$HELPER_DROPIN/60-paths.conf"
            chmod 0644 "$HELPER_DROPIN/60-paths.conf"
            systemctl enable "$HELPER_UNIT" >/dev/null
        else
            warn "cannot find amo-vault-disk-helper.service; virtual disks will not mount"
        fi
    fi

    systemctl daemon-reload
    systemctl enable "$UNIT_NAME" >/dev/null
    if [[ $HAVE_HELPER -eq 1 ]]; then
        systemctl restart "$HELPER_UNIT" 2>/dev/null || warn "the disk helper failed to start"
    fi
    systemctl restart "$UNIT_NAME"

    log "waiting for the service"
    READY=0
    for _ in $(seq 1 45); do
        if systemctl is-active --quiet "$UNIT_NAME" && \
            curl -fsS -m 2 "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
            READY=1
            break
        fi
        sleep 1
    done
    if [[ $READY -ne 1 ]]; then
        journalctl -u "$UNIT_NAME" -n 40 --no-pager >&2 || true
        die "service failed to start"
    fi
else
    warn "systemd not available; the server was NOT started."
fi

# --- reachable address ------------------------------------------------------
HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
[[ -n "$HOST_IP" ]] || HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1 || true)"
[[ -n "$HOST_IP" ]] || HOST_IP="127.0.0.1"

# --- summary ----------------------------------------------------------------
echo
echo "=============================================================="
echo "  amo-vault is installed and running"
echo "=============================================================="
echo
if [[ $NO_SYSTEMD -eq 0 ]]; then
    echo "  Running as systemd service: $UNIT_NAME"
fi
echo
echo "  Open on this machine :  http://127.0.0.1:$PORT"
if [[ "$BIND" == "0.0.0.0" || "$BIND" == "::" ]]; then
    echo "  Open from your phone :  http://$HOST_IP:$PORT"
fi
echo
if [[ "$ALREADY" == "1" ]]; then
    echo "  The vault already existed, so nothing was reset."
    echo "  Sign in with your existing password."
else
    if [[ -n "$GENERATED_PASSWORD" ]]; then
        echo "  Password (generated):   $GENERATED_PASSWORD"
    else
        echo "  Password:               (the one you supplied)"
    fi
    if [[ -n "$RECOVERY_KEY" ]]; then
        echo "  Recovery key:           $RECOVERY_KEY"
        echo
        echo "  Save these now: the recovery key is shown only once and the"
        echo "  password is not stored anywhere in plaintext."
    fi
fi
if [[ -n "$LIBRARY_SUMMARY" ]]; then
    echo
    echo "  Media indexed:"
    while IFS=$'\t' read -r name path files folders bytes; do
        [[ -n "${path:-}" ]] || continue
        echo "    $name ($path): $files files, $folders folders, $bytes bytes"
    done <<< "$LIBRARY_SUMMARY"
fi
if [[ ${#PENDING_CHOWN[@]} -gt 0 ]]; then
    echo
    echo "  Action needed for existing media folders:"
    for dir in "${PENDING_CHOWN[@]}"; do
        echo "    $dir still belongs to its current owner."
        echo "    Browsing and streaming work; encrypting in place and uploading need:"
        echo "      sudo chown -R $SERVICE_USER:$SERVICE_USER $dir"
        echo "    (or give $SERVICE_USER write access another way)"
    done
fi
echo
echo "  Commands:"
echo "    sudo systemctl status $UNIT_NAME"
echo "    sudo journalctl -u $UNIT_NAME -f"
echo "    sudo $0 --uninstall"
echo
echo "=============================================================="
echo
echo "  Keep this on your own network. To expose it to the internet, put a TLS"
echo "  reverse proxy in front and re-run this installer with --bind 127.0.0.1"
echo "  and AMO_VAULT_COOKIE_SECURE=true. See INSTALLATION.md."
echo

# When there is no systemd, keep the server running in the background for this
# session so the printed address works immediately. A stale pid is restarted.
if [[ $NO_SYSTEMD -eq 1 ]]; then
    PID_FILE="$DATA_ROOT/amo-vault.pid"
    if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null; then
        log "stopping the previous manual server"
        kill "$(cat "$PID_FILE")" 2>/dev/null || true
        sleep 1
    fi
    log "starting the server in the background"
    nohup env AMO_VAULT_DATA_DIR="$AMO_VAULT_DATA_DIR" \
        AMO_VAULT_STORAGE_DIR="$AMO_VAULT_STORAGE_DIR" \
        AMO_VAULT_WEB_DIR="$AMO_VAULT_WEB_DIR" \
        AMO_VAULT_BIND="$AMO_VAULT_BIND" \
        AMO_VAULT_COOKIE_SECURE="$AMO_VAULT_COOKIE_SECURE" \
        "$INSTALL_ROOT/bin/amo-vault" >> "$DATA_ROOT/amo-vault.log" 2>&1 < /dev/null &
    echo $! > "$PID_FILE"
    SERVER_READY=0
    for _ in $(seq 1 30); do
        if curl -fsS -m 2 "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
            SERVER_READY=1
            break
        fi
        sleep 1
    done
    if [[ $SERVER_READY -eq 1 ]]; then
        ok "server listening on port $PORT (pid $(cat "$PID_FILE"))"
    else
        echo "saved:" >> /dev/null
        tail -20 "$DATA_ROOT/amo-vault.log" >&2 || true
        die "the server did not become healthy; see $DATA_ROOT/amo-vault.log"
    fi
    echo "  Logs:  $DATA_ROOT/amo-vault.log"
    echo "  Stop:  kill \$(cat $PID_FILE)"
fi

# Optional extras never make the install fail.
if command -v ffmpeg >/dev/null 2>&1; then
    ok "FFmpeg found: thumbnails, previews, subtitles and transcoding are available"
else
    warn "FFmpeg is not installed; thumbnails, previews, subtitles and transcoding stay disabled"
    warn "Enable them later with: sudo apt-get install -y ffmpeg && sudo systemctl restart $UNIT_NAME"
fi
