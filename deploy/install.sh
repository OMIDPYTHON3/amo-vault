#!/usr/bin/env bash
# Install amo-vault from a built binary and the built frontend.
#
# Idempotent: re-running upgrades the binary and frontend in place, keeps all
# data, and does not touch an existing configuration file.
#
# Requirements: root, a systemd host, a release build produced by
# `cargo build --release` and a frontend build produced by `npm run build`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

BINARY_SRC="${BINARY_SRC:-$REPO_DIR/target/release/amo-vault}"
WEB_SRC="${WEB_SRC:-$REPO_DIR/web/dist}"

INSTALL_ROOT="${INSTALL_ROOT:-/opt/amo-vault}"
DATA_ROOT="${DATA_ROOT:-/var/lib/amo-vault}"
CONFIG_DIR="${CONFIG_DIR:-/etc/amo-vault}"
SERVICE_USER="${SERVICE_USER:-amo-vault}"
UNIT_NAME="amo-vault.service"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
[[ -f "$BINARY_SRC" ]] || die "missing binary: $BINARY_SRC (run: cargo build --release)"
[[ -f "$WEB_SRC/index.html" ]] || die "missing frontend build: $WEB_SRC (run: cd web && npm run build)"

# --- service account -------------------------------------------------------
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "creating service user $SERVICE_USER"
    useradd --system --home-dir "$DATA_ROOT" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# --- directories -----------------------------------------------------------
log "creating directories"
install -d -m 0755 "$INSTALL_ROOT" "$INSTALL_ROOT/bin" "$INSTALL_ROOT/web"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT/data"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_ROOT/storage"
install -d -m 0750 "$CONFIG_DIR"

# --- binary and frontend ---------------------------------------------------
if systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    log "stopping running service before upgrade"
    systemctl stop "$UNIT_NAME"
fi

log "installing binary"
install -m 0755 -o root -g root "$BINARY_SRC" "$INSTALL_ROOT/bin/amo-vault"

log "installing frontend"
rm -rf "$INSTALL_ROOT/web/dist.new"
cp -a "$WEB_SRC" "$INSTALL_ROOT/web/dist.new"
chown -R root:root "$INSTALL_ROOT/web/dist.new"
rm -rf "$INSTALL_ROOT/web/dist.old"
if [[ -d "$INSTALL_ROOT/web/dist" ]]; then
    mv "$INSTALL_ROOT/web/dist" "$INSTALL_ROOT/web/dist.old"
fi
mv "$INSTALL_ROOT/web/dist.new" "$INSTALL_ROOT/web/dist"
rm -rf "$INSTALL_ROOT/web/dist.old"

# --- configuration ---------------------------------------------------------
if [[ -f "$CONFIG_DIR/amo-vault.env" ]]; then
    log "keeping existing $CONFIG_DIR/amo-vault.env"
else
    log "writing $CONFIG_DIR/amo-vault.env"
    sed -e "s|^AMO_VAULT_DATA_DIR=.*|AMO_VAULT_DATA_DIR=$DATA_ROOT/data|" \
        -e "s|^AMO_VAULT_STORAGE_DIR=.*|AMO_VAULT_STORAGE_DIR=$DATA_ROOT/storage|" \
        -e "s|^AMO_VAULT_WEB_DIR=.*|AMO_VAULT_WEB_DIR=$INSTALL_ROOT/web/dist|" \
        "$SCRIPT_DIR/amo-vault.env.example" > "$CONFIG_DIR/amo-vault.env"
    chmod 0640 "$CONFIG_DIR/amo-vault.env"
fi

# --- systemd unit ----------------------------------------------------------
log "installing $UNIT_NAME"
install -m 0644 "$SCRIPT_DIR/amo-vault.service" "/etc/systemd/system/$UNIT_NAME"
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null
systemctl restart "$UNIT_NAME"

log "waiting for the service to become healthy"
for _ in $(seq 1 30); do
    if systemctl is-active --quiet "$UNIT_NAME"; then
        break
    fi
    sleep 1
done
if ! systemctl is-active --quiet "$UNIT_NAME"; then
    journalctl -u "$UNIT_NAME" -n 40 --no-pager >&2 || true
    die "service failed to start"
fi

BIND_ADDR="$(grep -E '^AMO_VAULT_BIND=' "$CONFIG_DIR/amo-vault.env" | cut -d= -f2- || true)"
BIND_ADDR="${BIND_ADDR:-127.0.0.1:8090}"
log "installed. Listening on $BIND_ADDR (open it through your TLS reverse proxy)"
cat <<EOF

Next steps
  1. Allow each media library under ProtectSystem=strict:
       systemctl edit $UNIT_NAME
       [Service]
       ReadWritePaths=/srv/media
       systemctl restart $UNIT_NAME
  2. Put a TLS reverse proxy in front of $BIND_ADDR (see INSTALLATION.md).
  3. Set AMO_VAULT_COOKIE_SECURE=true in $CONFIG_DIR/amo-vault.env once HTTPS works.
  4. Open the web UI and complete first-run setup. Store the recovery key offline.

EOF
