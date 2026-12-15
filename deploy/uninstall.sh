#!/usr/bin/env bash
# Remove the amo-vault service and program files.
#
# Data is NOT deleted unless you pass --purge. Even with --purge, encrypted
# media that lives inside your own libraries is never touched: only the
# application data directory (database, keys, app-managed blobs) is removed.
#
#   ./deploy/uninstall.sh            # keep all data
#   ./deploy/uninstall.sh --purge    # delete database, keys and app storage
set -euo pipefail

INSTALL_ROOT="${INSTALL_ROOT:-/opt/amo-vault}"
DATA_ROOT="${DATA_ROOT:-/var/lib/amo-vault}"
CONFIG_DIR="${CONFIG_DIR:-/etc/amo-vault}"
SERVICE_USER="${SERVICE_USER:-amo-vault}"
UNIT_NAME="amo-vault.service"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

PURGE=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) die "unknown argument: $arg" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

if systemctl list-unit-files "$UNIT_NAME" >/dev/null 2>&1; then
    log "stopping and disabling $UNIT_NAME"
    systemctl disable --now "$UNIT_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT_NAME"
    systemctl daemon-reload
    systemctl reset-failed "$UNIT_NAME" 2>/dev/null || true
fi

if [[ $PURGE -eq 1 ]]; then
    log "purging application data (encrypted media in your libraries is kept)"
    rm -rf "$DATA_ROOT/data" "$DATA_ROOT/storage"
    rmdir "$DATA_ROOT" 2>/dev/null || true
    rm -rf "$CONFIG_DIR"
else
    log "keeping $DATA_ROOT and $CONFIG_DIR"
fi

log "removing program files"
rm -rf "$INSTALL_ROOT"

if id -u "$SERVICE_USER" >/dev/null 2>&1 && [[ $PURGE -eq 1 ]]; then
    log "removing service user $SERVICE_USER"
    userdel "$SERVICE_USER" 2>/dev/null || true
fi

log "done"
if [[ $PURGE -eq 0 ]]; then
    echo "Data is still in $DATA_ROOT. Re-install to pick it up again."
fi
