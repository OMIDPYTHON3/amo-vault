#!/usr/bin/env bash
# Restore an amo-vault backup created by deploy/backup.sh.
#
# The service is stopped, the current data directory is moved aside (never
# deleted), and the archive is unpacked into place. Encrypted media that lives
# in your own libraries is not touched by this script.
#
# Usage:
#   ./deploy/restore.sh /path/to/amo-vault-20260101T000000Z.tar.gz
#
# Environment overrides: DATA_ROOT, STORAGE_DIR, SERVICE_USER, INSTALL_ROOT.
set -euo pipefail

DATA_ROOT="${DATA_ROOT:-/var/lib/amo-vault}"
DATA_DIR="${AMO_VAULT_DATA_DIR:-$DATA_ROOT/data}"
STORAGE_DIR="${AMO_VAULT_STORAGE_DIR:-$DATA_ROOT/storage}"
SERVICE_USER="${SERVICE_USER:-amo-vault}"
UNIT_NAME="amo-vault.service"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

ARCHIVE="${1:-}"
[[ -n "$ARCHIVE" ]] || die "usage: $0 /path/to/backup.tar.gz"
[[ -f "$ARCHIVE" ]] || die "archive not found: $ARCHIVE"
[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

if [[ -f "$ARCHIVE.sha256" ]]; then
    log "verifying checksum"
    (cd "$(dirname "$ARCHIVE")" && sha256sum -c "$(basename "$ARCHIVE").sha256") \
        || die "checksum mismatch; refusing to restore"
fi

if systemctl list-unit-files "$UNIT_NAME" >/dev/null 2>&1; then
    log "stopping $UNIT_NAME"
    systemctl stop "$UNIT_NAME"
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ASIDE="$DATA_ROOT/pre-restore-$STAMP"
log "moving current data aside to $ASIDE"
mkdir -p "$DATA_ROOT"
if [[ -d "$DATA_DIR" ]]; then
    mv "$DATA_DIR" "$ASIDE-data"
fi
if [[ -d "$STORAGE_DIR" ]]; then
    mv "$STORAGE_DIR" "$ASIDE-storage"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
log "unpacking archive"
tar -xzf "$ARCHIVE" -C "$WORK"
[[ -f "$WORK/MANIFEST.txt" ]] || die "archive has no MANIFEST.txt; not an amo-vault backup"
sed -n '1,12p' "$WORK/MANIFEST.txt"

install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STORAGE_DIR"

if [[ -d "$WORK/db" ]]; then
    cp -a "$WORK/db/." "$DATA_DIR/"
fi
if [[ -d "$WORK/storage" ]]; then
    cp -a "$WORK/storage/." "$STORAGE_DIR/"
fi
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$STORAGE_DIR"
chmod 0700 "$DATA_DIR" "$STORAGE_DIR"

log "restored"
cat <<EOF

The previous data was kept at:
  $ASIDE-data
  $ASIDE-storage

Start the service and verify:
  systemctl start $UNIT_NAME
  journalctl -u $UNIT_NAME -n 40 --no-pager

Then unlock with your password or recovery key and run
Settings -> Storage -> Verify to confirm the restored files authenticate.
Remove the pre-restore copies once you are satisfied.

EOF
