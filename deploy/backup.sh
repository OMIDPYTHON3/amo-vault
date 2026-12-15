#!/usr/bin/env bash
# Create a consistent backup of the amo-vault application data.
#
# What is backed up:
#   * the SQLite database (copied through the online backup API via the
#     running server's WAL, so it is consistent without stopping the service)
#   * every encrypted app-managed blob in the storage root
#   * the encryption metadata export (key slots, wrapped master key,
#     recovery-key slot) fetched from /api/settings/backup
#
# What is NOT in this archive:
#   * media that lives in your own libraries (in-place encrypted files and
#     plaintext files). Those stay where they are. Back them up with your
#     normal filesystem tooling; the encryption metadata above is what you
#     need to decrypt them after a disaster.
#
# Usage:
#   ./deploy/backup.sh /path/to/backups            # uses configured paths
#   DATA_DIR=... STORAGE_DIR=... ./deploy/backup.sh /path/to/backups
set -euo pipefail

DATA_DIR="${AMO_VAULT_DATA_DIR:-${DATA_DIR:-/var/lib/amo-vault/data}}"
STORAGE_DIR="${AMO_VAULT_STORAGE_DIR:-${STORAGE_DIR:-/var/lib/amo-vault/storage}}"
BASE_URL="${AMO_VAULT_URL:-http://127.0.0.1:8090}"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

DEST="${1:-}"
[[ -n "$DEST" ]] || die "usage: $0 /path/to/backups"
[[ -d "$DATA_DIR" ]] || die "data directory not found: $DATA_DIR"

mkdir -p "$DEST"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ARCHIVE="$DEST/amo-vault-$STAMP.tar.gz"

log "staging database"
mkdir -p "$WORK/db"
# A WAL database must be copied with its WAL/SHM or via sqlite3 .backup. Use
# sqlite3 when available, otherwise fall back to a consistent-enough copy made
# while the service is idle (documented in BACKUP_RESTORE.md).
DB="$DATA_DIR/amo-vault.db"
[[ -f "$DB" ]] || DB="$(find "$DATA_DIR" -maxdepth 1 -name '*.db' | head -1)"
[[ -n "$DB" && -f "$DB" ]] || die "no database found in $DATA_DIR"
if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DB" ".backup '$WORK/db/$(basename "$DB")'"
    log "database copied with sqlite3 .backup"
else
    cp -a "$DB" "$WORK/db/"
    for ext in -wal -shm; do
        [[ -f "$DB$ext" ]] && cp -a "$DB$ext" "$WORK/db/" || true
    done
    log "sqlite3 not installed; copied database files as-is (stop the service for a guaranteed consistent copy)"
fi

if [[ -f "$DATA_DIR/storage-root" ]]; then
    cp -a "$DATA_DIR/storage-root" "$WORK/db/"
fi

log "staging storage root"
mkdir -p "$WORK/storage"
if [[ -d "$STORAGE_DIR" ]]; then
    cp -a "$STORAGE_DIR/." "$WORK/storage/"
else
    log "warning: storage root $STORAGE_DIR is missing; archive will not contain app-managed blobs"
fi

log "exporting encryption metadata from $BASE_URL"
# Requires an authenticated browser session; see BACKUP_RESTORE.md for the
# alternative of copying the database, which contains the same key material.
if command -v curl >/dev/null 2>&1; then
    if [[ -n "${AMO_VAULT_SESSION:-}" && -n "${AMO_VAULT_CSRF:-}" ]]; then
        curl -fsS -H "Cookie: $AMO_VAULT_SESSION" -H "x-csrf-token: $AMO_VAULT_CSRF" \
            "$BASE_URL/api/settings/backup" -o "$WORK/encryption-metadata.json" \
            && log "encryption metadata exported" \
            || log "warning: metadata export failed; the database copy still contains key material"
    else
        log "AMO_VAULT_SESSION/AMO_VAULT_CSRF not set; skipping metadata export (database copy is sufficient)"
    fi
fi

cat > "$WORK/MANIFEST.txt" <<EOF
amo-vault backup
created_utc: $STAMP
host: $(hostname 2>/dev/null || echo unknown)
data_dir: $DATA_DIR
storage_dir: $STORAGE_DIR
contents:
  db/                  SQLite database (all metadata, key slots, wrapped keys)
  storage/             encrypted app-managed blobs
  encryption-metadata.json   optional export of key material
restore: see deploy/restore.sh and BACKUP_RESTORE.md
EOF

log "writing $ARCHIVE"
tar -czf "$ARCHIVE" -C "$WORK" .
chmod 0600 "$ARCHIVE"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"

log "done: $ARCHIVE"
du -h "$ARCHIVE" | awk '{print "    size: "$1}'
cat "$ARCHIVE.sha256"
