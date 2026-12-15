# Backup and restore

## What has to be backed up

There are two independent things, and **you need both** to recover:

| What | Where | Why |
|---|---|---|
| **Key material + metadata** | `$DATA_DIR` (SQLite DB: key slots, wrapped master key, per-file wrapped DEKs, encrypted names) | without it, encrypted media is unrecoverable |
| **Encrypted media** | your own library folders **and** `$STORAGE_DIR` | the actual bytes |

The database is small (a few MB) and changes constantly. Media is large and mostly
static. Back them up on different schedules if you like — but a restore needs a database
that matches the media it describes.

### Media in your own libraries

In-place encrypted files stay at their original path inside your library folders. Back
them up with whatever you already use (`rsync`, snapshots, `borg`, ZFS send, …). They are
opaque encrypted blobs; copying them is safe and they stay valid as long as you also have
the database.

Plaintext files in a library are just normal files.

### App-managed blobs

If you used the app's own storage (uploads without a library destination), blobs live in
`$STORAGE_DIR` under random IDs. `deploy/backup.sh` archives them for you.

### The recovery key

The recovery key printed during setup is a **password-equivalent secret**. Do not store
it in the same backup archive as the database — that defeats its purpose. Keep it
offline, on paper or in a password manager.

## Automated backup

```bash
sudo ./deploy/backup.sh /backups
```

Produces `/backups/amo-vault-<UTC timestamp>.tar.gz` plus a `.sha256`, containing:

```
db/                       consistent SQLite copy (+ WAL/SHM when sqlite3 is absent)
db/storage-root           pointer file if the storage root was relocated
storage/                  encrypted app-managed blobs
encryption-metadata.json  optional key-material export (needs a session; see below)
MANIFEST.txt              paths and timestamp
```

It uses `sqlite3 .backup` when available, so the database copy is consistent while the
service keeps running. Without `sqlite3` it copies the `.db`, `-wal` and `-shm` files
together — correct, but stop the service first if you want a guaranteed-consistent copy.

To include the key-material export, pass a live session:

```bash
export AMO_VAULT_SESSION='amo_session=...'
export AMO_VAULT_CSRF='...'
sudo -E ./deploy/backup.sh /backups
```

This export is optional: the database copy already contains the same key material. It is
useful as an off-database record of key slots and format version.

### Scheduling

```bash
sudo crontab -e
# nightly at 03:15
15 3 * * * /opt/amo-vault/deploy/backup.sh /backups && find /backups -name 'amo-vault-*.tar.gz' -mtime +30 -delete
```

Copy backups off the machine. A backup on the same disk does not survive disk failure.

## Restore

```bash
sudo ./deploy/restore.sh /backups/amo-vault-20260101T031500Z.tar.gz
```

The script verifies the checksum, stops the service, **moves the current data aside**
(`/var/lib/amo-vault/pre-restore-<timestamp>-{data,storage}` — never deleted), unpacks the
archive, fixes ownership and permissions, and prints next steps. It does not touch your
library folders.

After restoring:

```bash
sudo systemctl start amo-vault
journalctl -u amo-vault -n 40 --no-pager
```

Unlock with your password (or recovery key), then run **Settings → Storage → Verify**
(deep) to confirm every restored file authenticates. Remove the `pre-restore-*` copies
once you are satisfied.

## Disaster scenarios

### "I forgot my password"

Use the recovery key at the lock screen. It unwraps the master key directly, so no media
is re-encrypted. Afterwards, set a new password. If you have also lost the recovery key,
the data is unrecoverable by design — there is no backdoor.

### "The database is gone but my media is intact"

Without the database you lose the wrapped DEKs, so encrypted media cannot be decrypted.
This is why the database is the critical backup. Restore the database from backup, then
restore the matching media.

### "A file is corrupted"

Verification reports which file failed authentication. Restore that file from your media
backup. A single damaged chunk does not affect other files: each has its own DEK, and
each chunk is authenticated separately.

### "The server was killed mid-conversion"

Start it. Recovery replays the journal automatically at boot and on unlock. Affected
files stay unplayable (`encrypting`/`decrypting`) until the replay finishes. If recovery
cannot complete, the file is left in place with its scratch copy and the journal row
marked failed — nothing is silently deleted. Re-run recovery from
**Settings → Encryption → Run recovery**, and check the log for the reason.

### "I need to move the storage root to another disk"

**Settings → Storage → Relocate.** It copies blobs, verifies, then atomically switches
the pointer file. The old location is left intact until you remove it manually.

## Verification checklist after any restore

```bash
# service up?
curl -sS http://127.0.0.1:8090/api/health

# full consistency report (from the UI: Settings → Storage → Verify, deep)
```

Then play one encrypted file end to end — a successful decrypt-and-stream is the real
proof that the keys, the database row and the on-disk container all agree.
