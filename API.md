# HTTP API reference

All endpoints are same-origin. Requests and responses are JSON unless noted.
Authentication uses an HttpOnly, `SameSite=Strict` session cookie (`amo_session`).
Every state-changing request must additionally send `x-csrf-token` with the token
returned by `/api/auth/status` (or by setup/login/recovery).

## Conventions

- **Errors** — always `{"error": {"code": "...", "message": "..."}}`. `message` is safe to
  display; internal detail is never included.
- **Status codes** — `400` invalid input, `401` not signed in / vault locked,
  `403` forbidden, `404` not found, `409` conflict (state, integrity, filesystem),
  `413` too large, `415` wrong content type, `429` rate limited, `500` internal.
- **Timestamps** — integer Unix seconds unless the field ends in `_ms`.
- **Names** — file and folder names are returned decrypted to an authenticated caller;
  at rest they are AEAD ciphertexts.

## Public endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | `{status, service, version, initialized}` |
| `GET` | `/api/auth/status` | `{initialized, locked, authenticated, csrf_token, username, key_version, format_version}` |
| `POST` | `/api/auth/setup` | `{password}` → session + `recovery_key` (shown once) |
| `POST` | `/api/auth/login` | `{password}` → session |
| `POST` | `/api/auth/recovery/reset` | `{recovery_key, new_password}` → session |
| `POST` | `/api/auth/import-backup` | `{backup, password}` → session |

Login and recovery are rate limited per client address.

## Authentication & keys

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/auth/logout` | revoke current session |
| `GET` | `/api/auth/me` | current session detail |
| `POST` | `/api/auth/lock` | drop the master key from memory |
| `POST` | `/api/auth/password` | `{current_password, new_password}`; revokes other sessions |
| `POST` | `/api/auth/recovery/regenerate` | `{password}` → new recovery key (shown once) |
| `POST` | `/api/auth/rotate-master` | `{password}` → re-wraps all DEKs under a new master key; media is not re-encrypted |
| `GET` | `/api/settings/backup` | download encryption metadata (key slots, wrapped keys) |

Key-administration endpoints take an exclusive lock, so a rotation cannot interleave
with a conversion or a media read.

## Libraries (external, read-only)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/libraries` | list |
| `POST` | `/api/libraries` | `{name, path, encrypt_names, confirm_read_only: true}` |
| `GET` | `/api/libraries/browse?path=` | directory browser (absolute paths only) |
| `GET` | `/api/libraries/{id}` | detail incl. scan progress |
| `PATCH` | `/api/libraries/{id}` | rename / enable / disable / name-encryption toggle |
| `DELETE` | `/api/libraries/{id}` | remove; `409` if encrypted files or active conversions exist |
| `POST` | `/api/libraries/{id}/scan` | start a read-only scan |

Adding a library never modifies media. Scan is idempotent, skips symlinks, bounds depth
and entry count, and marks disappeared files `missing` instead of deleting rows.

## Virtual disks

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/virtual-disks` | list disks + host capabilities |
| `POST` | `/api/virtual-disks` | create and format a disk |
| `GET` | `/api/virtual-disks/{id}` | detail (usage, loop device, state) |
| `POST` | `/api/virtual-disks/{id}/mount` | attach loop device + mount |
| `POST` | `/api/virtual-disks/{id}/unmount` | sync + unmount + detach |
| `POST` | `/api/virtual-disks/{id}/resize` | `{capacity_bytes, confirm: true}` |
| `DELETE` | `/api/virtual-disks/{id}` | `{confirm: true, delete_image: bool}` |

Create body:

```json
{
  "name": "Encrypted media",
  "image_path": "/mnt/data/enc/vault.img",
  "capacity_bytes": 68719476736,
  "allocation": "sparse",
  "auto_mount": true
}
```

`allocation` is `"sparse"` (grows as data is written) or `"full"` (reserved up front).
`image_path` must be absolute, end in `.img`, and must not be inside the data directory
or a system directory. Capacity is rounded up to 1 MiB and must be between 64 MiB and
16 TiB. An existing file at the path is never overwritten (`409`).

The response includes `state` (`creating`/`ready`/`mounted`/`error`), `mounted`,
`loop_device`, `allocated_bytes` (real host usage), and `filesystem_total_bytes` /
`filesystem_free_bytes` / `used_bytes` read from the ext4 superblock (unmounted) or
`statvfs` (mounted).

Errors: `409` when the host lacks loop devices or the helper is not running, when the
disk is busy (active upload/stream), or when a resize/delete is not confirmed; `400` for
invalid paths, capacity or names.

## In-place encryption

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/encryption/files/{id}/encrypt` | `{confirm: true}` → operation |
| `POST` | `/api/encryption/files/{id}/decrypt` | `{confirm: true}` → operation |
| `POST` | `/api/encryption/files/batch` | `{file_ids, kind, confirm: true}` |
| `GET` | `/api/encryption/operations` | active + recent operations |
| `GET` | `/api/encryption/operations/{id}` | one operation |
| `POST` | `/api/encryption/operations/{id}/cancel` | only while `preparing` |
| `POST` | `/api/encryption/recover` | replay interrupted operations now |

`confirm: true` is mandatory — it is the explicit acknowledgement that the file is
rewritten in place. A file being converted is reported as `encrypting`/`decrypting` and
cannot be streamed until the operation commits. Cancellation after the first modified
byte is refused (it would risk data loss); the operation completes instead.

## Files & folders

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/files` | list/search; `folder_id, library, kind, q, favorite, recent, in_progress, sort, limit, offset` |
| `POST` | `/api/files/bulk` | `{action, file_ids}` — `encrypt`, `decrypt`, `delete`, `favorite` |
| `GET` | `/api/files/{id}` | `{file, metadata, subtitles}` |
| `PATCH` | `/api/files/{id}` | `{name}` rename (physical rename for library files) |
| `DELETE` | `/api/files/{id}` | delete row + physical file |
| `POST` | `/api/files/{id}/move` | `{folder_id}` |
| `POST` | `/api/files/{id}/favorite` | `{favorite}` |
| `POST` | `/api/files/{id}/progress` | `{position_ms, duration_ms}` |
| `GET` | `/api/folders?parent_id=` | folder listing + breadcrumbs |
| `POST` | `/api/folders` | `{name, parent_id}` |
| `PATCH` | `/api/folders/{id}` | rename |
| `DELETE` | `/api/folders/{id}` | recursive delete |
| `POST` | `/api/folders/{id}/move` | `{parent_id}` |

## Media

| Method | Path | Notes |
|---|---|---|
| `GET/HEAD` | `/api/files/{id}/stream` | `Range` supported; `?download=1` sets an attachment filename. `206` with `Content-Range` on partial requests. |
| `GET` | `/api/files/{id}/thumbnail` | image bytes, `no-store` |
| `GET` | `/api/files/{id}/preview` | `?t=` seconds into the video |
| `GET` | `/api/files/{id}/metadata` | technical metadata only (never container tags such as title/artist) |
| `GET` | `/api/files/{id}/subtitles` | track list |
| `GET` | `/api/files/{id}/subtitles/{track}` | WebVTT |
| `GET` | `/api/files/{id}/transcode` | `start, audio, preset, crf, height, threads`; requires transcoding enabled |

Media is decrypted chunk by chunk into the response stream. Only the chunks covering the
requested range are read, so a seek costs one chunk, not a full file.

## Uploads (resumable, chunked)

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/uploads/init` | `{name, size_bytes, chunk_size?, folder_id?, library_id?}` → `{upload_id, chunk_size, total_chunks, next_chunk_index}` |
| `PUT` | `/api/uploads/{id}/chunks/{index}` | raw ciphertext chunk body; idempotent per index |
| `POST` | `/api/uploads/{id}/complete` | finalize; idempotent |
| `GET` | `/api/uploads` | resumable sessions |
| `GET` | `/api/uploads/{id}` | one session + progress |
| `DELETE` | `/api/uploads/{id}` | cancel + discard staging |

Supplying `library_id` streams the encrypted container directly into that library and
finalizes with an atomic `renameat2(RENAME_NOREPLACE)`. An existing file is never
overwritten: the name conflict is rejected at `init`.

## Settings & maintenance

| Method | Path | Purpose |
|---|---|---|
| `GET`/`PATCH` | `/api/settings` | chunk size, streaming, transcoding, theme, limits |
| `GET` | `/api/settings/sessions` | active sessions (`is_current`, timestamps, user agent) |
| `DELETE` | `/api/settings/sessions/{id}` | revoke one |
| `POST` | `/api/settings/sessions/revoke-others` | revoke all but current |
| `POST` | `/api/settings/storage/relocate` | `{path}` — copy blobs, verify, switch pointer |
| `POST` | `/api/storage/verify?deep=1` | consistency report |
| `GET` | `/api/storage/usage` | disk + logical + encrypted byte counts |
| `GET` | `/api/settings/about` | version, uptime, paths, FFmpeg availability |

## SPA

Any non-`/api` path returns `index.html` when `AMO_VAULT_WEB_DIR` is set, so client-side
routes work on reload. Unknown `/api/*` paths return a JSON `404`.
