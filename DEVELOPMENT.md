# Development

## Toolchain

| Tool | Version | Notes |
|---|---|---|
| Rust | 1.85+ (edition 2021) | `rustup` or distro package |
| Node.js | 20+ | build/test for the frontend |
| libsodium | system package, or vendored | `libsodium23` runtime, `libsodium-dev` headers |
| FFmpeg/FFprobe | optional | probe, thumbnails, subtitles, transcode |

If libsodium is not installed system-wide, point the loader at a local copy:

```bash
export LD_LIBRARY_PATH="$PWD/.tools/sysroot/usr/lib/$(uname -m)-linux-gnu:$LD_LIBRARY_PATH"
```

## Layout

```
src/
  main.rs            startup, maintenance tasks, graceful shutdown
  build.rs           (repo root) embeds web/dist into the binary
  webassets.rs       embedded SPA: lookup, content types, SPA fallback, traversal guard
  state.rs           AppState: pool, vault, storage, limits, key lock
  config.rs          environment configuration
  crypto/            libsodium wrappers, Argon2id KDF, AEAD, keys, random
  vault.rs           setup, unlock, password change, rotation, recovery, backup
  storage/           v1 format, streaming engine, chunk cache, blob manager, source
  library.rs         file/folder rows, encrypted names, listings
  libraries.rs       external libraries: CRUD, read-only scanner, DTOs
  libraryfs.rs       path safety, filesystem capability + free-space checks
  inplace.rs         journaled in-place conversion engine + crash recovery
  media_open.rs      single entry point to read any of the three layouts
  upload_staging.rs  library upload staging + atomic finalize
  fsops.rs           physical rename/move/delete for library files
  stream.rs          plaintext Range streaming
  media/             FFprobe/FFmpeg wrappers, thumbnails, subtitles, compatibility
  api/               Axum handlers, middleware, routing
web/
  src/lib/api.ts     typed API client (single source of truth for DTO shapes)
  src/lib/auth.tsx   session/auth context
  src/pages/         route-level screens
  src/components/    UI primitives, layout, media, player
tests/
  api_integration.rs      HTTP-level suite (auth, upload, streaming, keys, settings)
  inplace_functional.rs   in-place engine, scanning, path safety, uploads
migrations/          SQLx migrations, embedded and run at startup
deploy/              systemd unit, install/uninstall/backup/restore
```

## Build and run

```bash
cargo build                       # debug
cargo run                         # uses data/ and web/dist if present

cd web && npm install
npm run dev                       # Vite dev server on 127.0.0.1:5173, proxies /api
```

For the dev server, run the backend on port 8080 (`AMO_VAULT_BIND=127.0.0.1:8080`) to
match `vite.config.ts`.

## Tests

```bash
# Backend: unit + integration. Run single-threaded: the suites share temp dirs and
# Argon2id is intentionally slow.
cargo test --workspace -- --test-threads=1

# Frontend
cd web && npm test
```

Backend suites:

- `src/**` unit tests — crypto vectors, format round trips, chunk addressing, Range
  parsing, subtitle conversion, compatibility matrix.
- `tests/api_integration.rs` — real HTTP through the Axum router: setup, login, CSRF,
  lockout, headers, upload → stream, folders, key rotation/recovery, settings, SPA
  fallback.
- `tests/inplace_functional.rs` — encrypt/decrypt byte-identical round trips across edge
  sizes, random-access ranges, tamper/truncate/reorder detection, simulated crash +
  journal recovery in both directions, path traversal and symlink escape, scan
  idempotency, library upload → range stream.

All of these run on disposable `tempfile` directories. **Never point a test at real
media.** In-place conversion rewrites files; the test harness only ever uses throwaway
directories.

## Quality gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo build --release

cd web
npx tsc --noEmit
npx eslint . --ext .ts,.tsx --max-warnings 0
npm test
npm run build
```

All of the above are expected to pass clean before a commit.

## Design notes worth knowing before editing

**Three storage layouts coexist.** A file row is one of:

1. `managed_physical = 1` — legacy app-managed encrypted blob in the storage root.
2. library file with `encryption_state = 'encrypted'` — v1 container at the original path.
3. library file with `encryption_state = 'plaintext'` — the untouched original file.

Always go through `media_open::open_media_source` to read a file. It handles all three,
plus the `encrypting`/`decrypting`/`missing` states (which return `409`, never a partial
read).

**Never bypass the journal.** In-place conversion writes a durable scratch copy and
fsyncs the journal *before* touching the original bytes. Any new code that rewrites a
library file must do the same, or a crash will destroy data.

**The nonce base is bound into every chunk's AAD.** When decrypting, reuse the nonce base
from the existing header (as `begin_operation` does) — generating a new one produces a
container that cannot authenticate, and recovery after a crash cannot re-read the header
because chunk 0 has already been overwritten.

**Path safety is centralised** in `libraryfs.rs`: canonicalise, reject symlinks and
escapes, then check filesystem support and free space. Do not `join` user input onto a
library root anywhere else.

**Encrypted names are bound to their row id.** `encrypt_path_value(master, kind, row_id,
value)` — swapping ciphertexts between rows fails authentication by design.

## Adding an endpoint

1. Handler in `src/api/<area>.rs`, returning `Result<Response, AppError>`.
2. Register in `src/api/mod.rs` under `public`, `admin` (key mutations, takes the write
   lock) or `protected`.
3. Add the DTO to `web/src/lib/api.ts` and a typed method.
4. Cover it in `tests/api_integration.rs` — assert status, body shape, and that it
   rejects unauthenticated and CSRF-less calls.

## Adding a migration

Migrations are embedded (`sqlx::migrate!`) and run at startup, in filename order. Add
`migrations/000N_description.sql`; never edit an applied migration. SQLite only supports
`ALTER TABLE ... ADD COLUMN`, so restructure with a new table + `INSERT ... SELECT` when
you need more.

## Logging

`tracing` only. Never log file contents, names in plaintext, key material, tokens, or
request bodies for auth endpoints. Log identifiers (file id, library id, operation id)
instead.
