# amo-vault Encryption File Format

Version: `1` (`AMOV`, format_version = 1)

This document defines the on-disk format for encrypted media blobs, wrapped keys, and
encrypted names. All cryptographic primitives are provided by **libsodium**:

- `crypto_aead_xchacha20poly1305_ietf_encrypt` / `_decrypt` (XChaCha20-Poly1305, 24-byte nonce, 16-byte tag)
- `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13` (Argon2id)
- `crypto_generichash` (BLAKE2b) for domain-separated subkey derivation
- `randombytes_buf` (OS CSPRNG) for keys, file IDs, and nonces

No custom cipher or KDF constructions are used.

## 1. Encrypted Blob (`*.amov`)

Every media file (video, audio, image, subtitle, document) is encrypted **before** it is
written to persistent storage. The blob consists of a 96-byte authenticated header followed
by independently authenticated chunks. Blobs are stored under random storage IDs, never
under user-controlled names.

### 1.1 Header (96 bytes, all integers little-endian)

| Offset | Size | Field | Description |
|-------:|-----:|-------|-------------|
| 0  | 4  | `magic` | ASCII `AMOV` (`41 4D 4F 56`) |
| 4  | 2  | `format_version` | `1` |
| 6  | 2  | `cipher_id` | `1` = XChaCha20-Poly1305 IETF |
| 8  | 2  | `header_len` | `96` |
| 10 | 2  | `flags` | `0` (reserved; unknown flags must be rejected) |
| 12 | 4  | `chunk_size` | Plaintext bytes per full chunk (16 KiB .. 8 MiB, configured at upload) |
| 16 | 8  | `plaintext_len` | Total plaintext file length in bytes |
| 24 | 8  | `total_chunks` | `ceil(plaintext_len / chunk_size)`; `0` for an empty file |
| 32 | 16 | `file_id` | Random 128-bit file identifier (matches `files.id` in the database) |
| 48 | 24 | `nonce_base` | Random 192-bit base nonce for this file |
| 72 | 24 | `reserved` | Must be all zero in version 1 |

The header is not secret (it contains no filenames or user paths), but it **is
authenticated**: the exact 96 header bytes are part of the associated data of every chunk.
Any modification to the header, including `chunk_size`, `plaintext_len`, `file_id`, or
`nonce_base`, causes chunk authentication to fail. Header parsing additionally enforces the
magic, supported version, known cipher, exact header length, zero flags/reserved bytes,
chunk size bounds, and consistency between `plaintext_len`, `chunk_size`, and
`total_chunks`.

### 1.2 Chunk Layout

Let `i` be the zero-based chunk index (`0 <= i < total_chunks`) and
`TAG_LEN = 16`.

```
plaintext_chunk_len(i) = chunk_size                          if i < total_chunks - 1
                       = plaintext_len % chunk_size           if i == total_chunks - 1
                         (chunk_size when divisible)
ciphertext_len(i)      = plaintext_chunk_len(i) + 16
chunk_offset(i)        = 96 + sum_{j<i} ciphertext_len(j)
                       = 96 + i * (chunk_size + 16)          for full chunks
```

For random access, every non-final chunk has a fixed encrypted size
`chunk_size + 16`, so the byte offset of chunk `i` is computed in O(1). The final chunk is
variable length.

The encrypted blob size is exactly:

```
96 + total_chunks * 16 + plaintext_len
```

(For an empty file the blob is only the 96-byte header.)

### 1.3 Per-Chunk Encryption

Each file has an independent random 32-byte Data Encryption Key (DEK), stored only in
wrapped form (`file_keys.wrapped_dek`). Chunks are sealed with the file DEK:

```
nonce[0..16]  = nonce_base[0..16]
nonce[16..24] = nonce_base[16..24] XOR LE64(chunk_index)

AAD = header[0..96] || LE64(chunk_index)

ciphertext_with_tag = XChaCha20-Poly1305-Seal(
    key   = DEK,
    nonce = nonce,
    aad   = AAD,
    plaintext = chunk_i
)
```

- **Nonce uniqueness:** within a file, each chunk index is distinct and modifies the last
  64 bits of the 192-bit nonce by XOR with the little-endian index, so distinct chunks
  always use distinct nonces (XOR with distinct values is injective). Each file has a
  unique random 256-bit DEK, so nonce reuse across files cannot occur under the same key
  except with negligible probability.
- **Authentication:** the header hash/bytes, file ID, format version, chunk size, and
  chunk index are all bound through AAD. Chunks cannot be reordered, duplicated, moved
  between files, or modified without detection.
- **Tag validation before release:** decryption uses libsodium's AEAD verifier; plaintext
  is never returned unless the tag verifies. On failure, the temporary buffer is zeroized.
- **Truncation/reordering detection:** the reader validates the file length against the
  header before reading and requires each requested chunk to exist at its exact expected
  offset. Truncated chunks, extra trailing bytes, missing chunks, and swapped chunks are
  rejected. On upload finalization, the complete file length is verified and fsync'd.
- **Empty file:** `total_chunks = 0`; the blob is exactly the 96-byte header.

### 1.4 Random Access & Bounded Memory

A reader decrypts only the chunks intersecting the requested plaintext byte range
`[start, end]`. Only full chunks are held in a bounded in-memory LRU cache
(`streaming.buffer_bytes`, default 16 MiB on ARM64); decrypted chunk buffers are wrapped
in `Zeroizing<Vec<u8>>` and zeroed on eviction/drop. No plaintext is cached to disk or
temporary files. Upload encryption buffers at most one configured chunk at a time per
in-flight operation.

### 1.5 Key Wrapping

Wrapped keys (DEK under master key, master key under password/recovery KEK) use
XChaCha20-Poly1305 with a fresh random 24-byte nonce:

```
wrapped = nonce[24] || ciphertext_with_tag
```

- **DEK wrapping:** key = vault master key, AAD = `"amo-vault:dek-wrap:v1" || file_id_ascii`.
  AAD binds the wrapped DEK to its file row, so swapping wrapped keys between files fails.
- **Master key wrapping:** key = KEK derived with Argon2id from the user's password (or the
  recovery key) and a 16-byte random salt:
  ```
  KEK = crypto_pwhash_argon2id(secret, salt, opslimit, memlimit, 32)
  wrapped_master = nonce || AEAD-Seal(KEK, nonce, aad="amo-vault:master-wrap:v1:" || slot, master_key)
  ```
  Password slots and recovery slots use distinct salts, nonces, and AAD domain strings.
  A random 32-byte `key_check` value is sealed under the master key to allow verifying an
  unlock without exposing the key.
- **Encrypted names:** names of folders, files and pending uploads are encrypted with
  `name_key = BLAKE2b(key=master_key, "amo-vault:name-key:v1", 32)`:
  ```
  name_enc = 0x01 || nonce[24] || AEAD-Seal(name_key, nonce,
                 aad="amo-vault:name:v1:" || kind || ":" || row_id, utf8_name)
  ```
  The row ID binds ciphertexts to their row so names cannot be swapped between records.
  Directory structure is represented by parent IDs; no plaintext path is ever stored.
- **Encrypted thumbnails:** derived thumbnails are sealed under the file's DEK with a
  random nonce and AAD `"amo-vault:thumb:v1:" || kind || ":" || file_id`, then stored as
  ciphertext in SQLite. Media blobs on disk remain the only persistent media payload.

### 1.6 Key Hierarchy & Rotation

```
Password ──Argon2id──> Password KEK ──wraps──┐
                                               ├──> Vault Master Key (random, 256-bit) ──wraps──> per-file DEK ──encrypts──> chunks
Recovery Key ──Argon2id──> Recovery KEK ──wraps┘
```

- **Password change** derives a new password KEK (new salt) and re-wraps the same master
  key. Media chunks and DEKs are untouched.
- **Recovery key regeneration** generates a new random recovery key and salt, re-wraps the
  master key, and replaces the old recovery slot. Old recovery keys stop working.
- **Master key rotation** creates a new random master key, unwraps and re-wraps every file
  DEK with the new master key, re-encrypts encrypted names with the new name key, replaces
  the password slot with the new master key, and generates a new recovery key wrapping the
  new master key. **Media blobs are not re-encrypted.** The operation is transactional in
  SQLite; blobs become unreadable with the old master key after commit.
- No unwrapped key is ever written to disk, returned by an API, logged, or included in
  backups. At rest, only AEAD-wrapped key material and public KDF parameters exist.

### 1.7 Format Versioning & Migration

`format_version` is present in both the blob header and `encryption_config.format_version`.
Readers reject unknown versions rather than guessing. Future formats can introduce new
`version`/`cipher_id` values, and the storage engine centralizes header parsing/encryption
in `src/storage/format.rs` so new versions can coexist with migration tooling that
decrypts with the old reader and writes blobs with the new writer. Version 1 files always
declare their own `chunk_size`, so changing the configured upload chunk size only affects
new uploads and never invalidates existing blobs.

## 1.8 In-Place Containers

The same v1 container is used both for app-managed blobs (`blobs/<aa>/<bb>/<id>.amov`)
and for in-place encrypted library files, which keep their original path and name.

In-place conversion produces the container by rewriting the existing file from the inside
out, using the journal described in `ARCHITECTURE.md` §4a:

- **Encrypt** walks chunk indices from the last down to the first. The header is written
  only after every chunk is sealed and fsync'd, so a partially converted file has no valid
  header and fails closed.
- **Decrypt** walks from index 0 upward and destroys the header first, so an interrupted
  decryption also fails closed rather than exposing a mix of ciphertext and plaintext as
  if it were valid.
- The **nonce base** of an existing container is reused when decrypting (it is bound into
  every chunk's AAD). Generating a fresh one would make the resulting file fail
  authentication, and recovery after a crash cannot re-read the header because chunk 0 may
  already have been overwritten — so the base is captured in the journal at the start.
- **Before** a group of chunks is overwritten, its current bytes are copied to a durable
  scratch file and the journal row recording that group's bounds is fsync'd. Recovery
  replays that group from the scratch copy. The original file is therefore never the only
  copy of any chunk that has not yet been safely transformed.
- The committed metadata (`size_bytes`, `chunk_size`, `encrypted_size`,
  `encryption_state`) is written only after the resulting container is re-read and its
  length, header and a chunk authentication check pass.

Container length is exact: `HEADER_LEN + plaintext_len + total_chunks * TAG_LEN`. A file of
any other length is rejected at open time as truncated or malformed.

## 2. Threat Model Notes

- The format provides confidentiality and integrity of file contents and filenames at rest,
  including against an attacker who can read or modify files while the vault is locked.
- Runtime memory of an unlocked process, the password/key while in use, and plaintext
  delivered over authenticated HTTPS are outside the at-rest encryption boundary. The
  server keeps the unwrapped master key only in zeroizing memory and locks it when all
  sessions are gone/revoked or on shutdown.
- Truncation of an entire trailing chunk is detected because the header's `plaintext_len`
  and `total_chunks` are authenticated by every chunk and validated before reads. An
  all-zero-length blob (header removed) fails header parsing.
- Rollback to an older valid version of the same file is not prevented by the format alone;
  the SQLite metadata record and the authenticated header's `file_id`/size checks bound the
  expected metadata. Backups protect against rollback by an attacker with storage write
  access only if metadata/database integrity is also protected (filesystem permissions).
