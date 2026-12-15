//! Key wrapping, encrypted names, recovery keys, and encrypted thumbnails.
//!
//! All wrapped blobs embed a fresh random 24-byte nonce followed by the
//! XChaCha20-Poly1305 ciphertext and 16-byte tag.

// Standard base64 alphabet (no '-' or '_') so hyphens are unambiguous grouping
// separators in the human-transcribed recovery key.
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use zeroize::Zeroizing;

use super::{
    aead_open, aead_seal, argon2id, constant_time_eq, derive_subkey, ensure_init,
    open_with_embedded_nonce, random_array, random_bytes, seal_with_random_nonce, CryptoError,
    KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};

/// Argon2id parameters (opslimit, memlimit bytes) tuned for interactive login
/// on Raspberry Pi 4. These values are stored in the encryption config so
/// future versions can raise them or migrate old slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub opslimit: u64,
    pub memlimit: usize,
}

impl KdfParams {
    /// libsodium INTERACTIVE-equivalent settings for low-power ARM64 devices.
    pub const DEFAULT: KdfParams = KdfParams {
        opslimit: 2,
        memlimit: 64 * 1024 * 1024,
    };

    /// Faster parameters used only by automated tests (never the production
    /// default; `AppConfig::from_env` always uses `DEFAULT`).
    pub const TEST: KdfParams = KdfParams {
        opslimit: 1,
        memlimit: 8 * 1024 * 1024,
    };
}

const AAD_MASTER_WRAP_PREFIX: &str = "amo-vault:master-wrap:v1:";
const AAD_DEK_WRAP_PREFIX: &str = "amo-vault:dek-wrap:v1:";
const AAD_NAME_PREFIX: &str = "amo-vault:name:v1:";
const AAD_THUMB_PREFIX: &str = "amo-vault:thumb:v1:";
const AAD_KEY_CHECK: &str = "amo-vault:key-check:v1";
const NAME_KEY_DOMAIN: &[u8] = b"amo-vault:name-key:v1";
const PATH_INDEX_KEY_DOMAIN: &[u8] = b"amo-vault:path-index-key:v1";
const NAME_FORMAT_VERSION: u8 = 1;
const RECOVERY_PREFIX: &str = "AMOV1";

/// Validate and derive a 32-byte KEK from password bytes + salt.
pub fn derive_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::Kdf("empty secret".into()));
    }
    let raw = argon2id(password, salt, params.opslimit, params.memlimit, KEY_LEN)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Wrap the 32-byte master key under a KEK. Returns nonce || ciphertext || tag (72 bytes).
pub fn wrap_master_key(
    kek: &[u8; KEY_LEN],
    master_key: &[u8; KEY_LEN],
    slot: &str,
) -> Result<Vec<u8>, CryptoError> {
    let aad = format!("{AAD_MASTER_WRAP_PREFIX}{slot}");
    let wrapped = seal_with_random_nonce(kek, aad.as_bytes(), master_key)?;
    debug_assert_eq!(wrapped.len(), NONCE_LEN + KEY_LEN + TAG_LEN);
    Ok(wrapped)
}

/// Unwrap the master key with a KEK. Fails with `Decrypt` on wrong secret or
/// modified wrapper.
pub fn unwrap_master_key(
    kek: &[u8; KEY_LEN],
    wrapped: &[u8],
    slot: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if wrapped.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength(
            "wrapped master key has invalid length",
        ));
    }
    let aad = format!("{AAD_MASTER_WRAP_PREFIX}{slot}");
    let plain = open_with_embedded_nonce(kek, aad.as_bytes(), wrapped)?;
    if plain.len() != KEY_LEN {
        return Err(CryptoError::InvalidLength(
            "unwrapped master key has invalid length",
        ));
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Generate a fresh random 256-bit Data Encryption Key.
pub fn generate_dek() -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    Ok(Zeroizing::new(random_array::<KEY_LEN>()?))
}

/// Generate a fresh random 256-bit vault master key.
pub fn generate_master_key() -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    Ok(Zeroizing::new(random_array::<KEY_LEN>()?))
}

/// Wrap a file DEK with the master key. The associated data binds the wrapped
/// key to the file's stable ID so key rows cannot be swapped.
pub fn wrap_dek(
    master_key: &[u8; KEY_LEN],
    file_id: &str,
    dek: &[u8; KEY_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let aad = format!("{AAD_DEK_WRAP_PREFIX}{file_id}");
    seal_with_random_nonce(master_key, aad.as_bytes(), dek)
}

pub fn unwrap_dek(
    master_key: &[u8; KEY_LEN],
    file_id: &str,
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if wrapped.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength(
            "wrapped file key has invalid length",
        ));
    }
    let aad = format!("{AAD_DEK_WRAP_PREFIX}{file_id}");
    let plain = open_with_embedded_nonce(master_key, aad.as_bytes(), wrapped)?;
    if plain.len() != KEY_LEN {
        return Err(CryptoError::InvalidLength(
            "unwrapped file key has invalid length",
        ));
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Create a sealed key-check value used to verify an unlocked master key.
pub fn make_key_check(master_key: &[u8; KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
    let check = random_bytes(KEY_LEN)?;
    seal_with_random_nonce(master_key, AAD_KEY_CHECK.as_bytes(), &check)
}

/// Verify a candidate master key against the stored key-check value.
pub fn verify_key_check(master_key: &[u8; KEY_LEN], key_check: &[u8]) -> bool {
    match open_with_embedded_nonce(master_key, AAD_KEY_CHECK.as_bytes(), key_check) {
        Ok(plain) => plain.len() == KEY_LEN,
        Err(_) => false,
    }
}

fn name_key(master_key: &[u8; KEY_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    derive_subkey(master_key, NAME_KEY_DOMAIN)
}

fn name_aad(kind: &str, row_id: &str) -> String {
    format!("{AAD_NAME_PREFIX}{kind}:{row_id}")
}

/// Encrypt a user-visible name with the master-derived name key. The row ID
/// and entity kind are bound through AAD. Output: version(1) || nonce(24) || ciphertext+tag.
pub fn encrypt_name(
    master_key: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    name: &str,
) -> Result<Vec<u8>, CryptoError> {
    let key = name_key(master_key)?;
    let nonce = random_array::<NONCE_LEN>()?;
    let aad = name_aad(kind, row_id);
    let ct = aead_seal(&key, &nonce, aad.as_bytes(), name.as_bytes())?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(NAME_FORMAT_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a name produced by [`encrypt_name`].
pub fn decrypt_name(
    master_key: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    encrypted: &[u8],
) -> Result<String, CryptoError> {
    if encrypted.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength("encrypted name too short"));
    }
    if encrypted[0] != NAME_FORMAT_VERSION {
        return Err(CryptoError::InvalidFormat(
            "unsupported encrypted name version",
        ));
    }
    let nonce: &[u8; NONCE_LEN] = encrypted[1..1 + NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidLength("invalid nonce"))?;
    let key = name_key(master_key)?;
    let aad = name_aad(kind, row_id);
    let plain = aead_open(&key, nonce, aad.as_bytes(), &encrypted[1 + NONCE_LEN..])?;
    String::from_utf8(plain.to_vec())
        .map_err(|_| CryptoError::InvalidFormat("name is not valid UTF-8"))
}

/// Derive the key used for deterministic encrypted path index hashes. This is
/// separate from the name encryption key so hashes cannot be used as a
/// decryption oracle against stored path ciphertexts.
pub fn path_index_key(master_key: &[u8; KEY_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    derive_subkey(master_key, PATH_INDEX_KEY_DOMAIN)
}

/// Keyed hash of a purpose-tagged filesystem path for indexed lookup without
/// storing the plaintext path in the database.
pub fn hash_bound_path(
    master_key: &[u8; KEY_LEN],
    kind: &str,
    path: &str,
) -> Result<Vec<u8>, CryptoError> {
    let key = path_index_key(master_key)?;
    let input = format!("{kind}:{path}");
    Ok(super::keyed_hash_32(&key, input.as_bytes()))
}

/// Encrypt a small bound metadata value (library name, physical path, journal
/// source path). Uses the same AEAD construction as logical names with a
/// distinct `kind` prefix and row-ID associated data.
pub fn encrypt_bound_value(
    master_key: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    value: &str,
) -> Result<Vec<u8>, CryptoError> {
    encrypt_name(master_key, kind, row_id, value)
}

pub fn decrypt_bound_value(
    master_key: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    encrypted: &[u8],
) -> Result<String, CryptoError> {
    decrypt_name(master_key, kind, row_id, encrypted)
}

/// Encrypt a small derived asset (thumbnail) under the file DEK.
pub fn encrypt_thumbnail(
    dek: &[u8; KEY_LEN],
    file_id: &str,
    kind: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = format!("{AAD_THUMB_PREFIX}{kind}:{file_id}");
    seal_with_random_nonce(dek, aad.as_bytes(), plaintext)
}

pub fn decrypt_thumbnail(
    dek: &[u8; KEY_LEN],
    file_id: &str,
    kind: &str,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let aad = format!("{AAD_THUMB_PREFIX}{kind}:{file_id}");
    open_with_embedded_nonce(dek, aad.as_bytes(), encrypted)
}

/// Generate a new recovery key string. 256 bits of CSPRNG entropy, formatted
/// in copy-friendly groups. The plaintext key is returned once to the user and
/// never stored on disk; only its wrapped master key is persisted.
pub fn generate_recovery_key() -> Result<Zeroizing<String>, CryptoError> {
    let raw = Zeroizing::new(random_array::<KEY_LEN>()?);
    Ok(Zeroizing::new(format_recovery_key(&raw)))
}

fn format_recovery_key(raw: &[u8; KEY_LEN]) -> String {
    let encoded = STANDARD_NO_PAD.encode(raw);
    let mut out =
        String::with_capacity(RECOVERY_PREFIX.len() + 1 + encoded.len() + encoded.len() / 4);
    out.push_str(RECOVERY_PREFIX);
    out.push('-');
    for (i, ch) in encoded.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Parse a recovery key entered by the user. Whitespace and grouping dashes are
/// ignored; the `AMOV1` prefix is required. Returns the raw 32-byte key.
pub fn parse_recovery_key(input: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let without_prefix = if let Some(rest) = compact.strip_prefix("AMOV1-") {
        rest
    } else if let Some(rest) = compact.strip_prefix("AMOV1") {
        rest
    } else {
        return Err(CryptoError::InvalidFormat(
            "recovery key must start with AMOV1",
        ));
    };
    let body: String = without_prefix.chars().filter(|c| *c != '-').collect();
    let decoded = STANDARD_NO_PAD
        .decode(body.as_bytes())
        .map_err(|_| CryptoError::InvalidFormat("recovery key is not valid base64"))?;
    if decoded.len() != KEY_LEN {
        return Err(CryptoError::InvalidLength("recovery key has wrong length"));
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Derive a recovery KEK directly from the raw recovery key bytes with
/// Argon2id and the stored recovery salt.
pub fn derive_recovery_kek(
    recovery_raw: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    derive_kek(recovery_raw, salt, params)
}

/// Encrypt a UTF-8 password for comparison-free verification? Passwords are
/// never stored; this helper is intentionally absent. Plaintext secrets stay
/// in zeroizing buffers.
pub fn secrets_equal(a: &[u8], b: &[u8]) -> bool {
    ensure_init().is_ok() && constant_time_eq(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_roundtrip_and_normalization() {
        let key = generate_recovery_key().unwrap();
        assert!(key.starts_with("AMOV1-"));
        let raw = parse_recovery_key(&key).unwrap();
        let raw2 = parse_recovery_key(&format!("  {}  ", key.replace('-', " - "))).unwrap();
        assert_eq!(*raw, *raw2);

        let hand = format_recovery_key(&raw);
        assert_eq!(parse_recovery_key(&hand).unwrap().as_ref(), raw.as_ref());
    }

    #[test]
    fn recovery_key_rejects_bad_input() {
        assert!(parse_recovery_key("nope").is_err());
        assert!(parse_recovery_key("AMOV1-AAAA").is_err());
    }
}
