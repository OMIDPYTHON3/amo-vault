//! Thin, audited wrapper around libsodium.
//!
//! All cryptographic operations in amo-vault go through this module. We use
//! libsodium's XChaCha20-Poly1305 IETF AEAD, Argon2id password hashing, BLAKE2b
//! keyed hashing, and the OS CSPRNG. No custom cryptographic algorithms are
//! implemented here.

use std::ffi::{c_char, c_ulonglong};
use std::sync::OnceLock;

use zeroize::Zeroizing;

use libsodium_sys as sodium;

pub mod keys;

/// Symmetric key length in bytes (256-bit).
pub const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length in bytes (192-bit).
pub const NONCE_LEN: usize = 24;
/// XChaCha20-Poly1305 authentication tag length in bytes (128-bit).
pub const TAG_LEN: usize = 16;
/// Argon2id salt length in bytes (128-bit).
pub const SALT_LEN: usize = 16;

#[derive(Debug)]
pub enum CryptoError {
    Init(String),
    Random,
    Kdf(String),
    Encrypt,
    Decrypt,
    InvalidLength(&'static str),
    InvalidFormat(&'static str),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Init(_) => write!(f, "libsodium initialization failed"),
            CryptoError::Random => write!(f, "secure random generation failed"),
            CryptoError::Kdf(_) => write!(f, "key derivation failed"),
            CryptoError::Encrypt => write!(f, "encryption failed"),
            CryptoError::Decrypt => write!(f, "decryption failed"),
            CryptoError::InvalidLength(s) => write!(f, "invalid length: {s}"),
            CryptoError::InvalidFormat(s) => write!(f, "invalid format: {s}"),
        }
    }
}

impl std::error::Error for CryptoError {}

static SODIUM_INIT: OnceLock<Result<(), String>> = OnceLock::new();

/// Initialize libsodium exactly once per process. Every public entry point in
/// this module calls this first.
pub fn ensure_init() -> Result<(), CryptoError> {
    let res = SODIUM_INIT.get_or_init(|| {
        // SAFETY: libsodium's sodium_init is thread-safe and idempotent.
        let rc = unsafe { sodium::sodium_init() };
        if rc < 0 {
            Err(format!("sodium_init returned {rc}"))
        } else {
            Ok(())
        }
    });
    res.clone().map_err(CryptoError::Init)
}

/// Fill `buf` with cryptographically secure random bytes from libsodium's
/// OS-backed CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    ensure_init()?;
    if !buf.is_empty() {
        // SAFETY: buf is a valid writable slice of the given length.
        unsafe { sodium::randombytes_buf(buf.as_mut_ptr() as *mut _, buf.len()) };
    }
    Ok(())
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut out = vec![0u8; len];
    fill_random(&mut out)?;
    Ok(out)
}

pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

pub fn random_hex(bytes: usize) -> Result<String, CryptoError> {
    Ok(hex::encode(random_bytes(bytes)?))
}

/// Argon2id key derivation using libsodium's `crypto_pwhash`.
///
/// `secret` may be a password or raw high-entropy recovery key material.
/// Returns a zeroizing buffer of `out_len` bytes (normally 32).
pub fn argon2id(
    secret: &[u8],
    salt: &[u8; SALT_LEN],
    opslimit: u64,
    memlimit: usize,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    ensure_init()?;
    if out_len == 0 {
        return Err(CryptoError::InvalidLength(
            "argon2id output length must be > 0",
        ));
    }
    // Guard against absurd parameters coming from a corrupted metadata row.
    if opslimit == 0 || !(8 * 1024 * 1024..=1024 * 1024 * 1024).contains(&memlimit) {
        return Err(CryptoError::Kdf("invalid Argon2id parameters".into()));
    }
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    let rc = unsafe {
        sodium::crypto_pwhash(
            out.as_mut_ptr(),
            out_len as c_ulonglong,
            secret.as_ptr() as *const c_char,
            secret.len() as c_ulonglong,
            salt.as_ptr(),
            opslimit as c_ulonglong,
            memlimit,
            sodium::crypto_pwhash_ALG_ARGON2ID13 as i32,
        )
    };
    if rc != 0 {
        return Err(CryptoError::Kdf(format!(
            "crypto_pwhash failed (rc={rc}); out of memory or invalid parameters"
        )));
    }
    Ok(out)
}

fn check_nonce(nonce: &[u8]) -> Result<&[u8; NONCE_LEN], CryptoError> {
    nonce
        .try_into()
        .map_err(|_| CryptoError::InvalidLength("nonce must be 24 bytes"))
}

/// XChaCha20-Poly1305 IETF authenticated encryption. The 24-byte nonce must be
/// unique for every message under the same key. Returns ciphertext with the
/// 16-byte authentication tag appended.
pub fn aead_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    ensure_init()?;
    let mut out = vec![0u8; plaintext.len() + TAG_LEN];
    let mut out_len: c_ulonglong = 0;
    let rc = unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.as_mut_ptr(),
            &mut out_len,
            plaintext.as_ptr(),
            plaintext.len() as c_ulonglong,
            if aad.is_empty() {
                std::ptr::null()
            } else {
                aad.as_ptr()
            },
            aad.len() as c_ulonglong,
            std::ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if rc != 0 || out_len as usize != out.len() {
        return Err(CryptoError::Encrypt);
    }
    Ok(out)
}

/// XChaCha20-Poly1305 IETF authenticated decryption. The tag is verified by
/// libsodium before any plaintext is returned; the output buffer is zeroized on
/// failure and wrapped in `Zeroizing` so callers cannot accidentally leave
/// plaintext in memory.
pub fn aead_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    ensure_init()?;
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::InvalidLength(
            "ciphertext shorter than authentication tag",
        ));
    }
    let plaintext_len = ciphertext.len() - TAG_LEN;
    let mut out = Zeroizing::new(vec![0u8; plaintext_len]);
    let mut out_len: c_ulonglong = 0;
    let rc = unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.as_mut_ptr(),
            &mut out_len,
            std::ptr::null_mut(),
            ciphertext.as_ptr(),
            ciphertext.len() as c_ulonglong,
            if aad.is_empty() {
                std::ptr::null()
            } else {
                aad.as_ptr()
            },
            aad.len() as c_ulonglong,
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if rc != 0 {
        // `out` is Zeroizing and is dropped here, wiping any partial output.
        return Err(CryptoError::Decrypt);
    }
    if out_len as usize != plaintext_len {
        return Err(CryptoError::Decrypt);
    }
    Ok(out)
}

/// Derive a domain-separated 256-bit subkey from a 256-bit parent key using
/// keyed BLAKE2b (`crypto_generichash`). Used for the name-encryption key.
pub fn derive_subkey(
    parent: &[u8; KEY_LEN],
    domain: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    ensure_init()?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let rc = unsafe {
        sodium::crypto_generichash(
            out.as_mut_ptr(),
            KEY_LEN,
            domain.as_ptr(),
            domain.len() as c_ulonglong,
            parent.as_ptr(),
            KEY_LEN,
        )
    };
    if rc != 0 {
        return Err(CryptoError::Kdf("crypto_generichash failed".into()));
    }
    Ok(out)
}

/// Keyed BLAKE2b-256 used for deterministic encrypted-index lookups (for
/// example hashing a filesystem path for an external library row search).
/// The key must be a 32-byte secret derived from the vault master key.
pub fn keyed_hash_32(key: &[u8; KEY_LEN], input: &[u8]) -> Vec<u8> {
    let _ = ensure_init();
    let mut out = vec![0u8; 32];
    let rc = unsafe {
        sodium::crypto_generichash(
            out.as_mut_ptr(),
            32,
            input.as_ptr(),
            input.len() as c_ulonglong,
            key.as_ptr(),
            KEY_LEN,
        )
    };
    debug_assert_eq!(rc, 0);
    out
}

/// Unkeyed BLAKE2b hash with 32-byte output. Used for hashing session tokens
/// and storage consistency checks (never for passwords).
pub fn blake2b_256(input: &[u8]) -> Vec<u8> {
    let _ = ensure_init();
    let mut out = vec![0u8; 32];
    let rc = unsafe {
        sodium::crypto_generichash(
            out.as_mut_ptr(),
            32,
            input.as_ptr(),
            input.len() as c_ulonglong,
            std::ptr::null(),
            0,
        )
    };
    debug_assert_eq!(rc, 0);
    out
}

/// Constant-time equality for equal-length secrets/tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    let _ = ensure_init();
    // SAFETY: both slices have equal non-zero length.
    unsafe {
        sodium::sodium_memcmp(
            a.as_ptr() as *const libc::c_void,
            b.as_ptr() as *const libc::c_void,
            a.len(),
        ) == 0
    }
}

/// Convenience wrapper for sealing with a fresh random nonce.
pub fn seal_with_random_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce = random_array::<NONCE_LEN>()?;
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aead_seal(key, &nonce, aad, plaintext)?);
    Ok(out)
}

/// Open a message produced by [`seal_with_random_nonce`].
pub fn open_with_embedded_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    message: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if message.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength("wrapped message too short"));
    }
    let nonce: &[u8; NONCE_LEN] = check_nonce(&message[..NONCE_LEN])?;
    aead_open(key, nonce, aad, &message[NONCE_LEN..])
}
