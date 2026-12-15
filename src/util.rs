//! Small shared utilities (time, encoding, validation).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::crypto;

pub fn unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn base64url_no_pad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn random_token_b64url(bytes: usize) -> Result<String, crypto::CryptoError> {
    Ok(base64url_no_pad(&crypto::random_bytes(bytes)?))
}

pub fn random_hex_id(bytes: usize) -> Result<String, crypto::CryptoError> {
    crypto::random_hex(bytes)
}

/// Validate a server-generated lowercase 32-char hex ID or any ID we accept in
/// API paths (all IDs in amo-vault are 32 lowercase hex chars).
pub fn validate_hex_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
