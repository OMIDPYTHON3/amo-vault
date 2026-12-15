//! Shared validation, media classification, and DTO helpers.

use serde::{Deserialize, Serialize};

use crate::error::AppError;
pub use crate::secret::SecretString;

pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_NAME_BYTES: usize = 255;
pub const MEDIA_KINDS: [&str; 5] = ["video", "audio", "image", "subtitle", "other"];

pub fn validate_password(password: &SecretString) -> Result<(), AppError> {
    let s = password.expose();
    if s.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::BadRequest(format!(
            "Password must be at least {MIN_PASSWORD_CHARS} characters long."
        )));
    }
    if s.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::BadRequest("Password is too long.".into()));
    }
    if s.contains('\0') {
        return Err(AppError::BadRequest(
            "Password contains invalid characters.".into(),
        ));
    }
    Ok(())
}

/// Validate a user-visible file/folder name. Names are virtual (never used as
/// filesystem paths), but we still reject path separators and control chars so
/// they are safe to display, encrypt, and place in download headers.
pub fn validate_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.trim().is_empty() {
        return Err(AppError::BadRequest("Name cannot be empty.".into()));
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(AppError::BadRequest(
            "Name is too long (maximum 255 bytes).".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(AppError::BadRequest("Invalid name.".into()));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest(
            "Name cannot contain control characters.".into(),
        ));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(AppError::BadRequest(
            "Name cannot contain path separators.".into(),
        ));
    }
    if name.contains('\0') {
        return Err(AppError::BadRequest(
            "Name contains invalid characters.".into(),
        ));
    }
    Ok(())
}

pub fn validate_id(id: &str) -> Result<(), AppError> {
    if crate::util::validate_hex_id(id) {
        Ok(())
    } else {
        Err(AppError::BadRequest("Invalid identifier.".into()))
    }
}

pub fn optional_id(id: Option<&str>) -> Result<Option<&str>, AppError> {
    match id {
        Some(v) => {
            validate_id(v)?;
            Ok(Some(v))
        }
        None => Ok(None),
    }
}

/// Basic filename extension (lowercase, no dot). Returns None for dotfiles or
/// names without an extension.
pub fn extension_lower(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    let ext = &name[dot + 1..];
    if ext.len() > 16 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Detect MIME type and media kind from a plaintext filename at upload init
/// time (server-side; client-supplied MIME types are not trusted).
pub fn detect_type_from_name(name: &str) -> (String, &'static str) {
    let ext = extension_lower(name).unwrap_or_default();
    if ext == "srt" {
        return ("application/x-subrip".into(), "subtitle");
    }
    if ext == "vtt" {
        return ("text/vtt".into(), "subtitle");
    }
    let guessed = mime_guess::from_ext(&ext)
        .first_raw()
        .unwrap_or("application/octet-stream");
    let mime = guessed.to_string();
    let kind = if mime.starts_with("video/") {
        "video"
    } else if mime.starts_with("audio/") {
        "audio"
    } else if mime.starts_with("image/") && ext != "svg" {
        // SVG can execute script; treat as generic other unless explicitly
        // needed. Images section covers raster media.
        "image"
    } else {
        "other"
    };
    // Some formats have poor mime_guess coverage; normalize common media.
    let kind = match ext.as_str() {
        "mkv" | "m4v" | "ts" | "flv" | "wmv" | "3gp" => "video",
        "m4a" | "aac" | "opus" | "wma" | "alac" => "audio",
        "heic" | "heif" | "avif" => "image",
        _ => kind,
    };
    let mime = if ext == "mkv" && !mime.starts_with("video/") {
        "video/x-matroska".into()
    } else if ext == "m4v" && !mime.starts_with("video/") {
        "video/mp4".into()
    } else if ext == "m4a" && !mime.starts_with("audio/") {
        "audio/mp4".into()
    } else if ext == "aac" && !mime.starts_with("audio/") {
        "audio/aac".into()
    } else if ext == "opus" && !mime.starts_with("audio/") {
        "audio/ogg".into()
    } else {
        mime
    };
    (mime, kind)
}

/// Detect SxxExx episode pattern in a plaintext filename (used transiently to
/// classify TV libraries; never stored in plaintext).
pub fn parse_episode(name: &str) -> Option<(u32, u32)> {
    let lower = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b's' {
            let mut j = i + 1;
            let s_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - s_start < 3 {
                j += 1;
            }
            if j > s_start && j < bytes.len() && bytes[j] == b'e' {
                let e_start = j + 1;
                let mut k = e_start;
                while k < bytes.len() && bytes[k].is_ascii_digit() && k - e_start < 3 {
                    k += 1;
                }
                if k > e_start {
                    // Require token boundaries so words like "houses2e4" are not matched.
                    let boundary_before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                    let boundary_after = k == bytes.len() || !bytes[k].is_ascii_alphanumeric();
                    if boundary_before && boundary_after {
                        let season = lower[s_start..j].parse::<u32>().ok()?;
                        let episode = lower[e_start..k].parse::<u32>().ok()?;
                        if season > 0 && episode > 0 {
                            return Some((season, episode));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Classify a video into the Movies / TV Shows / Videos libraries using
/// decrypted folder names, episode pattern, and duration heuristics. Never
/// persists plaintext names or classification inputs.
pub fn classify_library(
    media_kind: &str,
    folder_names: &[String],
    file_name: &str,
    duration_ms: Option<i64>,
) -> &'static str {
    match media_kind {
        "audio" => "music",
        "image" => "photos",
        "video" => {
            let segments: Vec<String> = folder_names
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let has_segment = |needles: &[&str]| {
                segments
                    .iter()
                    .any(|seg| needles.iter().any(|n| seg == n || seg.contains(n)))
            };
            if parse_episode(file_name).is_some()
                || has_segment(&[
                    "tv shows",
                    "tv shows",
                    "tv",
                    "series",
                    "shows",
                    "television",
                ])
            {
                "tv"
            } else if has_segment(&["movies", "movie", "films", "film"]) {
                "movies"
            } else if has_segment(&["videos", "video", "clips", "home videos"]) {
                "videos"
            } else if duration_ms.unwrap_or(0) >= 15 * 60 * 1000 {
                "movies"
            } else {
                "videos"
            }
        }
        _ => "files",
    }
}

pub fn media_stream_url(file_id: &str) -> String {
    format!("/api/files/{file_id}/stream")
}

/// Request body for endpoints that need password confirmation.
#[derive(Deserialize)]
pub struct PasswordRequest {
    pub password: SecretString,
}

/// Generic success message body.
#[derive(Serialize)]
pub struct MessageResponse {
    pub message: String,
}

impl MessageResponse {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}
