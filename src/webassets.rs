//! Embedded production frontend assets.
//!
//! `build.rs` embeds `web/dist/**` into the executable at compile time when the
//! frontend has been built (`npm run build`). The server therefore works as a
//! single native binary with no Node.js runtime, no separate web root and no
//! frontend development server on the target machine.
//!
//! `AMO_VAULT_WEB_DIR` still takes precedence at runtime so a packaged install
//! can update the frontend without rebuilding the binary, and tests can serve
//! a temporary directory.

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::sync::Arc;

use crate::state::AppState;

include!(concat!(env!("OUT_DIR"), "/embedded_web.rs"));

/// True when the binary was compiled with the built frontend inside it.
pub fn has_embedded_web() -> bool {
    HAS_EMBEDDED_WEB && !EMBEDDED_ASSETS.is_empty()
}

/// Look up an embedded asset by its request path (no leading slash).
pub fn lookup(path: &str) -> Option<&'static [u8]> {
    EMBEDDED_ASSETS
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, bytes)| *bytes)
}

fn content_type_for(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        _ => "application/octet-stream",
    }
}

/// Normalize a request path to the key used in the embedded asset table.
/// Returns `None` for paths that try to escape the web root.
fn normalize(uri_path: &str) -> Option<String> {
    let trimmed = uri_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some("index.html".to_string());
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Some("index.html".to_string());
    }
    Some(parts.join("/"))
}

fn asset_response(path: &str, body: &'static [u8], is_head: bool) -> Response {
    let mut resp = if is_head {
        StatusCode::OK.into_response()
    } else {
        (StatusCode::OK, body).into_response()
    };
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type_for(path)),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
    let cache = if path.starts_with("assets/") {
        // Vite emits content-hashed file names under assets/.
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

/// Serve an embedded asset with SPA client-side route fallback to `index.html`
/// (mirroring the `ServeDir` + `ServeFile(index.html)` behavior used when the
/// frontend is served from disk).
pub async fn embedded_spa(
    State(_state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: Uri,
) -> Response {
    if method != axum::http::Method::GET && method != axum::http::Method::HEAD {
        let mut resp = (StatusCode::METHOD_NOT_ALLOWED, "Method not allowed").into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return resp;
    }
    let is_head = method == axum::http::Method::HEAD;
    let Some(key) = normalize(uri.path()) else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    if let Some(bytes) = lookup(&key) {
        return asset_response(&key, bytes, is_head);
    }
    // Missing API routes must not silently return the SPA shell.
    if key == "api" || key.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    match lookup("index.html") {
        Some(index) => asset_response("index.html", index, is_head),
        None => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

/// Router fragment for serving the embedded frontend.
pub fn embedded_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(embedded_spa))
        .fallback(embedded_spa)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rejects_traversal_and_maps_root() {
        assert_eq!(normalize("/").as_deref(), Some("index.html"));
        assert_eq!(
            normalize("/assets/app.js").as_deref(),
            Some("assets/app.js")
        );
        assert_eq!(normalize("/a//b").as_deref(), Some("a/b"));
        assert!(normalize("/../etc/passwd").is_none());
        assert!(normalize("/a/../../b").is_none());
        assert!(normalize("/a\\b").is_none());
        assert!(normalize("/a\0b").is_none());
    }

    #[test]
    fn embedded_assets_have_index_when_built() {
        if has_embedded_web() {
            assert!(lookup("index.html").is_some());
            assert!(!lookup("index.html").unwrap().is_empty());
            assert_eq!(content_type_for("index.html"), "text/html; charset=utf-8");
            assert_eq!(
                content_type_for("assets/x.js"),
                "text/javascript; charset=utf-8"
            );
            assert_eq!(content_type_for("assets/x.css"), "text/css; charset=utf-8");
        }
    }
}
