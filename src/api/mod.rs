//! REST API router, response helpers, and full application assembly.

pub mod auth_handlers;
pub mod files;
pub mod libraries;
pub mod settings;
pub mod uploads;
pub mod virtual_disks;

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};
use axum::{Json, Router};
use serde::Serialize;
use tower_http::services::{ServeDir, ServeFile};

use crate::auth::{auth_admin_middleware, auth_read_middleware};
use crate::error::AppError;
use crate::state::AppState;
use crate::storage::format::{MAX_CHUNK_SIZE, TAG_LEN};

/// JSON response with `Cache-Control: no-store` (API responses must not be
/// cached by browsers or intermediaries).
pub fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// JSON response with an optional `Set-Cookie` header and no-store caching.
pub fn json_with_cookie<T: Serialize>(
    status: StatusCode,
    body: &T,
    cookie: Option<String>,
) -> Response {
    let mut resp = json_response(status, body);
    if let Some(c) = cookie {
        if let Ok(v) = HeaderValue::from_str(&c) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
    }
    resp
}

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:";

/// Baseline browser security headers applied to every response (API and
/// static frontend alike). CORS is intentionally not enabled: the app is
/// same-origin only.
pub async fn security_headers(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    if state.config.cookie_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

/// Build the API router. Unknown `/api/*` paths return a JSON 404 error.
pub fn build_router(state: Arc<AppState>) -> Router {
    // Public endpoints (no session required, no CSRF token).
    let public = Router::new()
        .route("/api/health", get(auth_handlers::health))
        .route("/api/auth/status", get(auth_handlers::auth_status))
        .route("/api/auth/setup", post(auth_handlers::setup))
        .route("/api/auth/login", post(auth_handlers::login))
        .route(
            "/api/auth/recovery/reset",
            post(auth_handlers::recovery_reset),
        )
        .route(
            "/api/auth/import-backup",
            post(auth_handlers::import_backup),
        );

    // Administrative auth/key endpoints: session + CSRF validated, but the
    // handler takes the exclusive key-operation write lock itself.
    let admin = Router::new()
        .route("/api/auth/lock", post(auth_handlers::lock_vault))
        .route("/api/auth/password", post(auth_handlers::change_password))
        .route(
            "/api/auth/recovery/regenerate",
            post(auth_handlers::regenerate_recovery),
        )
        .route(
            "/api/auth/rotate-master",
            post(auth_handlers::rotate_master),
        )
        .route(
            "/api/settings/storage/relocate",
            post(settings::relocate_storage),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_admin_middleware,
        ));

    // Normal protected endpoints: session + CSRF + shared key-operation guard.
    let protected = Router::new()
        .route("/api/auth/logout", post(auth_handlers::logout))
        .route("/api/auth/me", get(auth_handlers::me))
        .route("/api/settings", get(settings::get_settings))
        .route("/api/settings", patch(settings::update_settings))
        .route("/api/settings/sessions", get(settings::list_sessions))
        .route(
            "/api/settings/sessions/{id}",
            delete(settings::revoke_session),
        )
        .route(
            "/api/settings/sessions/revoke-others",
            post(settings::revoke_other_sessions),
        )
        .route("/api/settings/backup", get(auth_handlers::export_backup))
        .route("/api/settings/about", get(settings::about))
        .route("/api/storage/verify", post(settings::verify_storage))
        // External libraries (read-only configuration and scanning)
        .route("/api/libraries", get(libraries::list_libraries))
        .route("/api/libraries", post(libraries::add_library))
        .route("/api/libraries/browse", get(libraries::browse_directories))
        .route("/api/libraries/{id}", get(libraries::get_library))
        .route("/api/libraries/{id}", patch(libraries::update_library))
        .route("/api/libraries/{id}", delete(libraries::remove_library))
        .route("/api/libraries/{id}/scan", post(libraries::scan_library))
        // In-place encryption / decryption (explicit, journaled)
        .route(
            "/api/encryption/files/{id}/encrypt",
            post(libraries::encrypt_file),
        )
        .route(
            "/api/encryption/files/{id}/decrypt",
            post(libraries::decrypt_file),
        )
        .route(
            "/api/encryption/files/batch",
            post(libraries::batch_convert),
        )
        .route(
            "/api/encryption/operations",
            get(libraries::list_operations),
        )
        .route(
            "/api/encryption/operations/{id}",
            get(libraries::get_operation),
        )
        .route(
            "/api/encryption/operations/{id}/cancel",
            post(libraries::cancel_operation),
        )
        .route(
            "/api/encryption/recover",
            post(libraries::recover_operations),
        )
        .route("/api/storage/usage", get(settings::storage_usage))
        // Virtual disks (loop-mounted ext4 images exposed as libraries)
        .route(
            "/api/virtual-disks",
            get(virtual_disks::list_disks).post(virtual_disks::create_disk),
        )
        .route("/api/virtual-disks/{id}", get(virtual_disks::get_disk))
        .route(
            "/api/virtual-disks/{id}/mount",
            post(virtual_disks::mount_disk),
        )
        .route(
            "/api/virtual-disks/{id}/unmount",
            post(virtual_disks::unmount_disk),
        )
        .route(
            "/api/virtual-disks/{id}/resize",
            post(virtual_disks::resize_disk),
        )
        .route(
            "/api/virtual-disks/{id}",
            delete(virtual_disks::delete_disk),
        )
        // Folders
        .route("/api/folders", get(files::list_folder))
        .route("/api/folders", post(files::create_folder))
        .route("/api/folders/{id}", patch(files::rename_folder))
        .route("/api/folders/{id}", delete(files::delete_folder))
        .route("/api/folders/{id}/move", post(files::move_folder))
        // Files
        .route("/api/files", get(files::list_files))
        .route("/api/files/bulk", post(files::bulk_files))
        .route("/api/files/{id}", get(files::get_file))
        .route("/api/files/{id}", patch(files::rename_file))
        .route("/api/files/{id}", delete(files::delete_file))
        .route("/api/files/{id}/move", post(files::move_file))
        .route("/api/files/{id}/favorite", post(files::set_favorite))
        .route("/api/files/{id}/progress", post(files::set_progress))
        .route("/api/files/{id}/metadata", get(files::get_file_metadata))
        .route("/api/files/{id}/thumbnail", get(files::get_thumbnail))
        .route("/api/files/{id}/preview", get(files::get_preview))
        .route("/api/files/{id}/subtitles", get(files::list_subtitles))
        .route(
            "/api/files/{id}/subtitles/{track}",
            get(files::get_subtitle_track),
        )
        .route(
            "/api/files/{id}/stream",
            get(files::stream_file).head(files::stream_file),
        )
        .route("/api/files/{id}/transcode", get(files::transcode_file))
        // Uploads
        .route("/api/uploads/init", post(uploads::init_upload))
        .route("/api/uploads", get(uploads::list_uploads))
        .route("/api/uploads/{id}", get(uploads::get_upload))
        .route("/api/uploads/{id}", delete(uploads::cancel_upload))
        .route(
            "/api/uploads/{id}/chunks/{index}",
            put(uploads::upload_chunk).layer(DefaultBodyLimit::max(
                MAX_CHUNK_SIZE as usize + TAG_LEN + 64 * 1024,
            )),
        )
        .route("/api/uploads/{id}/complete", post(uploads::complete_upload))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_read_middleware,
        ));

    public
        .merge(admin)
        .merge(protected)
        .route("/api", any(api_not_found))
        .route("/api/{*rest}", any(api_not_found))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_headers,
        ))
        .with_state(state)
}

/// Build the production application: API router plus the built SPA. The SPA
/// comes from `AMO_VAULT_WEB_DIR` when configured, otherwise from the assets
/// embedded at compile time (`web/dist` via `build.rs`), with client-side
/// route fallback to `index.html`.
pub fn build_app(state: Arc<AppState>) -> Router {
    let api = build_router(Arc::clone(&state));
    let with_spa = if let Some(web_dir) = state.config.web_dir.clone() {
        let index = web_dir.join("index.html");
        let spa = ServeDir::new(&web_dir).fallback(ServeFile::new(index));
        Router::new().merge(api).fallback_service(spa)
    } else if crate::webassets::has_embedded_web() {
        Router::new()
            .merge(api)
            .merge(crate::webassets::embedded_router(Arc::clone(&state)))
    } else {
        Router::new().merge(api).fallback(api_not_found)
    };
    with_spa.layer(middleware::from_fn_with_state(
        Arc::clone(&state),
        security_headers,
    ))
}

async fn api_not_found() -> AppError {
    AppError::NotFound
}
