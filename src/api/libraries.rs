//! External library management and in-place encryption/decryption endpoints.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::api::json_response;
use crate::error::AppError;
use crate::inplace::{self, OpKind};
use crate::libraries::{self, LibraryDto, LibraryUpdate};
use crate::models::{validate_id, MessageResponse};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Libraries
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct LibraryListResponse {
    pub items: Vec<LibraryDto>,
}

pub async fn list_libraries(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let master = state.vault.master_key()?;
    let items = libraries::list_libraries(&state.pool, &master).await?;
    Ok(json_response(
        StatusCode::OK,
        &LibraryListResponse { items },
    ))
}

pub async fn get_library(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let library = libraries::get_library(&state.pool, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &library))
}

#[derive(Deserialize)]
pub struct AddLibraryRequest {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub encrypt_names: bool,
    /// Explicit acknowledgement that adding a library never modifies media.
    #[serde(default)]
    pub confirm_read_only: bool,
}

pub async fn add_library(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddLibraryRequest>,
) -> Result<Response, AppError> {
    if !req.confirm_read_only {
        return Err(AppError::BadRequest(
            "Confirm that the library is added read-only (no files are modified).".into(),
        ));
    }
    let library = libraries::add_library(&state, &req.name, &req.path, req.encrypt_names).await?;
    Ok(json_response(StatusCode::CREATED, &library))
}

pub async fn update_library(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(update): Json<LibraryUpdate>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let library = libraries::update_library(&state, &id, update).await?;
    Ok(json_response(StatusCode::OK, &library))
}

pub async fn remove_library(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    libraries::remove_library(&state, &id).await?;
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Library removed. Media files were not modified."),
    ))
}

#[derive(Serialize)]
pub struct ScanAccepted {
    pub library_id: String,
    pub status: &'static str,
    pub message: String,
}

/// Start a read-only rescan in the background. Progress is polled from the
/// library row (`scan_status`, `scan_processed`, `scan_total`).
pub async fn scan_library(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let library = libraries::get_library(&state.pool, &master, &id).await?;
    if !library.enabled {
        return Err(AppError::Conflict(
            "This library is disabled. Enable it before scanning.".into(),
        ));
    }
    if library.scan_status == "scanning" {
        return Err(AppError::Conflict(
            "A scan is already running for this library.".into(),
        ));
    }
    let state_clone = Arc::clone(&state);
    let library_id = id.clone();
    tokio::spawn(async move {
        if let Err(e) = libraries::scan_library(Arc::clone(&state_clone), library_id).await {
            tracing::warn!(error = %e, "library scan failed");
        }
    });
    Ok(json_response(
        StatusCode::ACCEPTED,
        &ScanAccepted {
            library_id: id,
            status: "scanning",
            message: "Scan started. Media files are only read, never modified.".into(),
        },
    ))
}

#[derive(Deserialize)]
pub struct BrowseQuery {
    pub path: Option<String>,
}

pub async fn browse_directories(
    State(_state): State<Arc<AppState>>,
    Query(q): Query<BrowseQuery>,
) -> Result<Response, AppError> {
    let path = q.path.unwrap_or_else(|| "/".to_string());
    let result = tokio::task::spawn_blocking(move || libraries::browse_directories(&path))
        .await
        .map_err(|e| AppError::internal("browse directories task", e))??;
    Ok(json_response(StatusCode::OK, &result))
}

// ---------------------------------------------------------------------------
// In-place encryption / decryption
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ConvertRequest {
    /// Must be true: the caller confirms the file will be rewritten in place.
    pub confirm: bool,
}

pub async fn encrypt_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ConvertRequest>,
) -> Result<Response, AppError> {
    if !req.confirm {
        return Err(AppError::BadRequest(
            "Explicit confirmation is required to rewrite the file in place.".into(),
        ));
    }
    validate_id(&id)?;
    let dto = inplace::spawn_operation(&state, &id, OpKind::Encrypt).await?;
    Ok(json_response(StatusCode::ACCEPTED, &dto))
}

pub async fn decrypt_file(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ConvertRequest>,
) -> Result<Response, AppError> {
    if !req.confirm {
        return Err(AppError::BadRequest(
            "Explicit confirmation is required to rewrite the file in place.".into(),
        ));
    }
    validate_id(&id)?;
    let dto = inplace::spawn_operation(&state, &id, OpKind::Decrypt).await?;
    Ok(json_response(StatusCode::ACCEPTED, &dto))
}

#[derive(Deserialize)]
pub struct BatchConvertRequest {
    pub file_ids: Vec<String>,
    pub kind: String,
    pub confirm: bool,
}

#[derive(Serialize)]
pub struct BatchConvertResponse {
    pub queued: Vec<inplace::OperationDto>,
    pub rejected: Vec<BatchRejection>,
}

#[derive(Serialize)]
pub struct BatchRejection {
    pub file_id: String,
    pub reason: String,
}

pub async fn batch_convert(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BatchConvertRequest>,
) -> Result<Response, AppError> {
    if !req.confirm {
        return Err(AppError::BadRequest(
            "Explicit confirmation is required to rewrite files in place.".into(),
        ));
    }
    if req.file_ids.is_empty() || req.file_ids.len() > 500 {
        return Err(AppError::BadRequest(
            "Select between 1 and 500 files for an in-place conversion.".into(),
        ));
    }
    let kind = match req.kind.as_str() {
        "encrypt" => OpKind::Encrypt,
        "decrypt" => OpKind::Decrypt,
        _ => {
            return Err(AppError::BadRequest(
                "Conversion kind must be 'encrypt' or 'decrypt'.".into(),
            ))
        }
    };
    let mut queued = Vec::new();
    let mut rejected = Vec::new();
    for file_id in req.file_ids {
        if validate_id(&file_id).is_err() {
            rejected.push(BatchRejection {
                file_id,
                reason: "invalid identifier".into(),
            });
            continue;
        }
        match inplace::spawn_operation(&state, &file_id, kind).await {
            Ok(dto) => queued.push(dto),
            Err(e) => rejected.push(BatchRejection {
                file_id,
                reason: e.public_message(),
            }),
        }
    }
    Ok(json_response(
        StatusCode::ACCEPTED,
        &BatchConvertResponse { queued, rejected },
    ))
}

#[derive(Deserialize)]
pub struct OperationsQuery {
    pub active: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct OperationListResponse {
    pub items: Vec<inplace::OperationDto>,
}

pub async fn list_operations(
    State(state): State<Arc<AppState>>,
    Query(q): Query<OperationsQuery>,
) -> Result<Response, AppError> {
    let active_only = matches!(
        q.active.as_deref(),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    );
    let items = inplace::list_operations(&state.pool, active_only, q.limit.unwrap_or(100)).await?;
    Ok(json_response(
        StatusCode::OK,
        &OperationListResponse { items },
    ))
}

pub async fn get_operation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let dto = inplace::load_operation(&state.pool, &id).await?;
    Ok(json_response(StatusCode::OK, &dto))
}

pub async fn cancel_operation(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let dto = inplace::request_cancel(&state.pool, &id).await?;
    Ok(json_response(StatusCode::OK, &dto))
}

/// Recover interrupted conversions. Requires an unlocked vault.
pub async fn recover_operations(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    if !state.vault.is_unlocked() {
        return Err(AppError::Locked);
    }
    let summary = inplace::recover_interrupted(&state).await;
    Ok(json_response(StatusCode::OK, &summary))
}
