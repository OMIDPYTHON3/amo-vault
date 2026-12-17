//! Virtual disk endpoints: create, list, mount, unmount, resize, delete.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use serde::Serialize;

use crate::api::json_response;
use crate::error::AppError;
use crate::models::{validate_id, MessageResponse};
use crate::state::AppState;
use crate::virtual_disks::{
    self, CreateDiskRequest, DeleteDiskRequest, DiskCapabilities, ResizeDiskRequest, VirtualDiskDto,
};

#[derive(Serialize)]
pub struct DiskListResponse {
    pub items: Vec<VirtualDiskDto>,
    pub capabilities: DiskCapabilities,
}

pub async fn list_disks(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    let master = state.vault.master_key()?;
    let items = virtual_disks::list_disks(&state, &master).await?;
    Ok(json_response(
        StatusCode::OK,
        &DiskListResponse {
            items,
            capabilities: virtual_disks::capabilities(&state),
        },
    ))
}

pub async fn get_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let disk = virtual_disks::get_disk(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &disk))
}

pub async fn create_disk(
    State(state): State<Arc<AppState>>,
    Json(request): Json<CreateDiskRequest>,
) -> Result<Response, AppError> {
    let disk = virtual_disks::create_disk(&state, request).await?;
    Ok(json_response(StatusCode::CREATED, &disk))
}

pub async fn mount_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let disk = virtual_disks::mount_disk(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &disk))
}

pub async fn unmount_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let disk = virtual_disks::unmount_disk(&state, &master, &id).await?;
    Ok(json_response(StatusCode::OK, &disk))
}

pub async fn resize_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<ResizeDiskRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    let master = state.vault.master_key()?;
    let disk = virtual_disks::resize_disk(&state, &master, &id, request).await?;
    Ok(json_response(StatusCode::OK, &disk))
}

pub async fn delete_disk(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<DeleteDiskRequest>,
) -> Result<Response, AppError> {
    validate_id(&id)?;
    virtual_disks::delete_disk(&state, &id, request).await?;
    Ok(json_response(
        StatusCode::OK,
        &MessageResponse::new("Virtual disk deleted."),
    ))
}
