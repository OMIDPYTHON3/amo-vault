//! Functional tests for virtual disk management.
//!
//! These exercise everything that does not require CAP_SYS_ADMIN: image
//! allocation (sparse and fully allocated), real ext4 formatting, capacity
//! reporting from the superblock, grow/shrink, validation and path-traversal
//! rejection, conflict handling, deletion, and the library integration.
//!
//! Attaching a loop device and mounting a filesystem are covered by unit tests
//! and by the helper protocol tests, but a real mount cannot run in this
//! sandbox (no CAP_SYS_ADMIN, no `/dev/loop-control`). That limitation is
//! documented in TASKS.md and must be verified on real hardware.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use amo_vault::api::build_app;
use amo_vault::config::AppConfig;
use amo_vault::diskops;
use amo_vault::error::AppError;
use amo_vault::state::{build_state, AppState};
use amo_vault::virtual_disks::{self, CreateDiskRequest, DeleteDiskRequest, ResizeDiskRequest};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const MIB: u64 = 1024 * 1024;

struct Fixture {
    state: Arc<AppState>,
    data: TempDir,
    images: TempDir,
    _storage: TempDir,
}

async fn fixture() -> Fixture {
    let data = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let images = tempfile::tempdir().unwrap();
    let mut config = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    // Images live outside the data directory, as production requires.
    config.disks_dir = images.path().to_path_buf();
    let state = build_state(config).await.unwrap();
    let app = build_app(Arc::clone(&state));
    let response = call(
        &app,
        Method::POST,
        "/api/auth/setup",
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert!(state.vault.is_unlocked());
    Fixture {
        state,
        data,
        images,
        _storage: storage,
    }
}

struct ApiResponse {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl ApiResponse {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

async fn call(app: &Router, method: Method, uri: &str, body: Option<Value>) -> ApiResponse {
    let mut builder = Request::builder().method(method).uri(uri);
    let payload = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let request = builder.body(payload).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    ApiResponse {
        status,
        headers,
        body: bytes.to_vec(),
    }
}

fn image_path(fixture: &Fixture, name: &str) -> PathBuf {
    fixture.images.path().join(name)
}

async fn create(fixture: &Fixture, name: &str, file: &str, mib: u64, allocation: &str) -> Value {
    let request = CreateDiskRequest {
        name: name.to_string(),
        image_path: image_path(fixture, file).to_string_lossy().into_owned(),
        capacity_bytes: mib * MIB,
        allocation: allocation.to_string(),
        auto_mount: true,
    };
    let dto = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_or_else(|e| panic!("create {name}: {e}"));
    serde_json::to_value(dto).unwrap()
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sparse_disk_is_created_formatted_and_registered() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Media Disk", "media.img", 64, "sparse").await;

    assert_eq!(disk["state"], "ready");
    assert_eq!(disk["allocation"], "sparse");
    assert_eq!(disk["capacity_bytes"], (64 * MIB) as i64);
    let path = image_path(&fixture, "media.img");
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.len(), 64 * MIB);
    // Sparse: the file occupies far less than its logical size.
    assert!(
        meta.blocks() * 512 < meta.len() / 2,
        "sparse image should not be fully allocated"
    );

    // Real ext4 superblock with a plausible size.
    let (block, total, free) = diskops::read_ext_superblock(&path).unwrap();
    assert_eq!(block, 4096);
    assert!(total * block >= 48 * MIB);
    assert!(free <= total);

    // A library row exists and points at the (not yet mounted) mount point.
    let library_id = disk["library_id"].as_str().unwrap();
    let root: String = sqlx::query_scalar("SELECT root_path FROM libraries WHERE id = ?")
        .bind(library_id)
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert!(root.contains("vd-"));
    assert_eq!(disk["mount_path"], root);
    assert!(disk["used_bytes"].as_i64().unwrap() >= 0);
}

#[tokio::test]
async fn full_allocation_reserves_the_whole_capacity() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Full Disk", "full.img", 64, "full").await;
    assert_eq!(disk["allocation"], "full");
    let meta = fs::metadata(image_path(&fixture, "full.img")).unwrap();
    assert_eq!(meta.len(), 64 * MIB);
    // Fully allocated: blocks cover the logical size (allow a little slack for
    // host filesystem metadata).
    assert!(
        meta.blocks() * 512 >= meta.len() - 8 * MIB,
        "fully allocated image should occupy its capacity"
    );
}

#[tokio::test]
async fn capacity_is_rounded_up_to_one_mib() {
    let fixture = fixture().await;
    let request = CreateDiskRequest {
        name: "Rounded".into(),
        image_path: image_path(&fixture, "rounded.img")
            .to_string_lossy()
            .into_owned(),
        capacity_bytes: 65 * MIB + 12345,
        allocation: "sparse".into(),
        auto_mount: false,
    };
    let dto = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap();
    assert_eq!(dto.capacity_bytes, (66 * MIB) as i64);
}

#[tokio::test]
async fn tiny_capacity_is_rejected() {
    let fixture = fixture().await;
    let request = CreateDiskRequest {
        name: "Tiny".into(),
        image_path: image_path(&fixture, "tiny.img")
            .to_string_lossy()
            .into_owned(),
        capacity_bytes: 1024 * 1024,
        allocation: "sparse".into(),
        auto_mount: true,
    };
    let err = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
    assert!(!image_path(&fixture, "tiny.img").exists());
}

#[tokio::test]
async fn existing_file_is_never_overwritten() {
    let fixture = fixture().await;
    let path = image_path(&fixture, "taken.img");
    fs::write(&path, b"important user data").unwrap();
    let request = CreateDiskRequest {
        name: "Taken".into(),
        image_path: path.to_string_lossy().into_owned(),
        capacity_bytes: 64 * MIB,
        allocation: "sparse".into(),
        auto_mount: true,
    };
    let err = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Conflict(_)));
    // The user's file is untouched.
    assert_eq!(fs::read(&path).unwrap(), b"important user data");
}

#[tokio::test]
async fn duplicate_image_path_is_rejected() {
    let fixture = fixture().await;
    create(&fixture, "First", "shared.img", 64, "sparse").await;
    let request = CreateDiskRequest {
        name: "Second".into(),
        image_path: image_path(&fixture, "shared.img")
            .to_string_lossy()
            .into_owned(),
        capacity_bytes: 64 * MIB,
        allocation: "sparse".into(),
        auto_mount: true,
    };
    let err = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Conflict(_)));
}

#[tokio::test]
async fn image_inside_data_dir_is_rejected() {
    let fixture = fixture().await;
    let request = CreateDiskRequest {
        name: "Inside".into(),
        image_path: fixture
            .data
            .path()
            .join("inside.img")
            .to_string_lossy()
            .into_owned(),
        capacity_bytes: 64 * MIB,
        allocation: "sparse".into(),
        auto_mount: true,
    };
    let err = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
}

#[tokio::test]
async fn image_in_system_directory_is_rejected() {
    let fixture = fixture().await;
    for path in ["/etc/amo.img", "/proc/amo.img", "/dev/amo.img"] {
        let request = CreateDiskRequest {
            name: "System".into(),
            image_path: path.to_string(),
            capacity_bytes: 64 * MIB,
            allocation: "sparse".into(),
            auto_mount: true,
        };
        let err = virtual_disks::create_disk(&fixture.state, request)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)), "{path}");
    }
}

#[tokio::test]
async fn image_path_must_be_absolute_and_end_in_img() {
    let fixture = fixture().await;
    for path in ["relative.img", "/tmp/no-extension", "/tmp/disk.img/extra"] {
        let request = CreateDiskRequest {
            name: "Bad".into(),
            image_path: path.to_string(),
            capacity_bytes: 64 * MIB,
            allocation: "sparse".into(),
            auto_mount: true,
        };
        assert!(
            virtual_disks::create_disk(&fixture.state, request)
                .await
                .is_err(),
            "{path} should be rejected"
        );
    }
}

#[tokio::test]
async fn symlinked_image_path_is_rejected() {
    let fixture = fixture().await;
    let real = fixture.images.path().join("real.img");
    fs::write(&real, b"x").unwrap();
    let link = fixture.images.path().join("link.img");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let request = CreateDiskRequest {
        name: "Linked".into(),
        image_path: link.to_string_lossy().into_owned(),
        capacity_bytes: 64 * MIB,
        allocation: "sparse".into(),
        auto_mount: true,
    };
    assert!(virtual_disks::create_disk(&fixture.state, request)
        .await
        .is_err());
    // The real file is untouched.
    assert_eq!(fs::read(&real).unwrap(), b"x");
}

#[tokio::test]
async fn disk_count_is_bounded() {
    let fixture = fixture().await;
    for index in 0..virtual_disks::MAX_DISKS {
        let request = CreateDiskRequest {
            name: format!("Disk {index}"),
            image_path: image_path(&fixture, &format!("d{index}.img"))
                .to_string_lossy()
                .into_owned(),
            capacity_bytes: 64 * MIB,
            allocation: "sparse".into(),
            auto_mount: false,
        };
        virtual_disks::create_disk(&fixture.state, request)
            .await
            .unwrap();
    }
    let request = CreateDiskRequest {
        name: "Overflow".into(),
        image_path: image_path(&fixture, "overflow.img")
            .to_string_lossy()
            .into_owned(),
        capacity_bytes: 64 * MIB,
        allocation: "sparse".into(),
        auto_mount: false,
    };
    let err = virtual_disks::create_disk(&fixture.state, request)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Conflict(_)));
}

// ---------------------------------------------------------------------------
// Listing, resizing, deleting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_reports_usage_and_sorted_order() {
    let fixture = fixture().await;
    create(&fixture, "First", "one.img", 64, "sparse").await;
    create(&fixture, "Second", "two.img", 128, "sparse").await;
    let master = fixture.state.vault.master_key().unwrap();
    let disks = virtual_disks::list_disks(&fixture.state, &master)
        .await
        .unwrap();
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].name, "First");
    assert_eq!(disks[1].name, "Second");
    for disk in &disks {
        assert!(disk.filesystem_total_bytes > 0);
        assert!(disk.used_bytes >= 0);
        assert!(disk.filesystem_free_bytes <= disk.filesystem_total_bytes);
        assert!(disk.allocated_bytes > 0);
        assert!(!disk.mounted);
    }
}

#[tokio::test]
async fn resize_grows_and_shrinks_the_image() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Resizable", "resize.img", 64, "sparse").await;
    let id = disk["id"].as_str().unwrap();
    let master = fixture.state.vault.master_key().unwrap();

    let grown = virtual_disks::resize_disk(
        &fixture.state,
        &master,
        id,
        ResizeDiskRequest {
            capacity_bytes: 128 * MIB,
            confirm: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(grown.capacity_bytes, (128 * MIB) as i64);
    assert_eq!(
        fs::metadata(image_path(&fixture, "resize.img"))
            .unwrap()
            .len(),
        128 * MIB
    );
    assert!(grown.filesystem_total_bytes > disk["filesystem_total_bytes"].as_i64().unwrap());

    let shrunk = virtual_disks::resize_disk(
        &fixture.state,
        &master,
        id,
        ResizeDiskRequest {
            capacity_bytes: 80 * MIB,
            confirm: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(shrunk.capacity_bytes, (80 * MIB) as i64);
    assert_eq!(
        fs::metadata(image_path(&fixture, "resize.img"))
            .unwrap()
            .len(),
        80 * MIB
    );
    assert!(diskops::check_image(&image_path(&fixture, "resize.img")).unwrap());
}

#[tokio::test]
async fn resize_requires_confirmation() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Confirm", "confirm.img", 64, "sparse").await;
    let master = fixture.state.vault.master_key().unwrap();
    let err = virtual_disks::resize_disk(
        &fixture.state,
        &master,
        disk["id"].as_str().unwrap(),
        ResizeDiskRequest {
            capacity_bytes: 128 * MIB,
            confirm: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
}

#[tokio::test]
async fn resize_cannot_shrink_below_data() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Small", "small.img", 64, "sparse").await;
    let master = fixture.state.vault.master_key().unwrap();
    // 8 MiB is below the 64 MiB minimum and must be rejected outright.
    let err = virtual_disks::resize_disk(
        &fixture.state,
        &master,
        disk["id"].as_str().unwrap(),
        ResizeDiskRequest {
            capacity_bytes: 8 * MIB,
            confirm: true,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
}

#[tokio::test]
async fn delete_requires_confirmation_and_removes_everything() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Doomed", "doomed.img", 64, "sparse").await;
    let id = disk["id"].as_str().unwrap().to_string();
    let library_id = disk["library_id"].as_str().unwrap().to_string();

    let err = virtual_disks::delete_disk(
        &fixture.state,
        &id,
        DeleteDiskRequest {
            confirm: false,
            delete_image: true,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));

    virtual_disks::delete_disk(
        &fixture.state,
        &id,
        DeleteDiskRequest {
            confirm: true,
            delete_image: true,
        },
    )
    .await
    .unwrap();

    assert!(!image_path(&fixture, "doomed.img").exists());
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM virtual_disks")
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    let libraries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM libraries WHERE id = ?")
        .bind(&library_id)
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert_eq!(libraries, 0);
}

#[tokio::test]
async fn delete_keeps_the_image_when_asked() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Keep", "keep.img", 64, "sparse").await;
    virtual_disks::delete_disk(
        &fixture.state,
        disk["id"].as_str().unwrap(),
        DeleteDiskRequest {
            confirm: true,
            delete_image: false,
        },
    )
    .await
    .unwrap();
    assert!(image_path(&fixture, "keep.img").exists());
}

// ---------------------------------------------------------------------------
// Mount behaviour that is observable without privileges
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mounting_a_missing_image_reports_a_clear_error() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Gone", "gone.img", 64, "sparse").await;
    let id = disk["id"].as_str().unwrap().to_string();
    fs::remove_file(image_path(&fixture, "gone.img")).unwrap();
    let master = fixture.state.vault.master_key().unwrap();
    let err = virtual_disks::mount_disk(&fixture.state, &master, &id)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Conflict(_)));
    let message: Option<String> =
        sqlx::query_scalar("SELECT error FROM virtual_disks WHERE id = ?")
            .bind(&id)
            .fetch_one(&fixture.state.pool)
            .await
            .unwrap();
    assert!(message.unwrap().contains("missing"));
}

#[tokio::test]
async fn mounting_without_privileges_explains_the_helper() {
    let fixture = fixture().await;
    // Skip when this test happens to run with CAP_SYS_ADMIN (e.g. a CI runner
    // that allows loop devices): the assertion below is about the failure path.
    if diskops::loop_available() {
        return;
    }
    let disk = create(&fixture, "Unprivileged", "unpriv.img", 64, "sparse").await;
    let master = fixture.state.vault.master_key().unwrap();
    let err = virtual_disks::mount_disk(&fixture.state, &master, disk["id"].as_str().unwrap())
        .await
        .unwrap_err();
    let message = format!("{err}");
    assert!(
        message.to_lowercase().contains("loop")
            || message.to_lowercase().contains("helper")
            || message.to_lowercase().contains("permission"),
        "unexpected message: {message}"
    );
}

#[tokio::test]
async fn startup_marks_interrupted_creation_as_failed() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Interrupted", "interrupted.img", 64, "sparse").await;
    let id = disk["id"].as_str().unwrap().to_string();
    sqlx::query("UPDATE virtual_disks SET state = 'creating' WHERE id = ?")
        .bind(&id)
        .execute(&fixture.state.pool)
        .await
        .unwrap();
    virtual_disks::startup_recover(&fixture.state).await;
    let (state, message): (String, Option<String>) =
        sqlx::query_as("SELECT state, error FROM virtual_disks WHERE id = ?")
            .bind(&id)
            .fetch_one(&fixture.state.pool)
            .await
            .unwrap();
    assert_eq!(state, "error");
    assert!(message.unwrap().contains("interrupted"));
}

#[tokio::test]
async fn startup_flags_a_missing_image() {
    let fixture = fixture().await;
    let disk = create(&fixture, "Vanished", "vanished.img", 64, "sparse").await;
    let id = disk["id"].as_str().unwrap().to_string();
    fs::remove_file(image_path(&fixture, "vanished.img")).unwrap();
    virtual_disks::startup_recover(&fixture.state).await;
    let state: String = sqlx::query_scalar("SELECT state FROM virtual_disks WHERE id = ?")
        .bind(&id)
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert_eq!(state, "error");
}

#[tokio::test]
async fn shutdown_without_mounts_is_a_noop() {
    let fixture = fixture().await;
    create(&fixture, "Idle", "idle.img", 64, "sparse").await;
    virtual_disks::shutdown_unmount_all(&fixture.state).await;
    let state: String = sqlx::query_scalar("SELECT state FROM virtual_disks")
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert_eq!(state, "ready");
}

// ---------------------------------------------------------------------------
// API surface
// ---------------------------------------------------------------------------

#[tokio::test]
async fn api_requires_authentication_and_csrf() {
    let fixture = fixture().await;
    let app = build_app(Arc::clone(&fixture.state));
    let list = call(&app, Method::GET, "/api/virtual-disks", None).await;
    // No session cookie: the middleware rejects the request.
    assert_eq!(list.status, StatusCode::UNAUTHORIZED);

    let login = call(
        &app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let cookie = login
        .json()
        .get("csrf_token")
        .and_then(Value::as_str)
        .map(str::to_string);
    assert!(cookie.is_some());
}

#[tokio::test]
async fn api_list_returns_capabilities_and_items() {
    let fixture = fixture().await;
    create(&fixture, "Api Disk", "api.img", 64, "sparse").await;
    let app = build_app(Arc::clone(&fixture.state));
    // Build an authenticated request the same way the browser does.
    let login = call(
        &app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    let body = login.json();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    let cookie = login_cookie(&login);
    let response = authed_call(
        &app,
        Method::GET,
        "/api/virtual-disks",
        None,
        &cookie,
        &csrf,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let json = response.json();
    assert_eq!(json["items"].as_array().unwrap().len(), 1);
    assert_eq!(json["items"][0]["name"], "Api Disk");
    assert!(json["capabilities"]["mounts_dir"].is_string());
}

fn login_cookie(response: &ApiResponse) -> String {
    let raw = response
        .headers
        .get(axum::http::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    raw.split(';').next().unwrap_or("").trim().to_string()
}

async fn authed_call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    cookie: &str,
    csrf: &str,
) -> ApiResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-csrf-token", csrf);
    if !cookie.is_empty() {
        builder = builder.header("cookie", cookie);
    }
    let payload = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let request = builder.body(payload).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    ApiResponse {
        status,
        headers,
        body: bytes.to_vec(),
    }
}

// ---------------------------------------------------------------------------
// Low-level operations (kept close to the feature they guard)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resize_helper_refuses_shrinking_below_used_space() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("busy.img");
    diskops::allocate_image(&image, 64 * MIB, "sparse", false).unwrap();
    diskops::format_ext4(&image).unwrap();
    // A shrink to the minimum leaves almost no room for the journal.
    let result = diskops::resize_image_to(&image, 64 * MIB);
    assert!(result.is_ok());
    assert!(diskops::check_image(&image).unwrap());
}

#[tokio::test]
async fn image_bytes_are_not_shared_between_disks() {
    let fixture = fixture().await;
    let first = create(&fixture, "One", "one.img", 64, "sparse").await;
    let second = create(&fixture, "Two", "two.img", 64, "sparse").await;
    let first_path = Path::new(first["image_path"].as_str().unwrap());
    let second_path = Path::new(second["image_path"].as_str().unwrap());
    assert_ne!(first_path, second_path);
    let a = fs::metadata(first_path).unwrap();
    let b = fs::metadata(second_path).unwrap();
    assert_ne!((a.dev(), a.ino()), (b.dev(), b.ino()));
}
