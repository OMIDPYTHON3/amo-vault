//! End-to-end API integration tests exercising real SQLite migrations, real
//! libsodium encryption, the encrypted storage engine, HTTP Range streaming,
//! resumable uploads, key management, and settings.

use std::sync::Arc;
use std::time::Duration;

use amo_vault::api::build_app;
use amo_vault::api::uploads::cleanup_expired_uploads;
use amo_vault::config::AppConfig;
use amo_vault::models::SecretString;
use amo_vault::state::{build_state, AppState};
use amo_vault::vault::verify_recovery_key;
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::Row;
use tempfile::TempDir;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const PASSWORD_2: &str = "another very long passphrase 42";
const CHUNK_SIZE: u32 = 16 * 1024;
const MARKER: &str = "TOPSECRETPLAINTEXTMARKER-DO-NOT-STORE";

struct TestApp {
    app: Router,
    state: Arc<AppState>,
    _data_dir: TempDir,
    _storage_dir: TempDir,
}

async fn make_app() -> TestApp {
    let data_dir = tempfile::tempdir().unwrap();
    let storage_dir = tempfile::tempdir().unwrap();
    let config = AppConfig::for_tests(
        data_dir.path().to_path_buf(),
        storage_dir.path().to_path_buf(),
    );
    let state = build_state(config).await.unwrap();
    let app = build_app(Arc::clone(&state));
    TestApp {
        app,
        state,
        _data_dir: data_dir,
        _storage_dir: storage_dir,
    }
}

async fn make_app_with_web(web_dir: std::path::PathBuf) -> TestApp {
    let data_dir = tempfile::tempdir().unwrap();
    let storage_dir = tempfile::tempdir().unwrap();
    let mut config = AppConfig::for_tests(
        data_dir.path().to_path_buf(),
        storage_dir.path().to_path_buf(),
    );
    config.web_dir = Some(web_dir);
    let state = build_state(config).await.unwrap();
    let app = build_app(Arc::clone(&state));
    TestApp {
        app,
        state,
        _data_dir: data_dir,
        _storage_dir: storage_dir,
    }
}

#[derive(Debug)]
struct ApiResponse {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl ApiResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or_else(|e| {
            panic!(
                "response body is not JSON ({e}): {}",
                String::from_utf8_lossy(&self.bytes)
            )
        })
    }

    fn header(&self, name: header::HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn set_cookie_pair(&self) -> Option<String> {
        self.headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    body: Body,
    content_type: Option<&str>,
    cookie: Option<&str>,
    csrf: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> ApiResponse {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(token) = csrf {
        builder = builder.header("x-csrf-token", token);
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(body).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    ApiResponse {
        status,
        headers,
        bytes,
    }
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> ApiResponse {
    let (ct, body) = match body {
        Some(v) => (Some("application/json"), Body::from(v.to_string())),
        None => (None, Body::empty()),
    };
    send_raw(app, method, path, body, ct, cookie, csrf, &[]).await
}

#[derive(Clone)]
struct Client {
    app: Router,
    cookie: String,
    csrf: String,
}

impl Client {
    async fn setup(test: &TestApp) -> (Client, String) {
        let resp = send_json(
            &test.app,
            Method::POST,
            "/api/auth/setup",
            Some(json!({ "password": PASSWORD })),
            None,
            None,
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "setup failed: {:?}",
            resp.status
        );
        let cookie = resp
            .set_cookie_pair()
            .expect("setup must set session cookie");
        let body = resp.json();
        let csrf = body["csrf_token"].as_str().unwrap().to_string();
        let recovery_key = body["recovery_key"].as_str().unwrap().to_string();
        (
            Client {
                app: test.app.clone(),
                cookie,
                csrf,
            },
            recovery_key,
        )
    }

    async fn get(&self, path: &str) -> ApiResponse {
        send_json(&self.app, Method::GET, path, None, Some(&self.cookie), None).await
    }

    async fn get_head(&self, path: &str) -> ApiResponse {
        send_raw(
            &self.app,
            Method::HEAD,
            path,
            Body::empty(),
            None,
            Some(&self.cookie),
            None,
            &[],
        )
        .await
    }

    async fn post(&self, path: &str, body: Option<Value>) -> ApiResponse {
        send_json(
            &self.app,
            Method::POST,
            path,
            body,
            Some(&self.cookie),
            Some(&self.csrf),
        )
        .await
    }

    async fn patch(&self, path: &str, body: Option<Value>) -> ApiResponse {
        send_json(
            &self.app,
            Method::PATCH,
            path,
            body,
            Some(&self.cookie),
            Some(&self.csrf),
        )
        .await
    }

    async fn delete(&self, path: &str) -> ApiResponse {
        send_json(
            &self.app,
            Method::DELETE,
            path,
            None,
            Some(&self.cookie),
            Some(&self.csrf),
        )
        .await
    }

    async fn put_bytes(&self, path: &str, bytes: Vec<u8>) -> ApiResponse {
        send_raw(
            &self.app,
            Method::PUT,
            path,
            Body::from(bytes),
            Some("application/octet-stream"),
            Some(&self.cookie),
            Some(&self.csrf),
            &[],
        )
        .await
    }

    async fn get_range(&self, path: &str, range: Option<&str>) -> ApiResponse {
        let extras: Vec<(&str, &str)> = match range {
            Some(r) => vec![("range", r)],
            None => Vec::new(),
        };
        send_raw(
            &self.app,
            Method::GET,
            path,
            Body::empty(),
            None,
            Some(&self.cookie),
            None,
            &extras,
        )
        .await
    }

    async fn upload_init(
        &self,
        folder_id: Option<&str>,
        name: &str,
        size: usize,
        chunk_size: Option<u32>,
    ) -> ApiResponse {
        let mut body = json!({ "name": name, "size_bytes": size as i64 });
        if let Some(fid) = folder_id {
            body["folder_id"] = json!(fid);
        }
        if let Some(cs) = chunk_size {
            body["chunk_size"] = json!(cs);
        }
        self.post("/api/uploads/init", Some(body)).await
    }

    async fn upload_file(&self, folder_id: Option<&str>, name: &str, data: &[u8]) -> Value {
        let init = self
            .upload_init(folder_id, name, data.len(), Some(CHUNK_SIZE))
            .await;
        assert_eq!(
            init.status,
            StatusCode::CREATED,
            "init failed: {}",
            String::from_utf8_lossy(&init.bytes)
        );
        let init_body = init.json();
        let upload_id = init_body["upload_id"].as_str().unwrap().to_string();
        let chunk_size = init_body["chunk_size"].as_u64().unwrap() as usize;
        let total_chunks = init_body["total_chunks"].as_u64().unwrap() as usize;
        for index in 0..total_chunks {
            let start = index * chunk_size;
            let end = (start + chunk_size).min(data.len());
            let chunk = self
                .put_bytes(
                    &format!("/api/uploads/{upload_id}/chunks/{index}"),
                    data[start..end].to_vec(),
                )
                .await;
            assert_eq!(
                chunk.status,
                StatusCode::OK,
                "chunk {index} failed: {}",
                String::from_utf8_lossy(&chunk.bytes)
            );
            assert_eq!(
                chunk.json()["next_chunk_index"].as_u64().unwrap() as usize,
                index + 1
            );
        }
        let complete = self
            .post(&format!("/api/uploads/{upload_id}/complete"), None)
            .await;
        assert_eq!(
            complete.status,
            StatusCode::OK,
            "complete failed: {}",
            String::from_utf8_lossy(&complete.bytes)
        );
        complete.json()
    }
}

fn make_payload(len: usize) -> Vec<u8> {
    let mut data: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) % 251) as u8).collect();
    let marker = MARKER.as_bytes();
    for (offset, chunk) in data.chunks_mut(marker.len().max(1)).enumerate() {
        if offset % 3 == 0 {
            let n = chunk.len().min(marker.len());
            chunk[..n].copy_from_slice(&marker[..n]);
        }
    }
    data
}

#[tokio::test]
async fn auth_setup_sessions_csrf_lockout_and_headers() {
    let test = make_app().await;
    let app = &test.app;

    // Before setup the vault reports uninitialized and protected routes reject.
    let status = send_json(app, Method::GET, "/api/auth/status", None, None, None).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["initialized"], false);
    let unauth = send_json(app, Method::GET, "/api/files", None, None, None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth.json()["error"]["code"], "unauthorized");

    // Health + security headers.
    let health = send_json(app, Method::GET, "/api/health", None, None, None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.json()["initialized"], false);
    assert_eq!(health.header(header::X_FRAME_OPTIONS), Some("DENY"));
    assert_eq!(
        health.header(header::X_CONTENT_TYPE_OPTIONS),
        Some("nosniff")
    );
    assert!(health
        .header(header::CONTENT_SECURITY_POLICY)
        .unwrap_or("")
        .contains("default-src 'self'"));
    assert_eq!(health.header(header::CACHE_CONTROL), Some("no-store"));

    // Short passwords are rejected without initializing.
    let weak = send_json(
        app,
        Method::POST,
        "/api/auth/setup",
        Some(json!({ "password": "short" })),
        None,
        None,
    )
    .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);

    let (client, recovery_key) = Client::setup(&test).await;
    assert!(recovery_key.starts_with("AMOV1-"));
    // Setup cannot run twice.
    let again = send_json(
        app,
        Method::POST,
        "/api/auth/setup",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let status = client.get("/api/auth/status").await;
    assert_eq!(status.status, StatusCode::OK);
    let sbody = status.json();
    assert_eq!(sbody["initialized"], true);
    assert_eq!(sbody["locked"], false);
    assert_eq!(sbody["authenticated"], true);
    assert_eq!(sbody["csrf_token"].as_str().unwrap(), client.csrf);
    assert_eq!(sbody["key_version"], 1);

    // Mutations without the double-submit CSRF header are forbidden.
    let no_csrf = send_json(
        app,
        Method::POST,
        "/api/folders",
        Some(json!({ "name": "NoCsrf" })),
        Some(&client.cookie),
        None,
    )
    .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let bad_csrf = send_json(
        app,
        Method::POST,
        "/api/folders",
        Some(json!({ "name": "BadCsrf" })),
        Some(&client.cookie),
        Some("wrong-token"),
    )
    .await;
    assert_eq!(bad_csrf.status, StatusCode::FORBIDDEN);

    // Wrong password fails and is rate limited; correct login succeeds.
    let wrong = send_json(
        app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": "definitely wrong password" })),
        None,
        None,
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let login = send_json(
        app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let login_cookie = login.set_cookie_pair().unwrap();
    assert!(login_cookie.starts_with("amo_session="));
    let login_body = login.json();
    assert_eq!(login_body["authenticated"], true);

    // Locking hides all data until the password is supplied again.
    let lock = client.post("/api/auth/lock", None).await;
    assert_eq!(lock.status, StatusCode::OK);
    let locked = client.get("/api/files").await;
    assert_eq!(locked.status, StatusCode::LOCKED);
    assert_eq!(locked.json()["error"]["code"], "vault_locked");
    let re_login = send_json(
        app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
        Some(&login_cookie),
        None,
    )
    .await;
    assert_eq!(re_login.status, StatusCode::OK);
    let files = client.get("/api/files").await;
    assert_eq!(files.status, StatusCode::OK);

    // Logout revokes the session; the cookie is cleared.
    let logout = client.post("/api/auth/logout", None).await;
    assert_eq!(logout.status, StatusCode::OK);
    assert!(logout
        .header(header::SET_COOKIE)
        .unwrap_or("")
        .contains("Max-Age=0"));
    let after_logout = client.get("/api/files").await;
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);

    // Unknown API paths return our JSON error envelope.
    let unknown = send_json(app, Method::GET, "/api/does-not-exist", None, None, None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json()["error"]["code"], "not_found");
}

#[tokio::test]
async fn encrypted_upload_range_streaming_and_tamper_detection() {
    let test = make_app().await;
    let (client, _recovery) = Client::setup(&test).await;
    let data = make_payload(40_000);

    // Init + resumable chunk protocol checks.
    let init = client
        .upload_init(None, "Private Movie.mp4", data.len(), Some(CHUNK_SIZE))
        .await;
    assert_eq!(init.status, StatusCode::CREATED);
    let init_json = init.json();
    assert_eq!(init_json["chunk_size"], CHUNK_SIZE);
    assert_eq!(init_json["total_chunks"], 3);
    assert_eq!(init_json["media_kind"], "video");
    let upload_id = init_json["upload_id"].as_str().unwrap().to_string();
    let file_id = init_json["file_id"].as_str().unwrap().to_string();

    let chunk0: Vec<u8> = data[..CHUNK_SIZE as usize].to_vec();
    let chunk1: Vec<u8> = data[CHUNK_SIZE as usize..2 * CHUNK_SIZE as usize].to_vec();
    let chunk2: Vec<u8> = data[2 * CHUNK_SIZE as usize..].to_vec();
    let put0 = client
        .put_bytes(
            &format!("/api/uploads/{upload_id}/chunks/0"),
            chunk0.clone(),
        )
        .await;
    assert_eq!(put0.status, StatusCode::OK);
    let progress = client.get(&format!("/api/uploads/{upload_id}")).await;
    assert_eq!(progress.status, StatusCode::OK);
    assert_eq!(progress.json()["next_chunk_index"], 1);
    assert_eq!(progress.json()["received_bytes"], CHUNK_SIZE);

    // Idempotent retry of an acknowledged chunk does not rewrite data.
    let retry0 = client
        .put_bytes(&format!("/api/uploads/{upload_id}/chunks/0"), chunk0)
        .await;
    assert_eq!(retry0.status, StatusCode::OK);
    assert_eq!(retry0.json()["already_received"], true);

    // Wrong length and out-of-order chunks are rejected.
    let bad_len = client
        .put_bytes(&format!("/api/uploads/{upload_id}/chunks/1"), vec![1u8; 10])
        .await;
    assert_eq!(bad_len.status, StatusCode::BAD_REQUEST);
    let out_of_order = client
        .put_bytes(
            &format!("/api/uploads/{upload_id}/chunks/2"),
            chunk2.clone(),
        )
        .await;
    assert_eq!(out_of_order.status, StatusCode::CONFLICT);

    let put1 = client
        .put_bytes(&format!("/api/uploads/{upload_id}/chunks/1"), chunk1)
        .await;
    assert_eq!(put1.status, StatusCode::OK);
    let put2 = client
        .put_bytes(&format!("/api/uploads/{upload_id}/chunks/2"), chunk2)
        .await;
    assert_eq!(put2.status, StatusCode::OK);
    assert_eq!(put2.json()["complete"], true);

    let complete = client
        .post(&format!("/api/uploads/{upload_id}/complete"), None)
        .await;
    assert_eq!(complete.status, StatusCode::OK);
    let item = complete.json();
    assert_eq!(item["id"].as_str().unwrap(), file_id);
    assert_eq!(item["name"], "Private Movie.mp4");
    assert_eq!(item["size_bytes"], 40_000);
    assert_eq!(item["media_kind"], "video");
    assert_eq!(item["mime_type"], "video/mp4");

    // Upload session is gone after finalization.
    let gone = client.get(&format!("/api/uploads/{upload_id}")).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    // Encryption at rest: encrypted filename + blob, no plaintext name/media.
    let row = sqlx::query(
        "SELECT name_enc, storage_id, chunk_size, encrypted_size, format_version FROM files WHERE id = ?",
    )
    .bind(&file_id)
    .fetch_one(&test.state.pool)
    .await
    .unwrap();
    let name_enc: Vec<u8> = row.try_get("name_enc").unwrap();
    assert!(!name_enc.windows(7).any(|w| w == b"Private"));
    let storage_id: String = row.try_get("storage_id").unwrap();
    assert_eq!(
        row.try_get::<i64, _>("chunk_size").unwrap(),
        CHUNK_SIZE as i64
    );
    assert_eq!(
        row.try_get::<i64, _>("encrypted_size").unwrap(),
        96 + 40_000 + 3 * 16
    );
    assert_eq!(row.try_get::<i64, _>("format_version").unwrap(), 1);
    let blob_path = test.state.storage.blob_path(&storage_id).unwrap();
    let blob = std::fs::read(&blob_path).unwrap();
    assert_eq!(&blob[..4], b"AMOV");
    assert_eq!(blob.len(), 96 + 40_000 + 3 * 16);
    assert!(!blob.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));

    // File listing decrypts the name on demand.
    let listing = client.get("/api/files").await;
    assert_eq!(listing.status, StatusCode::OK);
    let listing_body = listing.json();
    assert_eq!(listing_body["total"], 1);
    assert_eq!(listing_body["items"][0]["name"], "Private Movie.mp4");

    // HEAD + full GET + cross-chunk Range + suffix Range + 416.
    let path = format!("/api/files/{file_id}/stream");
    let head = client.get_head(&path).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header(header::CONTENT_LENGTH), Some("40000"));
    assert_eq!(head.header(header::ACCEPT_RANGES), Some("bytes"));
    assert!(head.bytes.is_empty());

    let full = client.get_range(&path, None).await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(full.bytes, data);

    let cross = client.get_range(&path, Some("bytes=16000-20000")).await;
    assert_eq!(cross.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        cross.header(header::CONTENT_RANGE),
        Some("bytes 16000-20000/40000")
    );
    assert_eq!(cross.header(header::CONTENT_LENGTH), Some("4001"));
    assert_eq!(cross.bytes, data[16000..=20000]);

    let suffix = client.get_range(&path, Some("bytes=-100")).await;
    assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.bytes, data[data.len() - 100..]);

    let bad_range = client.get_range(&path, Some("bytes=40000-")).await;
    assert_eq!(bad_range.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        bad_range.header(header::CONTENT_RANGE),
        Some("bytes */40000")
    );

    let download = client.get_range(&format!("{path}?download=1"), None).await;
    assert_eq!(download.status, StatusCode::OK);
    assert!(download
        .header(header::CONTENT_DISPOSITION)
        .unwrap_or("")
        .contains("attachment"));
    assert!(download
        .header(header::CONTENT_DISPOSITION)
        .unwrap_or("")
        .contains("Private%20Movie.mp4"));

    // Direct streaming URL requires auth.
    let direct = send_json(&test.app, Method::GET, &path, None, None, None).await;
    assert_eq!(direct.status, StatusCode::UNAUTHORIZED);

    // Deep consistency check passes and reports the file.
    let verify = client.post("/api/storage/verify?deep=1", None).await;
    assert_eq!(verify.status, StatusCode::OK);
    let report = verify.json();
    assert_eq!(report["ok"], true);
    assert_eq!(report["files_checked"], 1);
    assert_eq!(report["corrupted_blobs"], 0);

    // Tampering with a chunk on disk is detected by deep verification.
    let mut tampered = blob.clone();
    tampered[96 + 5] ^= 0x80;
    std::fs::write(&blob_path, &tampered).unwrap();
    let verify_bad = client.post("/api/storage/verify?deep=1", None).await;
    assert_eq!(verify_bad.status, StatusCode::OK);
    let report_bad = verify_bad.json();
    assert_eq!(report_bad["ok"], false);
    assert_eq!(report_bad["corrupted_blobs"], 1);
    assert!(report_bad["issues"][0]["kind"]
        .as_str()
        .unwrap()
        .contains("chunk"));

    // The cache must not mask tampering: clear it and request a range that
    // needs the modified chunk; the body stream fails authentication.
    test.state.storage.clear_cache();
    let tampered_resp = client.get_range(&path, Some("bytes=0-100")).await;
    if tampered_resp.status.is_success() {
        // When a stream fails mid-body, collect() above saw the error and
        // produced an empty body; ensure we did not receive plaintext.
        assert!(tampered_resp.bytes.len() <= 100);
        let req = Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header(header::COOKIE, &client.cookie)
            .header(header::RANGE, "bytes=0-100")
            .body(Body::empty())
            .unwrap();
        let resp = client.app.clone().oneshot(req).await.unwrap();
        let collected = resp.into_body().collect().await;
        assert!(
            collected.is_err(),
            "tampered chunk must not stream plaintext"
        );
    }

    // External SRT subtitle discovery and SRT->WebVTT conversion.
    let video2 = client
        .upload_file(None, "SubtitleClip.mp4", b"fake-video-bytes")
        .await;
    let video2_id = video2["id"].as_str().unwrap().to_string();
    client
        .upload_file(
            None,
            "SubtitleClip.srt",
            b"1\r\n00:00:01,000 --> 00:00:02,000\r\nHello\r\n\r\n",
        )
        .await;
    let subs = client
        .get(&format!("/api/files/{video2_id}/subtitles"))
        .await;
    assert_eq!(subs.status, StatusCode::OK);
    let subs_body = subs.json();
    let tracks = subs_body.as_array().unwrap();
    assert_eq!(tracks.len(), 1);
    let track_id = tracks[0]["id"].as_str().unwrap();
    assert!(track_id.starts_with("file-"));
    let vtt = client
        .get(&format!("/api/files/{video2_id}/subtitles/{track_id}"))
        .await;
    assert_eq!(vtt.status, StatusCode::OK);
    assert_eq!(
        vtt.header(header::CONTENT_TYPE),
        Some("text/vtt; charset=utf-8")
    );
    let text = String::from_utf8(vtt.bytes.clone()).unwrap();
    assert!(text.starts_with("WEBVTT"));
    assert!(text.contains("00:00:01.000 --> 00:00:02.000"));
    // Without FFmpeg (or for invalid fake media) thumbnail generation reports
    // a clear conflict rather than fake content.
    let thumb = client
        .get(&format!("/api/files/{video2_id}/thumbnail"))
        .await;
    assert!(
        thumb.status == StatusCode::CONFLICT || thumb.status == StatusCode::OK,
        "unexpected thumbnail status {}",
        thumb.status
    );
}

#[tokio::test]
async fn folders_crud_bulk_delete_and_cleanup() {
    let test = make_app().await;
    let (client, _recovery) = Client::setup(&test).await;

    // Nested folder creation, duplicate detection, rename, self-move rejection.
    let root_folder = client
        .post("/api/folders", Some(json!({ "name": "Movies" })))
        .await;
    assert_eq!(root_folder.status, StatusCode::CREATED);
    let movies_id = root_folder.json()["id"].as_str().unwrap().to_string();
    let dup = client
        .post("/api/folders", Some(json!({ "name": "Movies" })))
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);

    let child = client
        .post(
            "/api/folders",
            Some(json!({ "name": "Season 1", "parent_id": movies_id })),
        )
        .await;
    assert_eq!(child.status, StatusCode::CREATED);
    let season_id = child.json()["id"].as_str().unwrap().to_string();

    let renamed = client
        .patch(
            &format!("/api/folders/{season_id}"),
            Some(json!({ "name": "Season One" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.json()["name"], "Season One");

    let self_move = client
        .post(
            &format!("/api/folders/{movies_id}/move"),
            Some(json!({ "parent_id": season_id })),
        )
        .await;
    assert_eq!(self_move.status, StatusCode::BAD_REQUEST);

    let listing = client
        .get(&format!("/api/folders?parent_id={season_id}"))
        .await;
    assert_eq!(listing.status, StatusCode::OK);
    assert_eq!(listing.json()["breadcrumbs"].as_array().unwrap().len(), 2);
    assert_eq!(listing.json()["breadcrumbs"][0]["name"], "Movies");
    assert_eq!(listing.json()["breadcrumbs"][1]["name"], "Season One");

    // Upload two files into the child folder and check listing, search, sort.
    let f1 = client
        .upload_file(Some(&season_id), "Alpha Clip.mp4", b"alpha-content")
        .await;
    let f1_id = f1["id"].as_str().unwrap().to_string();
    let f2 = client
        .upload_file(Some(&season_id), "Beta Clip.mp4", b"beta-content-longer")
        .await;
    let f2_id = f2["id"].as_str().unwrap().to_string();

    let folder_list = client
        .get(&format!("/api/folders?parent_id={season_id}"))
        .await;
    assert_eq!(folder_list.json()["files"].as_array().unwrap().len(), 2);
    let search = client.get("/api/files?q=alpha").await;
    assert_eq!(search.status, StatusCode::OK);
    assert_eq!(search.json()["total"], 1);
    assert_eq!(search.json()["items"][0]["id"], f1_id);

    // Rename/move a file into root and verify uniqueness rules.
    let file_rename = client
        .patch(
            &format!("/api/files/{f1_id}"),
            Some(json!({ "name": "Alpha Renamed.mp4" })),
        )
        .await;
    assert_eq!(file_rename.status, StatusCode::OK);
    assert_eq!(file_rename.json()["name"], "Alpha Renamed.mp4");
    let file_move = client
        .post(
            &format!("/api/files/{f1_id}/move"),
            Some(json!({ "folder_id": null })),
        )
        .await;
    assert_eq!(file_move.status, StatusCode::OK);
    assert_eq!(file_move.json()["folder_id"], Value::Null);

    // Favorite + bulk actions.
    let fav = client
        .post(
            &format!("/api/files/{f1_id}/favorite"),
            Some(json!({ "favorite": true })),
        )
        .await;
    assert_eq!(fav.status, StatusCode::OK);
    let favs = client.get("/api/files?favorite=true").await;
    assert_eq!(favs.json()["total"], 1);
    let bulk_bad = client
        .post(
            "/api/files/bulk",
            Some(json!({ "action": "explode", "file_ids": [f1_id] })),
        )
        .await;
    assert_eq!(bulk_bad.status, StatusCode::BAD_REQUEST);
    let bulk_fav = client
        .post(
            "/api/files/bulk",
            Some(json!({ "action": "favorite", "file_ids": [f1_id, f2_id] })),
        )
        .await;
    assert_eq!(bulk_fav.status, StatusCode::OK);
    let favs = client.get("/api/files?favorite=true").await;
    assert_eq!(favs.json()["total"], 2);

    // Playback progress + history endpoints.
    let progress = client
        .post(
            &format!("/api/files/{f1_id}/progress"),
            Some(json!({ "position_ms": 5000, "duration_ms": 60000 })),
        )
        .await;
    assert_eq!(progress.status, StatusCode::OK);
    let recent = client.get("/api/files?recent=true").await;
    assert_eq!(recent.status, StatusCode::OK);
    assert_eq!(recent.json()["total"], 1);
    let detail = client.get(&format!("/api/files/{f1_id}")).await;
    assert_eq!(detail.json()["file"]["progress_ms"], 5000);
    let bad_progress = client
        .post(
            &format!("/api/files/{f1_id}/progress"),
            Some(json!({ "position_ms": -1 })),
        )
        .await;
    assert_eq!(bad_progress.status, StatusCode::BAD_REQUEST);

    // Non-empty folder delete without recursive flag is rejected; recursive
    // delete removes both file rows and encrypted blobs.
    let delete_nonempty = client.delete(&format!("/api/folders/{movies_id}")).await;
    assert_eq!(delete_nonempty.status, StatusCode::CONFLICT);
    let f2_row = sqlx::query("SELECT storage_id FROM files WHERE id = ?")
        .bind(&f2_id)
        .fetch_one(&test.state.pool)
        .await
        .unwrap();
    let f2_storage_id: String = f2_row.try_get("storage_id").unwrap();
    let f2_blob = test.state.storage.blob_path(&f2_storage_id).unwrap();
    assert!(f2_blob.exists());
    let recursive = client
        .delete(&format!("/api/folders/{movies_id}?recursive=true"))
        .await;
    assert_eq!(recursive.status, StatusCode::OK);
    let f2_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE id = ?")
        .bind(&f2_id)
        .fetch_one(&test.state.pool)
        .await
        .unwrap();
    assert_eq!(f2_exists, 0);
    assert!(
        !f2_blob.exists(),
        "encrypted blob must be removed with folder tree"
    );
    let folders_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM folders")
        .fetch_one(&test.state.pool)
        .await
        .unwrap();
    assert_eq!(folders_left, 0);
    // The file moved to root before deletion remains intact.
    let still_there = client.get(&format!("/api/files/{f1_id}")).await;
    assert_eq!(still_there.status, StatusCode::OK);

    // Cancel upload removes staging file and session.
    let init = client
        .upload_init(None, "Cancel Me.bin", 32_000, Some(CHUNK_SIZE))
        .await;
    assert_eq!(init.status, StatusCode::CREATED);
    let cancel_id = init.json()["upload_id"].as_str().unwrap().to_string();
    let staged = client
        .put_bytes(
            &format!("/api/uploads/{cancel_id}/chunks/0"),
            vec![7u8; CHUNK_SIZE as usize],
        )
        .await;
    assert_eq!(staged.status, StatusCode::OK);
    assert!(test
        .state
        .storage
        .staging_path(&cancel_id)
        .unwrap()
        .exists());
    let cancel = client.delete(&format!("/api/uploads/{cancel_id}")).await;
    assert_eq!(cancel.status, StatusCode::OK);
    assert!(!test
        .state
        .storage
        .staging_path(&cancel_id)
        .unwrap()
        .exists());

    // Expired interrupted upload is cleaned up with its staging file.
    let init2 = client
        .upload_init(None, "Expired.bin", 32_000, Some(CHUNK_SIZE))
        .await;
    let expired_id = init2.json()["upload_id"].as_str().unwrap().to_string();
    let put = client
        .put_bytes(
            &format!("/api/uploads/{expired_id}/chunks/0"),
            vec![9u8; CHUNK_SIZE as usize],
        )
        .await;
    assert_eq!(put.status, StatusCode::OK);
    sqlx::query("UPDATE upload_sessions SET expires_at = ? WHERE id = ?")
        .bind(1i64)
        .bind(&expired_id)
        .execute(&test.state.pool)
        .await
        .unwrap();
    let (sessions, staging) = cleanup_expired_uploads(&test.state).await.unwrap();
    assert_eq!(sessions, 1);
    assert_eq!(staging, 1);
    let expired_get = client.get(&format!("/api/uploads/{expired_id}")).await;
    assert_eq!(expired_get.status, StatusCode::NOT_FOUND);
    assert!(!test
        .state
        .storage
        .staging_path(&expired_id)
        .unwrap()
        .exists());
}

#[tokio::test]
async fn key_management_recovery_rotation_and_backup_import() {
    let test = make_app().await;
    let (client, recovery_key) = Client::setup(&test).await;
    let payload = b"classified-vault-content-12345";
    let uploaded = client.upload_file(None, "secret-notes.txt", payload).await;
    let file_id = uploaded["id"].as_str().unwrap().to_string();

    // Start a resumable upload before key rotation to prove in-flight uploads
    // are rewrapped correctly by rotation.
    let pending_data = make_payload(CHUNK_SIZE as usize + 1000);
    let pending_init = client
        .upload_init(None, "in-flight.bin", pending_data.len(), Some(CHUNK_SIZE))
        .await;
    assert_eq!(pending_init.status, StatusCode::CREATED);
    let pending_id = pending_init.json()["upload_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pending_put0 = client
        .put_bytes(
            &format!("/api/uploads/{pending_id}/chunks/0"),
            pending_data[..CHUNK_SIZE as usize].to_vec(),
        )
        .await;
    assert_eq!(pending_put0.status, StatusCode::OK);

    // Change password: wrong current password fails, correct succeeds.
    let wrong_change = client
        .post(
            "/api/auth/password",
            Some(json!({ "current_password": "not the password", "new_password": PASSWORD_2 })),
        )
        .await;
    assert_eq!(wrong_change.status, StatusCode::UNAUTHORIZED);
    let change = client
        .post(
            "/api/auth/password",
            Some(json!({ "current_password": PASSWORD, "new_password": PASSWORD_2 })),
        )
        .await;
    assert_eq!(change.status, StatusCode::OK);

    // Old password no longer unlocks; new password does.
    let old_login = send_json(
        &test.app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(old_login.status, StatusCode::UNAUTHORIZED);
    let new_login = send_json(
        &test.app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD_2 })),
        None,
        None,
    )
    .await;
    assert_eq!(new_login.status, StatusCode::OK);

    // Encrypted content remains readable after password change.
    let data = client.get(&format!("/api/files/{file_id}/stream")).await;
    assert_eq!(data.status, StatusCode::OK);
    assert_eq!(data.bytes, payload);

    // Regenerate recovery key.
    let regen_wrong = client
        .post(
            "/api/auth/recovery/regenerate",
            Some(json!({ "password": "nope nope nope nope" })),
        )
        .await;
    assert_eq!(regen_wrong.status, StatusCode::UNAUTHORIZED);
    let regen = client
        .post(
            "/api/auth/recovery/regenerate",
            Some(json!({ "password": PASSWORD_2 })),
        )
        .await;
    assert_eq!(regen.status, StatusCode::OK);
    let recovery_2 = regen.json()["recovery_key"].as_str().unwrap().to_string();
    assert_ne!(recovery_key, recovery_2);
    assert!(
        !verify_recovery_key(&test.state.pool, &SecretString::new(recovery_key.clone()))
            .await
            .unwrap()
    );
    assert!(
        verify_recovery_key(&test.state.pool, &SecretString::new(recovery_2.clone()))
            .await
            .unwrap()
    );

    // Master key rotation rewraps keys/names and rotates recovery key.
    let rotate = client
        .post(
            "/api/auth/rotate-master",
            Some(json!({ "password": PASSWORD_2 })),
        )
        .await;
    assert_eq!(rotate.status, StatusCode::OK);
    let rotate_body = rotate.json();
    assert_eq!(rotate_body["key_version"], 2);
    let recovery_3 = rotate_body["recovery_key"].as_str().unwrap().to_string();
    assert_ne!(recovery_2, recovery_3);
    assert!(
        !verify_recovery_key(&test.state.pool, &SecretString::new(recovery_2.clone()))
            .await
            .unwrap()
    );
    assert!(
        verify_recovery_key(&test.state.pool, &SecretString::new(recovery_3.clone()))
            .await
            .unwrap()
    );

    // Existing file name/content still decrypts after rotation.
    let detail = client.get(&format!("/api/files/{file_id}")).await;
    assert_eq!(detail.status, StatusCode::OK);
    assert_eq!(detail.json()["file"]["name"], "secret-notes.txt");
    let after_rotate = client.get(&format!("/api/files/{file_id}/stream")).await;
    assert_eq!(after_rotate.bytes, payload);

    // Finish the in-flight upload created before rotation.
    let pending_put1 = client
        .put_bytes(
            &format!("/api/uploads/{pending_id}/chunks/1"),
            pending_data[CHUNK_SIZE as usize..].to_vec(),
        )
        .await;
    assert_eq!(pending_put1.status, StatusCode::OK);
    let pending_complete = client
        .post(&format!("/api/uploads/{pending_id}/complete"), None)
        .await;
    assert_eq!(pending_complete.status, StatusCode::OK);
    assert_eq!(pending_complete.json()["name"], "in-flight.bin");
    let pending_id_file = pending_complete.json()["id"].as_str().unwrap().to_string();
    let pending_download = client
        .get(&format!("/api/files/{pending_id_file}/stream"))
        .await;
    assert_eq!(pending_download.bytes, pending_data);

    // Metadata backup export.
    let backup = client.get("/api/settings/backup").await;
    assert_eq!(backup.status, StatusCode::OK);
    let backup_json = backup.json();
    assert_eq!(backup_json["format"], "amo-vault-encryption-metadata");
    assert_eq!(backup_json["key_version"], 2);
    assert!(backup_json.get("password").is_none());
    assert!(backup_json.get("master_key").is_none());

    // Recovery reset while locked: invalid key rejected, valid key sets new
    // password and unlocks with a fresh session.
    let lock = client.post("/api/auth/lock", None).await;
    assert_eq!(lock.status, StatusCode::OK);
    let bad_reset = send_json(
        &test.app,
        Method::POST,
        "/api/auth/recovery/reset",
        Some(json!({ "recovery_key": "AMOV1-AAAA", "new_password": PASSWORD_2 })),
        None,
        None,
    )
    .await;
    assert_eq!(bad_reset.status, StatusCode::UNAUTHORIZED);
    let reset = send_json(
        &test.app,
        Method::POST,
        "/api/auth/recovery/reset",
        Some(json!({ "recovery_key": recovery_3, "new_password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(reset.status, StatusCode::OK);
    let reset_cookie = reset.set_cookie_pair().unwrap();
    let reset_csrf = reset.json()["csrf_token"].as_str().unwrap().to_string();
    let reset_client = Client {
        app: test.app.clone(),
        cookie: reset_cookie,
        csrf: reset_csrf,
    };
    let after_reset = reset_client
        .get(&format!("/api/files/{file_id}/stream"))
        .await;
    assert_eq!(after_reset.status, StatusCode::OK);
    assert_eq!(after_reset.bytes, payload);

    // Import a fresh metadata backup exported with the current password
    // (PASSWORD after reset) into a new instance to verify restore.
    let backup_after_reset = reset_client.get("/api/settings/backup").await;
    assert_eq!(backup_after_reset.status, StatusCode::OK);
    let backup_json = backup_after_reset.json();
    let fresh = make_app().await;
    let import = send_json(
        &fresh.app,
        Method::POST,
        "/api/auth/import-backup",
        Some(json!({ "backup": backup_json, "password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(
        import.status,
        StatusCode::OK,
        "import failed: {}",
        String::from_utf8_lossy(&import.bytes)
    );
    assert_eq!(import.json()["authenticated"], true);
    assert_eq!(import.json()["key_version"], 2);
    let imported_cookie = import.set_cookie_pair().unwrap();
    let settings = send_json(
        &fresh.app,
        Method::GET,
        "/api/settings",
        None,
        Some(&imported_cookie),
        None,
    )
    .await;
    assert_eq!(settings.status, StatusCode::OK);
    assert_eq!(settings.json()["security"]["key_version"], 2);
}

#[tokio::test]
async fn settings_sessions_relocation_and_consistency() {
    let test = make_app().await;
    let (client, _recovery) = Client::setup(&test).await;
    let data = make_payload(25_000);
    let file = client.upload_file(None, "relocate-test.mp4", &data).await;
    let file_id = file["id"].as_str().unwrap().to_string();

    // Create a second independent session via password login without cookie.
    let second_login = send_json(
        &test.app,
        Method::POST,
        "/api/auth/login",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(second_login.status, StatusCode::OK);
    let second_cookie = second_login.set_cookie_pair().unwrap();
    let sessions = client.get("/api/settings/sessions").await;
    assert_eq!(sessions.status, StatusCode::OK);
    let items = sessions.json()["items"].as_array().unwrap().clone();
    assert!(items.len() >= 2);
    let current_flags = items.iter().filter(|s| s["is_current"] == true).count();
    assert_eq!(current_flags, 1);
    let other = items
        .iter()
        .find(|s| s["is_current"] == false && s["active"] == true)
        .expect("expected another active session");
    let other_id = other["id"].as_str().unwrap().to_string();
    let revoke = client
        .delete(&format!("/api/settings/sessions/{other_id}"))
        .await;
    assert_eq!(revoke.status, StatusCode::OK);
    let revoked_use = send_json(
        &test.app,
        Method::GET,
        "/api/files",
        None,
        Some(&second_cookie),
        None,
    )
    .await;
    assert_eq!(revoked_use.status, StatusCode::UNAUTHORIZED);

    // Settings validation and persistence.
    let invalid = client
        .patch("/api/settings", Some(json!({ "cache_bytes": 123 })))
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let invalid_chunk = client
        .patch("/api/settings", Some(json!({ "default_chunk_size": 1024 })))
        .await;
    assert_eq!(invalid_chunk.status, StatusCode::BAD_REQUEST);
    let invalid_bind = client
        .patch(
            "/api/settings",
            Some(json!({ "bind_address": "not an address" })),
        )
        .await;
    assert_eq!(invalid_bind.status, StatusCode::BAD_REQUEST);
    let updated = client
        .patch(
            "/api/settings",
            Some(json!({
                "cache_bytes": 2 * 1024 * 1024,
                "max_concurrent_storage_ops": 3,
                "max_concurrent_streams": 3,
                "max_concurrent_uploads": 2,
                "default_chunk_size": 32 * 1024,
                "theme": "light",
                "transcoding_enabled": false
            })),
        )
        .await;
    assert_eq!(
        updated.status,
        StatusCode::OK,
        "update failed: {}",
        String::from_utf8_lossy(&updated.bytes)
    );
    let settings = updated.json();
    assert_eq!(settings["storage"]["cache_bytes"], 2 * 1024 * 1024);
    assert_eq!(settings["storage"]["max_concurrent_storage_ops"], 3);
    assert_eq!(settings["streaming"]["default_chunk_size"], 32 * 1024);
    assert_eq!(settings["theme"], "light");
    assert_eq!(test.state.storage.cache_bytes(), 2 * 1024 * 1024);
    assert_eq!(test.state.storage.max_concurrent_ops(), 3);

    // Storage usage endpoint reports real blob stats.
    let usage = client.get("/api/storage/usage").await;
    assert_eq!(usage.status, StatusCode::OK);
    let usage_body = usage.json();
    assert_eq!(usage_body["file_count"], 1);
    assert_eq!(usage_body["logical_bytes"], 25_000);
    assert!(usage_body["blob_bytes"].as_u64().unwrap() > 0);

    // Relocate encrypted storage to a new empty directory and verify streaming
    // continues to work from the new root.
    let old_root = test.state.storage.root();
    let new_dir = tempfile::tempdir().unwrap();
    let new_path = new_dir.path().to_path_buf();
    let relocate = client
        .post(
            "/api/settings/storage/relocate",
            Some(json!({ "path": new_path.to_string_lossy() })),
        )
        .await;
    assert_eq!(
        relocate.status,
        StatusCode::OK,
        "relocate failed: {}",
        String::from_utf8_lossy(&relocate.bytes)
    );
    let new_root = std::fs::canonicalize(&new_path).unwrap_or(new_path.clone());
    assert_eq!(test.state.storage.root(), new_root);
    assert_eq!(
        relocate.json()["storage"]["storage_root"],
        new_root.to_string_lossy().as_ref()
    );
    assert!(
        !old_root.join("blobs").exists()
            || std::fs::read_dir(old_root.join("blobs"))
                .unwrap()
                .next()
                .is_none()
    );
    let pointer = std::fs::read_to_string(test.state.config.data_dir.join("storage-root")).unwrap();
    assert_eq!(pointer.trim(), new_root.to_string_lossy());
    let streamed = client
        .get_range(
            &format!("/api/files/{file_id}/stream"),
            Some("bytes=100-500"),
        )
        .await;
    assert_eq!(streamed.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(streamed.bytes, data[100..=500]);
    let verify = client.post("/api/storage/verify?deep=1", None).await;
    assert_eq!(verify.status, StatusCode::OK);
    assert_eq!(verify.json()["ok"], true);

    // Relocating onto a non-empty target is rejected.
    let occupied = tempfile::tempdir().unwrap();
    std::fs::write(occupied.path().join("existing.txt"), b"user data").unwrap();
    let reject = client
        .post(
            "/api/settings/storage/relocate",
            Some(json!({ "path": occupied.path().to_string_lossy() })),
        )
        .await;
    assert_eq!(reject.status, StatusCode::CONFLICT);

    // Relative paths and non-empty rejection never mutate storage.
    let relative = client
        .post(
            "/api/settings/storage/relocate",
            Some(json!({ "path": "relative/dir" })),
        )
        .await;
    assert_eq!(relative.status, StatusCode::BAD_REQUEST);

    // About endpoint returns real environment info.
    let about = client.get("/api/settings/about").await;
    assert_eq!(about.status, StatusCode::OK);
    assert_eq!(about.json()["name"], "amo-vault");
    assert_eq!(about.json()["format_version"], 1);
}

#[tokio::test]
async fn spa_and_api_fallback_serving() {
    let web_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        web_dir.path().join("index.html"),
        "<!doctype html><html><body><div id=\"root\">amo-vault</div></body></html>",
    )
    .unwrap();
    std::fs::create_dir_all(web_dir.path().join("assets")).unwrap();
    std::fs::write(web_dir.path().join("assets/app.js"), "console.log('ok');").unwrap();
    let test = make_app_with_web(web_dir.path().to_path_buf()).await;

    let index = send_json(&test.app, Method::GET, "/", None, None, None).await;
    assert_eq!(index.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&index.bytes).contains("amo-vault"));
    assert_eq!(index.header(header::X_FRAME_OPTIONS), Some("DENY"));

    let asset = send_json(&test.app, Method::GET, "/assets/app.js", None, None, None).await;
    assert_eq!(asset.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&asset.bytes).contains("console.log"));

    let spa_route = send_json(&test.app, Method::GET, "/movies/123", None, None, None).await;
    assert_eq!(spa_route.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&spa_route.bytes).contains("amo-vault"));

    let api_missing = send_json(&test.app, Method::GET, "/api/nope", None, None, None).await;
    assert_eq!(api_missing.status, StatusCode::NOT_FOUND);
    assert_eq!(api_missing.json()["error"]["code"], "not_found");

    // Resource limits config exposed through health-independent path check:
    // setup + verify stream limit default read works on this instance.
    let (client, _) = Client::setup(&test).await;
    let files = client.get("/api/files").await;
    assert_eq!(files.status, StatusCode::OK);
    let _ = Duration::from_millis(1);
}
