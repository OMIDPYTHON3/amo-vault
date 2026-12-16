//! Functional tests for the in-place encryption engine, the read-only library
//! scanner, and library uploads.
//!
//! Everything here runs on disposable temporary directories. The tests use the
//! real SQLite migrations, real libsodium crypto, and the real filesystem
//! paths — only a power cut is simulated (via the engine's test hook).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use amo_vault::api::build_app;
use amo_vault::config::AppConfig;
use amo_vault::error::AppError;
use amo_vault::inplace::{self, OpKind};
use amo_vault::libraries;
use amo_vault::library;
use amo_vault::libraryfs::{self, resolve_existing_file};
use amo_vault::media_open::open_media_source;
use amo_vault::state::{build_state, AppState};
use amo_vault::storage::{EngineError, MediaSource};
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::Row;
use tempfile::TempDir;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const CHUNK: u32 = 16 * 1024;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Fixture {
    state: Arc<AppState>,
    library_id: String,
    root: TempDir,
    _data: TempDir,
    _storage: TempDir,
}

async fn fixture() -> Fixture {
    let data = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let config = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state = build_state(config).await.unwrap();
    // Small chunks with one chunk per durable group keep the crash tests fast
    // while still exercising multi-group recovery.
    amo_vault::db::set_setting(&state.pool, "default_chunk_size", "16384")
        .await
        .unwrap();
    amo_vault::db::set_setting(&state.pool, "inplace_chunk_size", "16384")
        .await
        .unwrap();
    amo_vault::db::set_setting(&state.pool, "inplace_group_chunks", "1")
        .await
        .unwrap();
    let app = build_app(Arc::clone(&state));
    setup_vault(&app).await;
    assert!(state.vault.is_unlocked());
    let dto = libraries::add_library(&state, "Media", &root.path().to_string_lossy(), false)
        .await
        .unwrap();
    Fixture {
        state,
        library_id: dto.id,
        root,
        _data: data,
        _storage: storage,
    }
}

/// First-time setup through the HTTP API so the vault is unlocked with real
/// Argon2id-derived keys.
async fn setup_vault(app: &Router) {
    let response = call(
        app,
        Method::POST,
        "/api/auth/setup",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, bytes).unwrap();
    path
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

async fn scan(fixture: &Fixture) {
    libraries::scan_library(Arc::clone(&fixture.state), fixture.library_id.clone())
        .await
        .unwrap();
}

struct FileSnapshot {
    id: String,
    size_bytes: i64,
    encryption_state: String,
    chunk_size: i64,
    encrypted_size: i64,
}

/// Look a file row up by its decrypted logical name.
async fn snapshot(state: &Arc<AppState>, name: &str) -> FileSnapshot {
    let rows = sqlx::query(
        "SELECT id, size_bytes, encryption_state, chunk_size, encrypted_size, name_enc
         FROM files ORDER BY id",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap();
    let master = state.vault.master_key().unwrap();
    for row in rows {
        let id: String = row.try_get("id").unwrap();
        let name_enc: Vec<u8> = row.try_get("name_enc").unwrap();
        let decrypted = library::decrypt_row_name(&master, "file", &id, &name_enc)
            .await
            .unwrap();
        if decrypted == name {
            return FileSnapshot {
                id,
                size_bytes: row.try_get("size_bytes").unwrap(),
                encryption_state: row.try_get("encryption_state").unwrap(),
                chunk_size: row.try_get("chunk_size").unwrap(),
                encrypted_size: row.try_get("encrypted_size").unwrap(),
            };
        }
    }
    panic!("file row {name} not found");
}

async fn file_ids(state: &Arc<AppState>) -> Vec<String> {
    let rows = sqlx::query("SELECT id FROM files ORDER BY id")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    rows.iter()
        .map(|r| r.try_get::<String, _>("id").unwrap())
        .collect()
}

async fn row_for(state: &Arc<AppState>, id: &str) -> library::FileRow {
    library::get_file_row(&state.pool, id).await.unwrap()
}

async fn read_all(state: &Arc<AppState>, id: &str) -> Vec<u8> {
    let master = state.vault.master_key().unwrap();
    let row = row_for(state, id).await;
    let source = open_media_source(state, &master, &row).await.unwrap();
    source
        .read_range(0, source.plaintext_len())
        .unwrap()
        .to_vec()
}

async fn encrypt(fixture: &Fixture, id: &str) {
    let op = inplace::begin_operation(&fixture.state, id, OpKind::Encrypt)
        .await
        .unwrap();
    inplace::run_operation(Arc::clone(&fixture.state), op.id)
        .await
        .unwrap();
}

async fn decrypt(fixture: &Fixture, id: &str) {
    let op = inplace::begin_operation(&fixture.state, id, OpKind::Decrypt)
        .await
        .unwrap();
    inplace::run_operation(Arc::clone(&fixture.state), op.id)
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Round trip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inplace_roundtrip_is_byte_identical() {
    let fixture = fixture().await;
    let root = fixture.root.path();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty.bin", Vec::new()),
        ("one.bin", vec![0u8]),
        ("small.bin", payload(1_000)),
        ("exact.bin", payload(CHUNK as usize)),
        ("multi.bin", payload(CHUNK as usize * 5 + 137)),
    ];
    for (name, body) in &cases {
        write_file(root, name, body);
    }
    scan(&fixture).await;
    assert_eq!(file_ids(&fixture.state).await.len(), cases.len());

    for (name, body) in &cases {
        let snap = snapshot(&fixture.state, name).await;
        assert_eq!(snap.encryption_state, "plaintext", "{name}");
        assert_eq!(snap.size_bytes, body.len() as i64, "{name}");
        // Plaintext streaming must already be byte identical.
        assert_eq!(&read_all(&fixture.state, &snap.id).await, body, "{name}");

        encrypt(&fixture, &snap.id).await;

        let encrypted = snapshot(&fixture.state, name).await;
        assert_eq!(encrypted.encryption_state, "encrypted", "{name}");
        assert_eq!(encrypted.size_bytes, body.len() as i64, "{name}");

        // On disk it must be a v1 container at the original path.
        let disk = fs::read(root.join(name)).unwrap();
        assert_eq!(&disk[0..4], b"AMOV", "{name} is not a v1 container");
        assert!(disk.len() > body.len(), "{name} did not grow");
        assert_eq!(encrypted.encrypted_size, disk.len() as i64, "{name}");
        assert_eq!(encrypted.chunk_size, CHUNK as i64, "{name}");

        // No plaintext may remain outside the header.
        if body.len() >= 64 {
            let probe = &body[0..64];
            assert!(
                !disk.windows(probe.len()).any(|w| w == probe),
                "{name}: plaintext remained on disk after encryption"
            );
        }

        assert_eq!(&read_all(&fixture.state, &snap.id).await, body, "{name}");

        decrypt(&fixture, &snap.id).await;

        let decrypted = snapshot(&fixture.state, name).await;
        assert_eq!(decrypted.encryption_state, "plaintext", "{name}");
        assert_eq!(
            fs::read(root.join(name)).unwrap(),
            *body,
            "{name} was not restored byte for byte"
        );
        assert_eq!(&read_all(&fixture.state, &snap.id).await, body, "{name}");
    }

    // The scratch directory must be empty again.
    let tmp = root.join(".amo-vault-tmp");
    if tmp.exists() {
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
    }
}

// ---------------------------------------------------------------------------
// Random access, tampering, truncation, reordering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn range_reads_and_integrity_failures_are_detected() {
    let fixture = fixture().await;
    let body = payload(CHUNK as usize * 3 + 5);
    let path = write_file(fixture.root.path(), "movie.bin", &body);
    scan(&fixture).await;
    let snap = snapshot(&fixture.state, "movie.bin").await;
    encrypt(&fixture, &snap.id).await;

    let master = fixture.state.vault.master_key().unwrap();
    let dek = library::unwrap_file_dek(&fixture.state.pool, &master, &snap.id)
        .await
        .unwrap();
    let id: [u8; 16] = hex::decode(&snap.id).unwrap().try_into().unwrap();

    let source = MediaSource::open_encrypted(&path, &dek, Some(&id), None).unwrap();
    let header = source.header().cloned().unwrap();
    assert_eq!(source.plaintext_len(), body.len() as u64);

    // Arbitrary ranges, including ones crossing chunk boundaries.
    for (start, len) in [
        (0u64, 1u64),
        (1, 100),
        (CHUNK as u64 - 10, 20),
        (CHUNK as u64 * 2, CHUNK as u64),
        (body.len() as u64 - 3, 3),
    ] {
        let got = source.read_range(start, len).unwrap();
        assert_eq!(
            got.as_slice(),
            &body[start as usize..(start + len) as usize],
            "range {start}+{len} mismatch"
        );
    }
    assert!(source.read_range(body.len() as u64, 1).is_err());
    source.verify_all().unwrap();
    drop(source);

    let original = fs::read(&path).unwrap();

    // 1. Bit flip inside a chunk's ciphertext.
    let mut tampered = original.clone();
    let offset = header.chunk_offset(1).unwrap() as usize + 5;
    tampered[offset] ^= 0x40;
    fs::write(&path, &tampered).unwrap();
    let source = MediaSource::open_encrypted(&path, &dek, Some(&id), None).unwrap();
    match source.verify_all() {
        Err(EngineError::ChunkAuthenticationFailed { index }) => assert_eq!(index, 1),
        other => panic!("expected chunk authentication failure, got {other:?}"),
    }
    drop(source);

    // 2. Truncation is rejected as soon as the container is opened, because the
    //    header declares the exact blob length.
    fs::write(&path, &original[..original.len() - 7]).unwrap();
    match MediaSource::open_encrypted(&path, &dek, Some(&id), None) {
        Err(EngineError::Format(_)) => {}
        Err(other) => panic!("expected a format error for truncation, got {other:?}"),
        Ok(_) => panic!("truncation was not detected"),
    }

    // 3. Reordering two equal-length chunks changes the authenticated index.
    let mut reordered = original.clone();
    let a = header.chunk_offset(0).unwrap() as usize;
    let b = header.chunk_offset(1).unwrap() as usize;
    let len = b - a;
    let first: Vec<u8> = reordered[a..b].to_vec();
    let second: Vec<u8> = reordered[b..b + len].to_vec();
    reordered[a..b].copy_from_slice(&second);
    reordered[b..b + len].copy_from_slice(&first);
    fs::write(&path, &reordered).unwrap();
    let source = MediaSource::open_encrypted(&path, &dek, Some(&id), None).unwrap();
    assert!(
        matches!(
            source.read_block(0),
            Err(EngineError::ChunkAuthenticationFailed { .. })
        ),
        "reordered chunks were accepted"
    );
    drop(source);

    // 4. Restoring the file makes it readable again, proving the failures
    //    above are integrity checks rather than a brittle format assumption.
    fs::write(&path, &original).unwrap();
    let source = MediaSource::open_encrypted(&path, &dek, Some(&id), None).unwrap();
    source.verify_all().unwrap();
    assert_eq!(
        source.read_range(0, body.len() as u64).unwrap().as_slice(),
        &body[..]
    );
    drop(source);

    // 5. A container whose header claims another file id is rejected.
    let mut wrong_id = original.clone();
    wrong_id[20] ^= 0xff;
    fs::write(&path, &wrong_id).unwrap();
    let other: [u8; 16] = [9u8; 16];
    assert!(MediaSource::open_encrypted(&path, &dek, Some(&other), None).is_err());
}

// ---------------------------------------------------------------------------
// Crash recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interrupted_encryption_is_recovered_from_the_journal() {
    let fixture = fixture().await;
    let body = payload(CHUNK as usize * 9 + 11);
    let path = write_file(fixture.root.path(), "episode.bin", &body);
    scan(&fixture).await;
    let snap = snapshot(&fixture.state, "episode.bin").await;

    let op = inplace::begin_operation(&fixture.state, &snap.id, OpKind::Encrypt)
        .await
        .unwrap();
    // Simulate a process kill after two durable groups.
    let interrupted =
        inplace::run_operation_limited(Arc::clone(&fixture.state), op.id.clone(), 2).await;
    assert!(interrupted.is_err(), "test hook must interrupt the run");

    // The file must not be presented as playable while half converted.
    let master = fixture.state.vault.master_key().unwrap();
    let row = row_for(&fixture.state, &snap.id).await;
    assert_eq!(row.encryption_state, "encrypting");
    match open_media_source(&fixture.state, &master, &row).await {
        Err(AppError::Conflict(_)) => {}
        other => panic!("half-converted file was exposed: {other:?}"),
    }
    let journal = inplace::load_operation(&fixture.state.pool, &op.id)
        .await
        .unwrap();
    assert_eq!(journal.state, "copying");

    let summary = inplace::recover_interrupted(&fixture.state).await;
    assert_eq!(summary.failed, 0, "recovery errors: {:?}", summary.details);
    assert_eq!(summary.recovered, 1);

    let recovered = snapshot(&fixture.state, "episode.bin").await;
    assert_eq!(recovered.encryption_state, "encrypted");
    assert_eq!(read_all(&fixture.state, &snap.id).await, body);
    assert_eq!(&fs::read(&path).unwrap()[0..4], b"AMOV");

    // A second recovery pass must be a no-op.
    let summary = inplace::recover_interrupted(&fixture.state).await;
    assert_eq!(summary.recovered, 0);
    assert_eq!(summary.failed, 0);

    // Decrypt round trip after recovery.
    decrypt(&fixture, &snap.id).await;
    assert_eq!(fs::read(&path).unwrap(), body);
}

#[tokio::test]
async fn interrupted_decryption_is_recovered() {
    let fixture = fixture().await;
    let body = payload(CHUNK as usize * 6 + 3);
    let path = write_file(fixture.root.path(), "track.bin", &body);
    scan(&fixture).await;
    let snap = snapshot(&fixture.state, "track.bin").await;
    encrypt(&fixture, &snap.id).await;

    let op = inplace::begin_operation(&fixture.state, &snap.id, OpKind::Decrypt)
        .await
        .unwrap();
    assert!(
        inplace::run_operation_limited(Arc::clone(&fixture.state), op.id, 2)
            .await
            .is_err()
    );
    let row = row_for(&fixture.state, &snap.id).await;
    assert_eq!(row.encryption_state, "decrypting");

    let summary = inplace::recover_interrupted(&fixture.state).await;
    assert_eq!(summary.failed, 0, "{:?}", summary.details);
    let recovered = snapshot(&fixture.state, "track.bin").await;
    assert_eq!(recovered.encryption_state, "plaintext");
    assert_eq!(fs::read(&path).unwrap(), body);
}

// ---------------------------------------------------------------------------
// Path safety
// ---------------------------------------------------------------------------

#[tokio::test]
async fn library_paths_cannot_escape_the_root() {
    let fixture = fixture().await;
    let root = fixture.root.path();
    write_file(root, "inside.bin", b"hello");

    // `..` traversal is rejected.
    let escape = root.join("..").join("etc").join("passwd");
    assert!(resolve_existing_file(root, &escape).is_err());

    // A symlinked file pointing outside the library is rejected.
    let outside = fixture._data.path().join("secret.bin");
    fs::write(&outside, b"secret").unwrap();
    let link = root.join("link.bin");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    assert!(resolve_existing_file(root, &link).is_err());

    // A symlinked directory component is rejected even when the leaf is real.
    let outdir = fixture._data.path().join("outside");
    fs::create_dir_all(&outdir).unwrap();
    fs::write(outdir.join("payload.bin"), b"x").unwrap();
    let dirlink = root.join("dirlink");
    std::os::unix::fs::symlink(&outdir, &dirlink).unwrap();
    assert!(resolve_existing_file(root, &dirlink.join("payload.bin")).is_err());

    // The scanner must skip symlinks entirely instead of following them.
    scan(&fixture).await;
    assert_eq!(
        row_names(&fixture.state).await,
        vec!["inside.bin".to_string()]
    );
    let library = libraries::get_library(
        &fixture.state.pool,
        &fixture.state.vault.master_key().unwrap(),
        &fixture.library_id,
    )
    .await
    .unwrap();
    assert_eq!(library.file_count, 1);
}

async fn row_names(state: &Arc<AppState>) -> Vec<String> {
    let rows = sqlx::query("SELECT id, name_enc FROM files")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    let master = state.vault.master_key().unwrap();
    let mut names = Vec::new();
    for row in rows {
        let id: String = row.try_get("id").unwrap();
        let enc: Vec<u8> = row.try_get("name_enc").unwrap();
        names.push(
            library::decrypt_row_name(&master, "file", &id, &enc)
                .await
                .unwrap(),
        );
    }
    names.sort();
    names
}

#[tokio::test]
async fn library_root_validation_rejects_unsafe_paths() {
    let fixture = fixture().await;
    let data_dir = fixture._data.path();
    assert!(libraryfs::validate_library_root(&data_dir.to_string_lossy(), data_dir).is_err());
    assert!(libraryfs::validate_library_root("/", data_dir).is_err());
    assert!(libraryfs::validate_library_root("relative/dir", data_dir).is_err());
    assert!(libraryfs::validate_library_root("/nonexistent/amo-vault-test", data_dir).is_err());

    // A symlinked root must be refused.
    let link = fixture._data.path().join("rootlink");
    std::os::unix::fs::symlink(fixture.root.path(), &link).unwrap();
    assert!(
        libraryfs::validate_library_root(&link.to_string_lossy(), data_dir).is_err(),
        "symlinked library root was accepted"
    );

    // System directories are refused outright: in-place conversion rewrites
    // files where they live, so a library rooted here could destroy the host.
    for dir in ["/etc", "/usr", "/proc", "/dev", "/boot"] {
        assert!(
            libraryfs::validate_library_root(dir, data_dir).is_err(),
            "system directory {dir} was accepted as a library"
        );
    }

    // A traversal that canonicalizes into a system directory is refused too.
    if std::path::Path::new("/root").is_dir() {
        assert!(
            libraryfs::validate_library_root("/root/../etc", data_dir).is_err(),
            "`/root/../etc` escaped into a system directory"
        );
    }
}

#[tokio::test]
async fn root_listing_shows_library_files_and_folders() {
    let fixture = fixture().await;
    let root = fixture.root.path();
    write_file(root, "top-level.bin", b"root file");
    write_file(root, "Shows/episode.bin", b"nested file");

    scan(&fixture).await;

    // Regression: the root listing used to filter on `library_id IS NULL`, so
    // every file that lived at the root of a library (and every top-level
    // library folder) was invisible in the Files page even though it had been
    // indexed and streamed correctly.
    let root_files = library::list_folder_file_rows(&fixture.state.pool, None)
        .await
        .unwrap();
    let names: Vec<String> = {
        let master = fixture.state.vault.master_key().unwrap();
        let mut out = Vec::new();
        for row in &root_files {
            out.push(
                library::decrypt_row_name(&master, "file", &row.id, &row.name_enc)
                    .await
                    .unwrap(),
            );
        }
        out
    };
    assert!(
        names.contains(&"top-level.bin".to_string()),
        "root file missing from the root listing: {names:?}"
    );
    assert!(
        !names.contains(&"episode.bin".to_string()),
        "nested file leaked into the root listing: {names:?}"
    );

    let master = fixture.state.vault.master_key().unwrap();
    let root_folders = library::list_child_folders(&fixture.state.pool, &master, None)
        .await
        .unwrap();
    assert!(
        root_folders.iter().any(|f| f.name == "Shows"),
        "top-level library folder missing from the root listing: {:?}",
        root_folders.iter().map(|f| &f.name).collect::<Vec<_>>()
    );

    // The nested listing still scopes to the folder's own children.
    let shows = root_folders.iter().find(|f| f.name == "Shows").unwrap();
    let nested = library::list_folder_file_rows(&fixture.state.pool, Some(&shows.id))
        .await
        .unwrap();
    assert_eq!(nested.len(), 1, "nested listing should hold one file");

    // A legacy app-managed file (no library) must still appear at the root.
    sqlx::query(
        "INSERT INTO files (id, folder_id, name_enc, size_bytes, mime_type, media_kind,
            storage_id, chunk_size, encrypted_size, format_version, created_at, updated_at,
            library_id, encryption_state, managed_physical, name_encrypted, missing)
         VALUES ('legacy0000000000000000000000000', NULL, ?, 3, 'application/octet-stream',
            'other', 'legacyblob', 16384, 131, 1, 0, 0, NULL, 'encrypted', 1, 0, 0)",
    )
    .bind(
        library::encrypt_row_name(
            &master,
            "file",
            "legacy0000000000000000000000000",
            "legacy.bin",
        )
        .await
        .unwrap(),
    )
    .execute(&fixture.state.pool)
    .await
    .unwrap();
    let with_legacy = library::list_folder_file_rows(&fixture.state.pool, None)
        .await
        .unwrap();
    assert_eq!(
        with_legacy.len(),
        root_files.len() + 1,
        "legacy root file should appear alongside library root files"
    );
}

#[tokio::test]
async fn stored_library_root_is_revalidated_on_use() {
    let fixture = fixture().await;

    // Simulate a row that points at the system `/etc` directory, as a database
    // written by an older build or a tampered backup could.
    let row: (String,) = sqlx::query_as("SELECT root_path FROM libraries WHERE id = ?")
        .bind(&fixture.library_id)
        .fetch_one(&fixture.state.pool)
        .await
        .unwrap();
    assert_eq!(row.0, fixture.root.path().to_string_lossy());
    sqlx::query("UPDATE libraries SET root_path = '/etc' WHERE id = ?")
        .bind(&fixture.library_id)
        .execute(&fixture.state.pool)
        .await
        .unwrap();

    // Scanning must refuse rather than walking the system directory.
    let result =
        libraries::scan_library(Arc::clone(&fixture.state), fixture.library_id.clone()).await;
    assert!(
        matches!(result, Err(AppError::Conflict(_))),
        "scan of a tampered /etc root was not refused: {result:?}"
    );

    // No file rows may have been ingested from /etc.
    assert_eq!(file_ids(&fixture.state).await.len(), 0);

    // The shared validator rejects the tampered root on its own as well.
    let data_dir = fixture._data.path();
    assert!(libraryfs::validate_stored_root(Path::new("/etc"), data_dir).is_err());
    assert!(libraryfs::validate_stored_root(Path::new("/"), data_dir).is_err());
    assert!(libraryfs::validate_stored_root(data_dir, data_dir).is_err());

    // A valid root still passes.
    assert!(libraryfs::validate_stored_root(fixture.root.path(), data_dir).is_ok());

    // An upload into the tampered library must also be refused, not write into /etc.
    let master = fixture.state.vault.master_key().unwrap();
    let upload_err = amo_vault::upload_staging::resolve_target(
        &fixture.state,
        &master,
        "0123456789abcdef0123456789abcdef",
        "fedcba9876543210fedcba9876543210",
        None,
        Some(&fixture.library_id),
        "clip.mp4",
    )
    .await;
    assert!(
        matches!(upload_err, Err(AppError::Conflict(_))),
        "upload into the tampered library was not refused"
    );
}

// ---------------------------------------------------------------------------
// Read-only scanning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scan_is_read_only_idempotent_and_marks_missing_files() {
    let fixture = fixture().await;
    let root = fixture.root.path();
    let a = write_file(root, "a.bin", b"aaa");
    write_file(root, "nested/b.bin", b"bbbb");
    write_file(root, "nested/deeper/c.bin", b"ccccc");

    let stat = |rel: &str| {
        let meta = fs::metadata(root.join(rel)).unwrap();
        (meta.ino(), meta.mtime(), meta.len())
    };
    let before = [
        stat("a.bin"),
        stat("nested/b.bin"),
        stat("nested/deeper/c.bin"),
    ];

    scan(&fixture).await;
    let first = file_ids(&fixture.state).await;
    assert_eq!(first.len(), 3);

    let after = [
        stat("a.bin"),
        stat("nested/b.bin"),
        stat("nested/deeper/c.bin"),
    ];
    assert_eq!(before, after, "scan modified the media files");

    // A second scan must reuse the same rows and ids.
    scan(&fixture).await;
    assert_eq!(file_ids(&fixture.state).await, first);

    let library = libraries::get_library(
        &fixture.state.pool,
        &fixture.state.vault.master_key().unwrap(),
        &fixture.library_id,
    )
    .await
    .unwrap();
    assert_eq!(library.file_count, 3);
    assert_eq!(library.folder_count, 2);
    assert_eq!(library.total_bytes, 3 + 4 + 5);

    // Deleting a file marks it missing instead of dropping its row.
    fs::remove_file(&a).unwrap();
    scan(&fixture).await;
    let snap = snapshot(&fixture.state, "a.bin").await;
    let row = row_for(&fixture.state, &snap.id).await;
    assert_eq!(row.missing, 1);
    let master = fixture.state.vault.master_key().unwrap();
    assert!(open_media_source(&fixture.state, &master, &row)
        .await
        .is_err());
}

// ---------------------------------------------------------------------------
// API: library upload and streaming
// ---------------------------------------------------------------------------

#[tokio::test]
async fn library_upload_streams_back_identical_bytes() {
    let data = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let config = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state = build_state(config).await.unwrap();
    let app = build_app(Arc::clone(&state));

    let setup = call(
        &app,
        Method::POST,
        "/api/auth/setup",
        Some(json!({ "password": PASSWORD })),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK);
    let cookie = setup
        .headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = setup.json()["csrf_token"].as_str().unwrap().to_string();

    let add = call(
        &app,
        Method::POST,
        "/api/libraries",
        Some(json!({
            "name": "Uploads",
            "path": root.path().to_string_lossy(),
            "encrypt_names": false,
            "confirm_read_only": true
        })),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(add.status, StatusCode::CREATED, "{}", add.text());
    let library_id = add.json()["id"].as_str().unwrap().to_string();

    let body = payload(70_000);
    let init = call(
        &app,
        Method::POST,
        "/api/uploads/init",
        Some(json!({
            "name": "clip.mp4",
            "size_bytes": body.len(),
            "library_id": library_id,
            "chunk_size": CHUNK
        })),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(init.status, StatusCode::CREATED, "{}", init.text());
    let init_body = init.json();
    let upload_id = init_body["upload_id"].as_str().unwrap().to_string();
    let chunk_size = init_body["chunk_size"].as_u64().unwrap() as usize;
    let total_chunks = init_body["total_chunks"].as_u64().unwrap() as usize;
    for index in 0..total_chunks {
        let start = index * chunk_size;
        let end = (start + chunk_size).min(body.len());
        let response = call(
            &app,
            Method::PUT,
            &format!("/api/uploads/{upload_id}/chunks/{index}"),
            None,
            Some(&cookie),
            Some(&csrf),
            Some((
                Body::from(body[start..end].to_vec()),
                "application/octet-stream",
            )),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    }
    let complete = call(
        &app,
        Method::POST,
        &format!("/api/uploads/{upload_id}/complete"),
        None,
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(complete.status, StatusCode::OK, "{}", complete.text());
    let file = complete.json();
    let file_id = file["id"].as_str().unwrap().to_string();
    assert_eq!(file["encryption_state"], "encrypted");
    assert_eq!(file["library_id"], library_id.as_str());
    assert_eq!(file["name"], "clip.mp4");

    // The upload landed inside the library as an encrypted container.
    let on_disk = fs::read(root.path().join("clip.mp4")).unwrap();
    assert_eq!(&on_disk[0..4], b"AMOV");
    assert!(on_disk.len() > body.len());
    assert!(
        !on_disk.windows(64).any(|w| w == &body[0..64]),
        "uploaded plaintext leaked to disk"
    );

    // Full stream.
    let stream = call(
        &app,
        Method::GET,
        &format!("/api/files/{file_id}/stream"),
        None,
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(stream.status, StatusCode::OK);
    assert_eq!(stream.bytes, body);
    assert_eq!(
        stream
            .headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Range request.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/files/{file_id}/stream"))
                .header(header::COOKIE, &cookie)
                .header(header::RANGE, "bytes=1000-1999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 1000-1999/{}", body.len()).as_str())
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), &body[1000..2000]);

    // Uploading the same name again must not overwrite the existing file. The
    // conflict is detected before any staging state is created.
    let init = call(
        &app,
        Method::POST,
        "/api/uploads/init",
        Some(json!({
            "name": "clip.mp4",
            "size_bytes": 4,
            "library_id": library_id,
            "chunk_size": CHUNK
        })),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(
        init.status,
        StatusCode::CONFLICT,
        "overwriting an existing library file was allowed: {}",
        init.text()
    );
    assert_eq!(fs::read(root.path().join("clip.mp4")).unwrap(), on_disk);
}

// ---------------------------------------------------------------------------
// API helper
// ---------------------------------------------------------------------------

struct ApiResponse {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl ApiResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes)
            .unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&self.bytes)))
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

#[allow(clippy::too_many_arguments)]
async fn call(
    app: &Router,
    method: Method,
    path: &str,
    json_body: Option<Value>,
    cookie: Option<&str>,
    csrf: Option<&str>,
    raw: Option<(Body, &str)>,
) -> ApiResponse {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(token) = csrf {
        builder = builder.header("x-csrf-token", token);
    }
    let body = match (json_body, raw) {
        (Some(value), _) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        (None, Some((body, content_type))) => {
            if !content_type.is_empty() {
                builder = builder.header(header::CONTENT_TYPE, content_type);
            }
            body
        }
        (None, None) => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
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

// ---------------------------------------------------------------------------
// Non-interactive provisioning (the one-line installer's backend)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provision_creates_a_usable_vault_and_scans_libraries() {
    let data = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let config = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state = build_state(config).await.unwrap();

    write_file(root.path(), "movie.bin", &payload(4096));
    write_file(root.path(), "Shows/episode.bin", &payload(1024));

    let result =
        amo_vault::provision::provision(&state, None, &[root.path().to_string_lossy().to_string()])
            .await
            .unwrap();

    // A password was generated and is long enough to satisfy the policy.
    assert!(result.password.len() >= 12, "generated password too short");
    assert!(
        amo_vault::models::validate_password(&amo_vault::models::SecretString::new(
            result.password.clone()
        ))
        .is_ok(),
        "generated password failed validation"
    );
    // The recovery key has the documented shape.
    assert!(
        result.recovery_key.starts_with("AMOV1-"),
        "unexpected recovery key: {}",
        result.recovery_key
    );
    // The library was scanned, not merely registered.
    assert_eq!(result.libraries.len(), 1);
    assert_eq!(result.libraries[0].files, 2);
    assert_eq!(result.libraries[0].folders, 1);

    // The vault is initialized and unlocked, and the printed password works.
    assert!(amo_vault::vault::is_initialized(&state.pool).await.unwrap());
    assert!(state.vault.is_unlocked());

    // The generated password really unlocks a fresh process's state.
    let config2 = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state2 = build_state(config2).await.unwrap();
    assert!(!state2.vault.is_unlocked(), "new state must start locked");
    let secret = amo_vault::models::SecretString::new(result.password.clone());
    amo_vault::vault::unlock_with_password(&state2.pool, &state2.vault, &secret)
        .await
        .expect("generated password did not unlock the vault");

    // A second run must refuse instead of resetting the password.
    let again = amo_vault::provision::provision(&state2, None, &[]).await;
    assert!(
        matches!(again, Err(AppError::Conflict(_))),
        "second provision should have been refused: {:?}",
        again.err()
    );
}

#[tokio::test]
async fn provision_accepts_an_explicit_password() {
    let data = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let config = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state = build_state(config).await.unwrap();

    let chosen = "installer-chosen-password-1".to_string();
    let result = amo_vault::provision::provision(&state, Some(chosen.clone()), &[])
        .await
        .unwrap();
    assert_eq!(result.password, chosen);
    assert!(result.libraries.is_empty());

    let config2 = AppConfig::for_tests(data.path().to_path_buf(), storage.path().to_path_buf());
    let state2 = build_state(config2).await.unwrap();
    amo_vault::vault::unlock_with_password(
        &state2.pool,
        &state2.vault,
        &amo_vault::models::SecretString::new(chosen),
    )
    .await
    .unwrap();
}

#[test]
fn generated_passwords_are_unique_and_readable() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let password = amo_vault::provision::generate_password().unwrap();
        // No characters that are easy to confuse when read off a terminal.
        for bad in ['0', 'O', 'o', '1', 'l', 'I'] {
            assert!(
                !password.contains(bad),
                "generated password contains ambiguous character {bad}: {password}"
            );
        }
        assert_eq!(password.chars().filter(|c| *c == '-').count(), 3);
        assert!(seen.insert(password), "generated a duplicate password");
    }
}
