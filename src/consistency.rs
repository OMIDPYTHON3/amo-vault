//! Storage/database consistency verification (metadata checks and optional
//! deep chunk authentication). Operates in bounded memory, one chunk at a time.
//!
//! Three physical layouts are verified:
//!
//! * legacy app-managed encrypted blobs under the storage root,
//! * external-library files encrypted in place (v1 container at the original
//!   path), and
//! * external-library plaintext files that were never modified.
//!
//! Nothing here ever writes to media. Deep verification authenticates every
//! chunk tag, so bit flips, truncation, and chunk reordering are detected.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use sqlx::Row;
use zeroize::Zeroizing;

use crate::crypto::keys::unwrap_dek;
use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::libraryfs::decrypt_path_value;
use crate::state::AppState;
use crate::storage::engine::EngineError;
use crate::storage::format::{FORMAT_VERSION, HEADER_LEN};
use crate::storage::manager::StorageError;

#[derive(Debug, Clone, Serialize)]
pub struct ConsistencyIssue {
    pub kind: String,
    pub file_id: Option<String>,
    pub storage_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsistencyReport {
    pub ok: bool,
    pub deep: bool,
    pub files_checked: usize,
    pub library_files_checked: usize,
    pub plaintext_files_checked: usize,
    pub missing_blobs: usize,
    pub mismatched_blobs: usize,
    pub key_errors: usize,
    pub corrupted_blobs: usize,
    pub orphan_blobs: usize,
    pub missing_staging: usize,
    pub invalid_staging: usize,
    pub orphan_staging: usize,
    pub issues: Vec<ConsistencyIssue>,
    pub duration_ms: u64,
}

/// How a file's bytes are stored on disk.
enum Layout {
    Managed,
    LibraryEncrypted(PathBuf),
    LibraryPlain(PathBuf),
    /// Row claims a library path but no usable path was recorded.
    Unresolved,
}

struct FileCheckRow {
    id: String,
    storage_id: String,
    size_bytes: i64,
    encrypted_size: i64,
    chunk_size: i64,
    format_version: i64,
    layout: Layout,
    missing: i64,
    encryption_state: String,
}

const MAX_ISSUES: usize = 200;

fn push_issue(issues: &mut Vec<ConsistencyIssue>, issue: ConsistencyIssue) {
    if issues.len() < MAX_ISSUES {
        issues.push(issue);
    }
}

/// Run consistency verification. Caller must hold the key-operation read guard
/// so the wrapped DEK rows and master key are consistent for the duration.
pub async fn verify_consistency(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    deep: bool,
) -> Result<ConsistencyReport, AppError> {
    let started = Instant::now();

    let raw_rows = sqlx::query(
        "SELECT id, storage_id, size_bytes, encrypted_size, chunk_size, format_version,
                library_id, disk_path_enc, encryption_state, managed_physical, missing
         FROM files ORDER BY id",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut roots: HashMap<String, PathBuf> = HashMap::new();
    for row in sqlx::query("SELECT id, root_path FROM libraries")
        .fetch_all(&state.pool)
        .await?
    {
        let id: String = row.try_get("id")?;
        let root: String = row.try_get("root_path")?;
        roots.insert(id, PathBuf::from(root));
    }

    let mut files = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        let id: String = row.try_get("id")?;
        let library_id: Option<String> = row.try_get("library_id")?;
        let path_enc: Option<Vec<u8>> = row.try_get("disk_path_enc")?;
        let encryption_state: String = row.try_get("encryption_state")?;
        let layout = match (library_id.as_deref(), path_enc.as_deref()) {
            (Some(lib), Some(enc)) => {
                let root = roots.get(lib).cloned();
                match (root, decrypt_path_value(master, "file-path", &id, enc)) {
                    (Some(root), Ok(path)) => {
                        let path = PathBuf::from(path);
                        if !path.starts_with(&root) {
                            Layout::Unresolved
                        } else if encryption_state == "encrypted" {
                            Layout::LibraryEncrypted(path)
                        } else if encryption_state == "plaintext" {
                            Layout::LibraryPlain(path)
                        } else {
                            Layout::Unresolved
                        }
                    }
                    _ => Layout::Unresolved,
                }
            }
            (Some(_), None) => Layout::Unresolved,
            _ => Layout::Managed,
        };
        files.push(FileCheckRow {
            id,
            storage_id: row.try_get("storage_id")?,
            size_bytes: row.try_get("size_bytes")?,
            encrypted_size: row.try_get("encrypted_size")?,
            chunk_size: row.try_get("chunk_size")?,
            format_version: row.try_get("format_version")?,
            layout,
            missing: row.try_get("missing").unwrap_or(0),
            encryption_state,
        });
    }

    let key_rows = sqlx::query("SELECT file_id, wrapped_dek FROM file_keys")
        .fetch_all(&state.pool)
        .await?;
    let mut wrapped_keys: HashMap<String, Vec<u8>> = HashMap::new();
    for row in key_rows {
        wrapped_keys.insert(row.try_get("file_id")?, row.try_get("wrapped_dek")?);
    }

    let upload_rows = sqlx::query("SELECT id FROM upload_sessions")
        .fetch_all(&state.pool)
        .await?;
    let mut upload_ids: HashSet<String> = HashSet::new();
    for row in upload_rows {
        upload_ids.insert(row.try_get("id")?);
    }

    let storage = Arc::clone(&state.storage);
    let master_copy = Zeroizing::new(*master);
    let upload_ids_for_blocking = upload_ids.clone();
    let deep_flag = deep;

    let report = tokio::task::spawn_blocking(move || -> Result<ConsistencyReport, StorageError> {
        let mut report = ConsistencyReport {
            ok: true,
            deep: deep_flag,
            files_checked: 0,
            library_files_checked: 0,
            plaintext_files_checked: 0,
            missing_blobs: 0,
            mismatched_blobs: 0,
            key_errors: 0,
            corrupted_blobs: 0,
            orphan_blobs: 0,
            missing_staging: 0,
            invalid_staging: 0,
            orphan_staging: 0,
            issues: Vec::new(),
            duration_ms: 0,
        };
        let mut known_storage: HashSet<String> = HashSet::new();

        for file in &files {
            report.files_checked += 1;
            let managed_layout = matches!(file.layout, Layout::Managed);
            if managed_layout {
                known_storage.insert(file.storage_id.clone());
            }
            if file.missing != 0 && !managed_layout {
                // Recorded as missing by a scan; report but do not treat the
                // absence as corruption (removable storage may be unplugged).
                push_issue(
                    &mut report.issues,
                    ConsistencyIssue {
                        kind: "library_file_missing".into(),
                        file_id: Some(file.id.clone()),
                        storage_id: Some(file.storage_id.clone()),
                        detail: "file is marked missing by the last library scan".into(),
                    },
                );
                continue;
            }
            let Some(wrapped) = wrapped_keys.get(&file.id) else {
                report.key_errors += 1;
                push_issue(
                    &mut report.issues,
                    ConsistencyIssue {
                        kind: "missing_key".into(),
                        file_id: Some(file.id.clone()),
                        storage_id: Some(file.storage_id.clone()),
                        detail: "wrapped DEK row is missing".into(),
                    },
                );
                continue;
            };
            let dek = match unwrap_dek(&master_copy, &file.id, wrapped) {
                Ok(k) => k,
                Err(_) => {
                    report.key_errors += 1;
                    push_issue(
                        &mut report.issues,
                        ConsistencyIssue {
                            kind: "key_unwrap_failed".into(),
                            file_id: Some(file.id.clone()),
                            storage_id: Some(file.storage_id.clone()),
                            detail:
                                "wrapped DEK could not be authenticated with current master key"
                                    .into(),
                        },
                    );
                    continue;
                }
            };
            let expected_id: [u8; 16] = match hex::decode(&file.id) {
                Ok(v) if v.len() == 16 => match v.try_into() {
                    Ok(a) => a,
                    Err(_) => continue,
                },
                _ => {
                    report.mismatched_blobs += 1;
                    push_issue(
                        &mut report.issues,
                        ConsistencyIssue {
                            kind: "invalid_file_id".into(),
                            file_id: Some(file.id.clone()),
                            storage_id: Some(file.storage_id.clone()),
                            detail: "file id is not 16-byte hex".into(),
                        },
                    );
                    continue;
                }
            };

            match &file.layout {
                Layout::Managed => {
                    verify_managed(&storage, &mut report, file, &dek, &expected_id, deep_flag)
                }
                Layout::LibraryEncrypted(path) => {
                    verify_library_encrypted(&mut report, file, path, &dek, &expected_id, deep_flag)
                }
                Layout::LibraryPlain(path) => verify_library_plain(&mut report, file, path),
                Layout::Unresolved => {
                    if file.encryption_state == "encrypting"
                        || file.encryption_state == "decrypting"
                    {
                        push_issue(
                            &mut report.issues,
                            ConsistencyIssue {
                                kind: "conversion_in_progress".into(),
                                file_id: Some(file.id.clone()),
                                storage_id: Some(file.storage_id.clone()),
                                detail:
                                    "an in-place conversion is incomplete; recovery will finish it"
                                        .into(),
                            },
                        );
                    } else {
                        report.mismatched_blobs += 1;
                        push_issue(
                            &mut report.issues,
                            ConsistencyIssue {
                                kind: "unresolved_library_path".into(),
                                file_id: Some(file.id.clone()),
                                storage_id: Some(file.storage_id.clone()),
                                detail:
                                    "library file has no usable recorded path; rescan the library"
                                        .into(),
                            },
                        );
                    }
                }
            }
        }

        // Orphan blob files on disk not referenced by any database row.
        let disk_blobs = storage.list_blob_ids()?;
        for id in disk_blobs {
            if !known_storage.contains(&id) {
                report.orphan_blobs += 1;
                push_issue(
                    &mut report.issues,
                    ConsistencyIssue {
                        kind: "orphan_blob".into(),
                        file_id: None,
                        storage_id: Some(id),
                        detail: "encrypted blob file has no database row".into(),
                    },
                );
            }
        }

        // Staging files for resumable uploads (legacy blob layout only; library
        // staging lives inside the library and is validated by the upload API).
        for upload_id in &upload_ids_for_blocking {
            match storage.staging_len(upload_id) {
                Ok(len) => {
                    if len < HEADER_LEN as u64 {
                        report.invalid_staging += 1;
                        push_issue(
                            &mut report.issues,
                            ConsistencyIssue {
                                kind: "invalid_staging".into(),
                                file_id: None,
                                storage_id: Some(upload_id.clone()),
                                detail: "upload staging file is shorter than blob header".into(),
                            },
                        );
                    }
                }
                Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let disk_staging = storage.list_staging_ids()?;
        for id in disk_staging {
            if !upload_ids_for_blocking.contains(&id) {
                report.orphan_staging += 1;
                push_issue(
                    &mut report.issues,
                    ConsistencyIssue {
                        kind: "orphan_staging".into(),
                        file_id: None,
                        storage_id: Some(id),
                        detail: "upload staging file has no upload session".into(),
                    },
                );
            }
        }

        report.ok = report.missing_blobs == 0
            && report.mismatched_blobs == 0
            && report.key_errors == 0
            && report.corrupted_blobs == 0
            && report.orphan_blobs == 0
            && report.missing_staging == 0
            && report.invalid_staging == 0
            && report.orphan_staging == 0;
        report.duration_ms = started.elapsed().as_millis() as u64;
        Ok(report)
    })
    .await
    .map_err(|e| AppError::internal("consistency task join", e))??;
    Ok(report)
}

fn verify_managed(
    storage: &Arc<crate::storage::StorageManager>,
    report: &mut ConsistencyReport,
    file: &FileCheckRow,
    dek: &[u8; KEY_LEN],
    expected_id: &[u8; 16],
    deep: bool,
) {
    let reader = match storage.open_reader_sync(&file.storage_id, dek, Some(expected_id)) {
        Ok(r) => r,
        Err(StorageError::NotFound(_)) => {
            report.missing_blobs += 1;
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: "missing_blob".into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: "encrypted blob file is missing".into(),
                },
            );
            return;
        }
        Err(e) => {
            report.mismatched_blobs += 1;
            let kind = match &e {
                StorageError::Engine(EngineError::FileIdMismatch) => "file_id_mismatch",
                StorageError::Engine(EngineError::Format(_)) => "blob_format_or_length_mismatch",
                _ => "blob_open_failed",
            };
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: kind.into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: e.to_string(),
                },
            );
            return;
        }
    };

    let header = reader.header();
    let mut metadata_problem: Option<String> = None;
    if header.plaintext_len != file.size_bytes as u64 {
        metadata_problem = Some("header plaintext length differs from database size".into());
    } else if header.chunk_size as i64 != file.chunk_size {
        metadata_problem = Some("header chunk size differs from database metadata".into());
    } else if file.format_version != FORMAT_VERSION as i64 {
        metadata_problem = Some("database format version is unsupported".into());
    } else if let Ok(expected_len) = header.expected_blob_len() {
        if expected_len != file.encrypted_size as u64 {
            metadata_problem = Some("header encrypted size differs from database metadata".into());
        }
    }
    if let Some(detail) = metadata_problem {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "metadata_mismatch".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail,
            },
        );
    }

    if deep {
        if let Err(e) = reader.verify_all_chunks() {
            report.corrupted_blobs += 1;
            let kind = match &e {
                EngineError::ChunkAuthenticationFailed { .. } => "chunk_authentication_failed",
                EngineError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                    "blob_truncated"
                }
                _ => "deep_verification_failed",
            };
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: kind.into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: e.to_string(),
                },
            );
        }
    }
}

fn verify_library_encrypted(
    report: &mut ConsistencyReport,
    file: &FileCheckRow,
    path: &std::path::Path,
    dek: &[u8; KEY_LEN],
    expected_id: &[u8; 16],
    deep: bool,
) {
    report.library_files_checked += 1;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.missing_blobs += 1;
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: "missing_library_file".into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: "in-place encrypted file is missing from its library".into(),
                },
            );
            return;
        }
        Err(_) => {
            report.mismatched_blobs += 1;
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: "library_path_unreadable".into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: "cannot stat the library file (permissions or symlink)".into(),
                },
            );
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "library_path_not_regular".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail: "library path is not a regular file".into(),
            },
        );
        return;
    }
    let reader = match crate::storage::EncryptedReader::open(path, dek, Some(expected_id), None) {
        Ok(r) => r,
        Err(e) => {
            report.mismatched_blobs += 1;
            let kind = match &e {
                EngineError::FileIdMismatch => "file_id_mismatch",
                EngineError::Format(_) => "blob_format_or_length_mismatch",
                _ => "blob_open_failed",
            };
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: kind.into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: e.to_string(),
                },
            );
            return;
        }
    };
    let header = reader.header();
    if header.plaintext_len != file.size_bytes as u64 {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "metadata_mismatch".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail: "in-place header plaintext length differs from database size".into(),
            },
        );
    }
    if header.chunk_size as i64 != file.chunk_size {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "metadata_mismatch".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail: "in-place header chunk size differs from database metadata".into(),
            },
        );
    }
    if deep {
        if let Err(e) = reader.verify_all_chunks() {
            report.corrupted_blobs += 1;
            let kind = match &e {
                EngineError::ChunkAuthenticationFailed { .. } => "chunk_authentication_failed",
                EngineError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                    "blob_truncated"
                }
                _ => "deep_verification_failed",
            };
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: kind.into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: e.to_string(),
                },
            );
        }
    }
}

fn verify_library_plain(
    report: &mut ConsistencyReport,
    file: &FileCheckRow,
    path: &std::path::Path,
) {
    report.library_files_checked += 1;
    report.plaintext_files_checked += 1;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.missing_blobs += 1;
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: "missing_library_file".into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: "library file is missing".into(),
                },
            );
            return;
        }
        Err(_) => {
            report.mismatched_blobs += 1;
            push_issue(
                &mut report.issues,
                ConsistencyIssue {
                    kind: "library_path_unreadable".into(),
                    file_id: Some(file.id.clone()),
                    storage_id: Some(file.storage_id.clone()),
                    detail: "cannot stat the library file (permissions or symlink)".into(),
                },
            );
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "library_path_not_regular".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail: "library path is not a regular file".into(),
            },
        );
        return;
    }
    if meta.len() != file.size_bytes.max(0) as u64 {
        report.mismatched_blobs += 1;
        push_issue(
            &mut report.issues,
            ConsistencyIssue {
                kind: "library_size_mismatch".into(),
                file_id: Some(file.id.clone()),
                storage_id: Some(file.storage_id.clone()),
                detail: "plaintext library file size differs from scanned metadata".into(),
            },
        );
    }
}
