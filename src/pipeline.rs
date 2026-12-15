//! Post-upload media processing: FFprobe metadata normalization and encrypted
//! poster/thumbnail persistence. All plaintext intermediates live only in
//! bounded memory/loopback pipes.

use std::sync::Arc;

use sqlx::Row;

use crate::crypto::keys::encrypt_thumbnail;
use crate::crypto::KEY_LEN;
use crate::error::AppError;
use crate::library::unwrap_file_dek;
use crate::media::{parse_ffprobe_json, ProbeData};
use crate::media_open::open_media_source;
use crate::state::AppState;
use crate::util::unix_secs;

/// Decode the 32-char hex file row ID into the 16-byte blob header file ID.
pub fn file_id_bytes(file_id: &str) -> Result<[u8; 16], AppError> {
    let raw =
        hex::decode(file_id).map_err(|_| AppError::internal("file id decode", "invalid hex"))?;
    raw.try_into()
        .map_err(|_| AppError::internal("file id decode", "wrong length"))
}

pub fn thumbnail_kind_for_media(media_kind: &str) -> Option<&'static str> {
    match media_kind {
        "video" => Some("poster"),
        "image" => Some("thumb"),
        _ => None,
    }
}

/// Extract and store technical metadata and a poster for a finalized file.
/// Best-effort: missing ffprobe/ffmpeg leaves metadata unset without failing
/// the upload. Caller must hold the key-operation read guard.
pub async fn process_media_file(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    file_id: &str,
) -> Result<(), AppError> {
    let Some(file_row) = sqlx::query(
        "SELECT id, folder_id, name_enc, size_bytes, mime_type, media_kind, storage_id,
                chunk_size, encrypted_size, format_version, width, height, duration_ms,
                created_at, updated_at, library_id, disk_path_enc, disk_path_hash,
                encryption_state, managed_physical, name_encrypted, missing,
                source_inode, source_dev, source_mtime
         FROM files WHERE id = ?",
    )
    .bind(file_id)
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(());
    };
    let file_row = crate::library::FileRow {
        id: file_row.try_get("id")?,
        folder_id: file_row.try_get("folder_id")?,
        name_enc: file_row.try_get("name_enc")?,
        size_bytes: file_row.try_get("size_bytes")?,
        mime_type: file_row.try_get("mime_type")?,
        media_kind: file_row.try_get("media_kind")?,
        storage_id: file_row.try_get("storage_id")?,
        chunk_size: file_row.try_get("chunk_size")?,
        encrypted_size: file_row.try_get("encrypted_size")?,
        format_version: file_row.try_get("format_version")?,
        width: file_row.try_get("width")?,
        height: file_row.try_get("height")?,
        duration_ms: file_row.try_get("duration_ms")?,
        created_at: file_row.try_get("created_at")?,
        updated_at: file_row.try_get("updated_at")?,
        browser_compatible: None,
        compatibility_reason: None,
        position_ms: None,
        last_played_at: None,
        is_favorite: 0,
        library_id: file_row.try_get("library_id").unwrap_or(None),
        disk_path_enc: file_row.try_get("disk_path_enc").unwrap_or(None),
        disk_path_hash: file_row.try_get("disk_path_hash").unwrap_or(None),
        encryption_state: file_row
            .try_get("encryption_state")
            .unwrap_or_else(|_| "encrypted".to_string()),
        managed_physical: file_row.try_get("managed_physical").unwrap_or(0),
        name_encrypted: file_row.try_get("name_encrypted").unwrap_or(0),
        missing: file_row.try_get("missing").unwrap_or(0),
        source_inode: file_row.try_get("source_inode").unwrap_or(None),
        source_dev: file_row.try_get("source_dev").unwrap_or(None),
        source_mtime: file_row.try_get("source_mtime").unwrap_or(None),
    };
    let mime_type = file_row.mime_type.clone();
    let media_kind = file_row.media_kind.clone();
    let existing_width = file_row.width;
    let existing_height = file_row.height;
    let existing_duration = file_row.duration_ms;

    let needs_probe = matches!(media_kind.as_str(), "video" | "audio");
    let needs_thumb = thumbnail_kind_for_media(&media_kind).is_some();
    if !needs_probe && !needs_thumb {
        return Ok(());
    }
    if !state
        .media
        .tool_status(&state.pool)
        .await
        .map(|s| s.ffprobe_available || s.ffmpeg_available)
        .unwrap_or(true)
    {
        return Ok(());
    }

    let file_dek = unwrap_file_dek(&state.pool, master, file_id).await?;
    let reader = Arc::new(open_media_source(state, master, &file_row).await?);

    if needs_probe {
        if let Some(raw) = state
            .media
            .probe_raw(&state.pool, Arc::clone(&reader))
            .await
        {
            match parse_ffprobe_json(&raw, &mime_type, &media_kind) {
                Ok(probe) => {
                    store_probe(
                        state,
                        file_id,
                        &probe,
                        existing_width,
                        existing_height,
                        existing_duration,
                    )
                    .await?;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "ffprobe output could not be parsed");
                }
            }
        }
    }

    if needs_thumb {
        let kind = thumbnail_kind_for_media(&media_kind).unwrap_or("poster");
        if let Some(jpeg) = state
            .media
            .generate_poster(&state.pool, Arc::clone(&reader), &media_kind)
            .await
        {
            store_encrypted_thumbnail(state, &file_dek, file_id, kind, &jpeg).await?;
        }
    }
    Ok(())
}

pub async fn store_encrypted_thumbnail(
    state: &Arc<AppState>,
    file_dek: &[u8; KEY_LEN],
    file_id: &str,
    kind: &str,
    jpeg: &[u8],
) -> Result<(), AppError> {
    let encrypted = encrypt_thumbnail(file_dek, file_id, kind, jpeg)
        .map_err(|e| AppError::internal("encrypt thumbnail", e))?;
    let now = unix_secs();
    sqlx::query(
        "INSERT INTO thumbnails (file_id, kind, width, height, encrypted, created_at)
         VALUES (?, ?, 0, 0, ?, ?)
         ON CONFLICT(file_id, kind) DO UPDATE SET
           encrypted = excluded.encrypted, created_at = excluded.created_at",
    )
    .bind(file_id)
    .bind(kind)
    .bind(&encrypted)
    .bind(now)
    .execute(&state.pool)
    .await?;
    Ok(())
}

async fn store_probe(
    state: &Arc<AppState>,
    file_id: &str,
    probe: &ProbeData,
    existing_width: Option<i64>,
    existing_height: Option<i64>,
    existing_duration: Option<i64>,
) -> Result<(), AppError> {
    let width = probe.width.or(existing_width);
    let height = probe.height.or(existing_height);
    let duration = probe.duration_ms.or(existing_duration);
    let video_json = serde_json::to_string(&probe.video_streams)
        .map_err(|e| AppError::internal("serialize video streams", e))?;
    let audio_json = serde_json::to_string(&probe.audio_streams)
        .map_err(|e| AppError::internal("serialize audio streams", e))?;
    let subtitle_json = serde_json::to_string(&probe.subtitle_streams)
        .map_err(|e| AppError::internal("serialize subtitle streams", e))?;
    let now = unix_secs();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE files SET width = ?, height = ?, duration_ms = ?, updated_at = ? WHERE id = ?",
    )
    .bind(width)
    .bind(height)
    .bind(duration)
    .bind(now)
    .bind(file_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO media_metadata
         (file_id, container, video_codec, audio_codec, duration_ms, width, height, bit_rate,
          video_streams_json, audio_streams_json, subtitle_streams_json,
          browser_compatible, compatibility_reason, probed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(file_id) DO UPDATE SET
           container = excluded.container,
           video_codec = excluded.video_codec,
           audio_codec = excluded.audio_codec,
           duration_ms = excluded.duration_ms,
           width = excluded.width,
           height = excluded.height,
           bit_rate = excluded.bit_rate,
           video_streams_json = excluded.video_streams_json,
           audio_streams_json = excluded.audio_streams_json,
           subtitle_streams_json = excluded.subtitle_streams_json,
           browser_compatible = excluded.browser_compatible,
           compatibility_reason = excluded.compatibility_reason,
           probed_at = excluded.probed_at",
    )
    .bind(file_id)
    .bind(&probe.container)
    .bind(&probe.video_codec)
    .bind(&probe.audio_codec)
    .bind(probe.duration_ms)
    .bind(probe.width)
    .bind(probe.height)
    .bind(probe.bit_rate)
    .bind(&video_json)
    .bind(&audio_json)
    .bind(&subtitle_json)
    .bind(if probe.browser_compatible { 1i64 } else { 0i64 })
    .bind(&probe.compatibility_reason)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
