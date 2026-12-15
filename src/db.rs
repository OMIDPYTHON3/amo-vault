//! SQLite connection setup, embedded migrations, and settings helpers.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;

use crate::error::AppError;
use crate::util::unix_secs;

pub async fn connect(data_dir: &Path) -> Result<SqlitePool, AppError> {
    std::fs::create_dir_all(data_dir).map_err(|e| AppError::internal("create data dir", e))?;
    let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    let db_path = data_dir.join("amo-vault.db");
    let opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(opts)
        .await
        .map_err(|e| AppError::internal("open sqlite", e))?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| AppError::internal("run migrations", e))?;
    // Ensure PRAGMA foreign_keys on every pooled connection (connect options
    // apply to new connections, this also covers any existing ones).
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .map_err(|e| AppError::internal("sqlite pragma", e))?;
    Ok(pool)
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, AppError> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::internal("read setting", e))?;
    Ok(row.map(|(v,)| v))
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(unix_secs())
    .execute(pool)
    .await
    .map_err(|e| AppError::internal("write setting", e))?;
    Ok(())
}

pub async fn get_setting_u64(pool: &SqlitePool, key: &str, default: u64) -> Result<u64, AppError> {
    match get_setting(pool, key).await? {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| AppError::internal("parse setting", key)),
        None => Ok(default),
    }
}

pub async fn get_setting_bool(
    pool: &SqlitePool,
    key: &str,
    default: bool,
) -> Result<bool, AppError> {
    match get_setting(pool, key).await? {
        Some(v) => match v.as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(AppError::internal("parse setting", key)),
        },
        None => Ok(default),
    }
}

/// Parse a boolean from a persisted setting string without erroring on
/// corrupted rows (defaults to false).
pub fn parse_bool_setting(value: Option<String>, default: bool) -> bool {
    match value.as_deref() {
        Some("true") | Some("1") => true,
        Some("false") | Some("0") => false,
        _ => default,
    }
}

/// Helper to read a `SqliteConnectOptions` style database URL (unused; kept
/// for future CLI read-only connections).
pub fn sqlite_url_for(path: &Path) -> String {
    format!("sqlite://{}", path.display())
}

#[allow(dead_code)]
fn _from_str_unused() {
    let _ = bool::from_str("true");
}
