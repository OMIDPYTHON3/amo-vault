//! Vault key management: setup, unlock, password change, recovery keys,
//! master-key rotation, and encrypted metadata backup/restore.
//!
//! No unwrapped key is ever persisted. Only AEAD-wrapped key slots and public
//! KDF parameters are written to SQLite. The unwrapped master key lives in
//! zeroizing memory inside [`Vault`] after a successful unlock and is dropped
//! when the vault is locked or the process exits.

use std::sync::RwLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::crypto::keys::{
    self, derive_kek, derive_recovery_kek, generate_master_key, generate_recovery_key,
    make_key_check, parse_recovery_key, unwrap_dek, unwrap_master_key, verify_key_check, wrap_dek,
    wrap_master_key, KdfParams,
};
use crate::crypto::{constant_time_eq, random_array, random_hex, KEY_LEN, SALT_LEN};
use crate::error::AppError;
use crate::models::{validate_password, SecretString};
use crate::storage::format::FORMAT_VERSION;
use crate::util::unix_secs;

pub const BACKUP_FORMAT: &str = "amo-vault-encryption-metadata";
pub const BACKUP_VERSION: u32 = 1;

pub struct Vault {
    master: RwLock<Option<Zeroizing<[u8; KEY_LEN]>>>,
}

impl Vault {
    pub fn new() -> Self {
        Self {
            master: RwLock::new(None),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.master
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn lock(&self) {
        let mut guard = self.master.write().unwrap_or_else(|e| e.into_inner());
        *guard = None; // drops Zeroizing master key -> zeroized
    }

    fn set_master(&self, key: &[u8; KEY_LEN]) {
        let mut guard = self.master.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(Zeroizing::new(*key));
    }

    /// Return a zeroizing copy of the master key for an operation, or Locked.
    pub fn master_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
        let guard = self.master.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(key) => Ok(Zeroizing::new(**key)),
            None => Err(AppError::Locked),
        }
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

#[derive(Clone)]
struct EncryptionConfig {
    format_version: i64,
    vault_id: String,
    kdf_opslimit: i64,
    kdf_memlimit: i64,
    password_salt: [u8; SALT_LEN],
    password_wrapped_master: Vec<u8>,
    recovery_salt: [u8; SALT_LEN],
    recovery_wrapped_master: Vec<u8>,
    key_check: Vec<u8>,
    key_version: i64,
    created_at: i64,
    updated_at: i64,
}

impl std::fmt::Debug for EncryptionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionConfig")
            .field("format_version", &self.format_version)
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

fn kdf_from_config(cfg: &EncryptionConfig) -> Result<KdfParams, AppError> {
    if cfg.kdf_opslimit <= 0 || cfg.kdf_memlimit <= 0 {
        return Err(AppError::internal(
            "invalid kdf params in config",
            "non-positive value",
        ));
    }
    let memlimit = usize::try_from(cfg.kdf_memlimit)
        .map_err(|_| AppError::internal("invalid kdf memlimit", "out of range"))?;
    Ok(KdfParams {
        opslimit: cfg.kdf_opslimit as u64,
        memlimit,
    })
}

fn bytes_to_salt(bytes: &[u8]) -> Result<[u8; SALT_LEN], AppError> {
    bytes
        .try_into()
        .map_err(|_| AppError::internal("invalid salt length in encryption config", "bad length"))
}

fn validate_backup_field_len(field: &str, bytes: &[u8], expected: usize) -> Result<(), AppError> {
    if bytes.len() != expected {
        return Err(AppError::BadRequest(format!(
            "Invalid metadata backup: {field} has invalid length."
        )));
    }
    Ok(())
}

async fn load_config(pool: &SqlitePool) -> Result<Option<EncryptionConfig>, AppError> {
    let row = sqlx::query(
        "SELECT format_version, vault_id, kdf_opslimit, kdf_memlimit,
                password_salt, password_wrapped_master, recovery_salt, recovery_wrapped_master,
                key_check, key_version, created_at, updated_at
         FROM encryption_config WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let password_salt_v: Vec<u8> = row.try_get("password_salt")?;
    let recovery_salt_v: Vec<u8> = row.try_get("recovery_salt")?;
    Ok(Some(EncryptionConfig {
        format_version: row.try_get("format_version")?,
        vault_id: row.try_get("vault_id")?,
        kdf_opslimit: row.try_get("kdf_opslimit")?,
        kdf_memlimit: row.try_get("kdf_memlimit")?,
        password_salt: bytes_to_salt(&password_salt_v)?,
        password_wrapped_master: row.try_get("password_wrapped_master")?,
        recovery_salt: bytes_to_salt(&recovery_salt_v)?,
        recovery_wrapped_master: row.try_get("recovery_wrapped_master")?,
        key_check: row.try_get("key_check")?,
        key_version: row.try_get("key_version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    }))
}

pub async fn is_initialized(pool: &SqlitePool) -> Result<bool, AppError> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM encryption_config WHERE id = 1")
        .fetch_one(pool)
        .await?;
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    if count > 0 && users > 0 {
        Ok(true)
    } else if count == 0 && users == 0 {
        Ok(false)
    } else {
        // Partial setup state is inconsistent; treat as not initialized only if
        // config missing, otherwise as an error the operator should inspect.
        Err(AppError::internal(
            "inconsistent initialization state",
            "encryption_config/users mismatch",
        ))
    }
}

async fn derive_kek_async(
    secret: Zeroizing<Vec<u8>>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    tokio::task::spawn_blocking(move || derive_kek(&secret, &salt, params))
        .await
        .map_err(|e| AppError::internal("kdf task join", e))?
        .map_err(|e| AppError::internal("kdf derivation", e))
}

async fn derive_recovery_kek_async(
    raw: Zeroizing<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    tokio::task::spawn_blocking(move || derive_recovery_kek(&raw, &salt, params))
        .await
        .map_err(|e| AppError::internal("kdf task join", e))?
        .map_err(|e| AppError::internal("kdf derivation", e))
}

/// Verify a password against the stored slot and return the unwrapped master
/// key. Wrong password maps to a generic Unauthorized error.
async fn verify_password_master(
    pool: &SqlitePool,
    password: &SecretString,
) -> Result<(EncryptionConfig, Zeroizing<[u8; KEY_LEN]>), AppError> {
    let cfg = load_config(pool).await?.ok_or(AppError::SetupRequired)?;
    let params = kdf_from_config(&cfg)?;
    let kek = derive_kek_async(password.to_zeroizing_bytes(), cfg.password_salt, params).await?;
    let master =
        unwrap_master_key(&kek, &cfg.password_wrapped_master, "password").map_err(|e| match e {
            crate::crypto::CryptoError::Decrypt | crate::crypto::CryptoError::InvalidLength(_) => {
                AppError::Unauthorized("Invalid password.")
            }
            other => AppError::internal("unwrap master key", other),
        })?;
    drop(kek);
    if !verify_key_check(&master, &cfg.key_check) {
        return Err(AppError::internal(
            "master key check failed",
            "key check mismatch",
        ));
    }
    Ok((cfg, master))
}

/// Verify the password and ensure the unlocked vault holds the same master key.
async fn verify_current_password(
    pool: &SqlitePool,
    vault: &Vault,
    password: &SecretString,
) -> Result<(EncryptionConfig, Zeroizing<[u8; KEY_LEN]>), AppError> {
    let unlocked = vault.master_key()?;
    let (cfg, master) = verify_password_master(pool, password).await?;
    if !constant_time_eq(&*unlocked, &*master) {
        return Err(AppError::Conflict(
            "Vault key state is out of sync with the stored configuration. Restart the service and try again."
                .into(),
        ));
    }
    Ok((cfg, master))
}

pub struct NewVault {
    pub recovery_key: Zeroizing<String>,
    pub key_version: i64,
}

pub struct RotationResult {
    pub recovery_key: Zeroizing<String>,
    pub key_version: i64,
}

/// First-run initialization: generates a random master key, wraps it under a
/// password-derived Argon2id KEK and a random recovery key KEK, and creates the
/// single admin user row. Returns the recovery key once.
pub async fn setup(
    pool: &SqlitePool,
    vault: &Vault,
    password: &SecretString,
    params: KdfParams,
) -> Result<NewVault, AppError> {
    if is_initialized(pool).await? {
        return Err(AppError::Conflict("Vault is already initialized.".into()));
    }
    validate_password(password)?;

    let vault_id = random_hex(8)?;
    let password_salt = random_array::<SALT_LEN>()?;
    let recovery_salt = random_array::<SALT_LEN>()?;
    let master = generate_master_key()?;
    let recovery_key = generate_recovery_key()?;
    let recovery_raw = parse_recovery_key(&recovery_key)?;

    let password_kek =
        derive_kek_async(password.to_zeroizing_bytes(), password_salt, params).await?;
    let password_wrapped = wrap_master_key(&password_kek, &master, "password")?;
    drop(password_kek);
    let recovery_kek =
        derive_recovery_kek_async(Zeroizing::new(*recovery_raw), recovery_salt, params).await?;
    let recovery_wrapped = wrap_master_key(&recovery_kek, &master, "recovery")?;
    drop(recovery_kek);
    let key_check = make_key_check(&master)?;
    let now = unix_secs();

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, username, created_at, updated_at, password_changed_at)
         VALUES (1, 'admin', ?, ?, ?)",
    )
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO encryption_config
         (id, format_version, vault_id, kdf_opslimit, kdf_memlimit,
          password_salt, password_wrapped_master, recovery_salt, recovery_wrapped_master,
          key_check, key_version, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(FORMAT_VERSION as i64)
    .bind(&vault_id)
    .bind(params.opslimit as i64)
    .bind(params.memlimit as i64)
    .bind(password_salt.to_vec())
    .bind(&password_wrapped)
    .bind(recovery_salt.to_vec())
    .bind(&recovery_wrapped)
    .bind(&key_check)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    vault.set_master(&master);
    Ok(NewVault {
        recovery_key,
        key_version: 1,
    })
}

/// Unlock the vault with the master password. Returns an error if locked or
/// wrong password (generic "Invalid password.").
pub async fn unlock_with_password(
    pool: &SqlitePool,
    vault: &Vault,
    password: &SecretString,
) -> Result<(), AppError> {
    let (_cfg, master) = verify_password_master(pool, password).await?;
    vault.set_master(&master);
    Ok(())
}

/// Change the master password: re-derives a new Argon2id KEK with a fresh salt
/// and re-wraps the same master key. Media blobs and DEKs are untouched.
pub async fn change_password(
    pool: &SqlitePool,
    vault: &Vault,
    current_password: &SecretString,
    new_password: &SecretString,
) -> Result<(), AppError> {
    let (cfg, master) = verify_current_password(pool, vault, current_password).await?;
    validate_password(new_password)?;
    let params = kdf_from_config(&cfg)?;
    let new_salt = random_array::<SALT_LEN>()?;
    let new_kek = derive_kek_async(new_password.to_zeroizing_bytes(), new_salt, params).await?;
    let new_wrapped = wrap_master_key(&new_kek, &master, "password")?;
    drop(new_kek);
    let now = unix_secs();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE encryption_config
         SET password_salt = ?, password_wrapped_master = ?, updated_at = ?
         WHERE id = 1 AND key_version = ?",
    )
    .bind(new_salt.to_vec())
    .bind(&new_wrapped)
    .bind(now)
    .bind(cfg.key_version)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE users SET password_changed_at = ?, updated_at = ? WHERE id = 1")
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Regenerate the recovery key (invalidating the old one) after password
/// confirmation. Returns the new recovery key once.
pub async fn regenerate_recovery_key(
    pool: &SqlitePool,
    vault: &Vault,
    password: &SecretString,
) -> Result<Zeroizing<String>, AppError> {
    let (cfg, master) = verify_current_password(pool, vault, password).await?;
    let params = kdf_from_config(&cfg)?;
    let recovery_key = generate_recovery_key()?;
    let recovery_raw = parse_recovery_key(&recovery_key)?;
    let salt = random_array::<SALT_LEN>()?;
    let recovery_kek =
        derive_recovery_kek_async(Zeroizing::new(*recovery_raw), salt, params).await?;
    let wrapped = wrap_master_key(&recovery_kek, &master, "recovery")?;
    drop(recovery_kek);
    let now = unix_secs();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE encryption_config
         SET recovery_salt = ?, recovery_wrapped_master = ?, updated_at = ?
         WHERE id = 1 AND key_version = ?",
    )
    .bind(salt.to_vec())
    .bind(&wrapped)
    .bind(now)
    .bind(cfg.key_version)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(recovery_key)
}

/// Reset the password while locked using the recovery key, then unlock. Old
/// password stops working immediately; all sessions are revoked. The recovery
/// key itself remains valid (regenerate it separately to rotate it).
pub async fn reset_with_recovery(
    pool: &SqlitePool,
    vault: &Vault,
    recovery_key: &SecretString,
    new_password: &SecretString,
) -> Result<(), AppError> {
    let cfg = load_config(pool).await?.ok_or(AppError::SetupRequired)?;
    validate_password(new_password)?;
    let params = kdf_from_config(&cfg)?;
    let recovery_raw = parse_recovery_key(recovery_key.expose())
        .map_err(|_| AppError::Unauthorized("Invalid recovery key."))?;
    let recovery_kek = derive_recovery_kek_async(recovery_raw, cfg.recovery_salt, params).await?;
    let master = unwrap_master_key(&recovery_kek, &cfg.recovery_wrapped_master, "recovery")
        .map_err(|e| match e {
            crate::crypto::CryptoError::Decrypt | crate::crypto::CryptoError::InvalidLength(_) => {
                AppError::Unauthorized("Invalid recovery key.")
            }
            other => AppError::internal("unwrap master key with recovery", other),
        })?;
    drop(recovery_kek);
    if !verify_key_check(&master, &cfg.key_check) {
        return Err(AppError::internal(
            "master key check failed",
            "key check mismatch",
        ));
    }
    let new_salt = random_array::<SALT_LEN>()?;
    let new_kek = derive_kek_async(new_password.to_zeroizing_bytes(), new_salt, params).await?;
    let new_wrapped = wrap_master_key(&new_kek, &master, "password")?;
    drop(new_kek);
    let now = unix_secs();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE encryption_config
         SET password_salt = ?, password_wrapped_master = ?, updated_at = ?
         WHERE id = 1 AND key_version = ?",
    )
    .bind(new_salt.to_vec())
    .bind(&new_wrapped)
    .bind(now)
    .bind(cfg.key_version)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE users SET password_changed_at = ?, updated_at = ? WHERE id = 1")
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    vault.set_master(&master);
    Ok(())
}

/// Rotate the vault master key without re-encrypting any media blobs:
/// re-wraps every file DEK, re-encrypts encrypted names with the new name key,
/// replaces the password slot, and generates a new recovery key. Transactional:
/// on any failure the old configuration and old in-memory key remain active.
pub async fn rotate_master_key(
    pool: &SqlitePool,
    vault: &Vault,
    password: &SecretString,
) -> Result<RotationResult, AppError> {
    let (cfg, old_master) = verify_current_password(pool, vault, password).await?;
    let params = kdf_from_config(&cfg)?;
    let new_master = generate_master_key()?;
    let new_recovery_key = generate_recovery_key()?;
    let new_recovery_raw = parse_recovery_key(&new_recovery_key)?;
    let new_password_salt = random_array::<SALT_LEN>()?;
    let new_recovery_salt = random_array::<SALT_LEN>()?;

    let new_password_kek =
        derive_kek_async(password.to_zeroizing_bytes(), new_password_salt, params).await?;
    let new_password_wrapped = wrap_master_key(&new_password_kek, &new_master, "password")?;
    drop(new_password_kek);
    let new_recovery_kek =
        derive_recovery_kek_async(Zeroizing::new(*new_recovery_raw), new_recovery_salt, params)
            .await?;
    let new_recovery_wrapped = wrap_master_key(&new_recovery_kek, &new_master, "recovery")?;
    drop(new_recovery_kek);
    let new_key_check = make_key_check(&new_master)?;
    let new_key_version = cfg.key_version + 1;
    let now = unix_secs();

    let mut tx = pool.begin().await?;

    // Re-wrap existing file DEKs (media chunks stay untouched).
    let file_keys: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT file_id, wrapped_dek FROM file_keys")
            .fetch_all(&mut *tx)
            .await?;
    for (file_id, wrapped) in file_keys {
        let dek = unwrap_dek(&old_master, &file_id, &wrapped)
            .map_err(|e| AppError::internal("rotate unwrap file key", e))?;
        let re_wrapped = wrap_dek(&new_master, &file_id, &dek)
            .map_err(|e| AppError::internal("rotate wrap file key", e))?;
        sqlx::query("UPDATE file_keys SET wrapped_dek = ?, key_version = ? WHERE file_id = ?")
            .bind(&re_wrapped)
            .bind(new_key_version)
            .bind(&file_id)
            .execute(&mut *tx)
            .await?;
    }

    // Re-encrypt folder names with the new master-derived name key.
    let folders: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, name_enc FROM folders")
        .fetch_all(&mut *tx)
        .await?;
    for (id, enc) in folders {
        let name = keys::decrypt_name(&old_master, "folder", &id, &enc)
            .map_err(|e| AppError::internal("rotate decrypt folder name", e))?;
        let new_enc = keys::encrypt_name(&new_master, "folder", &id, &name)
            .map_err(|e| AppError::internal("rotate encrypt folder name", e))?;
        sqlx::query("UPDATE folders SET name_enc = ? WHERE id = ?")
            .bind(&new_enc)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
    }

    // Re-encrypt file names.
    let files: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, name_enc FROM files")
        .fetch_all(&mut *tx)
        .await?;
    for (id, enc) in files {
        let name = keys::decrypt_name(&old_master, "file", &id, &enc)
            .map_err(|e| AppError::internal("rotate decrypt file name", e))?;
        let new_enc = keys::encrypt_name(&new_master, "file", &id, &name)
            .map_err(|e| AppError::internal("rotate encrypt file name", e))?;
        sqlx::query("UPDATE files SET name_enc = ? WHERE id = ?")
            .bind(&new_enc)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
    }

    // Re-encrypt pending upload names and re-wrap their DEKs.
    let uploads: Vec<(String, String, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT id, file_id, name_enc, wrapped_dek FROM upload_sessions")
            .fetch_all(&mut *tx)
            .await?;
    for (id, file_id, enc, wrapped) in uploads {
        let name = keys::decrypt_name(&old_master, "file", &file_id, &enc)
            .map_err(|e| AppError::internal("rotate decrypt upload name", e))?;
        let new_enc = keys::encrypt_name(&new_master, "file", &file_id, &name)
            .map_err(|e| AppError::internal("rotate encrypt upload name", e))?;
        let dek = unwrap_dek(&old_master, &file_id, &wrapped)
            .map_err(|e| AppError::internal("rotate unwrap upload key", e))?;
        let re_wrapped = wrap_dek(&new_master, &file_id, &dek)
            .map_err(|e| AppError::internal("rotate wrap upload key", e))?;
        sqlx::query(
            "UPDATE upload_sessions SET name_enc = ?, wrapped_dek = ?, key_version = ? WHERE id = ?",
        )
        .bind(&new_enc)
        .bind(&re_wrapped)
        .bind(new_key_version)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    }

    // Update key slots last with optimistic concurrency on key_version.
    let result = sqlx::query(
        "UPDATE encryption_config
         SET password_salt = ?, password_wrapped_master = ?,
             recovery_salt = ?, recovery_wrapped_master = ?,
             key_check = ?, key_version = ?, updated_at = ?
         WHERE id = 1 AND key_version = ?",
    )
    .bind(new_password_salt.to_vec())
    .bind(&new_password_wrapped)
    .bind(new_recovery_salt.to_vec())
    .bind(&new_recovery_wrapped)
    .bind(&new_key_check)
    .bind(new_key_version)
    .bind(now)
    .bind(cfg.key_version)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "Key configuration changed concurrently; rotation was aborted.".into(),
        ));
    }
    tx.commit().await?;
    vault.set_master(&new_master);
    Ok(RotationResult {
        recovery_key: new_recovery_key,
        key_version: new_key_version,
    })
}

/// Export only wrapped key slots and public KDF parameters for offline backup.
/// Never includes the password, recovery key, or unwrapped keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataBackup {
    pub format: String,
    pub version: u32,
    pub format_version: u16,
    pub vault_id: String,
    pub kdf_opslimit: u64,
    pub kdf_memlimit: u64,
    pub password_salt: String,
    pub password_wrapped_master: String,
    pub recovery_salt: String,
    pub recovery_wrapped_master: String,
    pub key_check: String,
    pub key_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn export_metadata_backup(pool: &SqlitePool) -> Result<MetadataBackup, AppError> {
    let cfg = load_config(pool).await?.ok_or(AppError::SetupRequired)?;
    Ok(MetadataBackup {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        format_version: cfg.format_version as u16,
        vault_id: cfg.vault_id,
        kdf_opslimit: cfg.kdf_opslimit as u64,
        kdf_memlimit: cfg.kdf_memlimit as u64,
        password_salt: STANDARD.encode(cfg.password_salt),
        password_wrapped_master: STANDARD.encode(&cfg.password_wrapped_master),
        recovery_salt: STANDARD.encode(cfg.recovery_salt),
        recovery_wrapped_master: STANDARD.encode(&cfg.recovery_wrapped_master),
        key_check: STANDARD.encode(&cfg.key_check),
        key_version: cfg.key_version,
        created_at: cfg.created_at,
        updated_at: cfg.updated_at,
    })
}

fn decode_backup_field(field: &str, value: &str) -> Result<Vec<u8>, AppError> {
    STANDARD.decode(value.as_bytes()).map_err(|_| {
        AppError::BadRequest(format!(
            "Invalid metadata backup: {field} is not valid base64."
        ))
    })
}

/// Restore an encryption-metadata backup into a *fresh* database (no existing
/// encryption config or user), verify the password against the wrapped master
/// key, create the admin row, and unlock the vault. Full media restore uses the
/// backup/restore scripts which copy database + blobs together.
pub async fn import_metadata_backup(
    pool: &SqlitePool,
    vault: &Vault,
    backup: &MetadataBackup,
    password: &SecretString,
) -> Result<(), AppError> {
    if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
        return Err(AppError::BadRequest(
            "Unsupported encryption metadata backup format or version.".into(),
        ));
    }
    if backup.format_version != FORMAT_VERSION {
        return Err(AppError::BadRequest(format!(
            "Backup uses unsupported encryption format version {}.",
            backup.format_version
        )));
    }
    if is_initialized(pool).await? {
        return Err(AppError::Conflict("Vault is already initialized.".into()));
    }
    let password_salt_v = decode_backup_field("password_salt", &backup.password_salt)?;
    let recovery_salt_v = decode_backup_field("recovery_salt", &backup.recovery_salt)?;
    let password_wrapped =
        decode_backup_field("password_wrapped_master", &backup.password_wrapped_master)?;
    let recovery_wrapped =
        decode_backup_field("recovery_wrapped_master", &backup.recovery_wrapped_master)?;
    let key_check = decode_backup_field("key_check", &backup.key_check)?;
    validate_backup_field_len("password_salt", &password_salt_v, SALT_LEN)?;
    validate_backup_field_len("recovery_salt", &recovery_salt_v, SALT_LEN)?;
    validate_backup_field_len(
        "password_wrapped_master",
        &password_wrapped,
        crate::crypto::NONCE_LEN + KEY_LEN + crate::crypto::TAG_LEN,
    )?;
    validate_backup_field_len(
        "recovery_wrapped_master",
        &recovery_wrapped,
        crate::crypto::NONCE_LEN + KEY_LEN + crate::crypto::TAG_LEN,
    )?;
    validate_backup_field_len(
        "key_check",
        &key_check,
        crate::crypto::NONCE_LEN + KEY_LEN + crate::crypto::TAG_LEN,
    )?;
    let password_salt = bytes_to_salt(&password_salt_v)?;
    let recovery_salt = bytes_to_salt(&recovery_salt_v)?;
    let params = KdfParams {
        opslimit: backup.kdf_opslimit,
        memlimit: usize::try_from(backup.kdf_memlimit).map_err(|_| {
            AppError::BadRequest("Invalid metadata backup: kdf_memlimit out of range.".into())
        })?,
    };
    let kek = derive_kek_async(password.to_zeroizing_bytes(), password_salt, params).await?;
    let master = unwrap_master_key(&kek, &password_wrapped, "password").map_err(|e| match e {
        crate::crypto::CryptoError::Decrypt | crate::crypto::CryptoError::InvalidLength(_) => {
            AppError::Unauthorized("Invalid password.")
        }
        other => AppError::internal("unwrap backup master key", other),
    })?;
    drop(kek);
    if !verify_key_check(&master, &key_check) {
        return Err(AppError::internal(
            "master key check failed",
            "backup key check mismatch",
        ));
    }
    let now = unix_secs();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO users (id, username, created_at, updated_at, password_changed_at)
         VALUES (1, 'admin', ?, ?, ?)",
    )
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO encryption_config
         (id, format_version, vault_id, kdf_opslimit, kdf_memlimit,
          password_salt, password_wrapped_master, recovery_salt, recovery_wrapped_master,
          key_check, key_version, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(backup.format_version as i64)
    .bind(&backup.vault_id)
    .bind(backup.kdf_opslimit as i64)
    .bind(backup.kdf_memlimit as i64)
    .bind(password_salt.to_vec())
    .bind(&password_wrapped)
    .bind(recovery_salt.to_vec())
    .bind(&recovery_wrapped)
    .bind(&key_check)
    .bind(backup.key_version)
    .bind(backup.created_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    vault.set_master(&master);
    Ok(())
}

/// Helper used by tests and callers that need to verify a recovery key without
/// changing state: derives from the recovery slot and checks the master key.
pub async fn verify_recovery_key(
    pool: &SqlitePool,
    recovery_key: &SecretString,
) -> Result<bool, AppError> {
    let cfg = load_config(pool).await?.ok_or(AppError::SetupRequired)?;
    let params = kdf_from_config(&cfg)?;
    let raw = match parse_recovery_key(recovery_key.expose()) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let kek = derive_recovery_kek_async(raw, cfg.recovery_salt, params).await?;
    let master = match unwrap_master_key(&kek, &cfg.recovery_wrapped_master, "recovery") {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    Ok(verify_key_check(&master, &cfg.key_check))
}
