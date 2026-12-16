//! Non-interactive provisioning used by the one-line installer.
//!
//! `amo-vault --init` creates the vault with a generated password, adds one or
//! more media libraries, scans them, and prints the credentials. It exists so a
//! fresh install needs no browser round-trip: the installer can hand the user a
//! URL and a password instead of a setup wizard.
//!
//! It refuses to touch an already-initialized vault, so running it twice is
//! harmless and never overwrites an existing password or recovery key.

use std::sync::Arc;

use crate::error::AppError;
use crate::libraries;
use crate::models::SecretString;
use crate::state::AppState;
use crate::vault;

/// Result of a successful provisioning run, printed by the caller.
pub struct Provisioned {
    pub password: String,
    pub recovery_key: String,
    pub libraries: Vec<ProvisionedLibrary>,
}

pub struct ProvisionedLibrary {
    pub name: String,
    pub path: String,
    pub files: i64,
    pub folders: i64,
    pub bytes: i64,
}

/// 24 random characters from an unambiguous alphabet. Roughly 118 bits, which
/// is far beyond what a password hash can be attacked at, while staying
/// typeable on a phone.
pub fn generate_password() -> Result<String, AppError> {
    // No 0/O/o, 1/I/i or l: all of them are easy to misread when a password is
    // copied from a terminal by hand.
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(28);
    let mut count = 0usize;
    // Rejection sampling: `256 % 54 != 0`, so a plain modulo would favour the
    // first 40 characters. Drawing until every byte is in range keeps all 54
    // characters equally likely.
    let limit = (256 / ALPHABET.len()) * ALPHABET.len();
    const BUF_LEN: usize = 32;
    while count < 24 {
        let raw = crate::crypto::random_bytes(BUF_LEN)?;
        for byte in raw {
            if (byte as usize) >= limit {
                continue;
            }
            if count > 0 && count % 6 == 0 {
                out.push('-');
            }
            out.push(ALPHABET[(byte as usize) % ALPHABET.len()] as char);
            count += 1;
            if count == 24 {
                break;
            }
        }
    }
    Ok(out)
}

/// Create the vault if needed, then register and scan `library_paths`.
///
/// `password` is used when supplied (an operator passing `--password`), and
/// generated otherwise. Either way the caller must show it to the user, because
/// it is not stored anywhere in plaintext.
pub async fn provision(
    state: &Arc<AppState>,
    password: Option<String>,
    library_paths: &[String],
) -> Result<Provisioned, AppError> {
    if vault::is_initialized(&state.pool).await? {
        return Err(AppError::Conflict(
            "This vault is already set up. Use the web UI to sign in.".into(),
        ));
    }

    let password = match password {
        Some(p) => p,
        None => generate_password()?,
    };
    let secret = SecretString::new(password.clone());
    let created = vault::setup(&state.pool, &state.vault, &secret, state.config.kdf_params).await?;

    let mut provisioned = Vec::new();
    for (index, path) in library_paths.iter().enumerate() {
        // A friendly default name derived from the directory, so the UI has
        // something meaningful to show before the user renames anything.
        let name = std::path::Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("Library {}", index + 1));

        match libraries::add_library(state, &name, path, false).await {
            Ok(library) => {
                let library_id = library.id.clone();
                // Scanning is read-only and best-effort: a scan failure must not
                // fail provisioning, because the library is still usable and the
                // UI can rescan later.
                if let Err(e) = libraries::scan_library(Arc::clone(state), library_id.clone()).await
                {
                    tracing::warn!(library = %library_id, error = %e, "initial scan failed");
                }
                let row: Option<(i64, i64, i64)> = sqlx::query_as(
                    "SELECT file_count, folder_count, total_bytes FROM libraries WHERE id = ?",
                )
                .bind(&library_id)
                .fetch_optional(&state.pool)
                .await?;
                let (files, folders, bytes) = row.unwrap_or((0, 0, 0));
                provisioned.push(ProvisionedLibrary {
                    name,
                    path: path.clone(),
                    files,
                    folders,
                    bytes,
                });
            }
            Err(AppError::Conflict(message)) if message.contains("already configured") => {
                tracing::info!(path = %path, "library already configured, skipping");
            }
            Err(e) => {
                // Report the path so the operator can fix permissions, but keep
                // the vault that was just created.
                tracing::warn!(path = %path, error = %e, "could not add library");
            }
        }
    }

    Ok(Provisioned {
        password,
        recovery_key: created.recovery_key.to_string(),
        libraries: provisioned,
    })
}
