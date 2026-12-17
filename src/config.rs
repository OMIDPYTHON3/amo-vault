//! Environment-driven configuration with safe defaults for low-power ARM64.

use std::path::PathBuf;

use crate::crypto::keys::KdfParams;

#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Application data directory holding SQLite and the storage pointer.
    pub data_dir: PathBuf,
    /// Default/initial storage directory for encrypted blobs (if no pointer
    /// file exists in data_dir yet).
    pub storage_dir_initial: PathBuf,
    /// Built frontend directory (optional; API-only when absent).
    pub web_dir: Option<PathBuf>,
    /// Default bind address if not overridden in persisted settings.
    pub bind_default: String,
    /// Send `Secure` attribute on the session cookie (enable behind HTTPS).
    pub cookie_secure: bool,
    /// Optional explicit FFmpeg/FFprobe paths from environment.
    pub ffmpeg_path_env: Option<String>,
    pub ffprobe_path_env: Option<String>,
    /// KDF parameters for new key slots / verification.
    pub kdf_params: KdfParams,
    /// Allow serving without a built frontend directory (tests/dev).
    pub log_env: String,
    /// Root directory holding the per-disk mount points. Must be a real
    /// directory owned by the service account; each disk gets a direct child.
    pub mounts_dir: PathBuf,
    /// Default directory offered in the UI when creating an image file. The
    /// user may still pick any absolute path the service account can write.
    pub disks_dir: PathBuf,
    /// Unix socket of the privileged disk helper (None = direct, unconfined).
    pub disk_helper_socket: Option<PathBuf>,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("AMO_VAULT_DATA_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data"));
        let storage_dir_initial = std::env::var("AMO_VAULT_STORAGE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("storage"));
        let web_dir = std::env::var("AMO_VAULT_WEB_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let bind_default = std::env::var("AMO_VAULT_BIND")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1:8090".to_string());
        let cookie_secure = matches!(
            std::env::var("AMO_VAULT_COOKIE_SECURE").ok().as_deref(),
            Some("1") | Some("true") | Some("TRUE") | Some("yes")
        );
        let ffmpeg_path_env = std::env::var("AMO_VAULT_FFMPEG")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let ffprobe_path_env = std::env::var("AMO_VAULT_FFPROBE")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let log_env = std::env::var("RUST_LOG")
            .unwrap_or_else(|_| "amo_vault=info,tower_http=warn".to_string());
        let mounts_dir = std::env::var("AMO_VAULT_MOUNTS_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/srv/amo-vault/disks"));
        let disks_dir = std::env::var("AMO_VAULT_DISKS_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/srv/amo-vault/images"));
        let disk_helper_socket = std::env::var("AMO_VAULT_DISK_HELPER_SOCKET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let default = PathBuf::from("/run/amo-vault/disk-helper.sock");
                if default.exists() {
                    Some(default)
                } else {
                    None
                }
            });
        Self {
            data_dir,
            storage_dir_initial,
            web_dir,
            bind_default,
            cookie_secure,
            ffmpeg_path_env,
            ffprobe_path_env,
            kdf_params: KdfParams::DEFAULT,
            log_env,
            mounts_dir,
            disks_dir,
            disk_helper_socket,
        }
    }

    pub fn for_tests(data_dir: PathBuf, storage_dir: PathBuf) -> Self {
        let mounts_dir = data_dir.join("mounts");
        let disks_dir = data_dir.join("images");
        Self {
            data_dir,
            storage_dir_initial: storage_dir,
            web_dir: None,
            bind_default: "127.0.0.1:0".to_string(),
            cookie_secure: false,
            ffmpeg_path_env: None,
            ffprobe_path_env: None,
            kdf_params: KdfParams::TEST,
            log_env: "amo_vault=warn".to_string(),
            mounts_dir,
            disks_dir,
            disk_helper_socket: None,
        }
    }
}
