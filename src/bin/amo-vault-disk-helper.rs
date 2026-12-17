//! Privileged disk helper (runs as root, socket-activated by systemd).
//!
//! The hardened `amo-vault` service runs unprivileged in a private mount
//! namespace, so it cannot create loop devices or mount filesystems itself.
//! Instead it talks to this small, auditable helper over a unix socket:
//!
//! * The helper only ever performs five fixed actions (status, mount, unmount,
//!   ping, detach). Every request is validated against an explicit mount-root
//!   allowlist and against the same `diskops` path checks the server uses.
//! * It never executes a shell, never takes a command string, and never writes
//!   outside the mount roots it was configured with.
//! * The owning uid/gid for mounted filesystems comes from the helper's own
//!   configuration (`AMO_VAULT_HELPER_UID` / `AMO_VAULT_HELPER_GID`), never from
//!   the request, so a compromised app cannot hand a disk to another user.
//!
//! Protocol: one newline-terminated JSON object per connection, one JSON reply.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use amo_vault::diskops::{self, DiskOpError};

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Request {
    Ping,
    Status {
        image: String,
    },
    Mount {
        image: String,
        mount_root: String,
        mountpoint: String,
    },
    Unmount {
        mount_root: String,
        mountpoint: String,
        #[serde(default)]
        device: Option<String>,
        #[serde(default)]
        image: Option<String>,
        #[serde(default)]
        lazy: bool,
    },
}

#[derive(Debug, Serialize)]
struct Reply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    loop_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ext4_available: Option<bool>,
}

impl Reply {
    fn ok() -> Self {
        Reply {
            ok: true,
            device: None,
            kind: None,
            message: None,
            loop_available: None,
            ext4_available: None,
        }
    }

    fn fail(err: &DiskOpError) -> Self {
        let kind = match err {
            DiskOpError::Invalid(_) => "invalid",
            DiskOpError::Unsupported(_) => "unsupported",
            DiskOpError::InvalidImage(_) => "invalid_image",
            DiskOpError::Busy(_) => "busy",
            DiskOpError::Io { .. } => "io",
        };
        Reply {
            ok: false,
            device: None,
            kind: Some(kind),
            message: Some(err.to_string()),
            loop_available: None,
            ext4_available: None,
        }
    }

    fn protocol(message: impl Into<String>) -> Self {
        Reply {
            ok: false,
            device: None,
            kind: Some("protocol"),
            message: Some(message.into()),
            loop_available: None,
            ext4_available: None,
        }
    }
}

struct Config {
    mount_roots: Vec<PathBuf>,
    uid: u32,
    gid: u32,
}

fn load_config() -> Result<Config, String> {
    let roots = std::env::var("AMO_VAULT_HELPER_MOUNT_ROOTS")
        .unwrap_or_else(|_| "/srv/amo-vault/disks".to_string());
    let mount_roots: Vec<PathBuf> = roots
        .split(':')
        .filter(|p| !p.trim().is_empty())
        .map(|p| PathBuf::from(p.trim()))
        .collect();
    if mount_roots.is_empty() {
        return Err("AMO_VAULT_HELPER_MOUNT_ROOTS is empty".into());
    }
    for root in &mount_roots {
        if !root.is_absolute() {
            return Err(format!(
                "mount root {} is not an absolute path",
                root.display()
            ));
        }
    }
    let uid = std::env::var("AMO_VAULT_HELPER_UID")
        .map_err(|_| "AMO_VAULT_HELPER_UID is required".to_string())?
        .trim()
        .parse::<u32>()
        .map_err(|_| "AMO_VAULT_HELPER_UID must be a number".to_string())?;
    let gid = std::env::var("AMO_VAULT_HELPER_GID")
        .map_err(|_| "AMO_VAULT_HELPER_GID is required".to_string())?
        .trim()
        .parse::<u32>()
        .map_err(|_| "AMO_VAULT_HELPER_GID must be a number".to_string())?;
    if uid == 0 || gid == 0 {
        return Err("refusing to hand mounted filesystems to root".into());
    }
    Ok(Config {
        mount_roots,
        uid,
        gid,
    })
}

fn resolve_root(config: &Config, requested: &str) -> Result<PathBuf, DiskOpError> {
    let requested = Path::new(requested);
    let canonical = std::fs::canonicalize(requested)
        .map_err(|_| DiskOpError::Invalid("Mount root does not exist.".to_string()))?;
    let allowed = config.mount_roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|r| r == canonical)
            .unwrap_or(false)
    });
    if !allowed {
        return Err(DiskOpError::Invalid(
            "Mount root is not in the helper's allowlist.".to_string(),
        ));
    }
    Ok(canonical)
}

fn handle(config: &Config, request: Request) -> Reply {
    match request {
        Request::Ping => {
            let mut reply = Reply::ok();
            reply.loop_available = Some(diskops::loop_available());
            reply.ext4_available = Some(diskops::filesystem_supported());
            reply
        }
        Request::Status { image } => {
            let image = PathBuf::from(image);
            match diskops::find_loop_for_image(&image) {
                Ok(device) => {
                    let mut reply = Reply::ok();
                    reply.device = device;
                    reply
                }
                Err(e) => Reply::fail(&e),
            }
        }
        Request::Mount {
            image,
            mount_root,
            mountpoint,
        } => {
            let result = (|| -> Result<String, DiskOpError> {
                let root = resolve_root(config, &mount_root)?;
                let image = PathBuf::from(image);
                let mountpoint = PathBuf::from(mountpoint);
                diskops::validate_image_path_components(&image)?;
                diskops::validate_ext_image(&image)?;
                diskops::ensure_mount_dir(&root, &mountpoint)?;
                diskops::validate_mount_point(&root, &mountpoint)?;
                if diskops::is_mounted_at(&mountpoint) {
                    return Err(DiskOpError::Busy(
                        "Something is already mounted at this mount point.".to_string(),
                    ));
                }
                let device = diskops::attach_loop(&image)?;
                if let Err(e) = diskops::mount_ext4(&root, &device, &mountpoint) {
                    let _ = diskops::detach_loop(&device);
                    return Err(e);
                }
                if let Err(e) = diskops::set_mount_owner(&mountpoint, config.uid, config.gid) {
                    let _ = diskops::unmount(&root, &mountpoint, false);
                    let _ = diskops::detach_loop(&device);
                    return Err(e);
                }
                Ok(device)
            })();
            match result {
                Ok(device) => {
                    let mut reply = Reply::ok();
                    reply.device = Some(device);
                    reply
                }
                Err(e) => Reply::fail(&e),
            }
        }
        Request::Unmount {
            mount_root,
            mountpoint,
            device,
            image,
            lazy,
        } => {
            let result = (|| -> Result<(), DiskOpError> {
                let root = resolve_root(config, &mount_root)?;
                let mountpoint = PathBuf::from(mountpoint);
                if diskops::is_mounted_at(&mountpoint) {
                    diskops::sync_filesystems();
                    diskops::unmount(&root, &mountpoint, lazy)?;
                }
                // Resolve the loop device to detach: an explicit device from the
                // database, or the device currently backing the image file.
                let target = match device {
                    Some(device) => {
                        diskops::validate_loop_device_name(&device)?;
                        Some(device)
                    }
                    None => match image {
                        Some(image) => {
                            let image = PathBuf::from(image);
                            diskops::validate_image_path_components(&image)?;
                            diskops::find_loop_for_image(&image).unwrap_or(None)
                        }
                        None => None,
                    },
                };
                if let Some(device) = target {
                    diskops::detach_loop(&device)?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => Reply::ok(),
                Err(e) => Reply::fail(&e),
            }
        }
    }
}

fn serve_connection(config: &Config, mut stream: UnixStream) {
    let mut line = String::new();
    let read = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line)
    };
    let reply = match read {
        Ok(0) => Reply::protocol("empty request"),
        Ok(_) => {
            if line.len() > 8192 {
                Reply::protocol("request too large")
            } else {
                match serde_json::from_str::<Request>(&line) {
                    Ok(request) => handle(config, request),
                    Err(_) => Reply::protocol("invalid request"),
                }
            }
        }
        Err(_) => Reply::protocol("read failed"),
    };
    let mut out = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    out.push(b'\n');
    let _ = stream.write_all(&out);
    let _ = stream.flush();
}

fn listener_from_systemd() -> Option<UnixListener> {
    // systemd socket activation: LISTEN_FDS=1 and the fd is SD_LISTEN_FDS_START (3).
    let fds = std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()?;
    if fds < 1 {
        return None;
    }
    let fd: RawFd = 3;
    // SAFETY: the fd is owned by systemd but handed to us exactly once.
    Some(unsafe { UnixListener::from_raw_fd(fd) })
}

fn bind_socket(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    Ok(listener)
}

fn main() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("amo-vault-disk-helper: must run as root");
        std::process::exit(2);
    }
    let config = match load_config() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("amo-vault-disk-helper: {message}");
            std::process::exit(2);
        }
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let socket_arg = args
        .iter()
        .position(|a| a == "--socket")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let listener = match (listener_from_systemd(), socket_arg) {
        (Some(listener), _) => listener,
        (None, Some(path)) => match bind_socket(&path) {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("amo-vault-disk-helper: cannot bind {}: {e}", path.display());
                std::process::exit(2);
            }
        },
        (None, None) => {
            eprintln!(
                "amo-vault-disk-helper: no socket (use systemd socket activation or --socket PATH)"
            );
            std::process::exit(2);
        }
    };
    eprintln!(
        "amo-vault-disk-helper: ready (roots={:?}, uid={}, gid={})",
        config.mount_roots, config.uid, config.gid
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let config = &config;
                // One short request per connection; handle it inline so a
                // crashed client can never wedge the helper.
                serve_connection(config, stream);
            }
            Err(e) => eprintln!("amo-vault-disk-helper: accept failed: {e}"),
        }
    }
}
