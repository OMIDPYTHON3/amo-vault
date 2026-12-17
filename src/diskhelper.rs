//! Client for the privileged disk helper (or direct fallback in unconfined
//! development/test runs).
//!
//! The hardened server unit runs in a private mount namespace without
//! privileges, so loop attach / mount / unmount go through
//! `amo-vault-disk-helper` over a unix socket. When no helper socket is
//! configured (`AMO_VAULT_DISK_HELPER_SOCKET` unset and the default socket
//! absent) the same operations are attempted directly, which works for tests
//! and for a server started manually as root.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::AppConfig;
use crate::diskops::{self, DiskOpError, DiskOpResult};

/// Result of a helper capability probe.
#[derive(Debug, Clone, Copy)]
pub struct HelperStatus {
    pub available: bool,
    pub loop_available: bool,
    pub ext4_available: bool,
}

const HELPER_TIMEOUT: Duration = Duration::from_secs(120);

fn helper_call(config: &AppConfig, request: &Value) -> DiskOpResult<Value> {
    let Some(socket) = config.disk_helper_socket.as_ref() else {
        return Err(DiskOpError::unsupported("No disk helper is configured."));
    };
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        DiskOpError::unsupported(format!(
            "The privileged disk helper is not reachable ({}). Start the \
             amo-vault-disk-helper service so virtual disks can be mounted.",
            e.kind()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(HELPER_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HELPER_TIMEOUT));
    let mut line = serde_json::to_vec(request)
        .map_err(|e| DiskOpError::Invalid(format!("Invalid helper request: {e}")))?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .map_err(|e| DiskOpError::io("send request to disk helper", e))?;
    let _ = stream.flush();
    let mut reply_line = String::new();
    let mut reader = BufReader::new(&stream);
    reader
        .read_line(&mut reply_line)
        .map_err(|e| DiskOpError::io("read reply from disk helper", e))?;
    if reply_line.is_empty() {
        return Err(DiskOpError::unsupported(
            "The disk helper closed the connection without replying.".to_string(),
        ));
    }
    let reply: Value = serde_json::from_str(&reply_line)
        .map_err(|_| DiskOpError::unsupported("The disk helper returned an invalid reply."))?;
    if reply.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(reply);
    }
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Disk helper request failed.")
        .to_string();
    let kind = reply.get("kind").and_then(Value::as_str).unwrap_or("io");
    Err(match kind {
        "invalid" => DiskOpError::Invalid(message),
        "unsupported" | "protocol" => DiskOpError::Unsupported(message),
        "invalid_image" => DiskOpError::InvalidImage(message),
        "busy" => DiskOpError::Busy(message),
        _ => DiskOpError::Unsupported(message),
    })
}

/// Probe the helper (or the local environment when there is no helper).
pub fn status(config: &AppConfig) -> HelperStatus {
    if config.disk_helper_socket.is_some() {
        match helper_call(config, &json!({"action": "ping"})) {
            Ok(reply) => {
                return HelperStatus {
                    available: true,
                    loop_available: reply
                        .get("loop_available")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    ext4_available: reply
                        .get("ext4_available")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                }
            }
            Err(_) => {
                return HelperStatus {
                    available: false,
                    loop_available: false,
                    ext4_available: diskops::filesystem_supported(),
                }
            }
        }
    }
    HelperStatus {
        available: diskops::is_effective_root(),
        loop_available: diskops::loop_available(),
        ext4_available: diskops::filesystem_supported(),
    }
}

/// Find the loop device currently backing `image`, if any.
pub fn loop_for_image(config: &AppConfig, image: &Path) -> DiskOpResult<Option<String>> {
    if config.disk_helper_socket.is_some() {
        let image_str = image
            .to_str()
            .ok_or_else(|| DiskOpError::invalid("Image path is not valid UTF-8."))?;
        let reply = helper_call(config, &json!({"action": "status", "image": image_str}))?;
        return Ok(reply
            .get("device")
            .and_then(Value::as_str)
            .map(str::to_string));
    }
    diskops::find_loop_for_image(image)
}

/// Attach the image to a loop device and mount it read-write at `mountpoint`.
pub fn mount(
    config: &AppConfig,
    mount_root: &Path,
    image: &Path,
    mountpoint: &Path,
) -> DiskOpResult<String> {
    if config.disk_helper_socket.is_some() {
        let (Some(image_str), Some(root_str), Some(mp_str)) =
            (image.to_str(), mount_root.to_str(), mountpoint.to_str())
        else {
            return Err(DiskOpError::invalid("Disk paths must be valid UTF-8."));
        };
        let reply = helper_call(
            config,
            &json!({
                "action": "mount",
                "image": image_str,
                "mount_root": root_str,
                "mountpoint": mp_str,
            }),
        )?;
        return reply
            .get("device")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                DiskOpError::unsupported("The disk helper did not return a loop device.")
            });
    }
    // Direct fallback (unconfined development run / tests).
    diskops::validate_image_path_components(image)?;
    diskops::validate_ext_image(image)?;
    diskops::ensure_mount_dir(mount_root, mountpoint)?;
    diskops::validate_mount_point(mount_root, mountpoint)?;
    if diskops::is_mounted_at(mountpoint) {
        return Err(DiskOpError::Busy(
            "Something is already mounted at this mount point.".to_string(),
        ));
    }
    let device = diskops::attach_loop(image)?;
    if let Err(e) = diskops::mount_ext4(mount_root, &device, mountpoint) {
        let _ = diskops::detach_loop(&device);
        return Err(e);
    }
    if diskops::is_effective_root() {
        // SAFETY: geteuid/getegid have no failure mode.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if let Err(e) = diskops::set_mount_owner(mountpoint, uid, gid) {
            let _ = diskops::unmount(mount_root, mountpoint, false);
            let _ = diskops::detach_loop(&device);
            return Err(e);
        }
    }
    Ok(device)
}

/// Sync, unmount and detach the loop device for a disk.
pub fn unmount(
    config: &AppConfig,
    mount_root: &Path,
    mountpoint: &Path,
    device: Option<&str>,
    image: &Path,
    lazy: bool,
) -> DiskOpResult<()> {
    if config.disk_helper_socket.is_some() {
        let (Some(root_str), Some(mp_str)) = (mount_root.to_str(), mountpoint.to_str()) else {
            return Err(DiskOpError::invalid("Disk paths must be valid UTF-8."));
        };
        helper_call(
            config,
            &json!({
                "action": "unmount",
                "mount_root": root_str,
                "mountpoint": mp_str,
                "device": device,
                "image": image.to_str(),
                "lazy": lazy,
            }),
        )?;
        return Ok(());
    }
    if diskops::is_mounted_at(mountpoint) {
        diskops::sync_filesystems();
        diskops::unmount(mount_root, mountpoint, lazy)?;
    }
    let target = match device {
        Some(device) => Some(device.to_string()),
        None => diskops::find_loop_for_image(image).unwrap_or(None),
    };
    if let Some(device) = target {
        diskops::detach_loop(&device)?;
    }
    Ok(())
}
