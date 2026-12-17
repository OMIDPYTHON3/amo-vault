//! Low-level virtual disk operations.
//!
//! Everything here is deliberately small, auditable, and shell-free:
//!
//! * The image is always opened with `O_NOFOLLOW` and checked to be a regular
//!   file before it is attached to a loop device.
//! * The mount point is re-validated every time (real directory, not a
//!   symlink, inside the configured mount root).
//! * `/dev/loop-control` is opened and the loop device is chosen/configured
//!   with `LOOP_CTL_GET_FREE` / `LOOP_CONFIGURE` on a file descriptor we hold,
//!   never by parsing user input or building a shell command.
//! * The filesystem is format-checked with an ext2/3/4 superblock magic read
//!   from the image before a non-ext filesystem can be mounted.
//!
//! No user-controlled string ever reaches a shell, `Command` is only used with
//! fixed program names and validated argument vectors (never a string), and
//! every helper returns structured [`DiskOpError`] values so the API can map
//! them to clear, non-leaky messages.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Result of one low-level operation.
#[derive(Debug)]
pub enum DiskOpError {
    /// The caller asked for something invalid (bad path, overlap, ...).
    Invalid(String),
    /// The operation is not permitted in this environment (no privileges,
    /// missing device node, unsupported filesystem).
    Unsupported(String),
    /// The image is not a valid ext4 filesystem.
    InvalidImage(String),
    /// A loop device or mount point is already busy.
    Busy(String),
    /// A filesystem operation failed (ENOSPC, EIO, ...).
    Io {
        context: &'static str,
        err: io::Error,
    },
}

impl std::fmt::Display for DiskOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskOpError::Invalid(m) => write!(f, "{m}"),
            DiskOpError::Unsupported(m) => write!(f, "{m}"),
            DiskOpError::InvalidImage(m) => write!(f, "{m}"),
            DiskOpError::Busy(m) => write!(f, "{m}"),
            DiskOpError::Io { context, err } => write!(f, "{context}: {err}"),
        }
    }
}

impl DiskOpError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        DiskOpError::Invalid(msg.into())
    }
    pub fn unsupported(msg: impl Into<String>) -> Self {
        DiskOpError::Unsupported(msg.into())
    }
    pub fn io(context: &'static str, err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::PermissionDenied {
            DiskOpError::Unsupported(
                "The amo-vault service is not allowed to perform this disk operation. \
                 Check that the privileged disk helper is installed."
                    .to_string(),
            )
        } else {
            DiskOpError::Io { context, err }
        }
    }
}

pub type DiskOpResult<T> = Result<T, DiskOpError>;

/// Minimum image capacity accepted (64 MiB): ext4 needs room for its metadata
/// and a small journal, and tiny images lead to confusing "no space" errors.
pub const MIN_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
/// Hard upper bound so a typo (e.g. terabytes) cannot try to create an
/// enormous sparse file that later fills the host.
pub const MAX_CAPACITY_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024; // 16 TiB
/// ext4 superblock magic (little-endian `0xEF53`) lives at offset 1024 + 56.
const EXT_SUPERBLOCK_OFFSET: u64 = 1024;
const EXT_MAGIC_OFFSET: usize = 56;
const EXT_MAGIC: u16 = 0xEF53;
/// ext4 superblock size (bytes) — enough to read total/free block counts.
const EXT_SUPERBLOCK_LEN: usize = 1024;

// ---------------------------------------------------------------------------
// Filesystem capabilities
// ---------------------------------------------------------------------------

/// One entry from `/proc/filesystems`.
///
/// `/proc/filesystems` can be unreadable in a confined container even though
/// ext4 works fine. In that case fall back to checking that the e2fsprogs tools
/// are installed; the actual `mount(2)` still fails with a clear message if the
/// kernel really lacks ext4.
pub fn filesystem_supported() -> bool {
    match std::fs::read_to_string("/proc/filesystems") {
        Ok(text) => text.lines().any(|line| {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("nodev"), Some(fs)) => fs == "ext4",
                (Some(fs), None) => fs == "ext4",
                _ => false,
            }
        }),
        Err(_) => e2fsprogs_installed(),
    }
}

/// True when the standard ext4 userspace tools are on PATH.
pub fn e2fsprogs_installed() -> bool {
    ["mkfs.ext4", "e2fsck", "resize2fs"].iter().all(|tool| {
        let Ok(path) = std::env::var("PATH") else {
            return false;
        };
        path.split(':')
            .any(|dir| !dir.is_empty() && Path::new(dir).join(tool).is_file())
    })
}

/// Whether this process can use loop devices at all. Used to produce a clear
/// message instead of a raw EPERM when the service has no helper.
pub fn loop_available() -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop-control")
        .is_ok()
}

/// True when running with an effective uid of 0.
pub fn is_effective_root() -> bool {
    // SAFETY: geteuid has no side effects and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

// ---------------------------------------------------------------------------
// Capacity helpers
// ---------------------------------------------------------------------------

/// Round a capacity up to a 1 MiB boundary (ext4 block groups are 4 KiB, and
/// 1 MiB keeps loop/offset arithmetic simple).
pub fn round_capacity(bytes: u64) -> u64 {
    const STEP: u64 = 1024 * 1024;
    bytes.saturating_add(STEP - 1) / STEP * STEP
}

/// Free bytes on the filesystem that contains `path` (0 if unknown).
pub fn available_bytes(path: &Path) -> Option<u64> {
    crate::libraryfs::statvfs_for(path).map(|(_, available)| available)
}

/// Validate that `capacity` is within bounds and (when fully allocated) that
/// the filesystem containing `parent` has room. `allocation` is `"sparse"` or
/// `"full"`.
pub fn check_capacity(
    parent: &Path,
    capacity: u64,
    allocation: &str,
    overwrite_existing: bool,
    existing_len: Option<u64>,
) -> DiskOpResult<()> {
    if capacity < MIN_CAPACITY_BYTES {
        return Err(DiskOpError::Invalid(format!(
            "Capacity must be at least {}.",
            human_bytes(MIN_CAPACITY_BYTES)
        )));
    }
    if capacity > MAX_CAPACITY_BYTES {
        return Err(DiskOpError::Invalid(
            "Capacity is larger than the maximum supported image size.".to_string(),
        ));
    }
    if allocation != "sparse" && allocation != "full" {
        return Err(DiskOpError::Invalid(
            "Allocation must be 'sparse' or 'full'.".to_string(),
        ));
    }
    if allocation == "full" {
        // A reformat only writes metadata; the sparse extent is what makes a
        // "full" image actually occupy space, so only charge the growth.
        let already = if overwrite_existing {
            existing_len.unwrap_or(0).min(capacity)
        } else {
            0
        };
        let needed = capacity.saturating_sub(already);
        if let Some(available) = available_bytes(parent) {
            let margin = 64 * 1024 * 1024;
            if available < needed.saturating_add(margin) {
                return Err(DiskOpError::Invalid(format!(
                    "Not enough free disk space on the host for a fully allocated image: \
                     need {}, available {}.",
                    human_bytes(needed.saturating_add(margin)),
                    human_bytes(available)
                )));
            }
        }
    }
    Ok(())
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{:.0} {}", value, UNITS[unit])
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

// ---------------------------------------------------------------------------
// Image creation and formatting
// ---------------------------------------------------------------------------

/// Validate an image path for creation. The parent directory must already
/// exist as a real directory (not a symlink) and the path must end in a normal
/// filename component. Refuses to follow symlinks and refuses system dirs.
pub fn validate_image_path_components(path: &Path) -> DiskOpResult<()> {
    if !path.is_absolute() {
        return Err(DiskOpError::Invalid(
            "Image path must be absolute.".to_string(),
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| DiskOpError::Invalid("Image path has no file name.".to_string()))?;
    if file_name.is_empty() || file_name == "." || file_name == ".." || file_name.len() > 255 {
        return Err(DiskOpError::Invalid(
            "Image file name is invalid.".to_string(),
        ));
    }
    if file_name.contains('/') || file_name.contains('\\') || file_name.contains('\0') {
        return Err(DiskOpError::Invalid(
            "Image file name is invalid.".to_string(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| DiskOpError::Invalid("Image path has no parent directory.".to_string()))?;
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|_| DiskOpError::Invalid("Image folder does not exist.".to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DiskOpError::Invalid(
            "Image folder must be a real directory (not a symbolic link).".to_string(),
        ));
    }
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|e| DiskOpError::Invalid(format!("Cannot resolve image folder: {e}")))?;
    // Refuse obvious system directories. /mnt, /srv, /media, /home and app data
    // are all fine.
    const FORBIDDEN: &[&str] = &[
        "/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32",
        "/lib64", "/run",
    ];
    if FORBIDDEN.iter().any(|dir| {
        let dir = Path::new(dir);
        canonical_parent == dir || canonical_parent.starts_with(dir)
    }) {
        return Err(DiskOpError::Invalid(
            "Refusing to store a disk image inside a system directory.".to_string(),
        ));
    }
    Ok(())
}

/// Create (or truncate/reformat) the image file itself. Sparse uses `set_len`
/// (no blocks allocated); full uses `fallocate`. Refuses to overwrite an
/// existing path unless `overwrite_existing` is set; refuses symlinks always.
pub fn allocate_image(
    path: &Path,
    capacity: u64,
    allocation: &str,
    overwrite_existing: bool,
) -> DiskOpResult<()> {
    validate_image_path_components(path)?;
    let parent = path.parent().unwrap_or(Path::new("/"));
    let existing_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DiskOpError::Invalid(
                    "Refusing to use a symbolic link as a disk image.".to_string(),
                ));
            }
            if !meta.is_file() {
                return Err(DiskOpError::Invalid(
                    "The image path exists but is not a regular file.".to_string(),
                ));
            }
            if !overwrite_existing {
                return Err(DiskOpError::Invalid(format!(
                    "A file already exists at {}. Enable overwrite to replace it.",
                    path.display()
                )));
            }
            Some(meta)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(DiskOpError::io("inspect image path", e)),
    };
    check_capacity(
        parent,
        capacity,
        allocation,
        overwrite_existing,
        existing_meta.as_ref().map(|m| m.len()),
    )?;

    // Create the image. `create_new(true)` on a brand-new path makes the
    // no-overwrite guarantee atomic; when overwriting we open the existing file
    // without following a symlink (re-checked above).
    let file = if existing_meta.is_some() {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| DiskOpError::io("open existing image", e))?
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| DiskOpError::io("create image file", e))?
    };
    if allocation == "full" {
        // posix_fallocate allocates every block; fall back to a length extend
        // if the host filesystem does not support it (e.g. exFAT/FUSE).
        #[cfg(target_os = "linux")]
        {
            let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, capacity as libc::off_t) };
            if rc != 0 && rc != libc::EOPNOTSUPP && rc != libc::ENOSYS && rc != libc::EINVAL {
                let err = io::Error::from_raw_os_error(rc);
                if rc == libc::ENOSPC || rc == libc::EDQUOT {
                    return Err(DiskOpError::Invalid(
                        "Not enough free disk space on the host for a fully allocated image."
                            .to_string(),
                    ));
                }
                return Err(DiskOpError::io("allocate image blocks", err));
            }
            if rc != 0 {
                file.set_len(capacity)
                    .map_err(|e| DiskOpError::io("size image file", e))?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            file.set_len(capacity)
                .map_err(|e| DiskOpError::io("size image file", e))?;
        }
    } else {
        file.set_len(capacity)
            .map_err(|e| DiskOpError::io("size image file", e))?;
    }
    file.sync_all()
        .map_err(|e| DiskOpError::io("sync image file", e))?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Run `mkfs.ext4 -q -F -E nodiscard` on a path. The program is invoked with a
/// fixed argv vector (never a shell). `mkfs.ext4` only writes the filesystem
/// superblock/metadata to the regular file passed as its last argument.
pub fn format_ext4(path: &Path) -> DiskOpResult<()> {
    validate_image_path_components(path)?;
    let output = Command::new("mkfs.ext4")
        .arg("-q")
        .arg("-F")
        .arg("-E")
        .arg("nodiscard")
        .arg("-b")
        .arg("4096")
        .arg("-m")
        .arg("1")
        .arg("-L")
        .arg("amo-vault")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                DiskOpError::unsupported(
                    "mkfs.ext4 is not installed. Install e2fsprogs on the host.".to_string(),
                )
            } else {
                DiskOpError::io("run mkfs.ext4", e)
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().last().unwrap_or("mkfs.ext4 failed");
        return Err(DiskOpError::Invalid(format!(
            "Could not format the disk image as ext4: {detail}"
        )));
    }
    Ok(())
}

/// Read the filesystem size/free bytes from the ext4 superblock of an image or
/// block device. Returns `(block_size, total_blocks, free_blocks)`.
pub fn read_ext_superblock(path: &Path) -> DiskOpResult<(u64, u64, u64)> {
    let file = open_image_readonly(path)?;
    read_ext_superblock_from_file(&file)
}

fn read_ext_superblock_from_file(file: &File) -> DiskOpResult<(u64, u64, u64)> {
    use std::os::unix::fs::FileExt;
    let mut sb = [0u8; EXT_SUPERBLOCK_LEN];
    file.read_exact_at(&mut sb, EXT_SUPERBLOCK_OFFSET)
        .map_err(|e| DiskOpError::io("read ext superblock", e))?;
    let magic = u16::from_le_bytes([sb[EXT_MAGIC_OFFSET], sb[EXT_MAGIC_OFFSET + 1]]);
    if magic != EXT_MAGIC {
        return Err(DiskOpError::InvalidImage(
            "The image does not contain a valid ext4 filesystem.".to_string(),
        ));
    }
    let blocks_lo = u32::from_le_bytes([sb[4], sb[5], sb[6], sb[7]]) as u64;
    let log_block_size = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
    if log_block_size > 6 {
        return Err(DiskOpError::InvalidImage(
            "The ext4 superblock has an invalid block size.".to_string(),
        ));
    }
    let block_size = 1024u64 << log_block_size;
    let free_lo = u32::from_le_bytes([sb[12], sb[13], sb[14], sb[15]]) as u64;
    let blocks_hi = u32::from_le_bytes([sb[0x150], sb[0x151], sb[0x152], sb[0x153]]) as u64;
    let free_hi = u32::from_le_bytes([sb[0x158], sb[0x159], sb[0x15a], sb[0x15b]]) as u64;
    let blocks = if log_block_size >= 1 {
        blocks_lo | (blocks_hi << 32)
    } else {
        blocks_lo
    };
    let free = if log_block_size >= 1 {
        free_lo | (free_hi << 32)
    } else {
        free_lo
    };
    Ok((block_size, blocks, free))
}

/// Check that an image/block device starts with an ext4 superblock (or one of
/// its ext2/ext3 siblings — all share the same magic).
pub fn validate_ext_image(path: &Path) -> DiskOpResult<()> {
    match read_ext_superblock(path) {
        Ok(_) => Ok(()),
        Err(DiskOpError::InvalidImage(m)) => Err(DiskOpError::InvalidImage(m)),
        Err(DiskOpError::Io { context, err }) => {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                Err(DiskOpError::InvalidImage(
                    "The image is too small to contain a filesystem.".to_string(),
                ))
            } else {
                Err(DiskOpError::io(context, err))
            }
        }
        Err(other) => Err(other),
    }
}

fn open_image_readonly(path: &Path) -> DiskOpResult<File> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| DiskOpError::Invalid("Image file does not exist.".to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(DiskOpError::Invalid(
            "Refusing to use a symbolic link as a disk image.".to_string(),
        ));
    }
    if !meta.is_file() {
        return Err(DiskOpError::Invalid(
            "The image path is not a regular file.".to_string(),
        ));
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| DiskOpError::io("open image file", e))
}

fn open_image_rw(path: &Path) -> DiskOpResult<File> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| DiskOpError::Invalid("Image file does not exist.".to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(DiskOpError::Invalid(
            "Refusing to use a symbolic link as a disk image.".to_string(),
        ));
    }
    if !meta.is_file() {
        return Err(DiskOpError::Invalid(
            "The image path is not a regular file.".to_string(),
        ));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| DiskOpError::io("open image file", e))
}

// ---------------------------------------------------------------------------
// Loop devices (Linux ioctl, no shell)
// ---------------------------------------------------------------------------

const LOOP_CONTROL: &str = "/dev/loop-control";
const LOOP_CTL_GET_FREE: libc::c_ulong = 0x4C82;

#[repr(C)]
struct LoopInfo64 {
    lo_device: u64,
    lo_inode: u64,
    lo_rdevice: u64,
    lo_offset: u64,
    lo_sizelimit: u64,
    lo_number: u32,
    lo_encrypt_type: u32,
    lo_encrypt_key_size: u32,
    lo_flags: u32,
    lo_file_name: [u8; 64],
    lo_crypt_name: [u8; 64],
    lo_encrypt_key: [u8; 32],
    lo_init: [u64; 2],
}

impl Default for LoopInfo64 {
    fn default() -> Self {
        // SAFETY: all fields are plain integers/byte arrays; zero is a valid
        // "no loop info" value.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

impl Default for LoopConfig {
    fn default() -> Self {
        // SAFETY: all fields are plain integers/structs; zero is valid.
        unsafe { std::mem::zeroed() }
    }
}

const LOOP_CONFIGURE: libc::c_ulong = 0x4C0A;
const LOOP_CLR_FD: libc::c_ulong = 0x4C01;
const LOOP_SET_BLOCK_SIZE: libc::c_ulong = 0x4C09;
const LOOP_GET_STATUS64: libc::c_ulong = 0x4C05;
const LOOP_SET_FD: libc::c_ulong = 0x4C00;

fn open_loop_control() -> DiskOpResult<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(LOOP_CONTROL)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied || e.kind() == io::ErrorKind::NotFound {
                DiskOpError::unsupported(
                    "Loop devices are not available to the amo-vault service. \
                     Install the privileged disk helper or run the server with the required privileges."
                        .to_string(),
                )
            } else {
                DiskOpError::io("open loop-control", e)
            }
        })
}

fn get_free_loop_number(control: &File) -> DiskOpResult<u32> {
    // SAFETY: ioctl with LOOP_CTL_GET_FREE returns the next free loop index.
    let n = unsafe { libc::ioctl(control.as_raw_fd(), LOOP_CTL_GET_FREE) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENODEV) || err.raw_os_error() == Some(libc::EPERM) {
            return Err(DiskOpError::unsupported(
                "No free loop device is available.".to_string(),
            ));
        }
        return Err(DiskOpError::io("find a free loop device", err));
    }
    Ok(n as u32)
}

/// Status of one `/dev/loopN` device: whether it is bound to a file and which
/// inode/device that file has.
pub struct LoopStatus {
    pub device: String,
    pub backing_dev: u64,
    pub backing_inode: u64,
    pub flags: u32,
}

fn loop_status(device: &str) -> DiskOpResult<Option<LoopStatus>> {
    let file = match OpenOptions::new().read(true).open(device) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(DiskOpError::unsupported(
                "Loop devices are not readable by the amo-vault service.".to_string(),
            ))
        }
        Err(e) => return Err(DiskOpError::io("open loop device", e)),
    };
    let mut info = LoopInfo64::default();
    // SAFETY: LOOP_GET_STATUS64 writes a `struct loop_info64` into the buffer.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), LOOP_GET_STATUS64, &mut info) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(None);
        }
        return Err(DiskOpError::io("query loop device status", err));
    }
    Ok(Some(LoopStatus {
        device: device.to_string(),
        backing_dev: info.lo_device,
        backing_inode: info.lo_inode,
        flags: info.lo_flags,
    }))
}

/// Find an existing loop device already attached to the given image file
/// (identified by device+inode). Returns its device path.
pub fn find_loop_for_image(image: &Path) -> DiskOpResult<Option<String>> {
    let meta = std::fs::symlink_metadata(image)
        .map_err(|_| DiskOpError::Invalid("Image file does not exist.".to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DiskOpError::Invalid(
            "The image path is not a regular file.".to_string(),
        ));
    }
    for index in 0..256u32 {
        let device = format!("/dev/loop{index}");
        if let Ok(Some(status)) = loop_status(&device) {
            if status.backing_dev == meta.dev() && status.backing_inode == meta.ino() {
                return Ok(Some(device));
            }
        }
    }
    Ok(None)
}

/// Attach `image` to a free loop device, returning the device path.
///
/// Uses `LOOP_CONFIGURE` (Linux 5.8+). The loop device is *not* flagged
/// autoclear, because the mount must stay alive independent of the helper
/// process lifetime; the caller tracks the device in the database and detaches
/// it explicitly on unmount.
pub fn attach_loop(image: &Path) -> DiskOpResult<String> {
    validate_image_path_components(image)?;
    let image_file = open_image_rw(image)?;
    // Refuse to attach a file that is already attached (prevents accidental
    // double-attach and later corruption from two writers).
    if let Some(existing) = find_loop_for_image(image)? {
        return Err(DiskOpError::Busy(format!(
            "This image is already attached to {existing}. Detach it first."
        )));
    }
    let control = open_loop_control()?;
    let number = get_free_loop_number(&control)?;
    let device = format!("/dev/loop{number}");
    let device_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&device)
        .map_err(|e| DiskOpError::io("open free loop device", e))?;
    let config = LoopConfig {
        fd: image_file.as_raw_fd() as u32,
        ..Default::default()
    };
    // SAFETY: LOOP_CONFIGURE reads `struct loop_config` from the pointer.
    let rc = unsafe { libc::ioctl(device_file.as_raw_fd(), LOOP_CONFIGURE, &config) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Err(DiskOpError::Busy(
                "Loop device became busy while attaching the image.".to_string(),
            ));
        }
        if err.raw_os_error() == Some(libc::EINVAL) || err.raw_os_error() == Some(libc::ENOTTY) {
            // Kernel too old for LOOP_CONFIGURE: fall back to LOOP_SET_FD.
            // SAFETY: LOOP_SET_FD takes the backing file descriptor as argument.
            let rc2 = unsafe {
                libc::ioctl(device_file.as_raw_fd(), LOOP_SET_FD, image_file.as_raw_fd())
            };
            if rc2 < 0 {
                return Err(DiskOpError::io(
                    "attach image to loop device",
                    io::Error::last_os_error(),
                ));
            }
            // Best-effort 4K logical block size so ext4 stays happy on 4K-sector
            // storage (Raspberry Pi USB SSDs/NVMe).
            // SAFETY: LOOP_SET_BLOCK_SIZE takes a u32 block size by value.
            let _ = unsafe { libc::ioctl(device_file.as_raw_fd(), LOOP_SET_BLOCK_SIZE, 4096u32) };
        } else {
            return Err(DiskOpError::io("attach image to loop device", err));
        }
    }
    Ok(device)
}

/// Detach a loop device (ignoring "already detached").
pub fn detach_loop(device: &str) -> DiskOpResult<()> {
    validate_loop_device_name(device)?;
    let file = match OpenOptions::new().read(true).write(true).open(device) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(DiskOpError::io("open loop device", e)),
    };
    // SAFETY: LOOP_CLR_FD takes no argument.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), LOOP_CLR_FD) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // ENXIO: not bound. EBUSY: still mounted — surface a clear message.
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(());
        }
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Err(DiskOpError::Busy(
                "The loop device is still mounted; unmount it first.".to_string(),
            ));
        }
        return Err(DiskOpError::io("detach loop device", err));
    }
    Ok(())
}

/// Validate a loop device path from the database before acting on it.
pub fn validate_loop_device_name(device: &str) -> DiskOpResult<()> {
    if !device.starts_with("/dev/loop") {
        return Err(DiskOpError::Invalid(
            "Invalid loop device path.".to_string(),
        ));
    }
    let suffix = &device["/dev/loop".len()..];
    if suffix.is_empty() || suffix.len() > 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DiskOpError::Invalid(
            "Invalid loop device path.".to_string(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Mount / unmount (Linux mount(2), no shell)
// ---------------------------------------------------------------------------

fn cstring(path: &Path) -> DiskOpResult<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| DiskOpError::Invalid("Path contains an invalid character.".to_string()))
}

/// Validate that `mountpoint` is a real directory (not a symlink) and lies
/// inside `mount_root` (which is itself a real directory).
pub fn validate_mount_point(mount_root: &Path, mountpoint: &Path) -> DiskOpResult<()> {
    let root_meta = std::fs::symlink_metadata(mount_root)
        .map_err(|_| DiskOpError::Invalid("Mount root is missing.".to_string()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(DiskOpError::Invalid(
            "Mount root must be a real directory.".to_string(),
        ));
    }
    let canonical_root =
        std::fs::canonicalize(mount_root).map_err(|e| DiskOpError::io("resolve mount root", e))?;
    if !mountpoint.is_absolute() || mountpoint == canonical_root {
        return Err(DiskOpError::Invalid(
            "Mount point must be a dedicated directory inside the mount root.".to_string(),
        ));
    }
    let meta = std::fs::symlink_metadata(mountpoint)
        .map_err(|_| DiskOpError::Invalid("Mount point does not exist.".to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DiskOpError::Invalid(
            "Mount point must be a real directory (not a symbolic link).".to_string(),
        ));
    }
    let canonical =
        std::fs::canonicalize(mountpoint).map_err(|e| DiskOpError::io("resolve mount point", e))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(DiskOpError::Invalid(
            "Mount point is outside the configured mount root.".to_string(),
        ));
    }
    Ok(())
}

/// True if something is currently mounted at `mountpoint` (per `/proc/self/mountinfo`).
pub fn is_mounted_at(mountpoint: &Path) -> bool {
    let Ok(canonical) = std::fs::canonicalize(mountpoint) else {
        return false;
    };
    let needle = canonical.to_string_lossy().into_owned();
    mountinfo_has_mountpoint(&needle)
}

fn mountinfo_has_mountpoint(mountpoint_str: &str) -> bool {
    let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    content.lines().any(|line| {
        // mountinfo fields: id parent major:minor root mountpoint options ...
        let mut fields = line.split(' ');
        let _ = fields.next();
        let _ = fields.next();
        let _ = fields.next();
        let _ = fields.next();
        fields.next() == Some(mountpoint_str)
    })
}

/// Mount an ext4 loop device read-write at `mountpoint` with `nosuid,nodev`
/// hardening flags. Requires CAP_SYS_ADMIN (or root) and the mountpoint inside
/// `mount_root`. Never runs a shell.
pub fn mount_ext4(mount_root: &Path, device: &str, mountpoint: &Path) -> DiskOpResult<()> {
    validate_loop_device_name(device)?;
    validate_mount_point(mount_root, mountpoint)?;
    let source = cstring(Path::new(device))?;
    let target = cstring(mountpoint)?;
    let fstype = CString::new("ext4").unwrap();
    // SAFETY: mount(2) with valid C strings and fixed flags.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::EBUSY) => DiskOpError::Busy(
                "The mount point is busy or something is already mounted there.".to_string(),
            ),
            Some(libc::EACCES) | Some(libc::EPERM) => DiskOpError::unsupported(
                "The amo-vault service is not permitted to mount filesystems. \
                 Install the privileged disk helper or grant the service the required privilege."
                    .to_string(),
            ),
            _ => DiskOpError::io("mount filesystem", err),
        });
    }
    Ok(())
}

/// Unmount `mountpoint` (no shell). Uses a normal `umount2(..., 0)` first so a
/// busy filesystem (active writes/streams) fails cleanly instead of being torn
/// down with `MNT_DETACH`; `lazy = true` uses `MNT_DETACH` for shutdown.
pub fn unmount(mount_root: &Path, mountpoint: &Path, lazy: bool) -> DiskOpResult<()> {
    validate_mount_point(mount_root, mountpoint)?;
    let target = cstring(mountpoint)?;
    let flags = if lazy { libc::MNT_DETACH } else { 0 };
    // SAFETY: umount2(2) with a valid C string and fixed flags.
    let rc = unsafe { libc::umount2(target.as_ptr(), flags) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::EINVAL) => {
                DiskOpError::Invalid("Nothing is mounted at the mount point.".to_string())
            }
            Some(libc::EBUSY) => DiskOpError::Busy(
                "The disk is busy (a file is open or an upload/stream is active). \
                 Try again when it is idle."
                    .to_string(),
            ),
            Some(libc::EACCES) | Some(libc::EPERM) => DiskOpError::unsupported(
                "The amo-vault service is not permitted to unmount filesystems.".to_string(),
            ),
            _ => DiskOpError::io("unmount filesystem", err),
        });
    }
    Ok(())
}

/// Grow or shrink the ext4 filesystem inside an *unmounted* image so it matches
/// the file's new length. Uses `resize2fs` with a fixed argv vector (never a
/// shell) on the regular image file.
pub fn resize_image_filesystem(image: &Path) -> DiskOpResult<()> {
    validate_image_path_components(image)?;
    validate_ext_image(image)?;
    let output = Command::new("resize2fs")
        .arg("-f")
        .arg("--")
        .arg(image)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                DiskOpError::unsupported(
                    "resize2fs is not installed. Install e2fsprogs on the host.".to_string(),
                )
            } else {
                DiskOpError::io("run resize2fs", e)
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().last().unwrap_or("resize2fs failed");
        return Err(DiskOpError::Invalid(format!(
            "Could not resize the ext4 filesystem: {detail}"
        )));
    }
    Ok(())
}

/// Grow or shrink an ext4 image to `new_capacity` bytes. Growing extends the
/// file first and then grows the filesystem; shrinking shrinks the filesystem
/// first (refusing when the data would not fit) and only then truncates the
/// file, so data is never cut off before ext4 has moved it.
pub fn resize_image_to(path: &Path, new_capacity: u64) -> DiskOpResult<()> {
    validate_image_path_components(path)?;
    validate_ext_image(path)?;
    let (block_size, total_blocks, free_blocks) = read_ext_superblock(path)?;
    if block_size == 0 {
        return Err(DiskOpError::InvalidImage(
            "The ext4 superblock has an invalid block size.".to_string(),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| DiskOpError::io("open image for resize", e))?;
    let current_len = file
        .metadata()
        .map_err(|e| DiskOpError::io("stat image for resize", e))?
        .len();
    if new_capacity >= current_len {
        file.set_len(new_capacity)
            .map_err(|e| DiskOpError::io("extend image file", e))?;
        file.sync_all()
            .map_err(|e| DiskOpError::io("sync extended image", e))?;
        return resize_image_filesystem(path);
    }
    let new_blocks = new_capacity / block_size;
    let used_blocks = total_blocks.saturating_sub(free_blocks);
    if new_blocks <= used_blocks + 1024 {
        return Err(DiskOpError::Invalid(
            "The disk contains more data than would fit in the requested smaller size.".to_string(),
        ));
    }
    let output = Command::new("resize2fs")
        .arg("-f")
        .arg("--")
        .arg(path)
        .arg(new_blocks.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                DiskOpError::unsupported(
                    "resize2fs is not installed. Install e2fsprogs on the host.".to_string(),
                )
            } else {
                DiskOpError::io("run resize2fs", e)
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().last().unwrap_or("resize2fs failed");
        return Err(DiskOpError::Invalid(format!(
            "Could not shrink the ext4 filesystem: {detail}"
        )));
    }
    file.set_len(new_capacity)
        .map_err(|e| DiskOpError::io("truncate shrunk image", e))?;
    file.sync_all()
        .map_err(|e| DiskOpError::io("sync shrunk image", e))?;
    Ok(())
}

/// Check an ext4 image for consistency using `e2fsck -fn` (read-only check),
/// used after an unclean shutdown to decide whether recovery is needed.
pub fn check_image(path: &Path) -> DiskOpResult<bool> {
    let output = Command::new("e2fsck")
        .arg("-fn")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                DiskOpError::unsupported("e2fsck is not installed on the host.".to_string())
            } else {
                DiskOpError::io("run e2fsck", e)
            }
        })?;
    Ok(output.status.success())
}

/// Replay the ext4 journal of a cleanly unmounted-but-dirty image. Safe to run
/// on an unmounted image that previously saw writes; `e2fsck -p` is the
/// standard automatic repair mode and is a no-op on a clean filesystem.
pub fn recover_image(path: &Path) -> DiskOpResult<()> {
    validate_ext_image(path)?;
    let output = Command::new("e2fsck")
        .arg("-p")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| DiskOpError::io("run e2fsck", e))?;
    // exit codes: 0 = clean, 1 = errors corrected. Anything else is a failure.
    match output.status.code() {
        Some(0) | Some(1) => Ok(()),
        Some(code) => Err(DiskOpError::Invalid(format!(
            "Filesystem check failed (e2fsck exit code {code})."
        ))),
        None => Err(DiskOpError::Invalid(
            "Filesystem check was interrupted.".to_string(),
        )),
    }
}

/// Best-effort sync(2) to flush image writes before unmount.
pub fn sync_filesystems() {
    // SAFETY: sync(2) has no failure mode that matters here.
    unsafe { libc::sync() };
}

/// Create a mount directory strictly as a direct child of the mount root.
pub fn ensure_mount_dir(mount_root: &Path, mountpoint: &Path) -> DiskOpResult<()> {
    let canonical_root =
        std::fs::canonicalize(mount_root).map_err(|e| DiskOpError::io("resolve mount root", e))?;
    if !mountpoint.is_absolute() {
        return Err(DiskOpError::Invalid(
            "Mount point must be absolute.".to_string(),
        ));
    }
    let Some(parent) = mountpoint.parent() else {
        return Err(DiskOpError::Invalid(
            "Mount point must be inside the mount root.".to_string(),
        ));
    };
    if parent != canonical_root {
        return Err(DiskOpError::Invalid(
            "Mount point must be a direct child of the mount root.".to_string(),
        ));
    }
    match std::fs::symlink_metadata(mountpoint) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(DiskOpError::Invalid(
                    "A non-directory entry occupies the mount point path.".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir(mountpoint)
                .map_err(|e| DiskOpError::io("create mount point", e))?;
        }
        Err(e) => return Err(DiskOpError::io("inspect mount point", e)),
    }
    Ok(())
}

/// Unused marker to keep `PathBuf` imported for downstream modules' re-exports.
#[allow(dead_code)]
pub fn canonicalize_existing_dir(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().filter(|p| p.is_dir())
}

/// Hand the root of a freshly mounted filesystem to the service account so the
/// unprivileged server can create, rename and delete media inside it. Without
/// this the ext4 root directory would stay owned by root and every write from
/// the service would fail with EACCES.
pub fn set_mount_owner(mountpoint: &Path, uid: u32, gid: u32) -> DiskOpResult<()> {
    let meta = std::fs::symlink_metadata(mountpoint)
        .map_err(|e| DiskOpError::io("inspect mount point", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DiskOpError::Invalid(
            "Mount point is not a real directory.".to_string(),
        ));
    }
    let path = cstring(mountpoint)?;
    // SAFETY: chown(2) with a valid C string and numeric ids.
    let rc = unsafe { libc::chown(path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(DiskOpError::io(
            "give the mount point to the service account",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: chmod(2) with a valid C string and a fixed mode.
    let rc = unsafe { libc::chmod(path.as_ptr(), 0o770) };
    if rc != 0 {
        return Err(DiskOpError::io(
            "set mount point permissions",
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_bounds() {
        assert!(check_capacity(Path::new("/tmp"), 1024, "sparse", false, None).is_err());
        assert!(
            check_capacity(Path::new("/tmp"), 128 * 1024 * 1024, "bogus", false, None).is_err()
        );
        assert!(
            check_capacity(Path::new("/tmp"), 128 * 1024 * 1024, "sparse", false, None).is_ok()
        );
    }

    #[test]
    fn loop_device_names_are_strict() {
        assert!(validate_loop_device_name("/dev/loop0").is_ok());
        assert!(validate_loop_device_name("/dev/loop127").is_ok());
        assert!(validate_loop_device_name("/dev/loop").is_err());
        assert!(validate_loop_device_name("/dev/loop0; rm -rf /").is_err());
        assert!(validate_loop_device_name("/etc/passwd").is_err());
        assert!(validate_loop_device_name("/dev/loop/1").is_err());
    }

    #[test]
    fn round_capacity_to_mib() {
        assert_eq!(round_capacity(0), 0);
        assert_eq!(round_capacity(1), 1024 * 1024);
        assert_eq!(round_capacity(1024 * 1024), 1024 * 1024);
        assert_eq!(round_capacity(1024 * 1024 + 1), 2 * 1024 * 1024);
    }

    #[test]
    fn image_path_components_reject_traversal_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let target = link.join("disk.img");
        assert!(validate_image_path_components(&target).is_err());
        let ok = dir.path().join("disk.img");
        assert!(validate_image_path_components(&ok).is_ok());
        assert!(validate_image_path_components(Path::new("disk.img")).is_err());
        assert!(validate_image_path_components(Path::new("/etc/amo.img")).is_err());
    }

    #[test]
    fn allocate_sparse_and_full_images() {
        let dir = tempfile::tempdir().unwrap();
        let sparse = dir.path().join("sparse.img");
        allocate_image(&sparse, 64 * 1024 * 1024, "sparse", false).unwrap();
        let meta = std::fs::metadata(&sparse).unwrap();
        assert_eq!(meta.len(), 64 * 1024 * 1024);
        assert!(meta.blocks() * 512 < meta.len() / 2);

        assert!(allocate_image(&sparse, 64 * 1024 * 1024, "sparse", false).is_err());
        allocate_image(&sparse, 64 * 1024 * 1024, "sparse", true).unwrap();

        let full = dir.path().join("full.img");
        allocate_image(&full, 64 * 1024 * 1024, "full", false).unwrap();
        let meta = std::fs::metadata(&full).unwrap();
        assert_eq!(meta.len(), 64 * 1024 * 1024);
    }

    #[test]
    fn format_and_read_superblock() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("fs.img");
        allocate_image(&image, 64 * 1024 * 1024, "sparse", false).unwrap();
        assert!(matches!(
            validate_ext_image(&image),
            Err(DiskOpError::InvalidImage(_))
        ));
        format_ext4(&image).unwrap();
        let (block_size, total_blocks, free_blocks) = read_ext_superblock(&image).unwrap();
        assert!(block_size >= 1024);
        assert!(total_blocks * block_size > 32 * 1024 * 1024);
        assert!(free_blocks <= total_blocks);
        validate_ext_image(&image).unwrap();
    }

    #[test]
    fn invalid_image_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("junk.img");
        std::fs::write(&image, vec![0xAAu8; 1024 * 1024]).unwrap();
        assert!(matches!(
            validate_ext_image(&image),
            Err(DiskOpError::InvalidImage(_))
        ));
        assert!(matches!(
            resize_image_filesystem(&image),
            Err(DiskOpError::InvalidImage(_))
        ));
    }

    #[test]
    fn resize_image_filesystem_grows_and_shrinks() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("resize.img");
        allocate_image(&image, 64 * 1024 * 1024, "sparse", false).unwrap();
        format_ext4(&image).unwrap();
        let before = read_ext_superblock(&image).unwrap();
        // Grow.
        let file = OpenOptions::new().write(true).open(&image).unwrap();
        file.set_len(128 * 1024 * 1024).unwrap();
        drop(file);
        resize_image_filesystem(&image).unwrap();
        let grown = read_ext_superblock(&image).unwrap();
        assert!(grown.1 > before.1);
        assert!(check_image(&image).unwrap());
        // Shrink back.
        let file = OpenOptions::new().write(true).open(&image).unwrap();
        file.set_len(80 * 1024 * 1024).unwrap();
        drop(file);
        resize_image_filesystem(&image).unwrap();
        let shrunk = read_ext_superblock(&image).unwrap();
        assert!(shrunk.1 < grown.1);
    }

    #[test]
    fn mount_dir_must_be_direct_child() {
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("disk-a");
        ensure_mount_dir(root.path(), &child).unwrap();
        assert!(child.is_dir());
        assert!(ensure_mount_dir(root.path(), &root.path().join("a/b")).is_err());
        assert!(ensure_mount_dir(root.path(), root.path()).is_err());
    }
}
