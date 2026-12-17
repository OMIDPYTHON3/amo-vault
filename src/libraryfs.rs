//! External library filesystem safety helpers and encrypted path mapping.
//!
//! Media stays in the user's directories. Only server-side configuration paths
//! (library roots and temporary scratch paths) are handled as plain paths in
//! memory; every per-file/per-folder path stored in SQLite is encrypted and
//! bound to its row id by AEAD associated data. Deterministic keyed hashes
//! allow finding an existing row for a scanned filesystem path without
//! exposing the plaintext path in the database.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::keys::{decrypt_bound_value, encrypt_bound_value, hash_bound_path};
use crate::crypto::KEY_LEN;
use crate::error::AppError;

pub const TMP_DIR_NAME: &str = ".amo-vault-tmp";

/// Encrypt a physical path bound to (kind, row_id). `kind` distinguishes
/// files, folders, library names, and journal paths through the AEAD AAD.
pub fn encrypt_path_value(
    master: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    value: &str,
) -> Result<Vec<u8>, AppError> {
    encrypt_bound_value(master, kind, row_id, value)
        .map_err(|e| AppError::internal("encrypt path metadata", e))
}

pub fn decrypt_path_value(
    master: &[u8; KEY_LEN],
    kind: &str,
    row_id: &str,
    encrypted: &[u8],
) -> Result<String, AppError> {
    decrypt_bound_value(master, kind, row_id, encrypted)
        .map_err(|e| AppError::internal("decrypt path metadata", e))
}

pub fn hash_path_value(
    master: &[u8; KEY_LEN],
    kind: &str,
    value: &str,
) -> Result<Vec<u8>, AppError> {
    hash_bound_path(master, kind, value).map_err(|e| AppError::internal("hash path metadata", e))
}

/// Encrypt a library display name.
pub fn encrypt_library_name(
    master: &[u8; KEY_LEN],
    library_id: &str,
    name: &str,
) -> Result<Vec<u8>, AppError> {
    encrypt_bound_value(master, "library", library_id, name)
        .map_err(|e| AppError::internal("encrypt library name", e))
}

pub fn decrypt_library_name(
    master: &[u8; KEY_LEN],
    library_id: &str,
    encrypted: &[u8],
) -> Result<String, AppError> {
    decrypt_bound_value(master, "library", library_id, encrypted)
        .map_err(|e| AppError::internal("decrypt library name", e))
}

/// Validate and canonicalize a configured library root directory.
pub fn validate_library_root(input: &str, data_dir: &Path) -> Result<PathBuf, AppError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.contains('\0') {
        return Err(AppError::BadRequest("Library path is invalid.".into()));
    }
    let candidate = Path::new(trimmed);
    if !candidate.is_absolute() {
        return Err(AppError::BadRequest(
            "Library path must be an absolute server-side path.".into(),
        ));
    }
    let meta = fs::symlink_metadata(candidate)
        .map_err(|_| AppError::BadRequest("Library path does not exist.".into()))?;
    if meta.file_type().is_symlink() {
        return Err(AppError::BadRequest(
            "Library root cannot be a symbolic link. Use the real directory path.".into(),
        ));
    }
    if !meta.is_dir() {
        return Err(AppError::BadRequest(
            "Library path is not a directory.".into(),
        ));
    }
    let canonical = fs::canonicalize(candidate)
        .map_err(|e| AppError::BadRequest(format!("Cannot resolve library path: {e}")))?;
    if canonical == Path::new("/") {
        return Err(AppError::BadRequest(
            "Refusing to use the filesystem root as a library directory.".into(),
        ));
    }
    // Refuse operating-system directories. In-place conversion rewrites files
    // where they sit, so a library rooted at (or inside) one of these could
    // destroy the host: system configuration, device nodes, kernel state or
    // the package-managed binaries. Media belongs under /srv, /mnt, /media,
    // /home or a dedicated data disk.
    if let Some(forbidden) = system_directory_of(&canonical) {
        return Err(AppError::BadRequest(format!(
            "Refusing to use the system directory {forbidden} as a library.              Point the library at a media folder instead."
        )));
    }
    // Keep media libraries separate from application data (database, keys,
    // metadata) so a library scan can never ingest or modify app state.
    let data_canon = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    if canonical == data_canon
        || canonical.starts_with(&data_canon)
        || data_canon.starts_with(&canonical)
    {
        return Err(AppError::BadRequest(
            "Library directory must not overlap the application data directory.".into(),
        ));
    }
    Ok(canonical)
}

/// Directories that must never become an in-place library root, because
/// rewriting files inside them would damage the operating system.
const SYSTEM_DIRECTORIES: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/opt",
    "/run",
    "/var/lib",
    "/var/log",
    "/var/cache",
    "/var/run",
];

/// Returns the offending system directory when `canonical` is one of
/// [`SYSTEM_DIRECTORIES`] or lives inside it.
fn system_directory_of(canonical: &Path) -> Option<&'static str> {
    SYSTEM_DIRECTORIES.iter().copied().find(|dir| {
        let dir = Path::new(dir);
        canonical == dir || canonical.starts_with(dir)
    })
}

/// Re-validate a library root that came back from the database.
///
/// The database is not a trust boundary: a row written by an older build, a
/// manual edit, or a restored backup could point at a system directory or
/// overlap the application data. Every scan, upload and in-place conversion
/// calls this before touching the filesystem, so such a row fails closed
/// instead of being acted upon.
pub fn validate_stored_root(root: &Path, data_dir: &Path) -> Result<PathBuf, AppError> {
    validate_stored_root_with_allow(root, data_dir, &[])
}

/// Like [`validate_stored_root`], but treats `allowed` roots (the app-managed
/// virtual disk mount root) as trusted even though they may sit inside the data
/// directory. Only paths that are equal to or below an allowlisted root are
/// exempt; the system-directory check still applies to everything else.
pub fn validate_stored_root_with_allow(
    root: &Path,
    data_dir: &Path,
    allowed: &[&Path],
) -> Result<PathBuf, AppError> {
    let meta = fs::symlink_metadata(root).map_err(|_| {
        AppError::Conflict("Library directory is unavailable (disconnected storage?).".into())
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::Conflict(
            "Library root is no longer a real directory.".into(),
        ));
    }
    if !meta.is_dir() {
        return Err(AppError::Conflict(
            "Library root is no longer a real directory.".into(),
        ));
    }
    let canonical = fs::canonicalize(root).map_err(|_| {
        AppError::Conflict("Library directory is unavailable (disconnected storage?).".into())
    })?;
    if canonical == Path::new("/") {
        return Err(AppError::Conflict(
            "Library root cannot be the filesystem root.".into(),
        ));
    }
    // App-managed roots (virtual disk mount points) are exempt: they are created
    // and owned by the server, live under a dedicated mount root, and may be
    // nested inside the data directory on development installs.
    let allowlisted = allowed.iter().any(|allowed_root| {
        fs::canonicalize(allowed_root)
            .map(|allowed| canonical == allowed || canonical.starts_with(&allowed))
            .unwrap_or(false)
    });
    if !allowlisted {
        if let Some(forbidden) = system_directory_of(&canonical) {
            return Err(AppError::Conflict(format!(
                "Library root resolves to the system directory {forbidden}; refusing to scan or              modify it."
            )));
        }
        let data_canon = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        if canonical == data_canon
            || canonical.starts_with(&data_canon)
            || data_canon.starts_with(&canonical)
        {
            return Err(AppError::Conflict(
                "Library root overlaps the application data directory.".into(),
            ));
        }
    }
    Ok(canonical)
}

/// Ensure `path` is a regular, non-symlink file inside canonical `root`.
pub fn resolve_existing_file(root: &Path, path: &Path) -> Result<PathBuf, AppError> {
    if !path.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    let meta = fs::symlink_metadata(path).map_err(|_| AppError::NotFound)?;
    if meta.file_type().is_symlink() {
        return Err(AppError::Forbidden);
    }
    if !meta.is_file() {
        return Err(AppError::BadRequest("Expected a regular file.".into()));
    }
    let canonical = fs::canonicalize(path).map_err(|_| AppError::NotFound)?;
    if !canonical.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    Ok(canonical)
}

/// Ensure `path` is an existing directory strictly inside `root` (or equal).
pub fn resolve_existing_dir(root: &Path, path: &Path) -> Result<PathBuf, AppError> {
    if !path.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    let meta = fs::symlink_metadata(path).map_err(|_| AppError::NotFound)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AppError::Forbidden);
    }
    let canonical = fs::canonicalize(path).map_err(|_| AppError::NotFound)?;
    if !canonical.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    Ok(canonical)
}

/// Validate a user-supplied file component name before using it as a physical
/// filename inside a library.
pub fn validate_physical_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
        return Err(AppError::BadRequest("Invalid file name.".into()));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(AppError::BadRequest("Invalid file name.".into()));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("Invalid file name.".into()));
    }
    Ok(())
}

/// Join a validated single filename component to a directory without allowing
/// path traversal. The directory must already be canonical/validated.
pub fn join_child(dir: &Path, name: &str) -> Result<PathBuf, AppError> {
    validate_physical_name(name)?;
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(part)), None) if part == name => Ok(dir.join(name)),
        _ => Err(AppError::BadRequest("Invalid file name.".into())),
    }
}

// See `api::settings::filesystem_stats`: the casts are no-ops on 64-bit but are
// needed for 32-bit targets where `c_ulong` is 32 bits.
#[allow(clippy::unnecessary_cast)]
pub fn statvfs_for(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    let available = (stat.f_bavail as u64).saturating_mul(frsize);
    Some((total, available))
}

/// Filesystem type check for safe in-place transactional replacement. We only
/// allow local POSIX filesystems known to provide reliable pwrite, fsync, and
/// atomic same-directory rename semantics. Network/FUSE/FAT-class filesystems
/// are rejected instead of risking data loss.
pub fn check_filesystem_support(path: &Path) -> Result<(), AppError> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| AppError::BadRequest("Invalid filesystem path.".into()))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(AppError::BadRequest(
            "Cannot determine filesystem capability for the source file.".into(),
        ));
    }
    let f_type = stat.f_type as u64;
    // Linux magic values (see statfs(2) and linux/magic.h).
    let supported = matches!(
        f_type,
        0xEF53       // EXT2/3/4
            | 0x58465342 // XFS
            | 0x9123683E // BTRFS
            | 0xF2F52010 // F2FS
            | 0x01021994 // TMPFS
            | 0x794C7630 // OVERLAYFS
            | 0x2FC12FC1 // ZFS (Linux)
    );
    if !supported {
        return Err(AppError::Conflict(format!(
            "Filesystem type {f_type:#x} is not verified for safe in-place transactional replacement. Use a local ext4/XFS/Btrfs/F2FS filesystem."
        )));
    }
    Ok(())
}

/// Check that there is enough free space for the extra bytes required by the
/// conversion plus one chunk of scratch storage and a small safety margin.
pub fn check_free_space(path: &Path, extra_needed: u64) -> Result<(), AppError> {
    let (_, available) = statvfs_for(path).ok_or_else(|| {
        AppError::BadRequest("Cannot read free disk space for the library filesystem.".into())
    })?;
    let margin = 64 * 1024;
    let required = extra_needed.saturating_add(margin);
    if available < required {
        return Err(AppError::Conflict(format!(
            "Not enough free disk space for a safe in-place conversion: need {required} bytes, available {available} bytes."
        )));
    }
    Ok(())
}

pub fn fsync_dir(path: &Path) -> io::Result<()> {
    let dir = File::open(path)?;
    dir.sync_all()
}

fn reject_symlink_components(root: &Path, path: &Path) -> Result<(), AppError> {
    if !path.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    let rel = path.strip_prefix(root).map_err(|_| AppError::Forbidden)?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => return Err(AppError::Forbidden),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(_) => return Err(AppError::Forbidden),
                }
            }
            Component::CurDir => {}
            _ => return Err(AppError::Forbidden),
        }
    }
    Ok(())
}

/// Create the hidden temporary transaction directory on the library
/// filesystem (same filesystem as the media so scratch chunks never require a
/// second storage device and can be removed cheaply).
pub fn ensure_library_temp_dir(root: &Path) -> Result<PathBuf, AppError> {
    let dir = root.join(TMP_DIR_NAME);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AppError::Conflict(
                    "Library contains a conflicting .amo-vault-tmp entry.".into(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|e| AppError::internal("create library temp dir", e))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| AppError::internal("secure library temp dir", e))?;
            fsync_dir(root).map_err(|e| AppError::internal("sync library root", e))?;
        }
        Err(e) => return Err(AppError::internal("inspect library temp dir", e)),
    }
    Ok(dir)
}

/// Create/open a regular file inside the library temp directory using
/// O_NOFOLLOW and 0600 permissions.
pub fn create_temp_file(dir: &Path, name: &str) -> Result<File, AppError> {
    validate_physical_name(name)?;
    let path = dir.join(name);
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| AppError::internal("create transaction scratch file", e))
}

pub fn open_temp_file_rw(dir: &Path, name: &str) -> Result<File, AppError> {
    validate_physical_name(name)?;
    let path = dir.join(name);
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| AppError::internal("open transaction scratch file", e))
}

pub fn remove_temp_file(dir: &Path, name: &str) {
    if validate_physical_name(name).is_ok() {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {
                let _ = fsync_dir(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "failed to remove transaction scratch file"),
        }
    }
}

/// Rename within a validated library without clobbering an existing target.
/// On Linux this uses `renameat2(RENAME_NOREPLACE)`; if unavailable it falls
/// back to a checked rename.
pub fn rename_noreplace(root: &Path, src: &Path, dst: &Path) -> Result<(), AppError> {
    reject_symlink_components(root, src)?;
    reject_symlink_components(root, dst)?;
    if !src.starts_with(root) || !dst.starts_with(root) {
        return Err(AppError::Forbidden);
    }
    let src_c = std::ffi::CString::new(src.as_os_str().as_encoded_bytes())
        .map_err(|_| AppError::BadRequest("Invalid source path.".into()))?;
    let dst_c = std::ffi::CString::new(dst.as_os_str().as_encoded_bytes())
        .map_err(|_| AppError::BadRequest("Invalid target path.".into()))?;
    if let Some(parent) = dst.parent() {
        reject_symlink_components(root, parent)?;
    }
    // Linux renameat2 syscall number is 276 on x86_64 and 276 on arm64
    // (both expose SYS_renameat2 via libc). RENAME_NOREPLACE = 1.
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                src_c.as_ptr(),
                libc::AT_FDCWD,
                dst_c.as_ptr(),
                1u32,
            )
        };
        if rc == 0 {
            if let Some(parent) = dst.parent() {
                fsync_dir(parent).map_err(|e| AppError::internal("sync renamed directory", e))?;
            }
            if let Some(parent) = src.parent() {
                if Some(parent) != dst.parent() {
                    let _ = fsync_dir(parent);
                }
            }
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(AppError::Conflict(
                "A file or folder with that name already exists at the target location.".into(),
            ));
        }
        if !matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
            return Err(map_fs_error(err));
        }
    }
    if fs::symlink_metadata(dst).is_ok() {
        return Err(AppError::Conflict(
            "A file or folder with that name already exists at the target location.".into(),
        ));
    }
    fs::rename(src, dst).map_err(map_fs_error)?;
    if let Some(parent) = dst.parent() {
        fsync_dir(parent).map_err(|e| AppError::internal("sync renamed directory", e))?;
    }
    Ok(())
}

pub fn map_fs_error(err: io::Error) -> AppError {
    match err.raw_os_error() {
        Some(libc::ENOENT) => AppError::NotFound,
        Some(libc::EACCES) | Some(libc::EPERM) => AppError::Forbidden,
        Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => {
            AppError::Conflict("A conflicting file or folder already exists.".into())
        }
        Some(libc::ENOSPC) | Some(libc::EDQUOT) => {
            AppError::Conflict("The filesystem is out of free space.".into())
        }
        _ => AppError::internal("filesystem operation", err),
    }
}

/// Safe POSIX file metadata snapshot for scan change detection.
#[derive(Debug, Clone, Copy)]
pub struct FileStat {
    pub size: u64,
    pub inode: i64,
    pub dev: i64,
    pub mtime: i64,
}

pub fn file_stat(meta: &fs::Metadata) -> FileStat {
    FileStat {
        size: meta.len(),
        inode: meta.ino() as i64,
        dev: meta.dev() as i64,
        mtime: meta.mtime(),
    }
}

pub fn zeroizing_path(path: &Path) -> Zeroizing<String> {
    Zeroizing::new(path.to_string_lossy().into_owned())
}
