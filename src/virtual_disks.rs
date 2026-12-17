//! Virtual disk management: ext4 filesystem images stored as ordinary files on
//! the host, attached to loop devices and mounted as amo-vault libraries.
//!
//! ## Design
//!
//! * The image file may live anywhere the service account can write (an exFAT
//!   USB disk, `/mnt/data/enc/vault.img`, a data partition, ...). Only the
//!   *mount points* are confined to a dedicated root
//!   (`AMO_VAULT_MOUNTS_DIR`, default `/srv/amo-vault/disks`) so the server can
//!   never mount over `/etc` or the app's own data directory.
//! * Every disk has exactly one library row whose `root_path` is the mount
//!   point. The normal library machinery then gives browsing, uploads,
//!   downloads, streaming and in-place encryption for free.
//! * All mount/unmount work is serialized per disk by an in-process lock plus a
//!   database state check, so a double click cannot attach the same image twice.
//! * Shutdown unmounts only when no upload/stream/transcode is active; a crash
//!   leaves the loop device and mount behind and startup repairs it
//!   (idempotent re-attach, `e2fsck -p` when the image was dirty).
//! * A disk with pending work is never unmounted: an active-operation counter
//!   is checked before every unmount and `umount2` without `MNT_DETACH` is used
//!   so the kernel refuses a busy filesystem instead of tearing it down.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Mutex;

use crate::crypto::KEY_LEN;
use crate::diskhelper;
use crate::diskops::{self, DiskOpError};
use crate::error::AppError;
use crate::libraryfs::{decrypt_library_name, encrypt_library_name};
use crate::models::validate_name;
use crate::state::AppState;
use crate::util::{random_hex_id, unix_secs};

/// Maximum number of virtual disks so a bug cannot fill the host with images.
pub const MAX_DISKS: i64 = 64;

#[derive(Debug, Clone, Serialize)]
pub struct VirtualDiskDto {
    pub id: String,
    pub name: String,
    pub image_path: String,
    pub mount_path: String,
    pub capacity_bytes: i64,
    /// Bytes the image actually occupies on the host (sparse images are small).
    pub allocated_bytes: i64,
    pub filesystem_total_bytes: i64,
    pub filesystem_free_bytes: i64,
    pub used_bytes: i64,
    pub allocation: String,
    pub filesystem: String,
    pub state: String,
    pub mounted: bool,
    pub loop_device: Option<String>,
    pub auto_mount: bool,
    pub library_id: Option<String>,
    pub error: Option<String>,
    pub last_mounted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

struct DiskRow {
    id: String,
    name_enc: Vec<u8>,
    image_path: String,
    mount_path: String,
    capacity_bytes: i64,
    allocation: String,
    filesystem: String,
    state: String,
    loop_device: Option<String>,
    auto_mount: i64,
    library_id: Option<String>,
    error: Option<String>,
    last_mounted_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl DiskRow {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, AppError> {
        Ok(Self {
            id: row.try_get("id")?,
            name_enc: row.try_get("name_enc")?,
            image_path: row.try_get("image_path")?,
            mount_path: row.try_get("mount_path")?,
            capacity_bytes: row.try_get("capacity_bytes")?,
            allocation: row.try_get("allocation")?,
            filesystem: row.try_get("filesystem")?,
            state: row.try_get("state")?,
            loop_device: row.try_get("loop_device")?,
            auto_mount: row.try_get("auto_mount")?,
            library_id: row.try_get("library_id")?,
            error: row.try_get("error")?,
            last_mounted_at: row.try_get("last_mounted_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

// ---------------------------------------------------------------------------
// Per-disk locking
// ---------------------------------------------------------------------------

/// Serializes mount/unmount/resize/delete for one disk id. The map itself is
/// guarded by a short-lived mutex; the per-disk mutex is held for the duration
/// of the operation.
#[derive(Default)]
pub struct DiskLocks {
    inner: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl DiskLocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn lock_for(&self, id: &str) -> Arc<Mutex<()>> {
        let mut map = self.inner.lock().await;
        Arc::clone(
            map.entry(id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

impl From<DiskOpError> for AppError {
    fn from(err: DiskOpError) -> Self {
        match err {
            DiskOpError::Invalid(message) | DiskOpError::InvalidImage(message) => {
                AppError::BadRequest(message)
            }
            DiskOpError::Busy(message) => AppError::Conflict(message),
            DiskOpError::Unsupported(message) => AppError::Conflict(message),
            DiskOpError::Io { context, err } => {
                if err.raw_os_error() == Some(libc::ENOSPC) {
                    AppError::Conflict("The host filesystem is out of free space.".into())
                } else {
                    AppError::internal(context, err)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Path policy
// ---------------------------------------------------------------------------

/// Ensure the configured mount root exists as a real directory and return its
/// canonical form. Created on first use, never following a symlink.
pub fn ensure_mount_root(config: &crate::config::AppConfig) -> Result<PathBuf, AppError> {
    let root = &config.mounts_dir;
    if !root.is_absolute() {
        return Err(AppError::Conflict(
            "AMO_VAULT_MOUNTS_DIR must be an absolute path.".into(),
        ));
    }
    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AppError::Conflict(
                    "The virtual disk mount root is not a real directory.".into(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(root)
                .map_err(|e| AppError::internal("create virtual disk mount root", e))?;
        }
        Err(e) => return Err(AppError::internal("inspect virtual disk mount root", e)),
    }
    std::fs::canonicalize(root).map_err(|e| AppError::internal("resolve mount root", e))
}

/// Mount point for a disk id: a direct child of the mount root. Derived, never
/// taken from user input.
fn mount_path_for(root: &Path, id: &str) -> PathBuf {
    root.join(format!("vd-{id}"))
}

/// Validate the image location the user picked.
///
/// Rules: absolute path, existing real parent directory, not a symlink, no
/// system directory, and not inside the app's data directory (a disk image must
/// not sit next to the database and keys). The mount root is also refused so an
/// image can never shadow a mount point.
fn validate_image_location(
    config: &crate::config::AppConfig,
    image: &Path,
) -> Result<PathBuf, AppError> {
    diskops::validate_image_path_components(image)?;
    let parent = image
        .parent()
        .ok_or_else(|| AppError::BadRequest("Image path has no folder.".into()))?;
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|e| AppError::BadRequest(format!("Cannot resolve the image folder: {e}")))?;
    let data_dir =
        std::fs::canonicalize(&config.data_dir).unwrap_or_else(|_| config.data_dir.to_path_buf());
    if canonical_parent == data_dir || canonical_parent.starts_with(&data_dir) {
        return Err(AppError::BadRequest(
            "Store disk images outside the application data directory.".into(),
        ));
    }
    if let Ok(mount_root) = std::fs::canonicalize(&config.mounts_dir) {
        if canonical_parent == mount_root || canonical_parent.starts_with(&mount_root) {
            return Err(AppError::BadRequest(
                "Store disk images outside the mount root.".into(),
            ));
        }
    }
    let name = image
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AppError::BadRequest("Image file name is invalid.".into()))?;
    if !name.ends_with(".img") {
        return Err(AppError::BadRequest(
            "Disk image file names must end in .img.".into(),
        ));
    }
    Ok(canonical_parent.join(name))
}

// ---------------------------------------------------------------------------
// Loading and DTOs
// ---------------------------------------------------------------------------

async fn load_row(state: &Arc<AppState>, id: &str) -> Result<DiskRow, AppError> {
    let row = sqlx::query("SELECT * FROM virtual_disks WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;
    DiskRow::from_row(&row)
}

fn allocated_bytes(image: &Path) -> i64 {
    std::fs::metadata(image)
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            (m.blocks() * 512) as i64
        })
        .unwrap_or(0)
}

fn dto_from_row(row: &DiskRow, master: &[u8; KEY_LEN]) -> Result<VirtualDiskDto, AppError> {
    let name = decrypt_library_name(master, &row.id, &row.name_enc)?;
    let image = PathBuf::from(&row.image_path);
    let mountpoint = PathBuf::from(&row.mount_path);
    let mounted = diskops::is_mounted_at(&mountpoint);
    let (filesystem_total_bytes, filesystem_free_bytes) = if mounted {
        crate::libraryfs::statvfs_for(&mountpoint)
            .map(|(total, available)| (total as i64, available as i64))
            .unwrap_or((0, 0))
    } else {
        diskops::read_ext_superblock(&image)
            .map(|(block, total, free)| ((block * total) as i64, (block * free) as i64))
            .unwrap_or((0, 0))
    };
    let used = (filesystem_total_bytes - filesystem_free_bytes).max(0);
    Ok(VirtualDiskDto {
        id: row.id.clone(),
        name,
        image_path: row.image_path.clone(),
        mount_path: row.mount_path.clone(),
        capacity_bytes: row.capacity_bytes,
        allocated_bytes: allocated_bytes(&image),
        filesystem_total_bytes,
        filesystem_free_bytes,
        used_bytes: used,
        allocation: row.allocation.clone(),
        filesystem: row.filesystem.clone(),
        state: if mounted {
            "mounted".to_string()
        } else {
            row.state.clone()
        },
        mounted,
        loop_device: row.loop_device.clone(),
        auto_mount: row.auto_mount != 0,
        library_id: row.library_id.clone(),
        error: row.error.clone(),
        last_mounted_at: row.last_mounted_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

pub async fn list_disks(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
) -> Result<Vec<VirtualDiskDto>, AppError> {
    let rows = sqlx::query("SELECT * FROM virtual_disks ORDER BY created_at ASC")
        .fetch_all(&state.pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(dto_from_row(&DiskRow::from_row(&row)?, master)?);
    }
    Ok(out)
}

pub async fn get_disk(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    id: &str,
) -> Result<VirtualDiskDto, AppError> {
    dto_from_row(&load_row(state, id).await?, master)
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateDiskRequest {
    pub name: String,
    /// Absolute path of the image file. Must end in `.img`.
    pub image_path: String,
    /// Requested capacity in bytes (rounded up to 1 MiB).
    pub capacity_bytes: u64,
    /// `"full"` (allocate everything now) or `"sparse"` (grow as data is added).
    #[serde(default = "default_allocation")]
    pub allocation: String,
    #[serde(default = "default_true")]
    pub auto_mount: bool,
}

fn default_allocation() -> String {
    "sparse".to_string()
}

fn default_true() -> bool {
    true
}

/// Create, format and register a virtual disk. On any failure the image file is
/// removed again so a half-written disk never lingers on the host.
pub async fn create_disk(
    state: &Arc<AppState>,
    request: CreateDiskRequest,
) -> Result<VirtualDiskDto, AppError> {
    validate_name(&request.name)?;
    let master = state.vault.master_key()?;

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM virtual_disks")
        .fetch_one(&state.pool)
        .await?;
    if count >= MAX_DISKS {
        return Err(AppError::Conflict(format!(
            "The maximum of {MAX_DISKS} virtual disks is already configured."
        )));
    }

    let image = validate_image_location(&state.config, Path::new(&request.image_path))?;
    let capacity = diskops::round_capacity(request.capacity_bytes);
    let allocation = request.allocation.trim().to_ascii_lowercase();
    if allocation != "sparse" && allocation != "full" {
        return Err(AppError::BadRequest(
            "Allocation must be 'sparse' or 'full'.".into(),
        ));
    }

    let image_str = image
        .to_str()
        .ok_or_else(|| AppError::BadRequest("Image path is not valid UTF-8.".into()))?
        .to_string();
    let duplicate: Option<String> =
        sqlx::query_scalar("SELECT id FROM virtual_disks WHERE image_path = ?")
            .bind(&image_str)
            .fetch_optional(&state.pool)
            .await?;
    if duplicate.is_some() {
        return Err(AppError::Conflict(
            "That image file is already used by another virtual disk.".into(),
        ));
    }
    if std::fs::symlink_metadata(&image).is_ok() {
        return Err(AppError::Conflict(
            "A file already exists at that path. Choose a new file name.".into(),
        ));
    }

    let mount_root = ensure_mount_root(&state.config)?;
    let id = random_hex_id(16)?;
    let mountpoint = mount_path_for(&mount_root, &id);
    let mount_str = mountpoint
        .to_str()
        .ok_or_else(|| AppError::internal("mount path", "not valid UTF-8"))?
        .to_string();

    if !diskops::filesystem_supported() {
        return Err(AppError::Conflict(
            "This host does not support ext4 filesystems.".into(),
        ));
    }

    let now = unix_secs();
    let name_enc = encrypt_library_name(&master, &id, &request.name)?;
    sqlx::query(
        "INSERT INTO virtual_disks
         (id, name_enc, image_path, mount_path, capacity_bytes, allocation, filesystem,
          state, loop_device, auto_mount, library_id, error, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'ext4', 'creating', NULL, ?, NULL, NULL, ?, ?)",
    )
    .bind(&id)
    .bind(&name_enc)
    .bind(&image_str)
    .bind(&mount_str)
    .bind(capacity as i64)
    .bind(&allocation)
    .bind(if request.auto_mount { 1i64 } else { 0 })
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    // Image creation and formatting are blocking, CPU/IO bound work.
    let image_for_task = image.clone();
    let allocation_for_task = allocation.clone();
    let format = tokio::task::spawn_blocking(move || -> Result<(), DiskOpError> {
        diskops::allocate_image(&image_for_task, capacity, &allocation_for_task, false)?;
        diskops::format_ext4(&image_for_task)?;
        diskops::validate_ext_image(&image_for_task)
    })
    .await;

    let failure = match format {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(e) => Some(format!("Image creation task failed: {e}")),
    };
    if let Some(message) = failure {
        let _ = std::fs::remove_file(&image);
        sqlx::query(
            "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&message)
        .bind(unix_secs())
        .bind(&id)
        .execute(&state.pool)
        .await?;
        tracing::warn!(disk_id = %id, "virtual disk creation failed");
        return Err(AppError::BadRequest(message));
    }

    // Create the library row that exposes the disk. Its root is the mount point,
    // which is inside the app's own mount root, so it is inserted directly
    // rather than through `add_library` (that path deliberately refuses anything
    // under the data directory and system dirs).
    let library_id = random_hex_id(16)?;
    let library_name_enc = encrypt_library_name(&master, &library_id, &request.name)?;
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO libraries
         (id, name_enc, root_path, enabled, available, encrypt_names, created_at, updated_at,
          scan_status, scan_total, scan_processed, file_count, folder_count, total_bytes)
         VALUES (?, ?, ?, 1, 1, 0, ?, ?, 'idle', 0, 0, 0, 0, 0)",
    )
    .bind(&library_id)
    .bind(&library_name_enc)
    .bind(&mount_str)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE virtual_disks SET state = 'ready', library_id = ?, error = NULL,
            updated_at = ? WHERE id = ?",
    )
    .bind(&library_id)
    .bind(unix_secs())
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    tracing::info!(disk_id = %id, "virtual disk created");
    get_disk(state, &master, &id).await
}

// ---------------------------------------------------------------------------
// Mount / unmount
// ---------------------------------------------------------------------------

fn busy_message() -> AppError {
    AppError::Conflict(
        "The server is busy with uploads, streams or conversions. Try again when they finish."
            .into(),
    )
}

/// True when any operation that reads or writes library files is in progress.
fn has_active_work(state: &Arc<AppState>) -> bool {
    use std::sync::atomic::Ordering;
    state.active_streams.load(Ordering::SeqCst) > 0
        || state.active_uploads.load(Ordering::SeqCst) > 0
        || state.active_transcodes.load(Ordering::SeqCst) > 0
}

/// Mount one disk. Idempotent: a disk that is already mounted is returned as-is.
pub async fn mount_disk(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    id: &str,
) -> Result<VirtualDiskDto, AppError> {
    let lock = state.disk_locks.lock_for(id).await;
    let _guard = lock.lock().await;
    let row = load_row(state, id).await?;
    let mount_root = ensure_mount_root(&state.config)?;
    let image = PathBuf::from(&row.image_path);
    let mountpoint = PathBuf::from(&row.mount_path);

    if diskops::is_mounted_at(&mountpoint) {
        // Already mounted (for example after a restart). Refresh the state and
        // report success instead of attaching a second loop device.
        let device = diskhelper::loop_for_image(&state.config, &image).unwrap_or(None);
        sqlx::query(
            "UPDATE virtual_disks SET state = 'mounted', loop_device = ?, error = NULL,
                last_mounted_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&device)
        .bind(unix_secs())
        .bind(unix_secs())
        .bind(id)
        .execute(&state.pool)
        .await?;
        return get_disk(state, master, id).await;
    }

    if !image.exists() {
        let message = "The disk image file is missing on the host.".to_string();
        sqlx::query(
            "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&message)
        .bind(unix_secs())
        .bind(id)
        .execute(&state.pool)
        .await?;
        return Err(AppError::Conflict(message));
    }

    // Repair the journal before mounting: the image may have been left dirty by
    // an unclean shutdown. This is a no-op on a clean filesystem.
    let image_for_check = image.clone();
    let recovered = tokio::task::spawn_blocking(move || {
        if diskops::check_image(&image_for_check).unwrap_or(false) {
            return Ok(());
        }
        diskops::recover_image(&image_for_check)
    })
    .await
    .map_err(|e| AppError::internal("filesystem check task", e))?;
    if let Err(e) = recovered {
        let message = format!("Filesystem recovery failed: {e}");
        sqlx::query(
            "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&message)
        .bind(unix_secs())
        .bind(id)
        .execute(&state.pool)
        .await?;
        return Err(AppError::Conflict(message));
    }

    let config = Arc::clone(&state.config);
    let root_for_task = mount_root.clone();
    let image_for_task = image.clone();
    let mount_for_task = mountpoint.clone();
    let result = tokio::task::spawn_blocking(move || {
        diskhelper::mount(&config, &root_for_task, &image_for_task, &mount_for_task)
    })
    .await
    .map_err(|e| AppError::internal("mount task", e))?;

    match result {
        Ok(device) => {
            sqlx::query(
                "UPDATE virtual_disks SET state = 'mounted', loop_device = ?, error = NULL,
                    last_mounted_at = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&device)
            .bind(unix_secs())
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
            if let Some(library_id) = row.library_id.clone() {
                sqlx::query("UPDATE libraries SET available = 1, updated_at = ? WHERE id = ?")
                    .bind(unix_secs())
                    .bind(&library_id)
                    .execute(&state.pool)
                    .await?;
            }
            tracing::info!(disk_id = %id, "virtual disk mounted");
            get_disk(state, master, id).await
        }
        Err(e) => {
            let message = e.to_string();
            sqlx::query(
                "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&message)
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
            tracing::warn!(disk_id = %id, error = %message, "virtual disk mount failed");
            Err(AppError::from(e))
        }
    }
}

/// Unmount one disk. Refuses while uploads/streams/conversions are running so a
/// file is never pulled out from under a writer.
pub async fn unmount_disk(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    id: &str,
) -> Result<VirtualDiskDto, AppError> {
    let lock = state.disk_locks.lock_for(id).await;
    let _guard = lock.lock().await;
    unmount_disk_locked(state, master, id, false).await
}

async fn unmount_disk_locked(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    id: &str,
    lazy: bool,
) -> Result<VirtualDiskDto, AppError> {
    let row = load_row(state, id).await?;
    let mount_root = ensure_mount_root(&state.config)?;
    let image = PathBuf::from(&row.image_path);
    let mountpoint = PathBuf::from(&row.mount_path);

    if !lazy && has_active_work(state) {
        return Err(busy_message());
    }

    let config = Arc::clone(&state.config);
    let root_for_task = mount_root.clone();
    let image_for_task = image.clone();
    let mount_for_task = mountpoint.clone();
    let device = row.loop_device.clone();
    let result = tokio::task::spawn_blocking(move || {
        diskhelper::unmount(
            &config,
            &root_for_task,
            &mount_for_task,
            device.as_deref(),
            &image_for_task,
            lazy,
        )
    })
    .await
    .map_err(|e| AppError::internal("unmount task", e))?;

    if let Err(e) = result {
        // A busy filesystem must not flip the disk into an error state; it is
        // still mounted and usable.
        if matches!(e, DiskOpError::Busy(_)) {
            return Err(AppError::from(e));
        }
        let message = e.to_string();
        sqlx::query(
            "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&message)
        .bind(unix_secs())
        .bind(id)
        .execute(&state.pool)
        .await?;
        return Err(AppError::from(e));
    }

    sqlx::query(
        "UPDATE virtual_disks SET state = 'ready', loop_device = NULL, error = NULL,
            updated_at = ? WHERE id = ?",
    )
    .bind(unix_secs())
    .bind(id)
    .execute(&state.pool)
    .await?;
    if let Some(library_id) = row.library_id.clone() {
        sqlx::query("UPDATE libraries SET available = 0, updated_at = ? WHERE id = ?")
            .bind(unix_secs())
            .bind(&library_id)
            .execute(&state.pool)
            .await?;
    }
    tracing::info!(disk_id = %id, "virtual disk unmounted");
    get_disk(state, master, id).await
}

// ---------------------------------------------------------------------------
// Resize
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ResizeDiskRequest {
    pub capacity_bytes: u64,
    /// Must be true: resizing rewrites filesystem metadata.
    pub confirm: bool,
}

/// Grow or shrink a disk. The disk must be unmounted: resizing a live ext4
/// filesystem through the loop device is not attempted here.
pub async fn resize_disk(
    state: &Arc<AppState>,
    master: &[u8; KEY_LEN],
    id: &str,
    request: ResizeDiskRequest,
) -> Result<VirtualDiskDto, AppError> {
    if !request.confirm {
        return Err(AppError::BadRequest(
            "Confirm the resize operation before continuing.".into(),
        ));
    }
    let lock = state.disk_locks.lock_for(id).await;
    let _guard = lock.lock().await;
    let row = load_row(state, id).await?;
    let image = PathBuf::from(&row.image_path);
    if diskops::is_mounted_at(Path::new(&row.mount_path)) {
        return Err(AppError::Conflict(
            "Unmount the disk before resizing it.".into(),
        ));
    }
    let capacity = diskops::round_capacity(request.capacity_bytes);
    if capacity < diskops::MIN_CAPACITY_BYTES {
        return Err(AppError::BadRequest(format!(
            "Capacity must be at least {}.",
            diskops::human_bytes(diskops::MIN_CAPACITY_BYTES)
        )));
    }
    if capacity > diskops::MAX_CAPACITY_BYTES {
        return Err(AppError::BadRequest(
            "Capacity is larger than the maximum supported image size.".into(),
        ));
    }
    if capacity == row.capacity_bytes as u64 {
        return get_disk(state, master, id).await;
    }
    let image_for_task = image.clone();
    let result =
        tokio::task::spawn_blocking(move || diskops::resize_image_to(&image_for_task, capacity))
            .await
            .map_err(|e| AppError::internal("resize task", e))?;

    match result {
        Ok(()) => {
            sqlx::query(
                "UPDATE virtual_disks SET capacity_bytes = ?, state = 'ready', error = NULL,
                    updated_at = ? WHERE id = ?",
            )
            .bind(capacity as i64)
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
            tracing::info!(disk_id = %id, "virtual disk resized");
            get_disk(state, master, id).await
        }
        Err(e) => {
            let message = e.to_string();
            sqlx::query(
                "UPDATE virtual_disks SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&message)
            .bind(unix_secs())
            .bind(id)
            .execute(&state.pool)
            .await?;
            Err(AppError::from(e))
        }
    }
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DeleteDiskRequest {
    /// Must be true: this permanently deletes the image and its contents.
    pub confirm: bool,
    /// Also delete the image file from the host. When false the file is kept so
    /// the user can recover it manually.
    #[serde(default)]
    pub delete_image: bool,
}

pub async fn delete_disk(
    state: &Arc<AppState>,
    id: &str,
    request: DeleteDiskRequest,
) -> Result<(), AppError> {
    if !request.confirm {
        return Err(AppError::BadRequest(
            "Confirm the delete operation before continuing.".into(),
        ));
    }
    let lock = state.disk_locks.lock_for(id).await;
    let _guard = lock.lock().await;
    let row = load_row(state, id).await?;
    if has_active_work(state) {
        return Err(busy_message());
    }

    // Unmount first so the image is not detached while in use.
    if diskops::is_mounted_at(Path::new(&row.mount_path)) {
        let master = state.vault.master_key()?;
        unmount_disk_locked(state, &master, id, false).await?;
    }

    if request.delete_image {
        let image = PathBuf::from(&row.image_path);
        match std::fs::remove_file(&image) {
            Ok(()) => {
                if let Some(parent) = image.parent() {
                    let _ = crate::libraryfs::fsync_dir(parent);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(AppError::internal("delete disk image", e));
            }
        }
    }

    let mut tx = state.pool.begin().await?;
    if let Some(library_id) = row.library_id.clone() {
        sqlx::query("DELETE FROM files WHERE library_id = ?")
            .bind(&library_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM folders WHERE library_id = ?")
            .bind(&library_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM libraries WHERE id = ?")
            .bind(&library_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM virtual_disks WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let mountpoint = PathBuf::from(&row.mount_path);
    if let Ok(root) = ensure_mount_root(&state.config) {
        let _ = std::fs::remove_dir(&mountpoint);
        let _ = root;
    }
    tracing::info!(disk_id = %id, "virtual disk deleted");
    Ok(())
}

// ---------------------------------------------------------------------------
// Startup / shutdown lifecycle
// ---------------------------------------------------------------------------

/// Repair state left behind by a crash and mount the disks that were mounted
/// before (or are marked `auto_mount`). Never fails startup: each disk is
/// handled independently and errors are recorded on the row.
pub async fn startup_recover(state: &Arc<AppState>) {
    let rows = match sqlx::query(
        "SELECT id, image_path, mount_path, state, auto_mount, loop_device
         FROM virtual_disks ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "virtual disk startup scan failed");
            return;
        }
    };
    if rows.is_empty() {
        return;
    }
    let Ok(master) = state.vault.master_key() else {
        // The vault is locked at startup; nothing can be mounted until the user
        // signs in. Disks stay `ready` and mount on demand.
        return;
    };
    for row in rows {
        let id: String = row.get("id");
        let image_path: String = row.get("image_path");
        let mount_path: String = row.get("mount_path");
        let state_value: String = row.get("state");
        let auto_mount: i64 = row.get("auto_mount");
        let image = PathBuf::from(&image_path);
        let mountpoint = PathBuf::from(&mount_path);

        // A disk caught mid-creation never finished formatting; mark it failed
        // instead of trying to mount a partial image.
        if state_value == "creating" {
            sqlx::query(
                "UPDATE virtual_disks SET state = 'error',
                    error = 'Creation was interrupted. Delete this disk and create it again.',
                    updated_at = ? WHERE id = ?",
            )
            .bind(unix_secs())
            .bind(&id)
            .execute(&state.pool)
            .await
            .ok();
            continue;
        }
        if !image.exists() {
            sqlx::query(
                "UPDATE virtual_disks SET state = 'error',
                    error = 'The disk image file is missing on the host.', updated_at = ?
                 WHERE id = ?",
            )
            .bind(unix_secs())
            .bind(&id)
            .execute(&state.pool)
            .await
            .ok();
            continue;
        }
        let was_mounted = diskops::is_mounted_at(&mountpoint);
        let should_mount = was_mounted || (auto_mount != 0 && state_value != "error");
        if !should_mount {
            continue;
        }
        // Mount through the normal path so locking, journal recovery and the
        // database updates all happen exactly once.
        match mount_disk(state, &master, &id).await {
            Ok(_) => tracing::info!(disk_id = %id, "virtual disk restored at startup"),
            Err(e) => tracing::warn!(disk_id = %id, error = %e, "virtual disk restore failed"),
        }
    }
}

/// Unmount every mounted disk at shutdown. Uses a lazy unmount only after the
/// server has stopped accepting requests, and skips disks that still report
/// active work so a running write is never torn down.
pub async fn shutdown_unmount_all(state: &Arc<AppState>) {
    let rows = match sqlx::query("SELECT id FROM virtual_disks")
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => rows,
        Err(_) => return,
    };
    if rows.is_empty() {
        return;
    }
    let Ok(master) = state.vault.master_key() else {
        return;
    };
    let active = has_active_work(state);
    for row in rows {
        let id: String = row.get("id");
        let lock = state.disk_locks.lock_for(&id).await;
        let _guard = lock.lock().await;
        let lazy = !active;
        if let Err(e) = unmount_disk_locked(state, &master, &id, lazy).await {
            tracing::warn!(disk_id = %id, error = %e, "virtual disk unmount at shutdown failed");
        }
    }
}

// ---------------------------------------------------------------------------
// Helper status (surfaced in the UI so a missing helper is explained clearly)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct DiskCapabilities {
    pub helper_available: bool,
    pub loop_available: bool,
    pub ext4_available: bool,
    pub mounts_dir: String,
    pub disks_dir: String,
}

pub fn capabilities(state: &Arc<AppState>) -> DiskCapabilities {
    let status = diskhelper::status(&state.config);
    DiskCapabilities {
        helper_available: status.available,
        loop_available: status.loop_available,
        ext4_available: status.ext4_available,
        mounts_dir: state.config.mounts_dir.display().to_string(),
        disks_dir: state.config.disks_dir.display().to_string(),
    }
}
