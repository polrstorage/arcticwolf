// Local Filesystem Backend
//
// Implements the Filesystem trait for local filesystem access.

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::fs as tokio_fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tracing::{debug, warn};

use super::handle::{FileHandle, HandleManager};
use super::{DirEntry, FileAttributes, FileTime, FileType, Filesystem, FsStats, Owner};

#[cfg(test)]
use super::handle::FileHandleExt;
#[cfg(test)]
use super::{ExportInfo, ExportRegistry, SquashPolicy};

/// Local filesystem implementation
pub struct LocalFilesystem {
    /// Root directory for exports
    root_path: PathBuf,
    /// File handle manager
    handle_manager: HandleManager,
    /// Root file handle
    root_handle: FileHandle,
}

impl LocalFilesystem {
    /// Create a new local filesystem backend
    ///
    /// # Arguments
    /// * `root_path` - Root directory to export (e.g., "/export")
    /// * `export_uid` - Non-zero export uid embedded in every file handle this
    ///   filesystem produces. The Phase-3 multi-export router uses the prefix
    ///   to dispatch operations to the right backend.
    pub fn new<P: AsRef<Path>>(root_path: P, export_uid: u32) -> Result<Self> {
        let root_path = root_path.as_ref().canonicalize().context(format!(
            "Failed to canonicalize root path: {:?}",
            root_path.as_ref()
        ))?;

        // Verify root path exists and is a directory
        let metadata = fs::metadata(&root_path)
            .context(format!("Failed to stat root path: {:?}", root_path))?;

        if !metadata.is_dir() {
            return Err(anyhow!("Root path is not a directory: {:?}", root_path));
        }

        let handle_manager = HandleManager::new(export_uid);

        // Create root handle
        let root_handle = handle_manager.create_handle(root_path.clone())?;

        debug!("LocalFilesystem created with root: {:?}", root_path);

        Ok(Self {
            root_path,
            handle_manager,
            root_handle,
        })
    }

    /// Return the root file handle for this export.
    ///
    /// Inherent (synchronous) accessor used by [`MultiExportFilesystem`] to
    /// fetch each export's root without going through `async fn` trait
    /// dispatch. The `Filesystem` trait deliberately does not expose a
    /// `root_handle` method — a multi-export router has no single root, so
    /// callers go through [`ExportRegistry::root_handle_for`] by name.
    pub fn root_file_handle(&self) -> FileHandle {
        self.root_handle.clone()
    }

    /// Resolve a file handle to a full path.
    ///
    /// Error string starts with `"Invalid handle"` (not `"Invalid file
    /// handle"`) so the per-operation NFS handlers' substring matchers map
    /// it to `NFS3ERR_STALE`; the previous wording had `"file"` between the
    /// two words and silently fell through to `NFS3ERR_IO`.
    fn resolve_handle(&self, handle: &FileHandle) -> Result<PathBuf> {
        self.handle_manager
            .lookup_path(handle)
            .ok_or_else(|| anyhow!("Invalid handle: not found in handle manager"))
    }

    /// Validate that a path is within the export root
    ///
    /// This prevents path traversal attacks (e.g., "../../../etc/passwd")
    fn validate_path(&self, path: &Path) -> Result<()> {
        // For paths that don't exist yet, we need to validate the parent directory
        // and then check if the final component would be safe
        let absolute_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            // This shouldn't happen in our code, but handle it defensively
            self.root_path.join(path)
        };

        // Check if path exists - if yes, canonicalize it
        // If not, canonicalize the parent and validate the final component
        let canonical = if absolute_path.exists() {
            absolute_path
                .canonicalize()
                .context(format!("Failed to canonicalize existing path: {:?}", path))?
        } else {
            // Get parent and canonicalize that
            let parent = absolute_path
                .parent()
                .ok_or_else(|| anyhow!("Path has no parent: {:?}", absolute_path))?;

            let canonical_parent = parent
                .canonicalize()
                .context(format!("Failed to canonicalize parent path: {:?}", parent))?;

            // Check if parent is within root
            if !canonical_parent.starts_with(&self.root_path) {
                warn!(
                    "Path traversal attempt: parent {:?} is outside root {:?}",
                    canonical_parent, self.root_path
                );
                return Err(anyhow!("Path is outside export root"));
            }

            // Get final component and validate it doesn't contain traversal attempts
            if let Some(file_name) = absolute_path.file_name() {
                let file_name_str = file_name
                    .to_str()
                    .ok_or_else(|| anyhow!("Invalid filename encoding"))?;

                if file_name_str.contains("..") || file_name_str.contains('/') {
                    return Err(anyhow!("Invalid filename: {}", file_name_str));
                }

                // Return the would-be canonical path
                canonical_parent.join(file_name)
            } else {
                return Err(anyhow!("Path has no filename component"));
            }
        };

        if !canonical.starts_with(&self.root_path) {
            warn!(
                "Path traversal attempt: {:?} is outside root {:?}",
                canonical, self.root_path
            );
            return Err(anyhow!("Path is outside export root"));
        }

        Ok(())
    }

    /// Convert std::fs::Metadata to FileAttributes
    fn metadata_to_attr(&self, metadata: &fs::Metadata, _path: &Path) -> FileAttributes {
        let ftype = ftype_of(metadata.file_type());

        FileAttributes {
            ftype,
            mode: metadata.permissions().mode(),
            nlink: metadata.nlink() as u32,
            uid: metadata.uid(),
            gid: metadata.gid(),
            size: metadata.len(),
            used: metadata.blocks() * 512, // blocks are typically 512 bytes
            rdev: (metadata.rdev() as u32, 0),
            fsid: metadata.dev(),
            fileid: metadata.ino(),
            atime: FileTime {
                seconds: metadata.atime() as u64,
                nseconds: metadata.atime_nsec() as u32,
            },
            mtime: FileTime {
                seconds: metadata.mtime() as u64,
                nseconds: metadata.mtime_nsec() as u32,
            },
            ctime: FileTime {
                seconds: metadata.ctime() as u64,
                nseconds: metadata.ctime_nsec() as u32,
            },
        }
    }
}

#[async_trait]
impl Filesystem for LocalFilesystem {
    async fn lookup(&self, dir_handle: &FileHandle, name: &str) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Check the entry exists without following it: a dangling symlink
        // is still an entry the client may READLINK, chown or remove.
        if tokio_fs::symlink_metadata(&full_path).await.is_err() {
            return Err(anyhow!("File not found: {}", name));
        }

        // Create or get existing handle
        let handle = self.handle_manager.create_handle(full_path)?;

        debug!("LOOKUP: {:?}/{} -> handle", dir_path, name);

        Ok(handle)
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        let path = self.resolve_handle(handle)?;

        // lstat: a symlink handle describes the link itself (NF3LNK), as
        // READDIR already reports it, and a dangling link still has
        // attributes to check SETATTR against.
        let metadata = tokio_fs::symlink_metadata(&path)
            .await
            .context(format!("Failed to stat: {:?}", path))?;

        Ok(self.metadata_to_attr(&metadata, &path))
    }

    async fn read(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<Vec<u8>> {
        let path = self.resolve_handle(handle)?;

        let mut file = tokio_fs::File::open(&path)
            .await
            .context(format!("Failed to open file: {:?}", path))?;

        // Seek to offset
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .context("Failed to seek")?;

        // Read up to count bytes
        let mut buffer = vec![0u8; count as usize];
        let bytes_read = file
            .read(&mut buffer)
            .await
            .context("Failed to read file")?;

        // Truncate buffer to actual bytes read
        buffer.truncate(bytes_read);

        debug!(
            "READ: {:?} offset={} count={} -> {} bytes",
            path, offset, count, bytes_read
        );

        Ok(buffer)
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        cookie: u64,
        count: u32,
    ) -> Result<(Vec<DirEntry>, bool)> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Verify it's a directory
        let metadata = tokio_fs::metadata(&dir_path)
            .await
            .context(format!("Failed to stat directory: {:?}", dir_path))?;

        if !metadata.is_dir() {
            return Err(anyhow!("Not a directory: {:?}", dir_path));
        }

        // Read directory entries
        let mut read_dir = tokio_fs::read_dir(&dir_path)
            .await
            .context(format!("Failed to read directory: {:?}", dir_path))?;

        // Collect all entries
        let mut entries: Vec<DirEntry> = Vec::new();
        let mut index: u64 = 0;

        while let Some(entry) = read_dir
            .next_entry()
            .await
            .context("Failed to read directory entry")?
        {
            let entry_path = entry.path();
            let entry_metadata = entry
                .metadata()
                .await
                .context(format!("Failed to get metadata for: {:?}", entry_path))?;

            let file_type = ftype_of(entry_metadata.file_type());

            let name = entry.file_name().to_string_lossy().to_string();

            // Skip entries before cookie (cookie is 0-based index + 1)
            if cookie > 0 && index < cookie {
                index += 1;
                continue;
            }

            entries.push(DirEntry {
                fileid: entry_metadata.ino(),
                name,
                file_type,
            });

            index += 1;

            // Check if we've reached the requested count
            if entries.len() >= count as usize {
                debug!(
                    "READDIR: {:?} cookie={} count={} -> {} entries (more available)",
                    dir_path,
                    cookie,
                    count,
                    entries.len()
                );
                return Ok((entries, false)); // Not EOF, more entries available
            }
        }

        debug!(
            "READDIR: {:?} cookie={} count={} -> {} entries (EOF)",
            dir_path,
            cookie,
            count,
            entries.len()
        );

        Ok((entries, true)) // EOF reached
    }

    async fn write(&self, handle: &FileHandle, offset: u64, data: &[u8]) -> Result<u32> {
        let path = self.resolve_handle(handle)?;

        // No O_CREAT: the handle names a file that exists, and a file that
        // vanished must fail rather than reappear owned by the daemon.
        // O_CREAT would also trip fs.protected_regular, which refuses it
        // to root on another user's file in a world-writable sticky dir.
        let mut file = tokio_fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .context(format!("Failed to open file for writing: {:?}", path))?;

        // Seek to offset
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .context("Failed to seek")?;

        // Write data
        let bytes_written = file.write(data).await.context("Failed to write file")?;

        // Flush to disk
        file.sync_all().await.context("Failed to sync file")?;

        debug!(
            "WRITE: {:?} offset={} count={} -> {} bytes",
            path,
            offset,
            data.len(),
            bytes_written
        );

        Ok(bytes_written as u32)
    }

    async fn setattr_size(&self, handle: &FileHandle, size: u64) -> Result<()> {
        let path = self.resolve_handle(handle)?;

        let file = tokio_fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .context(format!("Failed to open file for setattr: {:?}", path))?;

        file.set_len(size)
            .await
            .context("Failed to set file size")?;

        debug!("SETATTR: {:?} size={}", path, size);

        Ok(())
    }

    async fn setattr_mode(&self, handle: &FileHandle, mode: u32) -> Result<()> {
        let path = self.resolve_handle(handle)?;

        let permissions = fs::Permissions::from_mode(mode);
        tokio_fs::set_permissions(&path, permissions)
            .await
            .context(format!("Failed to set permissions: {:?}", path))?;

        debug!("SETATTR: {:?} mode={:o}", path, mode);

        Ok(())
    }

    async fn setattr_owner(
        &self,
        handle: &FileHandle,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        let path = self.resolve_handle(handle)?;

        // `lchown` so a symlink's own owner changes rather than its
        // target's. `None` leaves the respective id untouched. Changing the
        // owner needs CAP_CHOWN, so this fails with EPERM when the daemon
        // is not running as root; the handler maps that to NFS3ERR_PERM.
        let target = path.clone();
        tokio::task::spawn_blocking(move || std::os::unix::fs::lchown(&target, uid, gid))
            .await
            .context("spawn_blocking failed")?
            .context(format!("Failed to chown {:?} to {:?}:{:?}", path, uid, gid))?;

        debug!("SETATTR: {:?} uid={:?} gid={:?}", path, uid, gid);

        Ok(())
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &str,
        mode: u32,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Create file. O_EXCL turns an existing entry into an error
        // instead of truncating it, so the caller can tell a file it just
        // made (and may hand to the client) from one that was already there.
        let file = tokio_fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full_path)
            .await
            .context(format!("Failed to create file: {:?}", full_path))?
            .into_std()
            .await;

        let path = full_path.clone();
        tokio::task::spawn_blocking(move || settle_new_file(&file, &path, mode, owner))
            .await
            .context("spawn_blocking failed")?
            .context("Failed to set permissions")?;

        // Create handle
        let handle = self.handle_manager.create_handle(full_path.clone())?;

        debug!("CREATE: {:?} mode={:o} -> handle", full_path, mode);

        Ok(handle)
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &str,
        owner: Option<Owner>,
        verifier: [u8; 8],
    ) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        let (v_mtime, v_atime) = verifier_times(verifier);
        match tokio_fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full_path)
            .await
        {
            Ok(file) => {
                let file = file.into_std().await;
                let path = full_path.clone();
                tokio::task::spawn_blocking(move || {
                    settle_new_file(&file, &path, 0o644, owner)?;
                    let times = fs::FileTimes::new()
                        .set_accessed(SystemTime::UNIX_EPOCH + Duration::from_secs(v_atime.into()))
                        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(v_mtime.into()));
                    file.set_times(times)
                })
                .await
                .context("spawn_blocking failed")?
                .context(format!("Failed to store the verifier on {:?}", full_path))?;
                debug!("CREATE EXCLUSIVE: {:?} -> handle", full_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // A retransmit of a create that did succeed finds an empty
                // regular file still carrying the verifier.
                let meta = tokio_fs::symlink_metadata(&full_path)
                    .await
                    .context(format!("Failed to stat: {:?}", full_path))?;
                let retransmit = meta.file_type().is_file()
                    && meta.len() == 0
                    && meta.mtime() == i64::from(v_mtime)
                    && meta.atime() == i64::from(v_atime);
                if !retransmit {
                    return Err(e).context(format!("Failed to create file: {:?}", full_path));
                }
                debug!(
                    "CREATE EXCLUSIVE: {:?} carries the verifier, retransmit",
                    full_path
                );
            }
            Err(e) => return Err(e).context(format!("Failed to create file: {:?}", full_path)),
        }

        Ok(self.handle_manager.create_handle(full_path)?)
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &str) -> Result<()> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Remove file
        tokio_fs::remove_file(&full_path)
            .await
            .context(format!("Failed to remove file: {:?}", full_path))?;

        debug!("REMOVE: {:?}", full_path);

        Ok(())
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &str,
        mode: u32,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid directory name: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Create directory
        tokio_fs::create_dir(&full_path)
            .await
            .context(format!("Failed to create directory: {:?}", full_path))?;

        // Owner and mode go through a descriptor of the directory we just
        // made, so a concurrent rename cannot point them at something else.
        let path = full_path.clone();
        tokio::task::spawn_blocking(move || {
            let dir = pin_new_object(&path, FileType::Directory)?;
            settle_new_file(&dir, &path, mode, owner)
        })
        .await
        .context("spawn_blocking failed")?
        .context("Failed to set permissions")?;

        // Create handle
        let handle = self.handle_manager.create_handle(full_path.clone())?;

        debug!("MKDIR: {:?} mode={:o} -> handle", full_path, mode);

        Ok(handle)
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &str) -> Result<()> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid directory name: {}", name));
        }

        let full_path = dir_path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Remove directory
        tokio_fs::remove_dir(&full_path)
            .await
            .context(format!("Failed to remove directory: {:?}", full_path))?;

        debug!("RMDIR: {:?}", full_path);

        Ok(())
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &str,
        to_dir_handle: &FileHandle,
        to_name: &str,
    ) -> Result<()> {
        let from_dir_path = self.resolve_handle(from_dir_handle)?;
        let to_dir_path = self.resolve_handle(to_dir_handle)?;

        // Security: prevent path traversal
        if from_name.contains('/') || from_name.contains("..") {
            return Err(anyhow!("Invalid source name: {}", from_name));
        }
        if to_name.contains('/') || to_name.contains("..") {
            return Err(anyhow!("Invalid target name: {}", to_name));
        }

        let from_full_path = from_dir_path.join(from_name);
        let to_full_path = to_dir_path.join(to_name);

        // Validate both paths are within export root
        self.validate_path(&from_full_path)?;
        self.validate_path(&to_full_path)?;

        // Rename/move the file or directory
        tokio_fs::rename(&from_full_path, &to_full_path)
            .await
            .context(format!(
                "Failed to rename {:?} to {:?}",
                from_full_path, to_full_path
            ))?;

        debug!("RENAME: {:?} -> {:?}", from_full_path, to_full_path);

        Ok(())
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &str,
        target: &str,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal in symlink name
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid symlink name: {}", name));
        }

        let symlink_path = dir_path.join(name);

        // Validate symlink path is within export root
        self.validate_path(&symlink_path)?;

        // Check if file/symlink already exists
        if symlink_path.exists() {
            return Err(anyhow!(
                "File or symlink already exists: {:?}",
                symlink_path
            ));
        }

        // Create symbolic link
        tokio_fs::symlink(target, &symlink_path)
            .await
            .context(format!(
                "Failed to create symlink {:?} -> {}",
                symlink_path, target
            ))?;

        if let Some(owner) = owner {
            let path = symlink_path.clone();
            tokio::task::spawn_blocking(move || {
                let link = pin_new_object(&path, FileType::SymbolicLink)?;
                chown_fd(&link, &path, owner);
                Ok::<(), std::io::Error>(())
            })
            .await
            .context("spawn_blocking failed")?
            .context("Failed to set owner")?;
        }

        debug!("SYMLINK: {:?} -> {}", symlink_path, target);

        // Create handle for the new symlink
        let handle = self.handle_manager.create_handle(symlink_path.clone())?;
        Ok(handle)
    }

    async fn readlink(&self, handle: &FileHandle) -> Result<String> {
        let path = self.resolve_handle(handle)?;

        // Verify the path is a symlink
        let metadata = tokio_fs::symlink_metadata(&path)
            .await
            .context(format!("Failed to get metadata for {:?}", path))?;

        if !metadata.file_type().is_symlink() {
            return Err(anyhow!("Not a symbolic link: {:?}", path));
        }

        // Read the symlink target
        let target = tokio_fs::read_link(&path)
            .await
            .context(format!("Failed to read symlink {:?}", path))?;

        let target_str = target.to_string_lossy().to_string();

        debug!("READLINK: {:?} -> {}", path, target_str);

        Ok(target_str)
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &str,
    ) -> Result<FileHandle> {
        let file_path = self.resolve_handle(file_handle)?;
        let dir_path = self.resolve_handle(dir_handle)?;

        // Security: prevent path traversal in link name
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid link name: {}", name));
        }

        let link_path = dir_path.join(name);

        // Validate link path is within export root
        self.validate_path(&link_path)?;

        // Check if target already exists
        if link_path.exists() {
            return Err(anyhow!("File already exists: {:?}", link_path));
        }

        // Get source file metadata to check if it's a directory
        let metadata = tokio_fs::metadata(&file_path)
            .await
            .context(format!("Failed to get metadata for {:?}", file_path))?;

        // Cannot create hard link to a directory (POSIX restriction)
        if metadata.is_dir() {
            return Err(anyhow!(
                "Cannot create hard link to directory: {:?}",
                file_path
            ));
        }

        // Create hard link
        tokio_fs::hard_link(&file_path, &link_path)
            .await
            .context(format!(
                "Failed to create hard link {:?} -> {:?}",
                link_path, file_path
            ))?;

        debug!("LINK: {:?} -> {:?}", link_path, file_path);

        // Return the same file handle (hard links share the same inode)
        Ok(file_handle.clone())
    }

    async fn commit(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<()> {
        let path = self.resolve_handle(handle)?;

        // Open file for syncing
        let file = tokio_fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .context(format!("Failed to open file for commit: {:?}", path))?;

        // Sync data to disk
        // Note: For a more sophisticated implementation, we could:
        // 1. Only sync the specified range (offset, count) if the OS supports it
        // 2. Use sync_data() instead of sync_all() to skip metadata sync
        // 3. Track UNSTABLE writes and only sync those
        //
        // For now, we sync all data in the file for simplicity
        file.sync_all()
            .await
            .context(format!("Failed to sync file: {:?}", path))?;

        debug!("COMMIT: {:?} (offset={}, count={})", path, offset, count);

        Ok(())
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        let path = self.resolve_handle(handle)?;

        // statvfs/pathconf are synchronous syscalls; run them on the blocking
        // pool so they don't stall the tokio reactor under load.
        tokio::task::spawn_blocking(move || query_fs_stats(&path))
            .await
            .context("spawn_blocking failed")?
    }

    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &str,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        let dir_path = self.resolve_handle(dir_handle)?;
        let file_path = dir_path.join(name);

        debug!(
            "MKNOD: {:?}/{} type={:?} mode={:o} rdev=({}, {})",
            dir_path, name, file_type, mode, rdev.0, rdev.1
        );

        // Create special files using libc on Linux; blocking operations are wrapped in spawn_blocking.
        let file_path_clone = file_path.clone();
        let file_type_clone = file_type;

        tokio::task::spawn_blocking(move || {
            match file_type_clone {
                FileType::NamedPipe => {
                    use std::ffi::CString;
                    let c_path = CString::new(file_path_clone.as_os_str().as_encoded_bytes())?;
                    // SAFETY: `c_path` is NUL-terminated and outlives the call.
                    let result = unsafe { libc::mkfifo(c_path.as_ptr(), mode as libc::mode_t) };
                    if result != 0 {
                        return Err(anyhow::anyhow!(
                            "Failed to create FIFO: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                }
                FileType::Socket => {
                    // Unix domain sockets are typically created by bind(), not mknod
                    return Err(anyhow::anyhow!(
                        "Socket creation via MKNOD not fully supported"
                    ));
                }
                FileType::CharDevice | FileType::BlockDevice => {
                    use std::ffi::CString;
                    let c_path = CString::new(file_path_clone.as_os_str().as_encoded_bytes())?;
                    let dev = libc::makedev(rdev.0, rdev.1);
                    let mode_with_type = (mode as libc::mode_t)
                        | match file_type_clone {
                            FileType::CharDevice => libc::S_IFCHR as libc::mode_t,
                            FileType::BlockDevice => libc::S_IFBLK as libc::mode_t,
                            _ => 0,
                        };
                    // SAFETY: `c_path` is NUL-terminated and outlives the call.
                    let result = unsafe { libc::mknod(c_path.as_ptr(), mode_with_type, dev) };
                    if result != 0 {
                        return Err(anyhow::anyhow!(
                            "Failed to create device: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                }
                _ => {
                    return Err(anyhow::anyhow!(
                        "Invalid file type for MKNOD: {:?}",
                        file_type_clone
                    ));
                }
            }
            if let Some(owner) = owner {
                let node = pin_new_object(&file_path_clone, file_type_clone)?;
                chown_fd(&node, &file_path_clone, owner);
            }
            Ok(())
        })
        .await
        .context("spawn_blocking failed")??;

        // Create handle for the new special file
        let handle = self.handle_manager.create_handle(file_path.clone())?;
        Ok(handle)
    }
}

/// Map an `std` file type onto the FSAL's.
fn ftype_of(ft: fs::FileType) -> FileType {
    use std::os::unix::fs::FileTypeExt;
    if ft.is_dir() {
        FileType::Directory
    } else if ft.is_file() {
        FileType::RegularFile
    } else if ft.is_symlink() {
        FileType::SymbolicLink
    } else if ft.is_fifo() {
        FileType::NamedPipe
    } else if ft.is_char_device() {
        FileType::CharDevice
    } else if ft.is_block_device() {
        FileType::BlockDevice
    } else if ft.is_socket() {
        FileType::Socket
    } else {
        FileType::RegularFile // Default
    }
}

/// Give the object behind `file` to `owner`.
///
/// `file` is the descriptor `create` got from `O_EXCL`, or an `O_NOFOLLOW`
/// open [`pin_new_object`] has checked, so a concurrent rename in the
/// parent cannot redirect the chown to another user's object. It runs
/// before any chmod, because chown clears set-id bits. Failure is logged,
/// not returned: the object exists, and the usual cause is a daemon
/// without `CAP_CHOWN`, which main.rs warns about at startup.
fn chown_fd(file: &fs::File, path: &Path, owner: Owner) {
    // SAFETY: `file` stays open across the call and the path argument is a
    // NUL-terminated literal.
    let rc = unsafe {
        libc::fchownat(
            file.as_raw_fd(),
            c"".as_ptr(),
            owner.uid,
            owner.gid,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc != 0 {
        warn!(
            "could not set owner {}:{} on new object {:?}: {}",
            owner.uid,
            owner.gid,
            path,
            std::io::Error::last_os_error()
        );
    }
}

/// Owner, then mode, through the descriptor of a file we just created.
fn settle_new_file(
    file: &fs::File,
    path: &Path,
    mode: u32,
    owner: Option<Owner>,
) -> std::io::Result<()> {
    if let Some(owner) = owner {
        chown_fd(file, path, owner);
    }
    file.set_permissions(fs::Permissions::from_mode(mode))
}

/// Open the object just created at `path` for [`chown_fd`] without
/// following anything, and make sure it is still the one we made: the
/// daemon creates as itself, so an entry of another type or owner was
/// swapped in by a concurrent rename and must not be touched. A directory
/// gets a real descriptor (its mode is set through it too); anything else
/// an `O_PATH` one.
fn pin_new_object(path: &Path, want: FileType) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = if want == FileType::Directory {
        libc::O_DIRECTORY
    } else {
        libc::O_PATH
    } | libc::O_NOFOLLOW;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    let meta = file.metadata()?;
    if ftype_of(meta.file_type()) != want || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(std::io::Error::other(format!(
            "{:?} was replaced before it could be handed over",
            path
        )));
    }
    Ok(file)
}

/// The mtime and atime seconds a CREATE EXCLUSIVE verifier is stored as:
/// its first and second four bytes, big-endian, as knfsd does.
fn verifier_times(verifier: [u8; 8]) -> (u32, u32) {
    let [m0, m1, m2, m3, a0, a1, a2, a3] = verifier;
    (
        u32::from_be_bytes([m0, m1, m2, m3]),
        u32::from_be_bytes([a0, a1, a2, a3]),
    )
}

/// Query `statvfs(2)` and `pathconf(2)` to assemble [`FsStats`] for `path`.
///
/// Runs entirely from synchronous syscalls so callers can dispatch it on the
/// blocking pool. The fallback defaults for `_PC_*` queries match what NFSv3
/// servers typically advertise when the underlying filesystem doesn't expose
/// a meaningful value (255 char names, 32k hard links).
fn query_fs_stats(path: &Path) -> Result<FsStats> {
    use std::ffi::CString;

    let c_path =
        CString::new(path.as_os_str().as_encoded_bytes()).context("Path contains interior NUL")?;

    // SAFETY: zero-initialized libc::statvfs is a valid POD per POSIX; the
    // syscall fills it on success and the caller only reads fields on rc==0.
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is NUL-terminated and `sv` is a writable statvfs.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut sv) };
    if rc != 0 {
        return Err(anyhow!(
            "statvfs({:?}) failed: {}",
            path,
            std::io::Error::last_os_error()
        ));
    }

    // statvfs reports block counts in units of f_frsize; multiply through so
    // FsStats fields are always raw bytes regardless of the underlying fs.
    // The fsblkcnt_t / fsfilcnt_t fields are already u64 on the Linux
    // targets we compile for, so no `as u64` cast is needed.
    // POSIX permits f_frsize == 0; fall back to f_bsize and then 4096
    // so total/free/avail never silently collapse to 0 and break df.
    let frsize = if sv.f_frsize > 0 {
        sv.f_frsize
    } else if sv.f_bsize > 0 {
        sv.f_bsize
    } else {
        4096
    };
    let total_bytes = sv.f_blocks * frsize;
    let free_bytes = sv.f_bfree * frsize;
    let avail_bytes = sv.f_bavail * frsize;
    let block_size = if sv.f_bsize > 0 {
        sv.f_bsize as u32
    } else {
        4096
    };

    // SAFETY: `c_path` is NUL-terminated and pathconf only reads it.
    let pathconf = |name| unsafe { libc::pathconf(c_path.as_ptr(), name) };

    // pathconf returns -1 for "unknown / no limit"; substitute a sensible
    // default so wire reply fields are never garbage.
    let name_max = pathconf(libc::_PC_NAME_MAX);
    let max_name_len = if name_max > 0 { name_max as u32 } else { 255 };

    let link_max = pathconf(libc::_PC_LINK_MAX);
    let link_max = if link_max > 0 { link_max as u32 } else { 32000 };

    // _PC_NO_TRUNC > 0 means the filesystem rejects oversize names. Treat
    // an "unknown" answer (-1) as "rejects" — matches Linux ext4 default
    // and is the safer fsstat advertisement.
    let no_truncate_pc = pathconf(libc::_PC_NO_TRUNC);
    let no_truncate = no_truncate_pc != 0;

    Ok(FsStats {
        total_bytes,
        free_bytes,
        avail_bytes,
        total_files: sv.f_files,
        free_files: sv.f_ffree,
        avail_files: sv.f_favail,
        block_size,
        max_name_len,
        link_max,
        no_truncate,
        // POSIX filesystems on Linux are case-sensitive and case-preserving.
        // The pathconf table doesn't carry case behavior, so hardcode the
        // common-case answer; a future case-insensitive backend would
        // override this on its own ExportRegistry impl.
        case_insensitive: false,
        case_preserving: true,
    })
}

/// Degenerate [`ExportRegistry`] impl so a bare `LocalFilesystem` satisfies
/// [`NfsBackend`] in unit tests that don't bother wiring up a full
/// [`MultiExportFilesystem`]. A real server always goes through the router,
/// which provides the meaningful per-export answers.
///
/// Gated to `#[cfg(test)]` so production code cannot accidentally reach the
/// degenerate "always rw, no exports" answers — anything serving real clients
/// must go through `MultiExportFilesystem`.
///
/// - `root_handle_for` / `list_exports`: return empty — there is no
///   advertised name for a bare LocalFilesystem; MOUNT MNT against one
///   would correctly fail with NOENT.
/// - `is_read_only`: always `false`, since LocalFilesystem itself carries no
///   read-only flag. `check_writable` therefore always allows mutations
///   through a bare LocalFilesystem (which is what the per-op tests want).
/// - `export_for_handle`: decode the uid prefix straight from the handle.
#[cfg(test)]
impl ExportRegistry for LocalFilesystem {
    fn root_handle_for(&self, _name: &str) -> Option<FileHandle> {
        None
    }

    fn list_exports(&self) -> Vec<ExportInfo> {
        Vec::new()
    }

    fn is_read_only(&self, _handle: &FileHandle) -> bool {
        false
    }

    fn squash_policy(&self, _handle: &FileHandle) -> SquashPolicy {
        SquashPolicy::NONE
    }

    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32> {
        handle.as_slice().export_uid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Helper: Create a test filesystem with a temporary directory
    fn create_test_fs() -> (LocalFilesystem, TempDir) {
        let temp_dir = TempDir::new().expect("Failed to create temp dir");
        let fs = LocalFilesystem::new(temp_dir.path(), 1).expect("Failed to create filesystem");
        (fs, temp_dir)
    }

    /// chown to a different uid needs CAP_CHOWN, which the test process
    /// only has inside the root build container.
    fn running_as_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[tokio::test]
    async fn test_setattr_owner_changes_uid_gid_without_following_symlinks() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let file = fs.create(&root, "owned", 0o644, None).await.unwrap();
        let link = fs.symlink(&root, "link", "owned", None).await.unwrap();

        fs.setattr_owner(&file, Some(1000), Some(1001))
            .await
            .unwrap();
        let meta = std::fs::metadata(temp_dir.path().join("owned")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (1000, 1001));

        // Only the gid, and only on the link itself.
        fs.setattr_owner(&link, None, Some(2000)).await.unwrap();
        let link_meta = std::fs::symlink_metadata(temp_dir.path().join("link")).unwrap();
        assert_eq!(link_meta.gid(), 2000);
        let target_meta = std::fs::metadata(temp_dir.path().join("owned")).unwrap();
        assert_eq!((target_meta.uid(), target_meta.gid()), (1000, 1001));
    }

    #[tokio::test]
    async fn test_root_handle() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        assert!(!root.is_empty(), "Root handle should not be empty");
        assert_eq!(root.len(), 32, "Root handle should be 32 bytes");
    }

    #[tokio::test]
    async fn test_getattr_root() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        let attr = fs
            .getattr(&root)
            .await
            .expect("Failed to get root attributes");
        assert_eq!(
            attr.ftype,
            FileType::Directory,
            "Root should be a directory"
        );
    }

    #[tokio::test]
    async fn test_write_does_not_recreate_removed_file() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let file = fs.create(&root, "gone", 0o644, None).await.unwrap();
        std::fs::remove_file(temp_dir.path().join("gone")).unwrap();

        let err = fs.write(&file, 0, b"late").await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotFound)
        );
        assert!(!temp_dir.path().join("gone").exists());
    }

    #[tokio::test]
    async fn test_create_refuses_existing_file() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let taken = temp_dir.path().join("taken");
        std::fs::write(&taken, b"keep me").unwrap();
        std::fs::set_permissions(&taken, fs::Permissions::from_mode(0o644)).unwrap();

        let err = fs.create(&root, "taken", 0o600, None).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        // Neither the contents nor the mode of the existing file changed.
        assert_eq!(std::fs::read(&taken).unwrap(), b"keep me");
        assert_eq!(std::fs::metadata(&taken).unwrap().mode() & 0o777, 0o644);
    }

    #[tokio::test]
    async fn test_create_and_lookup_file() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create a file
        let file_handle = fs
            .create(&root, "test.txt", 0o644, None)
            .await
            .expect("Failed to create file");

        // Lookup the file
        let lookup_handle = fs
            .lookup(&root, "test.txt")
            .await
            .expect("Failed to lookup file");

        assert_eq!(file_handle, lookup_handle, "Handles should match");

        // Get attributes
        let attr = fs
            .getattr(&file_handle)
            .await
            .expect("Failed to get attributes");
        assert_eq!(
            attr.ftype,
            FileType::RegularFile,
            "Should be a regular file"
        );
        assert_eq!(attr.size, 0, "New file should be empty");
    }

    #[tokio::test]
    async fn test_write_and_read() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create file
        let file_handle = fs
            .create(&root, "data.txt", 0o644, None)
            .await
            .expect("Failed to create file");

        // Write data
        let data = b"Hello, NFS World!";
        let written = fs
            .write(&file_handle, 0, data)
            .await
            .expect("Failed to write");
        assert_eq!(written, data.len() as u32, "Should write all bytes");

        // Read data back
        let read_data = fs
            .read(&file_handle, 0, data.len() as u32)
            .await
            .expect("Failed to read");
        assert_eq!(read_data, data, "Read data should match written data");

        // Read partial data
        let partial = fs
            .read(&file_handle, 7, 3)
            .await
            .expect("Failed to read partial");
        assert_eq!(partial, b"NFS", "Partial read should work");
    }

    #[tokio::test]
    async fn test_mkdir_and_lookup() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create directory
        let dir_handle = fs
            .mkdir(&root, "subdir", 0o755, None)
            .await
            .expect("Failed to create directory");

        // Lookup directory
        let lookup_handle = fs
            .lookup(&root, "subdir")
            .await
            .expect("Failed to lookup directory");

        assert_eq!(dir_handle, lookup_handle, "Handles should match");

        // Get attributes
        let attr = fs
            .getattr(&dir_handle)
            .await
            .expect("Failed to get attributes");
        assert_eq!(attr.ftype, FileType::Directory, "Should be a directory");
    }

    #[tokio::test]
    async fn test_nested_operations() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create nested directory structure
        let dir1 = fs
            .mkdir(&root, "dir1", 0o755, None)
            .await
            .expect("Failed to create dir1");

        let dir2 = fs
            .mkdir(&dir1, "dir2", 0o755, None)
            .await
            .expect("Failed to create dir2");

        // Create file in nested directory
        let file = fs
            .create(&dir2, "nested.txt", 0o644, None)
            .await
            .expect("Failed to create nested file");

        // Write and read
        fs.write(&file, 0, b"nested content")
            .await
            .expect("Failed to write");

        let content = fs.read(&file, 0, 100).await.expect("Failed to read");
        assert_eq!(content, b"nested content");
    }

    #[tokio::test]
    async fn test_remove_file() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create and remove file
        fs.create(&root, "temp.txt", 0o644, None)
            .await
            .expect("Failed to create file");

        fs.remove(&root, "temp.txt")
            .await
            .expect("Failed to remove file");

        // Lookup should fail
        let result = fs.lookup(&root, "temp.txt").await;
        assert!(result.is_err(), "Lookup should fail after removal");
    }

    #[tokio::test]
    async fn test_rmdir() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create and remove directory
        fs.mkdir(&root, "tempdir", 0o755, None)
            .await
            .expect("Failed to create directory");

        fs.rmdir(&root, "tempdir")
            .await
            .expect("Failed to remove directory");

        // Lookup should fail
        let result = fs.lookup(&root, "tempdir").await;
        assert!(result.is_err(), "Lookup should fail after rmdir");
    }

    #[tokio::test]
    async fn test_path_traversal_prevention() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Try to create file with path traversal
        let result = fs.create(&root, "../etc/passwd", 0o644, None).await;
        assert!(result.is_err(), "Should prevent path traversal with ..");

        let result = fs.create(&root, "subdir/../file", 0o644, None).await;
        assert!(result.is_err(), "Should prevent .. in filename");

        let result = fs.create(&root, "dir/file", 0o644, None).await;
        assert!(result.is_err(), "Should prevent / in filename");
    }

    #[tokio::test]
    async fn test_lookup_nonexistent() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        let result = fs.lookup(&root, "nonexistent.txt").await;
        assert!(result.is_err(), "Lookup should fail for nonexistent file");
    }

    #[tokio::test]
    async fn fs_stats_returns_sensible_values_for_tempdir() {
        // Validate the values reported by statvfs/pathconf round-trip into
        // FsStats with no negative coercion / off-by-blocksize errors. We
        // don't assert exact numbers (those vary by host filesystem) but
        // check the invariants every NFS reply will depend on.
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        let stats = fs.fs_stats(&root).await.expect("fs_stats must succeed");

        assert!(
            stats.total_bytes > 0,
            "tempdir backing fs must have capacity"
        );
        assert!(
            stats.free_bytes <= stats.total_bytes,
            "free <= total invariant"
        );
        assert!(
            stats.avail_bytes <= stats.free_bytes,
            "avail <= free invariant (non-root sees no more than root)"
        );
        assert!(stats.block_size > 0, "block_size must be non-zero");
        assert!(stats.max_name_len > 0, "name_max must be non-zero");
        assert!(stats.link_max > 0, "link_max must be non-zero");
        // POSIX filesystems on Linux are case-sensitive and case-preserving.
        assert!(!stats.case_insensitive);
        assert!(stats.case_preserving);
    }

    #[tokio::test]
    async fn fs_stats_rejects_unknown_handle() {
        let (fs, _temp_dir) = create_test_fs();
        // Random 32-byte handle that was never registered.
        let bogus: FileHandle = vec![0xAA; 32];
        let err = fs
            .fs_stats(&bogus)
            .await
            .expect_err("unknown handle must error");
        // The "Invalid handle" prefix is what the NFS fsstat/fsinfo handlers
        // key on to return NFS3ERR_STALE.
        assert!(err.to_string().contains("Invalid handle"), "got: {err}");
    }

    #[tokio::test]
    async fn test_handle_idempotency() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create file
        fs.create(&root, "file.txt", 0o644, None)
            .await
            .expect("Failed to create file");

        // Lookup multiple times should return same handle
        let handle1 = fs
            .lookup(&root, "file.txt")
            .await
            .expect("Failed to lookup");
        let handle2 = fs
            .lookup(&root, "file.txt")
            .await
            .expect("Failed to lookup");

        assert_eq!(
            handle1, handle2,
            "Multiple lookups should return same handle"
        );
    }

    #[tokio::test]
    async fn test_dangling_symlink_has_attributes_and_can_be_looked_up() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        std::os::unix::fs::symlink("/nowhere", temp_dir.path().join("dangle")).unwrap();

        let handle = fs.lookup(&root, "dangle").await.unwrap();
        let attrs = fs.getattr(&handle).await.unwrap();
        assert_eq!(attrs.ftype, FileType::SymbolicLink);
        assert_eq!(attrs.size, "/nowhere".len() as u64);
    }

    #[tokio::test]
    async fn test_create_sets_owner_through_the_descriptor() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let owner = Owner {
            uid: 1000,
            gid: 1001,
        };
        fs.create(&root, "f", 0o2644, Some(owner)).await.unwrap();
        fs.mkdir(&root, "d", 0o2750, Some(owner)).await.unwrap();
        fs.symlink(&root, "l", "f", Some(owner)).await.unwrap();
        fs.mknod(&root, "p", FileType::NamedPipe, 0o600, (0, 0), Some(owner))
            .await
            .unwrap();
        for name in ["f", "d", "l", "p"] {
            let meta = std::fs::symlink_metadata(temp_dir.path().join(name)).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (1000, 1001), "{name}");
        }
        // chown ran before chmod, so the set-gid bits survived.
        let f = std::fs::metadata(temp_dir.path().join("f")).unwrap();
        assert_eq!(f.mode() & 0o7777, 0o2644);
        let d = std::fs::metadata(temp_dir.path().join("d")).unwrap();
        assert_eq!(d.mode() & 0o7777, 0o2750);
    }

    #[test]
    fn pin_new_object_only_accepts_what_we_made() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let link = temp_dir.path().join("link");
        std::os::unix::fs::symlink("file", &link).unwrap();

        assert!(pin_new_object(&file, FileType::RegularFile).is_ok());
        assert!(pin_new_object(&link, FileType::SymbolicLink).is_ok());
        // The wrong kind of object at the path is never handed over, and
        // the link is not followed to the file behind it.
        assert!(pin_new_object(&file, FileType::Directory).is_err());
        assert!(pin_new_object(&link, FileType::RegularFile).is_err());
        assert!(pin_new_object(&temp_dir.path().join("missing"), FileType::RegularFile).is_err());
    }

    #[tokio::test]
    async fn test_create_exclusive_stores_the_verifier_and_accepts_a_retransmit() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let verf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let first = fs.create_exclusive(&root, "x", None, verf).await.unwrap();
        let meta = std::fs::metadata(temp_dir.path().join("x")).unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.mtime(), 0x0102_0304);
        assert_eq!(meta.atime(), 0x0506_0708);

        // The same verifier is a retransmit and yields the same file.
        let again = fs.create_exclusive(&root, "x", None, verf).await.unwrap();
        assert_eq!(again, first);
        // A different one is a genuine collision.
        let other = [0x11, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let err = fs
            .create_exclusive(&root, "x", None, other)
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        // So is the same verifier once the file holds data.
        std::fs::write(temp_dir.path().join("x"), b"data").unwrap();
        assert!(fs.create_exclusive(&root, "x", None, verf).await.is_err());
    }
}
