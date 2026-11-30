// Local Filesystem Backend
//
// Implements the Filesystem trait for local filesystem access.

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::fs as tokio_fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tracing::{debug, warn};

use super::handle::FileHandle;
use super::{DirEntry, FileAttributes, FileTime, FileType, Filesystem, FsStats, Owner, Requires};

mod handles;
use handles::{Change, HandleScheme, NOT_ISSUED, ObjectId, PathHandles};

/// What the backend says of a handle the scheme refused as [`NOT_ISSUED`],
/// whatever words the scheme used. The NFS handlers answer it by this
/// text: `"Invalid handle"` is `NFS3ERR_STALE` in READ, WRITE, ACCESS,
/// FSINFO and `classify_handle_error`, and `"not found"` is what LOOKUP,
/// CREATE, MKDIR, RENAME, MKNOD and COMMIT, among others, take it by. It
/// is the text the backend has always given, and changing it changes
/// those answers.
const NEVER_ISSUED: &str = "Invalid handle: not found in handle manager";

// Test builds only: every export a test builds must be where kernel file
// handles work (see `LocalFilesystem::new`).
#[cfg(any(test, feature = "test-util"))]
mod handle_probe;

#[cfg(test)]
use super::handle::FileHandleExt;
#[cfg(test)]
use super::{ExportInfo, ExportRegistry, SquashPolicy};

/// The object a file handle names, held open.
///
/// A handle stands for a path, and a path names whatever is there at the
/// moment it is used: something else after a rename, and with a symbolic
/// link in the last place most calls go on to what the link points at. So
/// no operation acts on the path. [`LocalFilesystem::pin`] opens it once,
/// `O_PATH | O_NOFOLLOW`: that holds the object itself, a link included,
/// without reading, writing or waiting on it (a FIFO does not block, a
/// device is not touched). What the descriptor says the object is decides
/// whether the operation takes it, and everything the operation then does
/// goes through the descriptor: [`itself`](Self::itself) and
/// [`entry`](Self::entry) are paths the kernel resolves from the object
/// held, [`reopen`](Self::reopen) opens that object, and what is put at
/// the path meanwhile is another object the operation never sees.
///
/// Those paths are made of the descriptor's number, which means something
/// only while the descriptor is open. They are therefore used on the
/// blocking pool by a closure that owns the `Pinned`: the descriptor then
/// outlives every call on them, whatever becomes of the request that
/// asked.
struct Pinned {
    /// The path the handle stands for: for messages, for `validate_path`,
    /// and for today's handle scheme, which keeps handles against paths.
    /// No call is made on it.
    path: PathBuf,
    /// The `O_PATH | O_NOFOLLOW` descriptor.
    file: fs::File,
    /// What the descriptor says the object is.
    meta: fs::Metadata,
}

/// What [`Pinned::reopen`] opens a regular file for.
enum Access {
    Read,
    Write,
}

impl Pinned {
    /// Hold what is at `path`, which has to be of the kind `requires`:
    /// anything else is refused with the kind of error [`Requires::check`]
    /// names, and nothing has been done to it.
    fn open(path: PathBuf, requires: Requires) -> io::Result<Self> {
        // With `O_PATH` the access mode means nothing: nothing is read or
        // written through this descriptor, and no permission on the object
        // is needed to get it. It is `write` so that an open that ever came
        // without `O_PATH` would fail on the first directory it met
        // (`EISDIR`), and with it every request, rather than turn into an
        // ordinary open, which waits forever on a FIFO whose other end
        // nobody holds.
        let file = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(&path)?;
        let meta = file.metadata()?;
        requires.check(ftype_of(meta.file_type()))?;
        Ok(Self { path, file, meta })
    }

    /// The object, as a path for the calls that take one. The kernel does
    /// not walk `/proc/self/fd/N` like a path: it goes straight to the
    /// object the descriptor holds, and stops there even when that is a
    /// symbolic link, so a call that would follow a link in the last place
    /// of an ordinary path acts on the object itself here.
    fn itself(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// The entry `name` of this directory: resolved from the directory
    /// held, wherever its path leads by now.
    fn entry(&self, name: &str) -> PathBuf {
        self.itself().join(name)
    }

    /// Make sure the path [`itself`](Self::itself) gives is the object
    /// held: that `/proc` is mounted here and its `fd` entries lead where
    /// they say. Everything this backend does to an object rests on that.
    fn check_itself(&self) -> io::Result<()> {
        let reached = fs::metadata(self.itself())?;
        if (reached.dev(), reached.ino()) != (self.meta.dev(), self.meta.ino()) {
            return Err(io::Error::other(format!(
                "{:?} is not the object it was opened for",
                self.itself()
            )));
        }
        Ok(())
    }

    /// Open the object held for reading or for writing. For a regular
    /// file, which [`LocalFilesystem::pin`] has made sure of: nothing else
    /// is opened this way.
    async fn reopen(self, access: Access) -> io::Result<tokio_fs::File> {
        let file = tokio::task::spawn_blocking(move || {
            let mut options = fs::OpenOptions::new();
            match access {
                Access::Read => options.read(true),
                Access::Write => options.write(true),
            };
            options.open(self.itself())
        })
        .await
        .map_err(io::Error::other)??;
        Ok(tokio_fs::File::from_std(file))
    }
}

/// Local filesystem implementation
pub struct LocalFilesystem {
    /// Root directory for exports
    root_path: PathBuf,
    /// How the handles of this export work: everything that concerns a
    /// handle goes through it.
    handles: Arc<dyn HandleScheme>,
    /// For tests: what to do the moment [`pin`](Self::pin) has taken hold
    /// of an object. See [`when_pinned`](Self::when_pinned).
    #[cfg(test)]
    pinned_hook: std::sync::Mutex<Option<PinnedHook>>,
}

/// What a test has done the moment an object is held: called with the
/// identity of the object.
#[cfg(test)]
type PinnedHook = Box<dyn FnMut(ObjectId) + Send>;

impl LocalFilesystem {
    /// Create a new local filesystem backend
    ///
    /// # Arguments
    /// * `root_path` - Root directory to export (e.g., "/export")
    /// * `export_uid` - Non-zero export uid embedded in every file handle this
    ///   filesystem produces. The Phase-3 multi-export router uses the prefix
    ///   to dispatch operations to the right backend.
    pub fn new<P: AsRef<Path>>(root_path: P, export_uid: u32) -> Result<Self> {
        Self::with_handles(root_path, |root| {
            let scheme: Arc<dyn HandleScheme> = Arc::new(PathHandles::new(export_uid, root)?);
            Ok(scheme)
        })
    }

    /// The backend for the export at `root_path`, with the handle scheme
    /// `scheme` makes for it from the export root, held.
    fn with_handles<P: AsRef<Path>>(
        root_path: P,
        scheme: impl FnOnce(&Pinned) -> io::Result<Arc<dyn HandleScheme>>,
    ) -> Result<Self> {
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

        // Every operation reaches its object through `/proc/self/fd` (see
        // `Pinned`). Where that does not lead to the object, nothing this
        // backend does would work, and the statuses a client got would not
        // say why: so the export root is tried here, and a daemon without
        // `/proc` does not start.
        let root = Pinned::open(root_path.clone(), Requires::Directory)
            .with_context(|| format!("Failed to open root path: {:?}", root_path))?;
        root.check_itself().with_context(|| {
            format!(
                "The local backend needs /proc: it reaches every object of an export through \
                 /proc/self/fd, and here that does not lead to the export root {:?}. \
                 Mount /proc where the daemon runs",
                root_path
            )
        })?;

        // In a test build, an export goes where kernel file handles can be
        // obtained and opened, or is not built: a test that put it on the
        // container's overlayfs, or ran without the capability, would
        // otherwise pass on something the server cannot do. After the
        // /proc check, whose failure the chroot tests pin.
        #[cfg(any(test, feature = "test-util"))]
        handle_probe::ensure_kernel_handles(&root_path)?;

        let handles = scheme(&root)?;

        debug!("LocalFilesystem created with root: {:?}", root_path);

        Ok(Self {
            root_path,
            handles,
            #[cfg(test)]
            pinned_hook: std::sync::Mutex::new(None),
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
        self.handles.root()
    }

    /// The object `handle` names, held open: the one way from a handle to
    /// what an operation acts on. `requires` is the kind of object the
    /// operation takes for this handle. An object of another kind is
    /// refused here, before anything is done with it, with the OS error
    /// kind [`Requires::check`] names (`NotADirectory`, `IsADirectory`,
    /// `InvalidInput`).
    ///
    /// The handle scheme tells a handle that was malformed or never issued
    /// by the kind [`NOT_ISSUED`], and only by the kind. For such a handle
    /// this answers [`NEVER_ISSUED`] whatever the scheme's own words are,
    /// with no OS error in it: the NFS handlers answer it by that text
    /// (`NFS3ERR_STALE` where they classify a handle), and an OS error
    /// kind in the chain would have them answer by the kind instead. Any
    /// other failure keeps its kind, as the OS gave it.
    async fn pin(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned> {
        let handles = Arc::clone(&self.handles);
        let handle = handle.clone();
        let pinned = tokio::task::spawn_blocking(move || handles.open(&handle, requires))
            .await
            .context("spawn_blocking failed")?
            .map_err(|error| {
                if error.kind() == NOT_ISSUED {
                    anyhow!(NEVER_ISSUED)
                } else {
                    anyhow::Error::from(error)
                }
            })?;

        #[cfg(test)]
        self.just_pinned(ObjectId::of(&pinned.meta));

        Ok(pinned)
    }

    /// Tell the handle scheme that `name` in `dir` is the object just
    /// made there, as `made` read it. When it could not be read (from the
    /// new descriptor, or by the name, which may stand for nothing by
    /// then) the scheme is not told, and the operation still succeeds as
    /// it did.
    fn created(&self, dir: &Pinned, name: &str, made: io::Result<ObjectId>) {
        match made {
            Ok(object) => self.handles.changed(Change::Created {
                dir: ObjectId::of(&dir.meta),
                name: name.to_string(),
                object,
            }),
            Err(error) => warn!(
                "{:?} was made, but not told to the handle scheme: {}",
                name, error
            ),
        }
    }

    /// Tell the handle scheme that `name` in `dir`, which was the object
    /// `removed` read with its link count, is gone. Not told when that
    /// could not be read, as for [`created`](Self::created).
    fn removed(&self, dir: &Pinned, name: &str, removed: io::Result<(ObjectId, u64)>) {
        match removed {
            Ok((object, links_before)) => self.handles.changed(Change::Removed {
                dir: ObjectId::of(&dir.meta),
                name: name.to_string(),
                object,
                links_before,
            }),
            Err(error) => warn!(
                "{:?} was removed, but not told to the handle scheme: {}",
                name, error
            ),
        }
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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Check the entry exists without following it: a dangling symlink
        // is still an entry the client may READLINK, chown or remove.
        let entry = name.to_string();
        let (dir, found) = with_held(dir, move |dir| fs::symlink_metadata(dir.entry(&entry)))
            .await
            .context("spawn_blocking failed")?;
        if found.is_err() {
            return Err(anyhow!("File not found: {}", name));
        }

        debug!("LOOKUP: {:?} -> handle", full_path);

        Ok(self.handles.entry_handle(&dir, name)?)
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        // The attributes of the object held, read through its descriptor:
        // a symlink handle describes the link itself (NF3LNK), as READDIR
        // already reports it, and a dangling link still has attributes to
        // check SETATTR against.
        let object = self.pin(handle, Requires::Any).await?;

        Ok(self.metadata_to_attr(&object.meta, &object.path))
    }

    async fn read(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<Vec<u8>> {
        let object = self.pin(handle, Requires::RegularFile).await?;
        let path = object.path.clone();

        let mut file = object
            .reopen(Access::Read)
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
        let dir = self.pin(dir_handle, Requires::Directory).await?;
        let dir_path = dir.path.clone();

        let (entries, eof) = tokio::task::spawn_blocking(move || list(&dir, cookie, count))
            .await
            .context("spawn_blocking failed")?
            .context(format!("Failed to read directory: {:?}", dir_path))?;

        debug!(
            "READDIR: {:?} cookie={} count={} -> {} entries (eof={})",
            dir_path,
            cookie,
            count,
            entries.len(),
            eof
        );

        Ok((entries, eof))
    }

    async fn write(&self, handle: &FileHandle, offset: u64, data: &[u8]) -> Result<u32> {
        let object = self.pin(handle, Requires::RegularFile).await?;
        let path = object.path.clone();

        // No O_CREAT: the handle names a file that exists, and a file that
        // vanished must fail rather than reappear owned by the daemon.
        // O_CREAT would also trip fs.protected_regular, which refuses it
        // to root on another user's file in a world-writable sticky dir.
        let mut file = object
            .reopen(Access::Write)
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
        let object = self.pin(handle, Requires::RegularFile).await?;
        let path = object.path.clone();

        let file = object
            .reopen(Access::Write)
            .await
            .context(format!("Failed to open file for setattr: {:?}", path))?;

        file.set_len(size)
            .await
            .context("Failed to set file size")?;

        debug!("SETATTR: {:?} size={}", path, size);

        Ok(())
    }

    async fn setattr_mode(&self, handle: &FileHandle, mode: u32) -> Result<()> {
        // A link has no mode of its own that Linux would set, and the mode
        // of what it points at is not what the handle names.
        let object = self.pin(handle, Requires::NotSymbolicLink).await?;
        let path = object.path.clone();

        let permissions = fs::Permissions::from_mode(mode);
        tokio::task::spawn_blocking(move || fs::set_permissions(object.itself(), permissions))
            .await
            .context("spawn_blocking failed")?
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
        let object = self.pin(handle, Requires::Any).await?;
        let path = object.path.clone();

        // On the object held, so a symlink's own owner changes rather than
        // its target's. `None` leaves the respective id untouched. Changing
        // the owner needs CAP_CHOWN, so this fails with EPERM when the
        // daemon is not running as root; the handler maps that to
        // NFS3ERR_PERM.
        tokio::task::spawn_blocking(move || std::os::unix::fs::chown(object.itself(), uid, gid))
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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Create file. O_EXCL turns an existing entry into an error
        // instead of truncating it, so the caller can tell a file it just
        // made (and may hand to the client) from one that was already there.
        let entry = name.to_string();
        let path = full_path.clone();
        let (dir, made) = with_held(dir, move |dir| {
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.entry(&entry))?;
            settle_new_file(&file, &path, mode, owner)?;
            Ok::<_, io::Error>(file.metadata().map(|meta| ObjectId::of(&meta)))
        })
        .await
        .context("spawn_blocking failed")?;
        let made = made.context(format!("Failed to create file: {:?}", full_path))?;
        self.created(&dir, name, made);

        let handle = self.handles.entry_handle(&dir, name)?;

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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        let (v_mtime, v_atime) = verifier_times(verifier);
        let entry = name.to_string();
        let path = full_path.clone();
        // What was made, when this request made it; `None` for a
        // retransmit, which finds what the first request made.
        let (dir, made) = with_held(dir, move |dir| {
            let entry = dir.entry(&entry);
            let taken = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&entry)
            {
                Ok(file) => {
                    settle_new_file(&file, &path, 0o644, owner)?;
                    let times = fs::FileTimes::new()
                        .set_accessed(SystemTime::UNIX_EPOCH + Duration::from_secs(v_atime.into()))
                        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(v_mtime.into()));
                    file.set_times(times)?;
                    return Ok(Some(file.metadata().map(|meta| ObjectId::of(&meta))));
                }
                Err(e) => e,
            };
            // A retransmit of a create that did succeed finds an empty
            // regular file still carrying the verifier. Anything else at
            // the name, and any other failure, is the error it was.
            if carries_verifier(&entry, v_mtime, v_atime) {
                debug!(
                    "CREATE EXCLUSIVE: {:?} carries the verifier, retransmit",
                    path
                );
                Ok(None)
            } else {
                Err(taken)
            }
        })
        .await
        .context("spawn_blocking failed")?;
        let made = made.context(format!("Failed to create file: {:?}", full_path))?;
        if let Some(made) = made {
            self.created(&dir, name, made);
        }

        Ok(self.handles.entry_handle(&dir, name)?)
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &str) -> Result<()> {
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid filename: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Remove file
        let entry = name.to_string();
        let (dir, removed) = with_held(dir, move |dir| {
            take_away(&dir.entry(&entry), |entry| fs::remove_file(entry))
        })
        .await
        .context("spawn_blocking failed")?;
        let object = removed.context(format!("Failed to remove file: {:?}", full_path))?;
        self.removed(&dir, name, object);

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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid directory name: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Create directory. Owner and mode go through a descriptor of the
        // directory we just made, so a concurrent rename cannot point them
        // at something else.
        let entry = name.to_string();
        let path = full_path.clone();
        let (dir, made) = with_held(dir, move |dir| {
            let entry = dir.entry(&entry);
            fs::create_dir(&entry)?;
            let made = pin_new_object(&entry, FileType::Directory)?;
            settle_new_file(&made, &path, mode, owner)?;
            Ok::<_, io::Error>(made.metadata().map(|meta| ObjectId::of(&meta)))
        })
        .await
        .context("spawn_blocking failed")?;
        let made = made.context(format!("Failed to create directory: {:?}", full_path))?;
        self.created(&dir, name, made);

        let handle = self.handles.entry_handle(&dir, name)?;

        debug!("MKDIR: {:?} mode={:o} -> handle", full_path, mode);

        Ok(handle)
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &str) -> Result<()> {
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid directory name: {}", name));
        }

        let full_path = dir.path.join(name);

        // Validate path is within export root
        self.validate_path(&full_path)?;

        // Remove directory
        let entry = name.to_string();
        let (dir, removed) = with_held(dir, move |dir| {
            take_away(&dir.entry(&entry), |entry| fs::remove_dir(entry))
        })
        .await
        .context("spawn_blocking failed")?;
        let object = removed.context(format!("Failed to remove directory: {:?}", full_path))?;
        self.removed(&dir, name, object);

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
        let from_dir = self.pin(from_dir_handle, Requires::Directory).await?;
        let to_dir = self.pin(to_dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal
        if from_name.contains('/') || from_name.contains("..") {
            return Err(anyhow!("Invalid source name: {}", from_name));
        }
        if to_name.contains('/') || to_name.contains("..") {
            return Err(anyhow!("Invalid target name: {}", to_name));
        }

        let from_full_path = from_dir.path.join(from_name);
        let to_full_path = to_dir.path.join(to_name);

        // Validate both paths are within export root
        self.validate_path(&from_full_path)?;
        self.validate_path(&to_full_path)?;

        // Rename/move the file or directory. What moves, and what it
        // replaces, are read just before: once moved, the old name says
        // nothing and the new one no longer says what was there.
        let (from, to) = (from_name.to_string(), to_name.to_string());
        let held = (from_dir, to_dir);
        let ((from_dir, to_dir), renamed) = with_held(held, move |(from_dir, to_dir)| {
            let (from, to) = (from_dir.entry(&from), to_dir.entry(&to));
            let object = identity_at(&from);
            let replaced = identity_at(&to).ok();
            fs::rename(&from, &to).map(|()| (object, replaced))
        })
        .await
        .context("spawn_blocking failed")?;
        let (object, replaced) = renamed.context(format!(
            "Failed to rename {:?} to {:?}",
            from_full_path, to_full_path
        ))?;
        match object {
            Ok(object) => self.handles.changed(Change::Renamed {
                from_dir: ObjectId::of(&from_dir.meta),
                from_name: from_name.to_string(),
                to_dir: ObjectId::of(&to_dir.meta),
                to_name: to_name.to_string(),
                object,
                replaced,
            }),
            Err(error) => warn!(
                "{:?} was renamed {:?}, but not told to the handle scheme: {}",
                from_name, to_name, error
            ),
        }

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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal in symlink name
        if name.contains('/') || name.contains("..") {
            return Err(anyhow!("Invalid symlink name: {}", name));
        }

        let symlink_path = dir.path.join(name);

        // Validate symlink path is within export root
        self.validate_path(&symlink_path)?;

        // Create symbolic link. A name that is taken, by a dangling link
        // too, fails with `AlreadyExists` and is left as it is.
        let entry = name.to_string();
        let text = target.to_string();
        let path = symlink_path.clone();
        let (dir, made) = with_held(dir, move |dir| {
            let entry = dir.entry(&entry);
            std::os::unix::fs::symlink(&text, &entry)?;
            if let Some(owner) = owner {
                let link = pin_new_object(&entry, FileType::SymbolicLink)?;
                chown_fd(&link, &path, owner);
            }
            Ok::<_, io::Error>(identity_at(&entry))
        })
        .await
        .context("spawn_blocking failed")?;
        let made = made.context(format!(
            "Failed to create symlink {:?} -> {}",
            symlink_path, target
        ))?;
        self.created(&dir, name, made);

        debug!("SYMLINK: {:?} -> {}", symlink_path, target);

        // Create handle for the new symlink
        let handle = self.handles.entry_handle(&dir, name)?;
        Ok(handle)
    }

    async fn readlink(&self, handle: &FileHandle) -> Result<String> {
        // Anything but a symbolic link is `InvalidInput`, which is also
        // what readlink(2) says of one.
        let link = self.pin(handle, Requires::SymbolicLink).await?;
        let path = link.path.clone();

        // Read the symlink target
        let target = tokio::task::spawn_blocking(move || read_link_held(&link))
            .await
            .context("spawn_blocking failed")?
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
        // Cannot create hard link to a directory (POSIX restriction).
        // Anything else gets the second name itself: a symbolic link is
        // not followed to what it points at.
        let file = self.pin(file_handle, Requires::NotDirectory).await?;
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        // Security: prevent path traversal in link name. The refusal has
        // the kind of an invalid argument: LINK takes its status from the
        // kind, never from a message with the client's name in it.
        if name.contains('/') || name.contains("..") {
            return Err(io::Error::from(io::ErrorKind::InvalidInput))
                .context(format!("Invalid link name: {}", name));
        }

        let file_path = file.path.clone();
        let link_path = dir.path.join(name);

        // Validate link path is within export root
        self.validate_path(&link_path)?;

        let entry = name.to_string();
        let (shown_link, shown_file) = (link_path.clone(), file_path.clone());
        let ((file, dir), linked) = with_held((file, dir), move |(file, dir)| {
            let entry = dir.entry(&entry);

            // Check if target already exists, without following it: a
            // dangling link has the name as well. Refused with the kind
            // link(2) itself would give.
            if fs::symlink_metadata(&entry).is_ok() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists))
                    .context(format!("File already exists: {:?}", shown_link));
            }

            // Create hard link
            link_held(file, &entry).context(format!(
                "Failed to create hard link {:?} -> {:?}",
                shown_link, shown_file
            ))
        })
        .await
        .context("spawn_blocking failed")?;
        linked?;
        self.handles.changed(Change::Linked {
            object: ObjectId::of(&file.meta),
            dir: ObjectId::of(&dir.meta),
            name: name.to_string(),
        });

        debug!("LINK: {:?} -> {:?}", link_path, file_path);

        // Return the same file handle (hard links share the same inode)
        Ok(file_handle.clone())
    }

    async fn commit(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<()> {
        let object = self.pin(handle, Requires::RegularFile).await?;
        let path = object.path.clone();

        // Open file for syncing
        let file = object
            .reopen(Access::Write)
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
        // Any object will do: the answer is about the filesystem it is on.
        let object = self.pin(handle, Requires::Any).await?;

        // statvfs/pathconf are synchronous syscalls; run them on the blocking
        // pool so they don't stall the tokio reactor under load.
        tokio::task::spawn_blocking(move || query_fs_stats(&object))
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
        let dir = self.pin(dir_handle, Requires::Directory).await?;

        debug!(
            "MKNOD: {:?}/{} type={:?} mode={:o} rdev=({}, {})",
            dir.path, name, file_type, mode, rdev.0, rdev.1
        );

        // Create special files using libc on Linux; blocking operations are wrapped in spawn_blocking.
        let entry = name.to_string();
        let file_type_clone = file_type;

        let (dir, made) = with_held(dir, move |dir| {
            // The new node, as an entry of the directory held.
            let file_path_clone = dir.entry(&entry);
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
            Ok(identity_at(&file_path_clone))
        })
        .await
        .context("spawn_blocking failed")?;
        self.created(&dir, name, made?);

        // Create handle for the new special file
        let handle = self.handles.entry_handle(&dir, name)?;
        Ok(handle)
    }
}

/// Run `work` on the blocking pool with what is `held`, and have it back
/// with what `work` gave: the descriptors stay open for every call `work`
/// makes on their paths, and after, for the handle scheme.
async fn with_held<H, T>(
    held: H,
    work: impl FnOnce(&H) -> T + Send + 'static,
) -> std::result::Result<(H, T), tokio::task::JoinError>
where
    H: Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let done = work(&held);
        (held, done)
    })
    .await
}

/// The identity of what is at `entry` itself, a link included.
fn identity_at(entry: &Path) -> io::Result<ObjectId> {
    fs::symlink_metadata(entry).map(|meta| ObjectId::of(&meta))
}

/// Take the name `entry` away with `remove`, and say what it was and how
/// many names it had: read by the name just before, as nothing can be
/// read of it after, so another request on the name in between can make
/// that another object.
fn take_away(
    entry: &Path,
    remove: fn(&Path) -> io::Result<()>,
) -> io::Result<io::Result<(ObjectId, u64)>> {
    let object = fs::symlink_metadata(entry).map(|meta| (ObjectId::of(&meta), meta.nlink()));
    remove(entry).map(|()| object)
}

/// Up to `count` entries of the directory `dir`, starting after the first
/// `cookie` of them, and whether that reaches the end of the directory.
///
/// The entries are those of the directory held, and each is described as
/// it is itself: a link among them is reported as a link.
fn list(dir: &Pinned, cookie: u64, count: u32) -> io::Result<(Vec<DirEntry>, bool)> {
    let mut entries = Vec::new();
    let mut index: u64 = 0;
    for entry in fs::read_dir(dir.itself())? {
        let entry = entry?;

        // Skip the entries already listed: the cookie of an entry is its
        // place in the listing, counted from one.
        index += 1;
        if index <= cookie {
            continue;
        }

        let metadata = entry.metadata()?;
        entries.push(DirEntry {
            fileid: metadata.ino(),
            name: entry.file_name().to_string_lossy().to_string(),
            file_type: ftype_of(metadata.file_type()),
        });

        // Check if we've reached the requested count
        if entries.len() >= count as usize {
            return Ok((entries, false)); // Not EOF, more entries available
        }
    }
    Ok((entries, true)) // EOF reached
}

/// Give the object `file` holds the second name `new`.
///
/// `linkat(2)` on the descriptor's own path, with `AT_SYMLINK_FOLLOW` so
/// that the kernel goes from that path to the object held. It does not go
/// on from there: when the object is a symbolic link, the link gets the
/// name, not what it points at. (`AT_EMPTY_PATH` on the descriptor itself
/// would say the same, but needs `CAP_DAC_READ_SEARCH`.)
fn link_held(file: &Pinned, new: &Path) -> io::Result<()> {
    let old = std::ffi::CString::new(file.itself().into_os_string().into_vec())?;
    let new = std::ffi::CString::new(new.as_os_str().as_encoded_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let rc = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The text stored in the symbolic link `link` holds.
///
/// `readlinkat(2)` with an empty path reads the link the descriptor holds.
/// `read_link` on [`Pinned::itself`] would not do: it reads where the
/// descriptor's own path points, which is the path of the link.
fn read_link_held(link: &Pinned) -> io::Result<OsString> {
    // A link holds less than PATH_MAX bytes.
    let mut text = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the descriptor is open, the path is a NUL-terminated literal,
    // and the kernel writes at most `text.len()` bytes to `text`.
    let length = unsafe {
        libc::readlinkat(
            link.file.as_raw_fd(),
            c"".as_ptr(),
            text.as_mut_ptr().cast(),
            text.len(),
        )
    };
    // Negative on failure, with the reason in errno.
    let length = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
    text.truncate(length);
    Ok(OsString::from_vec(text))
}

/// Whether `entry` is what a CREATE EXCLUSIVE with this verifier left: an
/// empty regular file with the verifier in its times. The entry itself is
/// looked at, never what a link there points at.
fn carries_verifier(entry: &Path, v_mtime: u32, v_atime: u32) -> bool {
    fs::symlink_metadata(entry).is_ok_and(|meta| {
        meta.file_type().is_file()
            && meta.len() == 0
            && meta.mtime() == i64::from(v_mtime)
            && meta.atime() == i64::from(v_atime)
    })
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

/// Query `fstatvfs(3)` and `fpathconf(3)` to assemble [`FsStats`] for the
/// filesystem `object` is on.
///
/// Both ask through the descriptor, so the answer is about the object
/// held: for a symbolic link, the filesystem the link is on, whether or
/// not it points at anything.
///
/// Runs entirely from synchronous syscalls so callers can dispatch it on the
/// blocking pool. The fallback defaults for `_PC_*` queries match what NFSv3
/// servers typically advertise when the underlying filesystem doesn't expose
/// a meaningful value (255 char names, 32k hard links).
fn query_fs_stats(object: &Pinned) -> Result<FsStats> {
    let fd = object.file.as_raw_fd();

    // SAFETY: zero-initialized libc::statvfs is a valid POD per POSIX; the
    // syscall fills it on success and the caller only reads fields on rc==0.
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `object` keeps `fd` open and `sv` is a writable statvfs.
    let rc = unsafe { libc::fstatvfs(fd, &mut sv) };
    if rc != 0 {
        return Err(anyhow!(
            "statvfs({:?}) failed: {}",
            object.path,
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

    // SAFETY: `object` keeps `fd` open for as long as this closure is used.
    let pathconf = |name| unsafe { libc::fpathconf(fd, name) };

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

/// For a test that hands a FIFO to something that has to refuse it
/// unopened.
///
/// Opening a FIFO waits for its other end, and nobody holds one here: a
/// request that opens the FIFO does not answer. So `request` gets a moment
/// and no longer. Then the other end is opened and a byte put in, which
/// lets go whatever is stuck in the FIFO, and the test fails on an
/// assertion instead of hanging the run.
#[cfg(test)]
pub(crate) async fn answer_without_opening<T>(fifo: &Path, request: impl Future<Output = T>) -> T {
    use std::io::Write as _;

    let answer = tokio::time::timeout(Duration::from_secs(5), request).await;
    let mut other_end = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(fifo)
        .expect("the other end of the FIFO");
    other_end.write_all(b"x").expect("a byte into the FIFO");
    answer.expect("no answer: the FIFO was opened, and that waits for its other end")
}

/// The moment between taking hold of an object and acting on it, for the
/// test that puts something else at the object's path just then. None of
/// this is in a build that ships.
#[cfg(test)]
impl LocalFilesystem {
    /// From now on, call `hook` with the identity of each object as
    /// [`pin`](Self::pin) takes hold of it, before the operation that
    /// asked goes on.
    fn when_pinned(&self, hook: impl FnMut(ObjectId) + Send + 'static) {
        *self.pinned_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn just_pinned(&self, object: ObjectId) {
        if let Some(hook) = self.pinned_hook.lock().unwrap().as_mut() {
            hook(object);
        }
    }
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
///   read-only flag. The handlers' gates therefore always allow mutations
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
mod test_environment;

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

    // ===== A handle is never taken for what a link points at =====

    /// The kind of the OS error an operation failed with.
    fn kind_of(error: &anyhow::Error) -> Option<io::ErrorKind> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map(io::Error::kind)
    }

    /// Everything below `root`: each entry with its type and mode and what
    /// it holds (the bytes of a file, the text of a link). Equal before
    /// and after means nothing was added, removed, written or chmodded.
    fn snapshot(root: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                let holds = if meta.is_file() {
                    std::fs::read(&path).unwrap()
                } else if meta.is_symlink() {
                    std::fs::read_link(&path)
                        .unwrap()
                        .into_os_string()
                        .into_vec()
                } else {
                    Vec::new()
                };
                if meta.is_dir() {
                    pending.push(path.clone());
                }
                found.push((path, meta.mode(), holds));
            }
        }
        found.sort();
        found
    }

    /// An export and a tree beside it, each with a file `file` and a
    /// directory `dir` that holds a file `entry` and a directory `sub`.
    struct Trees {
        fs: LocalFilesystem,
        export: TempDir,
        outside: TempDir,
        root: FileHandle,
    }

    impl Trees {
        fn new() -> Self {
            let export = TempDir::new().unwrap();
            let outside = TempDir::new().unwrap();
            for tree in [export.path(), outside.path()] {
                std::fs::create_dir(tree.join("dir")).unwrap();
                std::fs::write(tree.join("dir/entry"), b"entry").unwrap();
                std::fs::create_dir(tree.join("dir/sub")).unwrap();
                std::fs::write(tree.join("file"), b"content").unwrap();
            }
            let fs = LocalFilesystem::new(export.path(), 1).unwrap();
            let root = fs.root_file_handle();
            Self {
                fs,
                export,
                outside,
                root,
            }
        }

        /// The handle of a new link `name` in the export root that holds
        /// `text`. From `symlink`: `lookup` gives no handle for a link
        /// that points out of the export.
        async fn link(&self, name: &str, text: &str) -> FileHandle {
            self.fs.symlink(&self.root, name, text, None).await.unwrap()
        }

        /// The path of `name` in the tree beside the export, as text.
        fn outside(&self, name: &str) -> String {
            self.outside.path().join(name).to_str().unwrap().to_string()
        }

        async fn handle(&self, name: &str) -> FileHandle {
            self.fs.lookup(&self.root, name).await.unwrap()
        }

        fn both(&self) -> Vec<(PathBuf, u32, Vec<u8>)> {
            let mut both = snapshot(self.export.path());
            both.extend(snapshot(self.outside.path()));
            both
        }
    }

    #[tokio::test]
    async fn only_a_directory_is_taken_for_a_directory() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let file = trees.handle("file").await;
        let not_directories = [
            trees.link("to-dir", "dir").await,
            trees.link("out-dir", &trees.outside("dir")).await,
            trees.link("dangling", "nothing").await,
            file.clone(),
        ];
        let before = trees.both();

        for handle in &not_directories {
            let pipe = FileType::NamedPipe;
            let refused = [
                ("lookup", fs.lookup(handle, "entry").await.err()),
                ("readdir", fs.readdir(handle, 0, 100).await.err()),
                ("create", fs.create(handle, "new", 0o644, None).await.err()),
                (
                    "create_exclusive",
                    fs.create_exclusive(handle, "new", None, [7; 8]).await.err(),
                ),
                ("remove", fs.remove(handle, "entry").await.err()),
                ("mkdir", fs.mkdir(handle, "new", 0o755, None).await.err()),
                ("rmdir", fs.rmdir(handle, "sub").await.err()),
                (
                    "rename from",
                    fs.rename(handle, "entry", &trees.root, "new").await.err(),
                ),
                (
                    "rename to",
                    fs.rename(&trees.root, "file", handle, "new").await.err(),
                ),
                (
                    "symlink",
                    fs.symlink(handle, "new", "anywhere", None).await.err(),
                ),
                ("link", fs.link(&file, handle, "new").await.err()),
                (
                    "mknod",
                    fs.mknod(handle, "new", pipe, 0o644, (0, 0), None)
                        .await
                        .err(),
                ),
            ];
            for (operation, error) in refused {
                let error = error.unwrap_or_else(|| panic!("{operation} took it for a directory"));
                assert_eq!(
                    kind_of(&error),
                    Some(io::ErrorKind::NotADirectory),
                    "{operation}: {error:#}"
                );
            }
        }
        assert_eq!(trees.both(), before);
    }

    #[tokio::test]
    async fn only_a_regular_file_is_read_written_cut_or_committed() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let not_files = [
            (
                trees.link("to-file", "file").await,
                io::ErrorKind::InvalidInput,
            ),
            (
                trees.link("out-file", &trees.outside("file")).await,
                io::ErrorKind::InvalidInput,
            ),
            (
                trees.link("dangling", "nothing").await,
                io::ErrorKind::InvalidInput,
            ),
            (trees.handle("dir").await, io::ErrorKind::IsADirectory),
        ];
        let before = trees.both();

        for (handle, kind) in &not_files {
            let refused = [
                ("read", fs.read(handle, 0, 16).await.err()),
                ("write", fs.write(handle, 0, b"written").await.err()),
                ("setattr_size", fs.setattr_size(handle, 0).await.err()),
                ("commit", fs.commit(handle, 0, 0).await.err()),
            ];
            for (operation, error) in refused {
                let error = error.unwrap_or_else(|| panic!("{operation} took it for a file"));
                assert_eq!(kind_of(&error), Some(*kind), "{operation}: {error:#}");
            }
        }
        assert_eq!(trees.both(), before);
    }

    /// Anything else that is no regular file: a FIFO stands for all of
    /// it. Opening one would wait for its other end.
    #[tokio::test]
    async fn a_fifo_is_refused_without_being_opened() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let fifo = fs
            .mknod(&root, "fifo", FileType::NamedPipe, 0o600, (0, 0), None)
            .await
            .unwrap();
        let path = temp_dir.path().join("fifo");

        let refused = [
            (
                "read",
                answer_without_opening(&path, fs.read(&fifo, 0, 16))
                    .await
                    .err(),
            ),
            (
                "write",
                answer_without_opening(&path, fs.write(&fifo, 0, b"written"))
                    .await
                    .err(),
            ),
            (
                "setattr_size",
                answer_without_opening(&path, fs.setattr_size(&fifo, 0))
                    .await
                    .err(),
            ),
            (
                "commit",
                answer_without_opening(&path, fs.commit(&fifo, 0, 0))
                    .await
                    .err(),
            ),
        ];
        for (operation, error) in refused {
            let error = error.unwrap_or_else(|| panic!("{operation} took a FIFO for a file"));
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::InvalidInput),
                "{operation}: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn a_mode_is_set_on_the_object_itself_and_never_through_a_link() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let export = trees.export.path();

        fs.setattr_mode(&trees.handle("file").await, 0o640)
            .await
            .unwrap();
        fs.setattr_mode(&trees.handle("dir").await, 0o750)
            .await
            .unwrap();
        let mode = |name: &str| std::fs::metadata(export.join(name)).unwrap().mode() & 0o7777;
        assert_eq!((mode("file"), mode("dir")), (0o640, 0o750));

        let links = [
            trees.link("to-file", "file").await,
            trees.link("to-dir", "dir").await,
            trees.link("out-file", &trees.outside("file")).await,
            trees.link("dangling", "nothing").await,
        ];
        let before = trees.both();
        for link in &links {
            let error = fs.setattr_mode(link, 0o600).await.unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::InvalidInput),
                "{error:#}"
            );
        }
        // Neither the links nor what they point at.
        assert_eq!(trees.both(), before);
    }

    #[tokio::test]
    async fn a_second_name_goes_to_the_object_the_handle_names() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let export = trees.export.path();

        // A directory gets none.
        let error = fs
            .link(&trees.handle("dir").await, &trees.root, "again")
            .await
            .unwrap_err();
        assert_eq!(
            kind_of(&error),
            Some(io::ErrorKind::IsADirectory),
            "{error:#}"
        );
        assert!(std::fs::symlink_metadata(export.join("again")).is_err());

        // A link gets it itself, wherever it points and whether or not
        // anything is there.
        let outside = snapshot(trees.outside.path());
        let texts = [
            ("to-file", "file".to_string()),
            ("to-dir", "dir".to_string()),
            ("out-file", trees.outside("file")),
            ("dangling", "nothing".to_string()),
        ];
        for (name, text) in &texts {
            let link = trees.link(name, text).await;
            let again = format!("again-{name}");

            fs.link(&link, &trees.root, &again).await.unwrap();

            let first = std::fs::symlink_metadata(export.join(name)).unwrap();
            let second = std::fs::symlink_metadata(export.join(&again)).unwrap();
            assert!(second.file_type().is_symlink(), "{name}");
            assert_eq!(second.ino(), first.ino(), "{name}");
            assert_eq!(first.nlink(), 2, "{name}");
            let stored = std::fs::read_link(export.join(&again)).unwrap();
            assert_eq!(stored.to_str(), Some(text.as_str()), "{name}");
        }
        // What the links point at has the names it had.
        assert_eq!(std::fs::metadata(export.join("file")).unwrap().nlink(), 1);
        assert_eq!(snapshot(trees.outside.path()), outside);

        // A name that is taken stays what it is, and a link to nothing has
        // its name as much as a file has. The refusal has the kind link(2)
        // gives it, which is what the LINK handler answers by.
        let file = trees.handle("file").await;
        for taken in ["dir", "dangling", "to-file"] {
            let error = fs.link(&file, &trees.root, taken).await.unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::AlreadyExists),
                "{taken}: {error:#}"
            );
        }
        // So has the refusal of a name that is none.
        for name in ["a/b", ".."] {
            let error = fs.link(&file, &trees.root, name).await.unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::InvalidInput),
                "{name}: {error:#}"
            );
        }
        assert_eq!(std::fs::metadata(export.join("file")).unwrap().nlink(), 1);
    }

    #[tokio::test]
    async fn only_a_link_is_read_as_a_link() {
        let trees = Trees::new();
        let fs = &trees.fs;

        let texts = [
            ("to-file", "file".to_string()),
            ("out-dir", trees.outside("dir")),
            ("dangling", "nothing".to_string()),
        ];
        for (name, text) in &texts {
            let link = trees.link(name, text).await;
            assert_eq!(&fs.readlink(&link).await.unwrap(), text, "{name}");
        }

        for name in ["file", "dir"] {
            let error = fs.readlink(&trees.handle(name).await).await.unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::InvalidInput),
                "{name}: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn a_link_to_nothing_is_described_as_the_link_it_is() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let dangling = trees.link("dangling", "nothing").await;

        let attrs = fs.getattr(&dangling).await.unwrap();
        assert_eq!(attrs.ftype, FileType::SymbolicLink);
        assert_eq!(attrs.size, "nothing".len() as u64);

        // The filesystem the link is on is the export's.
        let of_link = fs.fs_stats(&dangling).await.unwrap();
        let of_root = fs.fs_stats(&trees.root).await.unwrap();
        assert_eq!(
            (of_link.total_bytes, of_link.max_name_len, of_link.link_max),
            (of_root.total_bytes, of_root.max_name_len, of_root.link_max)
        );
    }

    #[tokio::test]
    async fn a_link_is_not_made_over_a_name_that_is_taken() {
        let trees = Trees::new();
        trees.link("dangling", "nothing").await;
        let before = trees.both();

        for taken in ["file", "dir", "dangling"] {
            let error = trees
                .fs
                .symlink(&trees.root, taken, "elsewhere", None)
                .await
                .unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::AlreadyExists),
                "{taken}: {error:#}"
            );
        }
        assert_eq!(trees.both(), before);
    }

    /// The object is held from the moment its kind is known. What is put
    /// at its path after that is another object, and is not acted on.
    #[tokio::test]
    async fn what_takes_the_place_of_an_object_once_it_is_held_is_not_acted_on() {
        let trees = Trees::new();
        let export = trees.export.path();

        // A file gives way to a link to another file.
        let held = Pinned::open(export.join("file"), Requires::RegularFile).unwrap();
        std::fs::rename(export.join("file"), export.join("moved")).unwrap();
        std::fs::write(trees.outside("file"), b"the other file").unwrap();
        std::os::unix::fs::symlink(trees.outside("file"), export.join("file")).unwrap();
        let mut read = String::new();
        held.reopen(Access::Read)
            .await
            .unwrap()
            .read_to_string(&mut read)
            .await
            .unwrap();
        assert_eq!(read, "content");

        // A directory gives way to a link to another directory.
        let held = Pinned::open(export.join("dir"), Requires::Directory).unwrap();
        std::fs::rename(export.join("dir"), export.join("moved-dir")).unwrap();
        std::os::unix::fs::symlink(trees.outside("dir"), export.join("dir")).unwrap();
        std::fs::write(held.entry("new"), b"").unwrap();
        assert!(export.join("moved-dir/new").exists());
        assert!(!trees.outside.path().join("dir/new").exists());
        let (entries, eof) = list(&held, 0, 100).unwrap();
        let mut names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["entry", "new", "sub"]);
        assert!(eof);
    }

    #[tokio::test]
    async fn a_listing_is_cut_at_the_count_and_taken_up_after_the_cookie() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        for name in ["a", "b", "c", "d", "e"] {
            std::fs::write(temp_dir.path().join(name), b"").unwrap();
        }
        let names = |entries: &[DirEntry]| -> Vec<String> {
            entries.iter().map(|entry| entry.name.clone()).collect()
        };

        let (all, eof) = fs.readdir(&root, 0, 100).await.unwrap();
        assert!(eof);
        let mut sorted = names(&all);
        sorted.sort();
        assert_eq!(sorted, ["a", "b", "c", "d", "e"]);

        // Cut at the count: there is more.
        let (first, eof) = fs.readdir(&root, 0, 2).await.unwrap();
        assert!(!eof);
        assert_eq!(first.len(), 2);

        // Taken up after the two already seen: the rest, in the order of
        // the whole listing, and none of them twice.
        let (rest, eof) = fs.readdir(&root, 2, 100).await.unwrap();
        assert!(eof);
        let mut together = names(&first);
        together.extend(names(&rest));
        assert_eq!(together, names(&all));

        // After the last one: nothing, and the end.
        let (none, eof) = fs.readdir(&root, 5, 100).await.unwrap();
        assert!(none.is_empty());
        assert!(eof);
    }

    #[tokio::test]
    async fn a_link_among_the_entries_is_listed_as_a_link() {
        let trees = Trees::new();
        trees.link("to-dir", "dir").await;

        let (entries, _) = trees.fs.readdir(&trees.root, 0, 100).await.unwrap();

        let listed = |name: &str| entries.iter().find(|entry| entry.name == name).unwrap();
        assert_eq!(listed("to-dir").file_type, FileType::SymbolicLink);
        assert_eq!(listed("dir").file_type, FileType::Directory);
        assert_eq!(listed("file").file_type, FileType::RegularFile);
        let link = std::fs::symlink_metadata(trees.export.path().join("to-dir")).unwrap();
        assert_eq!(listed("to-dir").fileid, link.ino());
    }

    // ===== Where /proc does not lead to the object =====

    /// The variable that tells a test it is the child of itself, and which
    /// directory to make its root.
    const JAIL: &str = "ARCTICWOLF_TEST_JAIL";

    /// Run the test `name` of this module again in a process of its own,
    /// which is to make `jail` its root directory: what that does to a
    /// process must not happen to the one the other tests run in. The
    /// child finds `jail` in its environment and takes the other branch
    /// of the same test.
    fn in_a_process_of_its_own(name: &str, jail: &Path) {
        let test = format!("fsal::local::tests::{name}");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test.as_str(), "--nocapture", "--test-threads=1"])
            .env(JAIL, jail)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{test} in a process of its own:\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }

    /// The backend reaches every object through `/proc/self/fd`. Where no
    /// `/proc` is mounted nothing it does would work, so the export is not
    /// built, and the error says what is missing.
    #[test]
    fn an_export_is_not_built_where_proc_is_not_mounted() {
        let Some(jail) = std::env::var_os(JAIL) else {
            if !running_as_root() {
                eprintln!("skipping: needs root to change the root directory");
                return;
            }
            let jail = TempDir::new().unwrap();
            std::fs::create_dir(jail.path().join("export")).unwrap();
            in_a_process_of_its_own(
                "an_export_is_not_built_where_proc_is_not_mounted",
                jail.path(),
            );
            return;
        };

        // The child: a root directory with an export in it and no /proc.
        std::os::unix::fs::chroot(&jail).unwrap();
        std::env::set_current_dir("/").unwrap();
        assert!(!Path::new("/proc").exists());

        let error = LocalFilesystem::new("/export", 1)
            .err()
            .expect("an export was built without /proc");

        let said = format!("{error:#}");
        assert!(said.contains("needs /proc"), "{said}");
        assert!(said.contains("Mount /proc"), "{said}");
        assert_eq!(kind_of(&error), Some(io::ErrorKind::NotFound), "{said}");
    }

    /// Being there is not enough: the path of a descriptor has to lead to
    /// the object the descriptor holds. Here `/proc/self/fd` is a
    /// directory of links that all lead to another directory.
    #[test]
    fn an_export_is_not_built_where_proc_leads_to_another_object() {
        let Some(jail) = std::env::var_os(JAIL) else {
            if !running_as_root() {
                eprintln!("skipping: needs root to change the root directory");
                return;
            }
            let jail = TempDir::new().unwrap();
            std::fs::create_dir(jail.path().join("export")).unwrap();
            std::fs::create_dir(jail.path().join("elsewhere")).unwrap();
            std::fs::create_dir_all(jail.path().join("proc/self/fd")).unwrap();
            for descriptor in 0..256 {
                let entry = jail.path().join(format!("proc/self/fd/{descriptor}"));
                std::os::unix::fs::symlink("/elsewhere", entry).unwrap();
            }
            in_a_process_of_its_own(
                "an_export_is_not_built_where_proc_leads_to_another_object",
                jail.path(),
            );
            return;
        };

        std::os::unix::fs::chroot(&jail).unwrap();
        std::env::set_current_dir("/").unwrap();

        let error = LocalFilesystem::new("/export", 1)
            .err()
            .expect("an export was built on a /proc that leads elsewhere");

        let said = format!("{error:#}");
        assert!(said.contains("needs /proc"), "{said}");
        assert!(
            said.contains("is not the object it was opened for"),
            "{said}"
        );
    }

    // ===== What stands at the path once the object is held =====

    use crate::fsal::faulty::Op;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The operation of the backend that comes after `op`: the first when
    /// `op` is none, none after the last. A match with no catch-all arm,
    /// so that an operation added to the backend is one this list does
    /// not compile without.
    pub(super) fn operation_after(op: Option<Op>) -> Option<Op> {
        match op {
            None => Some(Op::Lookup),
            Some(Op::Lookup) => Some(Op::Getattr),
            Some(Op::Getattr) => Some(Op::Read),
            Some(Op::Read) => Some(Op::Readdir),
            Some(Op::Readdir) => Some(Op::Write),
            Some(Op::Write) => Some(Op::SetattrSize),
            Some(Op::SetattrSize) => Some(Op::SetattrMode),
            Some(Op::SetattrMode) => Some(Op::SetattrOwner),
            Some(Op::SetattrOwner) => Some(Op::Create),
            Some(Op::Create) => Some(Op::CreateExclusive),
            Some(Op::CreateExclusive) => Some(Op::Remove),
            Some(Op::Remove) => Some(Op::Mkdir),
            Some(Op::Mkdir) => Some(Op::Rmdir),
            Some(Op::Rmdir) => Some(Op::Rename),
            Some(Op::Rename) => Some(Op::Symlink),
            Some(Op::Symlink) => Some(Op::Readlink),
            Some(Op::Readlink) => Some(Op::Link),
            Some(Op::Link) => Some(Op::Commit),
            Some(Op::Commit) => Some(Op::Mknod),
            Some(Op::Mknod) => Some(Op::FsStats),
            Some(Op::FsStats) => None,
        }
    }

    /// The object of the stage an operation takes hold of.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Held {
        File,
        Dir,
        Link,
    }

    /// What is put at the path of an object the moment it is held.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Decoy {
        /// A link to the like object in the tree beside the export: an
        /// operation that goes by the path again reaches out of the
        /// export.
        LinkOutside,
        /// Another object of the same kind, in the export: an operation
        /// that goes by the path again acts on the wrong object.
        Another,
        /// An object of another kind (a directory for a file or a link, a
        /// file for a directory): an operation that goes by the path
        /// again fails where it would have worked.
        AnotherKind,
        /// A link to a directory on another filesystem: `/proc`, which is
        /// sure to be mounted, as the backend does not start without it.
        /// For FSSTAT only, whose answer is about a filesystem: going by
        /// the path again it answers for that one. Any other operation
        /// that went by the path would be let loose on `/proc`.
        LinkToOtherFilesystem,
    }

    const DECOYS: [Decoy; 3] = [Decoy::LinkOutside, Decoy::Another, Decoy::AnotherKind];

    /// What is put in the object's place for `op`, one after the other.
    fn decoys_for(op: Op) -> Vec<Decoy> {
        let mut decoys = DECOYS.to_vec();
        if matches!(op, Op::FsStats) {
            decoys.push(Decoy::LinkToOtherFilesystem);
        }
        decoys
    }

    /// The handle an operation is run on with its object taken from under
    /// it. RENAME and LINK take two handles, and `second` says which.
    fn held_by(op: Op, second: bool) -> Held {
        match op {
            Op::Lookup
            | Op::Readdir
            | Op::Create
            | Op::CreateExclusive
            | Op::Remove
            | Op::Mkdir
            | Op::Rmdir
            | Op::Rename
            | Op::Symlink
            | Op::Mknod => Held::Dir,
            Op::Link if second => Held::Dir,
            Op::Readlink => Held::Link,
            Op::Link
            | Op::Getattr
            | Op::Read
            | Op::Write
            | Op::SetattrSize
            | Op::SetattrMode
            | Op::SetattrOwner
            | Op::Commit
            | Op::FsStats => Held::File,
        }
    }

    /// Whether the operation has `validate_path` look over the path of
    /// the entry it names in the directory it holds. That is a check on
    /// the path as it is by then, kept as it was: with a link out of the
    /// export at the directory's path it refuses, and nothing is done.
    fn looks_the_path_over(op: Op, second: bool) -> bool {
        match op {
            Op::Lookup
            | Op::Create
            | Op::CreateExclusive
            | Op::Remove
            | Op::Mkdir
            | Op::Rmdir
            | Op::Rename
            | Op::Symlink => true,
            Op::Link => second,
            Op::Mknod
            | Op::Readdir
            | Op::Readlink
            | Op::Getattr
            | Op::Read
            | Op::Write
            | Op::SetattrSize
            | Op::SetattrMode
            | Op::SetattrOwner
            | Op::Commit
            | Op::FsStats => false,
        }
    }

    /// Exchange what the names `a` and `b` stand for, in one step.
    pub(super) fn exchange(a: &Path, b: &Path) -> io::Result<()> {
        let a = std::ffi::CString::new(a.as_os_str().as_encoded_bytes()).unwrap();
        let b = std::ffi::CString::new(b.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: both paths are NUL-terminated and outlive the call.
        let rc = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Every entry of a tree by its path in it: what it is, whose, under
    /// how many names, and what it holds.
    type Tree = BTreeMap<PathBuf, String>;

    /// Where two trees differ, entry by entry.
    fn differences(wanted: &Tree, found: &Tree) -> String {
        let mut differences = Vec::new();
        for (path, entry) in wanted {
            match found.get(path) {
                None => differences.push(format!("{path:?} is missing")),
                Some(other) if other != entry => {
                    differences.push(format!("{path:?} is [{other}], not [{entry}]"))
                }
                Some(_) => {}
            }
        }
        for path in found.keys().filter(|path| !wanted.contains_key(*path)) {
            differences.push(format!("{path:?} is there"));
        }
        differences.join(", ")
    }

    /// What a request answered: words, or a handle, which is named once
    /// the names of the export are as they would have been.
    enum Answer {
        Said(String),
        Gave(FileHandle),
    }

    /// An export for one operation to be run in, with an object of each
    /// kind to hold and, under `decoys`, what can be put in its place; and
    /// a tree beside the export.
    struct Stage {
        fs: LocalFilesystem,
        // Kept for the directory it removes when the stage goes.
        _export: TempDir,
        outside: TempDir,
        root: FileHandle,
        file: FileHandle,
        dir: FileHandle,
        link: FileHandle,
        spare: FileHandle,
    }

    impl Stage {
        async fn new() -> Self {
            let export = TempDir::new().unwrap();
            let outside = TempDir::new().unwrap();
            let (e, o) = (export.path(), outside.path());
            let beside = |name: &str| o.join(name);

            std::fs::write(o.join("file"), b"OUTSIDE: a file beside the export").unwrap();
            std::fs::create_dir_all(o.join("dir/sub")).unwrap();
            std::fs::write(o.join("dir/entry"), b"OUTSIDE: an entry").unwrap();
            std::fs::write(o.join("dir/decoy-only"), b"OUTSIDE").unwrap();

            // What the operations hold, and what they name.
            std::fs::write(e.join("file"), b"the file that is held").unwrap();
            std::fs::create_dir_all(e.join("dir/sub")).unwrap();
            std::fs::write(e.join("dir/entry"), b"an entry of the held directory").unwrap();
            std::fs::write(e.join("dir/held-only"), b"in the held directory only").unwrap();
            std::os::unix::fs::symlink("file", e.join("link")).unwrap();
            std::fs::write(e.join("spare"), b"a spare file").unwrap();

            // What takes their place.
            let decoys = e.join("decoys");
            std::fs::create_dir_all(decoys.join("File-AnotherKind")).unwrap();
            std::os::unix::fs::symlink(beside("file"), decoys.join("File-LinkOutside")).unwrap();
            std::fs::write(decoys.join("File-Another"), b"another file, a longer one").unwrap();
            std::os::unix::fs::symlink(beside("dir"), decoys.join("Dir-LinkOutside")).unwrap();
            std::fs::create_dir_all(decoys.join("Dir-Another/sub")).unwrap();
            let another = decoys.join("Dir-Another");
            std::fs::write(another.join("entry"), b"an entry of another directory").unwrap();
            std::fs::write(another.join("decoy-only"), b"in the other directory only").unwrap();
            std::fs::write(
                decoys.join("Dir-AnotherKind"),
                b"a file where a directory was",
            )
            .unwrap();
            std::os::unix::fs::symlink(beside("file"), decoys.join("Link-LinkOutside")).unwrap();
            std::os::unix::fs::symlink("spare", decoys.join("Link-Another")).unwrap();
            std::fs::write(decoys.join("Link-AnotherKind"), b"a file where a link was").unwrap();
            std::os::unix::fs::symlink("/proc", decoys.join("File-LinkToOtherFilesystem")).unwrap();

            let fs = LocalFilesystem::new(e, 1).unwrap();
            let root = fs.root_file_handle();
            Self {
                file: fs.lookup(&root, "file").await.unwrap(),
                dir: fs.lookup(&root, "dir").await.unwrap(),
                link: fs.lookup(&root, "link").await.unwrap(),
                spare: fs.lookup(&root, "spare").await.unwrap(),
                root,
                fs,
                _export: export,
                outside,
            }
        }

        /// The path the handle of `held` stands for.
        fn path_of(&self, held: Held) -> PathBuf {
            self.fs.root_path.join(match held {
                Held::File => "file",
                Held::Dir => "dir",
                Held::Link => "link",
            })
        }

        fn path_of_decoy(&self, held: Held, decoy: Decoy) -> PathBuf {
            self.fs
                .root_path
                .join("decoys")
                .join(format!("{held:?}-{decoy:?}"))
        }

        /// From now on: the moment `held` has been pinned, the first time
        /// it is, `decoy` stands at its path and it stands at the decoy's.
        /// Comes with whether that has happened.
        fn exchange_once_pinned(&self, held: Held, decoy: Decoy) -> Arc<AtomicBool> {
            let (path, other) = (self.path_of(held), self.path_of_decoy(held, decoy));
            let object = identity_at(&path).unwrap();
            let happened = Arc::new(AtomicBool::new(false));
            let seen = happened.clone();
            self.fs.when_pinned(move |pinned| {
                if pinned == object && !seen.swap(true, Ordering::SeqCst) {
                    exchange(&path, &other).unwrap();
                }
            });
            happened
        }

        /// The handle as the entries of the export it is the handle of,
        /// from the export root: those whose LOOKUP gives these very bytes.
        async fn named_by(&self, handle: &FileHandle) -> String {
            let mut names = Vec::new();
            let mut pending = vec![(self.root.clone(), PathBuf::new())];
            while let Some((dir, path)) = pending.pop() {
                let (entries, _) = self.fs.readdir(&dir, 0, 1000).await.unwrap();
                for entry in entries {
                    // No handle for a link out of the export.
                    let Ok(found) = self.fs.lookup(&dir, &entry.name).await else {
                        continue;
                    };
                    let name = path.join(&entry.name);
                    if found == *handle {
                        names.push(name.clone());
                    }
                    if entry.file_type == FileType::Directory {
                        pending.push((found, name));
                    }
                }
            }
            names.sort();
            format!("a handle for {names:?}")
        }

        /// What `perform` answered, with a handle it gave named by
        /// [`named_by`](Self::named_by): for a request run with an object
        /// taken from under it, once the names are put back.
        async fn told(&self, answer: Result<Answer, String>) -> Result<String, String> {
            match answer? {
                Answer::Said(said) => Ok(said),
                Answer::Gave(handle) => Ok(self.named_by(&handle).await),
            }
        }

        /// One request of `op`, on the objects of the stage. What it
        /// answered, in words that are the same on another stage; for a
        /// failure, the kind of the error.
        async fn perform(&self, op: Op, second: bool) -> Result<Answer, String> {
            let fs = &self.fs;
            let (root, file, dir) = (&self.root, &self.file, &self.dir);
            let handle = |made: Result<FileHandle>| made.map(Answer::Gave);
            let done = |result: Result<()>| result.map(|()| Answer::Said("done".to_string()));
            let said = |result: Result<String>| result.map(Answer::Said);
            let pipe = FileType::NamedPipe;
            let outcome = match op {
                Op::Lookup => handle(fs.lookup(dir, "held-only").await),
                Op::Getattr => said(fs.getattr(file).await.map(|is| {
                    let whose = format!("{}:{}", is.uid, is.gid);
                    format!(
                        "{:?} {:o} {} bytes x{} {whose}",
                        is.ftype, is.mode, is.size, is.nlink
                    )
                })),
                Op::Read => said(
                    fs.read(file, 0, 4096)
                        .await
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
                ),
                Op::Readdir => said(fs.readdir(dir, 0, 100).await.map(|(entries, eof)| {
                    let mut names: Vec<String> = entries
                        .iter()
                        .map(|entry| format!("{} {:?}", entry.name, entry.file_type))
                        .collect();
                    names.sort();
                    format!("{names:?}, the end: {eof}")
                })),
                Op::Write => said(
                    fs.write(file, 4, b"WRITTEN")
                        .await
                        .map(|count| format!("{count} bytes")),
                ),
                Op::SetattrSize => done(fs.setattr_size(file, 3).await),
                Op::SetattrMode => done(fs.setattr_mode(file, 0o640).await),
                Op::SetattrOwner => {
                    // Someone else when that can be done, which takes root.
                    let (uid, gid) = if running_as_root() {
                        (1234, 1234)
                    } else {
                        (
                            nix::unistd::geteuid().as_raw(),
                            nix::unistd::getegid().as_raw(),
                        )
                    };
                    done(fs.setattr_owner(file, Some(uid), Some(gid)).await)
                }
                Op::Create => handle(fs.create(dir, "new", 0o644, None).await),
                Op::CreateExclusive => handle(fs.create_exclusive(dir, "new", None, [7; 8]).await),
                Op::Remove => done(fs.remove(dir, "entry").await),
                Op::Mkdir => handle(fs.mkdir(dir, "new", 0o755, None).await),
                Op::Rmdir => done(fs.rmdir(dir, "sub").await),
                Op::Rename if second => done(fs.rename(root, "spare", dir, "new").await),
                Op::Rename => done(fs.rename(dir, "entry", root, "new").await),
                Op::Symlink => handle(fs.symlink(dir, "new", "anywhere", None).await),
                Op::Readlink => said(fs.readlink(&self.link).await),
                Op::Link if second => handle(fs.link(&self.spare, dir, "new").await),
                Op::Link => handle(fs.link(file, root, "new").await),
                Op::Commit => done(fs.commit(file, 0, 0).await),
                Op::Mknod => handle(fs.mknod(dir, "new", pipe, 0o644, (0, 0), None).await),
                // What tells the export's filesystem from `/proc` whatever
                // the export is on: it has room for data, and `/proc`
                // reports none at all.
                Op::FsStats => said(fs.fs_stats(file).await.map(|stats| {
                    let room = if stats.total_bytes > 0 {
                        "room"
                    } else {
                        "no room"
                    };
                    format!("a filesystem with {room} for data")
                })),
            };
            outcome.map_err(|error| format!("{:?}", kind_of(&error)))
        }

        /// The tree at `root`. What a link holds is its text, with the
        /// tree beside the export called `<outside>` wherever it is.
        fn tree(&self, root: &Path) -> Tree {
            let outside = self.outside.path().to_str().unwrap();
            let mut tree = Tree::new();
            let mut pending = vec![root.to_path_buf()];
            while let Some(dir) = pending.pop() {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    let meta = std::fs::symlink_metadata(&path).unwrap();
                    let holds = if meta.is_file() {
                        String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned()
                    } else if meta.is_symlink() {
                        let text = std::fs::read_link(&path).unwrap();
                        text.to_str().unwrap().replace(outside, "<outside>")
                    } else {
                        // A directory has entries, listed below. Anything
                        // else, a FIFO for one, is not opened.
                        String::new()
                    };
                    if meta.is_dir() {
                        pending.push(path.clone());
                    }
                    let (mode, whose) = (meta.mode(), format!("{}:{}", meta.uid(), meta.gid()));
                    tree.insert(
                        path.strip_prefix(root).unwrap().to_path_buf(),
                        format!("{mode:o} {whose} x{} {holds:?}", meta.nlink()),
                    );
                }
            }
            tree
        }

        fn export_tree(&self) -> Tree {
            self.tree(&self.fs.root_path)
        }

        fn outside_tree(&self) -> Tree {
            self.tree(self.outside.path())
        }
    }

    /// Run `op` with `decoy` put at the path of the object it holds the
    /// moment it holds it, and hold what it did against `undisturbed`:
    /// what the same request answers, and leaves the export as, when
    /// nothing is put anywhere. `Err` says what it did that it would not
    /// have done to the object it held.
    async fn with_the_object_exchanged(
        op: Op,
        second: bool,
        decoy: Decoy,
        undisturbed: &(Result<String, String>, Tree),
    ) -> Result<(), String> {
        let held = held_by(op, second);
        let stage = Stage::new().await;
        let (was, outside) = (stage.export_tree(), stage.outside_tree());
        let exchanged = stage.exchange_once_pinned(held, decoy);

        let answer = stage.perform(op, second).await;

        if !exchanged.load(Ordering::SeqCst) {
            return Err("never took hold of the object".to_string());
        }
        // The two names back where they were, so that the tree compares
        // with the undisturbed one name by name.
        exchange(&stage.path_of(held), &stage.path_of_decoy(held, decoy))
            .map_err(|error| format!("left no way to put the names back: {error}"))?;
        let now = stage.export_tree();
        let answer = stage.told(answer).await;

        let mut wrong = Vec::new();
        let beside = stage.outside_tree();
        if beside != outside {
            wrong.push(format!(
                "changed the tree beside the export: {}",
                differences(&outside, &beside)
            ));
        }
        if looks_the_path_over(op, second) && decoy == Decoy::LinkOutside {
            // `validate_path` has seen the path lead out of the export.
            if answer.is_ok() {
                wrong.push(format!(
                    "answered {answer:?} though the path led out of the export"
                ));
            }
            if now != was {
                wrong.push(format!(
                    "changed the export though it refused: {}",
                    differences(&was, &now)
                ));
            }
        } else {
            let (wanted_answer, wanted_tree) = undisturbed;
            if answer != *wanted_answer {
                wrong.push(format!(
                    "answered {answer:?}; on the object it held, {wanted_answer:?}"
                ));
            }
            if now != *wanted_tree {
                wrong.push(format!(
                    "did not leave the export as it would have: {}",
                    differences(wanted_tree, &now)
                ));
            }
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong.join("; "))
        }
    }

    /// An object is held from the moment its kind is known, and what
    /// stands at its path after that is not what the operation is for.
    /// Every operation of the backend is run here with its object's path
    /// given to something else at exactly that moment, once for each
    /// thing that would show an operation going by the path again, and
    /// has to do what it does when nothing happens to the path: answer
    /// the same, leave the export the same once the names are put back,
    /// and leave the tree beside the export alone.
    ///
    /// Two operations leave less to see than the others, and their cases
    /// say less:
    ///
    /// - FSSTAT answers about a filesystem, and every object of the three
    ///   decoys is on the export's own: going by the path it would answer
    ///   the same. Its case can fail through its fourth decoy alone, the
    ///   link to `/proc`, and then by the answer: a filesystem with no
    ///   room for data.
    /// - COMMIT changes nothing that can be looked at afterwards: a sync
    ///   of another file answers the same and leaves the same. Its case
    ///   fails only where going by the path fails outright, with a
    ///   directory at the path. So it shows that COMMIT does not open the
    ///   path where that cannot work, and not which file was synced.
    #[tokio::test]
    async fn every_operation_acts_on_the_object_it_took_hold_of() {
        let mut failures = Vec::new();
        let mut cases = 0;
        let mut next = operation_after(None);
        while let Some(op) = next {
            next = operation_after(Some(op));
            for second in [false, true] {
                if second && !matches!(op, Op::Rename | Op::Link) {
                    continue;
                }
                cases += 1;
                let handle = if second { ", its second handle" } else { "" };

                let stage = Stage::new().await;
                let answer = stage.perform(op, second).await;
                let undisturbed = (stage.told(answer).await, stage.export_tree());
                if undisturbed.0.is_err() {
                    failures.push(format!(
                        "{op:?}{handle} does not work to begin with: {:?}",
                        undisturbed.0
                    ));
                    continue;
                }

                for decoy in decoys_for(op) {
                    let outcome = with_the_object_exchanged(op, second, decoy, &undisturbed).await;
                    if let Err(found) = outcome {
                        let held = held_by(op, second);
                        failures.push(format!(
                            "{op:?}{handle}, with {decoy:?} at the path of the {held:?} it held: {found}"
                        ));
                    }
                }
            }
        }

        // Twenty operations, two of them with two handles.
        assert_eq!(cases, 22);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }
}
