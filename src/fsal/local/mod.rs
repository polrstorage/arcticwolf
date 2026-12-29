// Local Filesystem Backend
//
// DESCRIPTORS_PER_REQUEST: the most descriptors one request holds open in
// this backend at once, read from the code: an operation pins at most
// two objects (RENAME's and LINK's two directories), each one descriptor
// (`handles::Pinned`), and an operation on one pinned object opens at most
// one more for its call (CREATE the new file, a SETATTR of the size the
// file; READDIR two, the directory opened to be read and the entry a look
// holds, one at a time); LOOKUP of `..` holds the most: the directory, its
// parent, and the two of the walk up to the export root that overlap
// (`handles::kernel`, `parent`: `walking` and `above`). Four. The server
// keeps this many per connection out of its connection budget
// (`crate::startup::connection_budget`), so that a request finds them.
//
// The files READ, WRITE and COMMIT go through are kept open from one
// request to the next (`handles::open_files`), a bounded number the budget
// counts by itself ([`Shared::open_files`]). What a request holds beside
// them: the file pinned, the descriptor it opens when the file is not
// kept yet (the table's once it is in it, the request's own when the
// table has no place to give), and the file that gave its place, until it
// is closed. Three. REMOVE holds the directory and the entry it takes
// away (to see whether that was its last name), let go before the
// directory is opened to be synced: two. RENAME holds its two directories,
// the entry it moves (seen, and let go, before the entry it replaces is
// held), then the entry it replaces, let go before the directories are
// opened to be synced, one at a time: three. LINK holds its directory and
// the object it names again: two.
//
// Implements the Filesystem trait for local filesystem access.
//
// Every operation acts on objects it holds (`handles::Pinned`), never on a
// path, and composes the calls of `handles::calls`, which alone have the
// descriptors. An operation on an entry is "the directory held, plus one
// name": the name is an `EntryName`, checked when the request was decoded
// (`crate::fsal::name`), and the call on it is made relative to the
// descriptor of the directory, never following a link in the last place.
// That is where containment comes from (see `handles::calls`). LOOKUP of
// `..` is the one step upwards, and the handle scheme answers it: never
// above the export root.

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, error, warn};

use rustix::fs::AtFlags;

use super::handle::FileHandle;
use super::locks::memory::MemoryArbiter;
use super::locks::{LockKey, LockObject, Locking};
use super::name::{EntryName, LinkText, LookupName};
use super::{
    Applied, Around, Before, Boundary, Caller, Changed, Checked, CreateHow, Durable,
    FileAttributes, FileTime, FileType, Filesystem, FsStats, Fsid, Gate, Identity, Linked, Made,
    Object, ReadRange, Refused, RenameEnd, Renamed, Requires, SetAttributes, Stability, Stopped,
    StoppedAt, Subject, Synced, Verifier, WriteAt, Written, access, copy_of,
    durable::{Canary, NotSynced, WriteVerifier, WriteVerifiers},
    listing::{
        CookieRefused, DirCookie, DirSink, Ended, Entry, Listing, Looked, NotLooked, Taken, Which,
    },
};

/// The most descriptors one request holds open at once; the basis is at
/// the top of this file.
pub const DESCRIPTORS_PER_REQUEST: usize = 4;

/// The descriptors an export holds for as long as it is served: its root,
/// held by the handle scheme, and the canary made there
/// (`crate::fsal::durable::Canary`), which shares the root's. What the
/// connection budget counts for each export (`crate::startup::ConnectionPlan`).
pub const DESCRIPTORS_PER_EXPORT: usize = 2;

mod handles;
mod pool;
use handles::calls::{self, Access, Exclusive, Sync};
use handles::fsid::Fsids;
use handles::kernel::KernelHandles;
use handles::open_files::{Export, OpenFile, OpenFiles, Writer};
use handles::sections::{Ends, Pair, Section};
pub use handles::wire::{HandleKey, MIN_KEY_LEN};
use handles::{Change, HandleScheme, ObjectId, Pinned, Unopened, ftype_of};
use pool::blocking;
#[cfg(test)]
pub(crate) use pool::trips_of;
use pool::{Here, Reading};
#[cfg(test)]
pub(crate) use pool::{Places, daemons_runtime_for_test, on_a_worker_of};
pub use pool::{daemon_runtime, places_for, workers_for};

use super::handle::{Format, HandleError, Unusable};

/// Whether the filesystem the directory `held` is on keeps what is synced
/// there: the check every export gets (`handles::journal::required`, the
/// one place), for a directory that is not an export (the server's state
/// directory, `crate::fsal::state`). `Err`, in words, for an ext4 without
/// a journal; `Ok` with a warning where it could not be told.
pub(in crate::fsal) fn journal_required(
    held: std::os::fd::BorrowedFd<'_>,
) -> Result<Option<String>, String> {
    let (filesystem, _) = handles::startup::filesystem_of(held);
    handles::journal::required(held, &filesystem)
}

/// Whether the filesystem the directory `held` is on keeps its files
/// across a restart, in the form of [`journal_required`]: `Err`, in
/// words, for tmpfs, ramfs and overlayfs (`handles::startup::
/// lost_at_restart`, by the table the exports are named with); `Ok` with a
/// warning where it could not be told. The check the server's state
/// directory gets (`crate::fsal::state::StateDir::open_kept`).
pub(in crate::fsal) fn kept_across_restart(
    held: std::os::fd::BorrowedFd<'_>,
) -> Result<Option<String>, String> {
    match handles::startup::lost_at_restart(held) {
        Ok(None) => Ok(None),
        Ok(Some(filesystem)) => Err(format!(
            "it is on {filesystem}, whose files are gone at a restart (tmpfs and ramfs at the \
             machine's, overlayfs, a container's own layer, at the container's): every start \
             would be taken for a first one, and the locks clients held lost without a word. \
             Give it a directory on a disk (a PersistentVolumeClaim, or a hostPath)"
        )),
        Err(why) => Ok(Some(format!(
            "its filesystem could not be told (statfs: {why}): if a restart loses its files, \
             the locks clients held are lost without a word"
        ))),
    }
}

/// The words the backend says a malformed handle, or one that is not the
/// scheme's, in, whatever words the scheme used (those go to the log): the
/// type says why ([`HandleError`]), which is what a front end answers by.
const NEVER_ISSUED: &str = "Invalid handle: not found in handle manager";

/// What the backend says of `unopened`, a handle the scheme did not open.
/// A handle that reaches no object keeps why ([`HandleError`]), in the
/// backend's words ([`NEVER_ISSUED`]) when it is malformed or not ours; an
/// object that could not be held keeps the kind the OS gave.
fn unopened(unopened: Unopened) -> anyhow::Error {
    match unopened {
        Unopened::Handle(error) => anyhow::Error::new(reworded(error)),
        Unopened::Object(error) => anyhow::Error::from(error),
    }
}

/// `error`, in the backend's words ([`NEVER_ISSUED`]) when the handle is
/// malformed or not ours; a gone object's keeps its own, and its cause.
/// The scheme's words go to the log.
fn reworded(error: HandleError) -> HandleError {
    match error.why() {
        Unusable::Malformed => {
            debug!("A malformed handle: {error}");
            HandleError::malformed(NEVER_ISSUED)
        }
        Unusable::NotOurs => {
            debug!("A handle not ours: {error}");
            HandleError::not_ours(NEVER_ISSUED)
        }
        Unusable::Gone | Unusable::PortNotReserved => error,
    }
}

#[cfg(test)]
use super::handle::FileHandleExt;
#[cfg(test)]
use super::{ExportInfo, ExportRegistry, SquashPolicy};

/// The most files a server keeps open ([`open_files_for`]), whatever its
/// descriptor limit: each pins an inode and its name in the kernel's
/// memory (about a kilobyte and a half, charged to the server's cgroup),
/// so 4096 of them cost some 6 MiB there, beside a descriptor each.
pub const MOST_OPEN_FILES: usize = 4096;

/// How many files a server whose descriptor limit is `limit` (`None`:
/// unlimited) keeps open at most: a quarter of the limit, and no more
/// than [`MOST_OPEN_FILES`]. The rest is the connections' and what each
/// request holds (`crate::startup::connection_budget`, which counts these
/// as taken). NFS-Ganesha gives its open files half to nine tenths of the
/// limit (`FD_LWMark_Percent` 50, `FD_HWMark_Percent` 90,
/// mdcache_read_conf.c, V15.13); its connections are not bounded by it.
pub fn open_files_for(limit: Option<u64>) -> usize {
    limit.map_or(MOST_OPEN_FILES, |limit| {
        usize::try_from(limit / 4)
            .unwrap_or(MOST_OPEN_FILES)
            .min(MOST_OPEN_FILES)
    })
}

/// What the exports of one server share: the write verifiers of the
/// filesystems they are on, one a filesystem, so that two exports of one
/// filesystem answer one verifier (`crate::fsal::durable`); the files
/// they keep open, a bounded number for all of them together
/// (`handles::open_files`); and the arbiter of their locks, one for all,
/// so that a file reached through two exports is one object to lock
/// (`crate::fsal::locks::memory`). The router makes one and builds every
/// export with it ([`LocalFilesystem::sharing`]), those added at run time
/// too.
#[derive(Clone)]
pub struct Shared {
    verifiers: Arc<WriteVerifiers>,
    open_files: Arc<OpenFiles>,
    locks: Arc<MemoryArbiter>,
}

impl Shared {
    /// For a server that keeps at most `open_files` files open.
    pub fn keeping(open_files: usize) -> Self {
        Self {
            verifiers: Arc::default(),
            open_files: Arc::new(OpenFiles::holding(open_files)),
            locks: Arc::default(),
        }
    }

    /// The most files kept open: descriptors the connection budget counts
    /// as taken from the start, whether or not they are open yet.
    pub fn open_files(&self) -> usize {
        self.open_files.bound()
    }

    /// Sweep the files kept open every `open_files::SWEEP_EVERY`, until
    /// `until` is done: what nobody uses any more is synced and closed
    /// (`handles::open_files`). For the server to run as a task of its
    /// own; each sweep is made on the blocking pool.
    pub async fn keep_swept(&self, until: impl Future<Output = ()>) {
        let mut every = tokio::time::interval(handles::open_files::SWEEP_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(until);
        loop {
            tokio::select! {
                () = &mut until => return,
                _ = every.tick() => {}
            }
            let files = Arc::clone(&self.open_files);
            if let Err(error) = blocking(move || files.sweep()).await {
                warn!("The files kept open are no longer swept: {error:#}");
                return;
            }
        }
    }

    /// Sync every file kept open that has unsynced data, as the server
    /// shuts down: how many could not be synced. Not what keeps a client's
    /// data: a server that starts again answers another write verifier,
    /// and its clients write again what they had not committed.
    pub async fn sync_open_files(&self) -> Result<usize> {
        let files = Arc::clone(&self.open_files);
        blocking(move || files.sync_all()).await
    }

    /// For tests: how many files are kept open now.
    #[cfg(test)]
    pub(crate) fn kept_open(&self) -> usize {
        self.open_files.kept_now()
    }
}

impl Default for Shared {
    /// For a server with this process's descriptor limit, as it is now
    /// ([`open_files_for`]): startup raises it first
    /// (`crate::startup::exports`).
    fn default() -> Self {
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        Self::keeping(open_files_for(limit))
    }
}

/// The name the local backend's lock keys begin with
/// ([`LockKey::new`]).
const LOCK_KEYS: &str = "local";

/// Local filesystem implementation
pub struct LocalFilesystem {
    /// How the handles of this export work: everything that concerns a
    /// handle goes through it.
    handles: Arc<dyn HandleScheme>,
    /// What tells that the export's filesystem can still commit
    /// (`crate::fsal::durable::Canary`): every change is confirmed through
    /// it before it is answered.
    canary: Arc<Canary>,
    /// The files kept open, of this export and of the others of the
    /// server: what READ, WRITE and COMMIT go through.
    open_files: Arc<OpenFiles>,
    /// The arbiter of the locks of this export and of the others of the
    /// server.
    locks: Arc<MemoryArbiter>,
    /// This export, as the open files know it.
    export: Arc<Export>,
    /// For tests: what to do the moment an object is held by its handle
    /// (`pool::Opener::open`). See [`when_pinned`](Self::when_pinned).
    #[cfg(test)]
    pinned_hook: Arc<std::sync::Mutex<Option<PinnedHook>>>,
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
    /// * `key` - what its handles are signed with.
    ///
    /// Its handles are the kernel's (`handles::kernel`). The export is
    /// refused, saying why, where they cannot be served: without
    /// `CAP_DAC_READ_SEARCH`, on a filesystem that cannot decode them, or
    /// with a root handle too long to fit.
    ///
    /// It shares nothing with another export: an export by itself, as the
    /// tests make them. The exports of a server are made with
    /// [`sharing`](Self::sharing).
    pub fn new<P: AsRef<Path>>(root_path: P, export_uid: u32, key: HandleKey) -> Result<Self> {
        Self::sharing(root_path, export_uid, key, &Shared::default())
    }

    /// [`new`](Self::new), as one of the exports of a server, which share
    /// `shared`.
    pub fn sharing<P: AsRef<Path>>(
        root_path: P,
        export_uid: u32,
        key: HandleKey,
        shared: &Shared,
    ) -> Result<Self> {
        let built = Self::build(root_path, shared, |root| {
            let scheme: Arc<dyn HandleScheme> =
                Arc::new(KernelHandles::new(export_uid, root, key)?);
            Ok(scheme)
        })?;
        // The handles are the kernel's (the one kind there is; the
        // schemes of the tests wrap it): a hard link of a file held by
        // its handle alone is refused under a container runtime's default
        // AppArmor profile once the host's cache is cold. Said once per
        // process, never refused (`handles::apparmor`).
        handles::apparmor::check_once();
        Ok(built)
    }

    /// For tests: an export by itself, with the handle scheme `scheme`
    /// makes for it.
    #[cfg(test)]
    fn with_handles<P: AsRef<Path>>(
        root_path: P,
        scheme: impl FnOnce(&Path) -> Result<Arc<dyn HandleScheme>>,
    ) -> Result<Self> {
        Self::build(root_path, &Shared::default(), scheme)
    }

    /// The backend for the export at `root_path`, with the handle scheme
    /// `scheme` makes for it from the canonical path of the export root,
    /// sharing `shared` with the other exports of the server.
    fn build<P: AsRef<Path>>(
        root_path: P,
        shared: &Shared,
        scheme: impl FnOnce(&Path) -> Result<Arc<dyn HandleScheme>>,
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

        let handles = scheme(&root_path)?;
        // The router tells a malformed handle by the FSAL's list of
        // formats before it knows the export (`Format::of`): a scheme
        // whose handles are of no format listed there would have every
        // one refused, so it is refused here, at the start, instead. Only
        // the root handle's format is seen here: a scheme that gave its
        // other objects handles of a second, unlisted format would be
        // caught by its tests (every such handle answered BADHANDLE), not
        // at start-up.
        if let Err(error) = Format::of(&handles.root()) {
            return Err(anyhow!(
                "The export {} cannot be served: the handle of its root is of no format \
                 listed in `fsal::handle::Format` ({error})",
                root_path.display()
            ));
        }
        let root = handles
            .open(&handles.root(), Requires::Directory)
            .map_err(unopened)
            .with_context(|| format!("Failed to open root path: {:?}", root_path))?;

        // Every new object is made as the caller that asked for it, with
        // that caller's identity on the thread that makes it
        // (`handles::as_caller`). A server that cannot put one on, or that
        // would keep its own privileges under it, would make everything as
        // itself, or fail every creating request: so it is tried here, on
        // this thread, and such a server does not serve the export.
        handles::as_caller::check()
            .with_context(|| format!("The export {} cannot be served", root_path.display()))?;

        // Opening a file for I/O, setting a mode or times and making a
        // hard link go through `/proc/self/fd` (see `handles::proc_fd`). Where that does
        // not lead to the object, those would not work, and the statuses a
        // client got would not say why: so the export root is tried here,
        // and a daemon without `/proc` does not start. After the check
        // above, which has made the process as it will be once it has
        // served a creating request (no longer dumpable: its `/proc`
        // entries are root's), so this shows the root still opens then.
        calls::check_proc(&root).with_context(|| {
            format!(
                "The local backend needs /proc: it reads, writes, sets the mode and times of and links \
                 the objects of an export through /proc/self/fd, and here that does not lead \
                 to the export root {:?}. Mount /proc where the daemon runs",
                root_path
            )
        })?;

        // The canary (`crate::fsal::durable::Canary`), made now in the
        // export root. Where it cannot be made for a read-only mount or
        // for want of room, the first change that can makes it; anything
        // else (no `O_TMPFILE`) would leave every change made and answered
        // an error, so the export is refused here.
        //
        // The write verifier is the one of the filesystem the export is
        // on, which every export of that filesystem shares; drawn now if
        // this is the first. Without one no WRITE could be answered, so an
        // export where none can be drawn is refused.
        let verifier = match handles.filesystem() {
            Some(filesystem) => shared.verifiers.of(&filesystem),
            None => WriteVerifier::drawn().map(Arc::new),
        }
        .with_context(|| {
            format!(
                "The export {} cannot be served: no write verifier could be drawn                  (getrandom)",
                root_path.display()
            )
        })?;
        let canary = calls::canary(&*handles, &root, verifier)
            .with_context(|| format!("The export {} cannot be served", root_path.display()))?;
        canary.make_now().map_err(|error| {
            anyhow!(
                "The export {} cannot be served: no unnamed file (O_TMPFILE) can be made \
                 in its root ({error}), which the server checks its filesystem can still \
                 commit with before it answers a change",
                root_path.display()
            )
        })?;

        debug!("LocalFilesystem created with root: {:?}", root_path);

        let canary = Arc::new(canary);
        let fsids = handles.fsids();
        Ok(Self {
            handles,
            export: Arc::new(Export::of(Arc::clone(&canary), fsids)),
            canary,
            open_files: Arc::clone(&shared.open_files),
            locks: Arc::clone(&shared.locks),
            #[cfg(test)]
            pinned_hook: Arc::default(),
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

    /// Whether `handle` is one this export would open, as far as can be
    /// told without the kernel: refused, as an operation refuses it, when
    /// it is malformed or not this export's (in the words of [`unopened`]).
    /// No system call: for the router to judge a handle whole before it
    /// compares two (RENAME, LINK).
    pub fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
        self.handles.check(handle).map_err(reworded)
    }

    /// The identity of the filesystem the export is on, which its handles
    /// are bound to, as a person can compare it with `blkid`, and how it
    /// was had.
    pub fn volume(&self) -> String {
        self.handles.volume()
    }

    /// What to warn of at startup about that identity: one that could not
    /// be checked to be the volume's own.
    pub fn volume_warning(&self) -> Option<String> {
        self.handles.volume_warning()
    }

    /// The descriptors this export will hold that it does not hold yet:
    /// its canary's, where it could not be made yet (a read-only mount, a
    /// full filesystem). The connection budget counts them at startup.
    pub fn descriptors_to_come(&self) -> usize {
        usize::from(!self.canary.made())
    }

    /// The canary, for work on the blocking pool.
    fn canary(&self) -> Arc<Canary> {
        Arc::clone(&self.canary)
    }

    /// The open files and this export as they know it, for work on the
    /// blocking pool.
    fn files(&self) -> (Arc<OpenFiles>, Arc<Export>) {
        (Arc::clone(&self.open_files), Arc::clone(&self.export))
    }

    /// The export is removed: none of its files is kept open from now on,
    /// those open are closed, synced first where they have unsynced data,
    /// and the requests it is still serving use descriptors of their own.
    /// Once they are done, and the syncs, nothing of the server holds its
    /// filesystem; a file that was in a request's hands at this moment is
    /// closed by the next sweep of the files kept open.
    pub fn retire(&self) {
        self.open_files.retire(&self.export);
    }

    /// The `fsid` this export and `other` would both report for two spaces
    /// of inode numbers, if they would: their roots have one `fsid` and
    /// are on two devices. That is a volume and its block-level copy (a
    /// disk snapshot, `dd`, an XFS copy mounted `nouuid`), which keep the
    /// UUID the `fsid` is made from (`handles::fsid`); a client would take
    /// their files for one another (one superblock for both exports, `cp`
    /// between them "the same file"). Never for one filesystem exported
    /// twice, or mounted at two places, which is one superblock and one
    /// device number. On btrfs one `fsid` is one subvolume, which has one
    /// device number while the exports hold it; a copy of a btrfs is
    /// refused before this (a temporary identity, `handles::volume`). No
    /// system call: both were had when the exports were made.
    pub fn one_fsid_for_two(&self, other: &LocalFilesystem) -> Option<Fsid> {
        let (fsid, device) = self.handles.fsids().anchor();
        let (other_fsid, other_device) = other.handles.fsids().anchor();
        (fsid == other_fsid && device != other_device).then_some(fsid)
    }

    /// Convert std::fs::Metadata to FileAttributes, for an object whose
    /// `fsid` is `fsid` (`handles::fsid`: never its device number).
    fn metadata_to_attr(metadata: &fs::Metadata, fsid: Fsid) -> FileAttributes {
        let ftype = ftype_of(metadata.file_type());

        // `st_rdev` is one `dev_t`, which glibc and the kernel pack in
        // their own way: its major and minor are what a client is told.
        // Anything but a device has none, and its `st_rdev` is 0.
        let rdev = metadata.rdev();

        FileAttributes {
            ftype,
            // The file type is `ftype`, and nothing of it is in the mode.
            mode: metadata.mode() & 0o7777,
            nlink: metadata.nlink() as u32,
            uid: metadata.uid(),
            gid: metadata.gid(),
            size: metadata.len(),
            used: metadata.blocks() * 512, // blocks are typically 512 bytes
            rdev: (rustix::fs::major(rdev), rustix::fs::minor(rdev)),
            fsid,
            fileid: metadata.ino(),
            atime: FileTime {
                seconds: metadata.atime(),
                nseconds: metadata.atime_nsec() as u32,
            },
            mtime: FileTime {
                seconds: metadata.mtime(),
                nseconds: metadata.mtime_nsec() as u32,
            },
            ctime: FileTime {
                seconds: metadata.ctime(),
                nseconds: metadata.ctime_nsec() as u32,
            },
        }
    }
}

#[async_trait]
impl Filesystem for LocalFilesystem {
    // Every method makes one trip to the blocking pool (`pool`): what it
    // acts on is opened by its handle there, in the order the old
    // separate pins had, and the work done in the same closure. The
    // read-only ones but `readdir` go through the door instead
    // (`LocalFilesystem::on_worker`): the same work, on the worker that
    // asks while the daemon's runtime has a place for it, and that one
    // trip otherwise. An object
    // that cannot be opened is that error, unchanged, before anything is
    // done; the context a method gives its own failures is given to them
    // alone ([`in_context`]).

    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle> {
        let (dir_handle, name) = (dir_handle.clone(), name.clone());

        // The name is resolved once, to a descriptor of what it names,
        // without following it: a dangling symlink is still an entry the
        // client may READLINK, chown or remove. The handle is that of the
        // object held. A failure keeps the OS error, which the LOOKUP
        // handler answers by.
        self.on_worker((dir_handle, name), |pool, (dir_handle, name), _| {
            pool::done(|| -> Result<FileHandle> {
                let dir = pool.open(&dir_handle, Requires::Directory)?;
                let object = look_up_held(pool.scheme(), &dir, &name)?;
                Ok(pool.scheme().handle(&object)?)
            })
        })
        .await?
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        let handle = handle.clone();
        // The attributes of the object held, read through its descriptor:
        // a symlink handle describes the link itself (NF3LNK), as READDIR
        // already reports it, and a dangling link still has attributes to
        // check SETATTR against. The descriptor is closed on the pool,
        // with the rest of the trip.
        self.on_worker(handle, |pool, handle, _| {
            pool::done(|| -> Result<FileAttributes> {
                let (object, fsid) = pool.open_with_fsid(&handle, Requires::Any)?;
                Ok(Self::metadata_to_attr(object.meta(), fsid))
            })
        })
        .await?
    }

    async fn look(&self, handle: &FileHandle, gate: &Gate) -> Result<(FileAttributes, Subject)> {
        // GETATTR's look, and the ACL read in the same trip, beside the
        // `fstat` the open made, where the rule asks for it.
        self.on_worker((handle.clone(), gate.clone()), |pool, (handle, gate), _| {
            pool::done(|| -> Result<(FileAttributes, Subject)> {
                let (object, fsid) = pool.open_with_fsid(&handle, Requires::Any)?;
                let on = subject(&gate, &object, object.meta())?;
                Ok((Self::metadata_to_attr(object.meta(), fsid), on))
            })
        })
        .await?
    }

    async fn read(
        &self,
        handle: &FileHandle,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<(Vec<u8>, FileAttributes)> {
        let (files, export) = self.files();
        let call = ReadCall {
            handle: handle.clone(),
            gate: None,
            files,
            export,
            into,
            range,
        };
        match self.on_worker(call, read_through_door).await? {
            Ok(read) => read,
            Err(Stopped::Failed(error)) => Err(error),
            // No gate, no refusal.
            Err(Stopped::Refused { refused, .. }) => Err(anyhow::Error::new(refused)),
        }
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        from: DirCookie,
        mut sink: Box<dyn DirSink>,
    ) -> Result<Listing> {
        let dir_handle = dir_handle.clone();

        // The directory held is read out to the sink from the position,
        // on this one thread, with nothing kept of it but the read in
        // hand.
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();
            let id = dir.id();
            let mut offer = Offer {
                handles,
                fsids: Anchor::Root(handles.fsids()),
                dir: &dir,
                at_root: handles.is_root(&dir),
                sink: sink.as_mut(),
                looks_failed: 0,
            };
            let listed = calls::list(&dir, from.to_wire(), &mut offer).map_err(|unlisted| {
                not_listed(unlisted, from).context(format!("Failed to read directory: {id}"))
            })?;
            let looks_failed = offer.looks_failed;
            debug!(
                "READDIR: {} from {:#x}: {} reads of {} bytes in all (the end: {})",
                id,
                from.to_wire(),
                listed.reads,
                listed.asked,
                listed.ended
            );
            let ended = if listed.ended {
                Ended::EndOfDirectory
            } else {
                Ended::NoRoom
            };
            Ok(Listing {
                ended,
                reads: listed.reads,
                looks_failed,
                sink,
            })
        })
        .await?
    }

    async fn write(&self, handle: &FileHandle, at: WriteAt) -> Result<Written> {
        let (files, export) = self.files();
        let handle = handle.clone();
        self.on_pool(move |pool| {
            let object = pool.open(&handle, Requires::RegularFile)?;
            write_held(&object, &files, &export, at, Writer::Daemon)
        })
        .await?
    }

    async fn setattr(&self, handle: &FileHandle, attrs: &SetAttributes) -> Result<Durable<()>> {
        let (canary, root) = (self.canary(), self.handles.root());
        let (handle, attrs) = (handle.clone(), *attrs);
        self.on_pool(move |pool| {
            let changed = setattr_held(pool, (&canary, &root), &handle, None, attrs);
            changed
                .map_err(anyhow::Error::from)
                .and_then(|changed| changed.done)
        })
        .await?
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let made_as = made_as.clone();

        // O_EXCL turns an existing entry into an error instead of
        // truncating it, so the caller can tell a file it just made from
        // one that was already there. The handle is that of the object
        // the creating open holds.
        // The new file, then its directory, as nfsd commits them
        // (`nfsd_create_setattr`): the file with its owner and mode,
        // which it was made with, and the entry that names it.
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();
            in_context(
                || {
                    let (made, _) = within(&dir, |section| {
                        calls::create(section, &name, mode, &made_as)
                    })?;
                    let new = handles.reached(at(made, &name)?)?;
                    created(handles, &dir, &name, &new);
                    debug!("CREATE: {:?} in {} mode={:o}", name, dir.id(), mode);
                    let synced = calls::sync(&canary, &[Sync::Itself(&new), Sync::Itself(&dir)]);
                    durable(handles.handle(&new)?, synced, || {
                        format!("CREATE in {}", dir.id())
                    })
                },
                || format!("Failed to create file in {}", dir.id()),
            )
        })
        .await?
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        made_as: &Caller,
        verifier: [u8; 8],
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (dir_handle, name) = (dir_handle.clone(), name.clone());

        let made_as = made_as.clone();
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();
            in_context(
                || {
                    let (made, _) = within(&dir, |section| {
                        calls::create_exclusive(section, &name, &made_as, verifier)
                    })?;
                    let held = match at(made, &name)? {
                        Exclusive::Made(made) => {
                            let new = handles.reached(made)?;
                            created(handles, &dir, &name, &new);
                            new
                        }
                        // A retransmit of a create that did succeed: what the
                        // first request made, held, and told nothing of.
                        Exclusive::Found(found) => {
                            debug!(
                                "CREATE EXCLUSIVE: {:?} in {} carries the verifier, retransmit",
                                name,
                                dir.id()
                            );
                            handles.reached(found)?
                        }
                    };
                    // The file and its verifier, then its directory, before
                    // the answer (RFC 1813 3.3.8: "The verifier must be
                    // stored in stable storage"). A retransmit is synced too,
                    // where nfsd does not sync again (fs/nfsd/nfs3proc.c,
                    // `nfsd3_create_file`: a file that carries the verifier
                    // is answered as it is): the request that made the file
                    // may have failed its sync, and answered so, and this one
                    // answers a success, which is to come from a sync that
                    // worked. It costs a retransmit two fsyncs of what is
                    // most likely already written out.
                    let synced = calls::sync(&canary, &[Sync::Itself(&held), Sync::Itself(&dir)]);
                    durable(handles.handle(&held)?, synced, || {
                        format!("CREATE EXCLUSIVE in {}", dir.id())
                    })
                },
                || format!("Failed to create file in {}", dir.id()),
            )
        })
        .await?
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (dir_handle, name) = (dir_handle.clone(), name.clone());

        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let from = Removal {
                handles: pool.scheme(),
                canary: &canary,
                open_files: &files,
            };
            from.take_away(&dir, &name, AtFlags::empty(), None)
                .map_err(anyhow::Error::from)
                .and_then(TakenAway::done)
                .context(format!("Failed to remove file in {}", dir.id()))
        })
        .await?
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let made_as = made_as.clone();

        // The directory is made with its mode, as its caller, and held
        // by a descriptor taken of it then: the handle is that of the
        // directory it holds.
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();
            in_context(
                || {
                    let (made, _) = within(&dir, |section| {
                        calls::make_directory(section, &name, mode, &made_as)
                    })?;
                    let new = handles.reached(at(made, &name)?)?;
                    created(handles, &dir, &name, &new);
                    debug!("MKDIR: {:?} in {} mode={:o}", name, dir.id(), mode);
                    // The new directory, then the one it is in.
                    let synced = calls::sync(&canary, &[Sync::Itself(&new), Sync::Itself(&dir)]);
                    durable(handles.handle(&new)?, synced, || {
                        format!("MKDIR in {}", dir.id())
                    })
                },
                || format!("Failed to create directory in {}", dir.id()),
            )
        })
        .await?
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (dir_handle, name) = (dir_handle.clone(), name.clone());

        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let from = Removal {
                handles: pool.scheme(),
                canary: &canary,
                open_files: &files,
            };
            from.take_away(&dir, &name, AtFlags::REMOVEDIR, None)
                .map_err(anyhow::Error::from)
                .and_then(TakenAway::done)
                .context(format!("Failed to remove directory in {}", dir.id()))
        })
        .await?
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<Durable<()>> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (from_dir_handle, to_dir_handle) = (from_dir_handle.clone(), to_dir_handle.clone());
        let (from, to) = (from_name.clone(), to_name.clone());
        // The work of `rename_checked`, judged by no gate.
        self.on_pool(move |pool| {
            let from = (&from_dir_handle, None, &from);
            let to = (&to_dir_handle, None, &to);
            rename_held(pool, (&canary, &files), from, to)
                .map_err(anyhow::Error::from)
                .and_then(|renamed| renamed.done)
        })
        .await?
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &LinkText,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (dir_handle, name) = (dir_handle.clone(), name.clone());

        // A name that is taken, by a dangling link too, fails with
        // `AlreadyExists` and is left as it is. The text is stored as it
        // is given: it is no name, and nothing here follows it.
        let text = target.clone();
        let made_as = made_as.clone();
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();
            in_context(
                || {
                    let (made, _) = within(&dir, |section| {
                        calls::make_symlink(section, &name, &text, &made_as)
                    })?;
                    let new = handles.reached(at(made, &name)?)?;
                    created(handles, &dir, &name, &new);
                    debug!("SYMLINK: {:?} in {} -> {}", name, dir.id(), text);
                    // The directory, whose fsync commits the transaction
                    // that made the link with its entry: a link cannot be
                    // opened to be synced. It was made as its caller, and
                    // nothing of it has changed since (`calls::Sync`).
                    let synced = calls::sync(&canary, &[Sync::Itself(&dir)]);
                    durable(handles.handle(&new)?, synced, || {
                        format!("SYMLINK in {}", dir.id())
                    })
                },
                || format!("Failed to create symlink in {}", dir.id()),
            )
        })
        .await?
    }

    async fn readlink(
        &self,
        handle: &FileHandle,
        gate: Gate,
    ) -> Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped> {
        let trip = self.on_worker((handle.clone(), gate), |pool, (handle, gate), _| {
            pool::done(|| read_link_checked(pool, &handle, &gate))
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (file_handle, dir_handle, name) =
            (file_handle.clone(), dir_handle.clone(), name.clone());
        // The work of `link_checked`, judged by no gate. The answer is the
        // file's own handle: a second name is the same object.
        self.on_pool(move |pool| {
            link_held(
                pool,
                &canary,
                (&file_handle, None),
                (&dir_handle, None),
                &name,
            )
            .map_err(anyhow::Error::from)
            .and_then(|linked| linked.done)
            .map(|done| done.map(|()| file_handle.clone()))
        })
        .await?
    }

    async fn commit(
        &self,
        handle: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<Durable<Verifier>> {
        let (files, export) = self.files();
        let handle = handle.clone();
        self.on_pool(move |pool| {
            let object = pool.open(&handle, Requires::RegularFile)?;
            commit_held(&object, &files, &export, offset, count).map(|(synced, _)| synced)
        })
        .await?
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        let handle = handle.clone();

        // Any object will do: the answer is about the filesystem it is on.
        // statvfs/pathconf are synchronous system calls: made through the
        // door of the read-only calls, on the worker that asks while it
        // has a place, on the blocking pool otherwise.
        self.on_worker(handle, |pool, handle, _| {
            pool::done(|| {
                let object = pool.open(&handle, Requires::Any)?;
                calls::fs_stats(&object)
            })
        })
        .await?
    }

    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        let canary = self.canary();
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let made_as = made_as.clone();

        // The new node, as an entry of the directory held. What the node
        // could not be made for is the OS error, which the MKNOD handler
        // answers by; its message says it too, for the log.
        self.on_pool(move |pool| {
            let dir = pool.open(&dir_handle, Requires::Directory)?;
            let handles = pool.scheme();

            debug!(
                "MKNOD: {:?} in {} type={:?} mode={:o} rdev=({}, {})",
                name,
                dir.id(),
                file_type,
                mode,
                rdev.0,
                rdev.1
            );

            let (kind, dev, failed) = node_kind(file_type, rdev)?;
            // Made and held in the directory's section: what is held is
            // what was made, against any other change the server makes.
            let (node, _) = within(&dir, |section| {
                if let Err(error) = calls::make_node(section, &name, kind, mode, dev, &made_as) {
                    let said = format!("{failed}: {error}");
                    return Err(error.context(said));
                }
                Ok(calls::hold_node(&dir, &name, file_type, &made_as)?)
            })?;
            let new = handles.reached(node?)?;
            created(handles, &dir, &name, &new);
            // The directory, whose fsync commits the transaction that made
            // the node with its entry: a node cannot be opened to be
            // synced. It was made as its caller with its mode, and
            // nothing of it has changed since (`calls::Sync`).
            let synced = calls::sync(&canary, &[Sync::Itself(&dir)]);
            durable(handles.handle(&new)?, synced, || {
                format!("MKNOD in {}", dir.id())
            })
        })
        .await?
    }

    // The checked calls: the object opened by its handle as any object
    // (`Requires::Any`, the same open as for the kind the call takes, the
    // kind then asked of the same `fstat` by the gate), the gate judged on
    // what that open read, and the call's own work done on the object
    // held, in the same trip. The first two are [`judged`], for every
    // checked call, so that nothing is done before the gate has let it.

    async fn read_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
        let (files, export) = self.files();
        let call = ReadCall {
            handle: handle.clone(),
            gate: Some(gate),
            files,
            export,
            into,
            range,
        };
        let trip = self.on_worker(call, read_through_door);
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn write_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        at: WriteAt,
    ) -> Result<Result<Written>, Stopped> {
        let handle = handle.clone();
        let (files, export) = self.files();
        let trip = self.on_pool(move |pool| {
            let (object, ()) = judged(pool, &handle, &gate, |_| Ok(()))?;
            let caller = Caller::of(&gate.who);
            let by = writer(object.meta(), &caller);
            Ok(write_held(&object, &files, &export, at, by))
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn commit_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        offset: u64,
        count: u32,
    ) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
        let handle = handle.clone();
        let (files, export) = self.files();
        let trip = self.on_pool(move |pool| {
            // The attributes the gate judges, whole, as GETATTR reads
            // them: what a COMMIT that fails answers with.
            let (object, attrs) = judged(pool, &handle, &gate, |object| attributes(pool, object))?;
            let done = commit_held(&object, &files, &export, offset, count);
            Ok(Checked { attrs, done })
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn lookup_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &LookupName,
    ) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
        let state = (dir_handle.clone(), gate, name.clone());
        let trip = self.on_worker(state, |pool, (dir_handle, gate, name), _| {
            pool::done(|| look_up_checked(pool, &dir_handle, &gate, &name))
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn remove_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            let from = Removal {
                handles: pool.scheme(),
                canary: &canary,
                open_files: &files,
            };
            let removing = (AtFlags::empty(), "Failed to remove file in");
            take_away_checked(pool, from, &dir_handle, &gate, &name, removing)
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn rmdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            let from = Removal {
                handles: pool.scheme(),
                canary: &canary,
                open_files: &files,
            };
            let removing = (AtFlags::REMOVEDIR, "Failed to remove directory in");
            take_away_checked(pool, from, &dir_handle, &gate, &name, removing)
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn create_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        how: CreateHow,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (canary, root) = (self.canary(), self.handles.root());
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            // The search half of the gate first, on what the open read.
            let dir = opened_judged(pool, &dir_handle, &gate.searching())?;
            let creating = Creating {
                pool,
                canary: &canary,
                root: &root,
                dir: &dir,
                name: &name,
                gate: &gate,
            };
            match judge_held(&gate, &dir, dir.meta()) {
                Err(error) => Err(Stopped::Failed(error.into())),
                Ok(Err(refused)) => creating.refused_unless_taken(refused, how),
                Ok(Ok(())) => creating.in_section(how),
            }
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn mkdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (canary, root) = (self.canary(), self.handles.root());
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            let made_as = Caller::of(&gate.who);
            let (dir, made, ends) = make_checked(pool, &dir_handle, &gate, |section, now| {
                let mode = access::mode_for_new(sent.mode.unwrap_or(0), &gate.who, now);
                calls::make_directory(section, &name, mode, &made_as)
            })?;
            let around = around(pool, &dir, &ends, true);
            let handles = pool.scheme();
            let done = in_context(
                || {
                    let new = handles.reached(at(made, &name)?)?;
                    created(handles, &dir, &name, &new);
                    debug!("MKDIR: {:?} in {}", name, dir.id());
                    // The new directory, then the one it is in.
                    let synced = calls::sync(&canary, &[Sync::Itself(&new), Sync::Itself(&dir)]);
                    let made = durable(handles.handle(&new)?, synced, || {
                        format!("MKDIR in {}", dir.id())
                    })?;
                    let rest = Rest::of(pool, &canary, &root, &new);
                    rest.set(made, &gate.who, &sent)
                },
                || format!("Failed to create directory in {}", dir.id()),
            );
            Ok(Changed { around, done })
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn symlink_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        target: &LinkText,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (canary, root) = (self.canary(), self.handles.root());
        let (dir_handle, name, text) = (dir_handle.clone(), name.clone(), target.clone());
        let trip = self.on_pool(move |pool| {
            let made_as = Caller::of(&gate.who);
            let (dir, made, ends) = make_checked(pool, &dir_handle, &gate, |section, _| {
                calls::make_symlink(section, &name, &text, &made_as)
            })?;
            let around = around(pool, &dir, &ends, true);
            let handles = pool.scheme();
            let done = in_context(
                || {
                    let new = handles.reached(at(made, &name)?)?;
                    created(handles, &dir, &name, &new);
                    debug!("SYMLINK: {:?} in {} -> {}", name, dir.id(), text);
                    // The directory, whose fsync commits the transaction
                    // that made the link with its entry: a link cannot be
                    // opened to be synced (`calls::Sync`).
                    let synced = calls::sync(&canary, &[Sync::Itself(&dir)]);
                    let made = durable(handles.handle(&new)?, synced, || {
                        format!("SYMLINK in {}", dir.id())
                    })?;
                    let rest = Rest::of(pool, &canary, &root, &new);
                    rest.set(made, &gate.who, &sent)
                },
                || format!("Failed to create symlink in {}", dir.id()),
            );
            Ok(Changed { around, done })
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn mknod_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        (file_type, rdev): (FileType, (u32, u32)),
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (canary, root) = (self.canary(), self.handles.root());
        let (dir_handle, name) = (dir_handle.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            let (kind, dev, failed) = node_kind(file_type, rdev).map_err(Stopped::Failed)?;
            let made_as = Caller::of(&gate.who);
            // Made and held in the directory's section: what is held is
            // what was made, against any other change the server makes.
            let (dir, made, ends) = make_checked(pool, &dir_handle, &gate, |section, now| {
                let mode = access::mode_for_new(sent.mode.unwrap_or(0), &gate.who, now);
                if let Err(error) = calls::make_node(section, &name, kind, mode, dev, &made_as) {
                    let said = format!("{failed}: {error}");
                    return Err(error.context(said));
                }
                Ok(calls::hold_node(
                    section.object(),
                    &name,
                    file_type,
                    &made_as,
                )?)
            })?;
            let around = around(pool, &dir, &ends, true);
            let handles = pool.scheme();
            let done = (|| {
                let new = handles.reached(made?)?;
                created(handles, &dir, &name, &new);
                debug!("MKNOD: {:?} in {} type={:?}", name, dir.id(), file_type);
                // The directory, whose fsync commits the transaction that
                // made the node with its entry: a node cannot be opened to
                // be synced (`calls::Sync`).
                let synced = calls::sync(&canary, &[Sync::Itself(&dir)]);
                let made = durable(handles.handle(&new)?, synced, || {
                    format!("MKNOD in {}", dir.id())
                })?;
                let rest = Rest::of(pool, &canary, &root, &new);
                rest.set(made, &gate.who, &sent)
            })();
            Ok(Changed { around, done })
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn rename_checked(
        &self,
        from: RenameEnd<'_>,
        to: RenameEnd<'_>,
    ) -> Result<Renamed<Durable<()>>, StoppedAt> {
        let (canary, files) = (self.canary(), Arc::clone(&self.open_files));
        let (from_dir, from_gate, from_name) = (from.dir.clone(), from.gate, from.name.clone());
        let (to_dir, to_gate, to_name) = (to.dir.clone(), to.gate, to.name.clone());
        let trip = self.on_pool(move |pool| {
            let from = (&from_dir, Some(&from_gate), &from_name);
            let to = (&to_dir, Some(&to_gate), &to_name);
            rename_held(pool, (&canary, &files), from, to)
        });
        trip.await
            .unwrap_or_else(|error| Err(StoppedAt::first(Stopped::Failed(error))))
    }

    async fn setattr_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        wanted: SetAttributes,
        guard: Option<FileTime>,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (canary, root) = (self.canary(), self.handles.root());
        let handle = handle.clone();
        let trip = self.on_pool(move |pool| {
            let judged = Some((&gate, guard));
            setattr_held(pool, (&canary, &root), &handle, judged, wanted)
        });
        trip.await
            .unwrap_or_else(|error| Err(Stopped::Failed(error)))
    }

    async fn link_checked(
        &self,
        file: &FileHandle,
        file_gate: Gate,
        dir: &FileHandle,
        dir_gate: Gate,
        name: &EntryName,
    ) -> Result<Linked<Durable<()>>, StoppedAt> {
        let canary = self.canary();
        let (file, dir, name) = (file.clone(), dir.clone(), name.clone());
        let trip = self.on_pool(move |pool| {
            link_held(
                pool,
                &canary,
                (&file, Some(&file_gate)),
                (&dir, Some(&dir_gate)),
                &name,
            )
        });
        trip.await
            .unwrap_or_else(|error| Err(StoppedAt::first(Stopped::Failed(error))))
    }
}

/// The object `handle` names, held: once `gate` lets the request through
/// on what its open read ([`opened_judged`]), or, with no gate (an
/// unchecked call), as `requires` says.
fn held_for(
    pool: &pool::Opener,
    handle: &FileHandle,
    gate: Option<&Gate>,
    requires: Requires,
) -> Result<Pinned, Stopped> {
    match gate {
        Some(gate) => opened_judged(pool, handle, gate),
        None => pool.open(handle, requires).map_err(Stopped::Failed),
    }
}

/// The attributes of `object` as the `fstat` `meta` read them, whole, as
/// a refusal carries them; `None` where its `fsid` cannot be had.
fn seen_as(pool: &pool::Opener, object: &Pinned, meta: &fs::Metadata) -> Option<FileAttributes> {
    let fsid = pool.scheme().fsids().of(object).ok()?;
    Some(LocalFilesystem::metadata_to_attr(meta, fsid))
}

/// One end of a RENAME, as the backend works on it: the directory's
/// handle, the gate it is judged by (none for the unchecked call), the
/// entry's name.
type End<'a> = (&'a FileHandle, Option<&'a Gate>, &'a EntryName);

/// What an entry held came to be seen as ([`calls::links_of`]), or why it
/// could not be.
type Seen = io::Result<calls::Links>;

/// `seen` of the entry `which` (moved, replaced), for the rename: held, or
/// not there (which passes on to the rename's own answer: ENOENT for the
/// entry moved, a free name for the one replaced); any other failure to
/// hold it is the operation's error, and nothing is renamed. No hold, no
/// rename: what is held is what the handle scheme is told of after the
/// rename (the object moved, the one replaced) and what is asked whether
/// it lost its last name ([`forget_unnamed`]), and an entry that cannot be
/// held now (EMFILE, ENOMEM) is no entry to rename unseen.
fn held_for_rename(seen: &Seen, which: &str) -> Result<()> {
    match seen {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(anyhow::Error::from(copy_of(error)))
            .with_context(|| format!("Could not hold the entry {which}, so it is not renamed")),
    }
}

/// RENAME's work, in one trip, for [`Filesystem::rename_checked`] (and,
/// judged by no gate, [`Filesystem::rename`]):
///
/// 1. the directory `from` names held, its gate judged on what its open
///    read; then `to`'s, its gate judged the same way (one handle given
///    twice is opened once; one directory or two is told by the objects
///    held, as [`Pair::of`] tells it, never by the handles);
/// 2. the section of both directories ([`Pair`]), and both gates judged
///    again on the section's own `fstat`s, `from`'s first: a chmod or
///    chown completed since the opens is not missed, as nfsd's
///    `vfs_rename` asks `may_delete` and `may_create` again under
///    `lock_rename`;
/// 3. in the section, the entry moved and the entry replaced held
///    ([`held_for_rename`]: an entry that cannot be held is not renamed);
/// 4. `renameat(2)`, made as the caller `from`'s gate carries
///    ([`calls::rename`]): the kernel judges the rules on the entries as
///    nfsd's `vfs_rename` judges its caller, in its order and with ACLs
///    and inode flags (fs/namei.c, `vfs_rename` and `may_delete`), and its
///    refusal is the operation's [`Refused`](crate::fsal::Refused); then
///    the section ended, its attributes after read while the stripes are
///    held;
/// 5. outside the section: the replaced file's kept descriptor let go if
///    that was its last name ([`forget_unnamed`]), the handle scheme told,
///    and the syncs, of the directory the name went to and then of the one
///    it left, one directory once, as nfsd commits them. nfsd commits
///    inside its lock (`nfsd_rename`, fs/nfsd/vfs.c v6.8, lines 1888 to
///    1890); here no sync is made inside a section, so that concurrent
///    changes of one directory still share a journal commit.
///
/// What it answers. A directory not to be had, or refused by its gate
/// before the section or in it, is [`StoppedAt`] (nothing before; the
/// first's attributes as judged when the second stopped it). Anything
/// once both gates let it through is answered with both sides of both
/// directories from the section ([`around`]), as nfsd sends them: a
/// success, the kernel's refusal, and a rename that failed, NOENT for a
/// source that is not there included. That one is not REMOVE's: nfsd
/// fills the attributes before of both directories under `lock_rename`,
/// before it looks the source up (lines 1838 and 1841, ENOENT at 1850),
/// and after on its way out (1901 and 1902), where `nfsd_unlink` looks the
/// entry up first and sends none before for one that is not there.
/// Within one directory both are the one pair ([`Renamed`]).
#[expect(
    clippy::result_large_err,
    reason = "the answer of one request, built once and moved once into its reply, as the trait call it serves answers it"
)]
fn rename_held(
    pool: &pool::Opener,
    (canary, files): (&Canary, &OpenFiles),
    (from_handle, from_gate, from_name): End<'_>,
    (to_handle, to_gate, to_name): End<'_>,
) -> Result<Renamed<Durable<()>>, StoppedAt> {
    let from_dir =
        held_for(pool, from_handle, from_gate, Requires::Directory).map_err(StoppedAt::first)?;
    let judged_from = || attributes(pool, &from_dir).ok();
    let other_dir = if to_handle == from_handle {
        if let Some(gate) = to_gate
            && let Err(stopped) = judged_held(gate, &from_dir, from_dir.meta())
        {
            let seen = judged_from();
            return Err(StoppedAt::second(seeing(stopped, || seen.clone()), seen));
        }
        None
    } else {
        let held = held_for(pool, to_handle, to_gate, Requires::Directory);
        Some(held.map_err(|stopped| StoppedAt::second(stopped, judged_from()))?)
    };
    let to_dir = other_dir.as_ref().unwrap_or(&from_dir);

    let pair = Pair::of(&from_dir, to_dir)
        .map_err(|error| StoppedAt::first(Stopped::Failed(error.into())))?;
    if let Some(gate) = from_gate
        && let Err(stopped) = judged_held(gate, &from_dir, pair.before_from())
    {
        let seen = || seen_as(pool, &from_dir, pair.before_from());
        return Err(StoppedAt::first(seeing(stopped, seen)));
    }
    if let Some(gate) = to_gate
        && let Err(stopped) = judged_held(gate, to_dir, pair.before_to())
    {
        let stopped = seeing(stopped, || seen_as(pool, to_dir, pair.before_to()));
        let other = seen_as(pool, &from_dir, pair.before_from());
        return Err(StoppedAt::second(stopped, other));
    }
    let seen = |held: &io::Result<handles::Reached>| -> Seen {
        held.as_ref().map_err(copy_of).and_then(calls::links_of)
    };
    // What is moved is held only to be seen, and let go before what is
    // replaced is held: the request holds three descriptors at most, its
    // two directories and one entry (`DESCRIPTORS_PER_REQUEST`). What is
    // replaced stays held, to be asked after the rename whether that was
    // its last name ([`forget_unnamed`]).
    let moved = seen(&calls::hold(&from_dir, from_name));
    let target = calls::hold(to_dir, to_name);
    let replaced = seen(&target);
    let held =
        held_for_rename(&moved, "moved").and_then(|()| held_for_rename(&replaced, "replaced"));
    // As the caller the source's gate carries (of one export, as every
    // call here is, both gates carry one identity); as the daemon for the
    // unchecked call. Made here, before the identity is put on, so that
    // nothing allocates as the caller.
    let made_as = from_gate.map(|gate| Caller::of(&gate.who));
    let renamed = held.and_then(|()| {
        calls::rename(&pair, from_name, to_name, made_as.as_ref())
            .with_context(|| format!("{from_name} to {to_name}"))
    });
    let one = pair.is_one();
    let (from_ends, to_ends) = pair.ended();
    let from_around = around(pool, &from_dir, &from_ends, true);
    let to_around = match &to_ends {
        Some(ends) => around(pool, to_dir, ends, true),
        None => from_around.clone(),
    };
    let done = renamed.and_then(|()| {
        if let Ok(held) = target {
            forget_unnamed(files, &held);
        }
        match moved {
            Ok(moved) => tell(
                pool.scheme(),
                Change::Renamed {
                    from_dir: from_dir.id(),
                    from_name: from_name.clone(),
                    to_dir: to_dir.id(),
                    to_name: to_name.clone(),
                    object: moved.object,
                    replaced: replaced.ok().map(|replaced| replaced.object),
                },
            ),
            Err(error) => warn!(
                "{:?} was renamed {:?}, but not told to the handle scheme: {}",
                from_name, to_name, error
            ),
        }
        debug!(
            "RENAME: {:?} in {} -> {:?} in {}",
            from_name,
            from_dir.id(),
            to_name,
            to_dir.id()
        );
        // The directory the name went to, then the one it left, as nfsd
        // commits them; one directory once.
        let synced = if one {
            calls::sync(canary, &[Sync::Itself(to_dir)])
        } else {
            calls::sync(canary, &[Sync::Itself(to_dir), Sync::Itself(&from_dir)])
        };
        durable((), synced, || {
            format!("RENAME from {} to {}", from_dir.id(), to_dir.id())
        })
    });
    let done = done.with_context(|| {
        format!(
            "Failed to rename an entry of {} to an entry of {}",
            from_dir.id(),
            to_dir.id()
        )
    });
    Ok(Renamed {
        from: from_around,
        to: to_around,
        done,
    })
}

/// LINK's work, in one trip, for [`Filesystem::link_checked`] (and, judged
/// by no gate, [`Filesystem::link`]): the directory held and its gate
/// judged on what its open read, then the object `file` names held (any
/// kind but a directory: a symbolic link itself, not what it points at)
/// and its gate judged, as nfsd verifies the directory and then the file
/// (`nfsd_link`, fs/nfsd/vfs.c v6.8); the directory's section, its gate
/// judged again there; the link (a name that is taken is link(2)'s own
/// EEXIST), given up the section; then the object's attributes
/// as they are after the link, the handle scheme told, and the syncs (the
/// directory, then the object; or, for an object that cannot be opened to
/// be synced, its filesystem). The object is in no section of its own: it
/// only gains a name (`handles::sections`).
///
/// What it answers. An object not to be had, or refused by its gate
/// before the section or in it, is [`StoppedAt`], the directory first.
/// Anything once the section's judgment let it through is answered with
/// the directory's both sides from the section and the object's
/// attributes after, as nfsd sends them (it fills the directory's before
/// under its lock, line 1740, and after at 1744, whatever `vfs_link` came
/// to; the object's are read as its reply is encoded): a success, a name
/// that is taken, a link that failed.
#[expect(
    clippy::result_large_err,
    reason = "the answer of one request, built once and moved once into its reply, as the trait call it serves answers it"
)]
fn link_held(
    pool: &pool::Opener,
    canary: &Canary,
    (file_handle, file_gate): (&FileHandle, Option<&Gate>),
    (dir_handle, dir_gate): (&FileHandle, Option<&Gate>),
    name: &EntryName,
) -> Result<Linked<Durable<()>>, StoppedAt> {
    let dir =
        held_for(pool, dir_handle, dir_gate, Requires::Directory).map_err(StoppedAt::first)?;
    let file = held_for(pool, file_handle, file_gate, Requires::NotDirectory)
        .map_err(|stopped| StoppedAt::second(stopped, attributes(pool, &dir).ok()))?;
    let section =
        Section::of(&dir).map_err(|error| StoppedAt::first(Stopped::Failed(error.into())))?;
    if let Some(gate) = dir_gate {
        judged_again(pool, &dir, &section, gate).map_err(StoppedAt::first)?;
    }
    // A name that is taken, a dangling link's included, is link(2)'s own
    // EEXIST: `do_linkat` makes the new name with `filename_create`, which
    // refuses a positive dentry before anything else is asked of either
    // object (fs/namei.c v6.8, lines 3901 and 3902; `do_linkat` from line
    // 4632). So every failure of the link is an OS error.
    let linked = calls::link(&file, &section, name);
    // Refused by a container's AppArmor profile, for a file held by its
    // handle alone while the host's cache is cold (issue #73)? Said once,
    // with the fix; read only on a failure. The status stays the error's.
    if let Err(error) = &linked {
        handles::apparmor::explain_refused_link(error, &file);
    }
    let linked = linked.with_context(|| name.to_string()).context(format!(
        "Failed to create hard link in {} to {}",
        dir.id(),
        file.id()
    ));
    let ends = section.ended();
    let dir_around = around(pool, &dir, &ends, true);
    // The object as it is after the link, whatever it came to: its link
    // count is the one the reply tells.
    let file_after = file
        .meta_now()
        .ok()
        .and_then(|meta| seen_as(pool, &file, &meta));
    let done = linked.and_then(|()| {
        tell(
            pool.scheme(),
            Change::Linked {
                object: file.id(),
                dir: dir.id(),
                name: name.clone(),
            },
        );
        // The directory of the new name, then the object, whose link
        // count and ctime changed, as nfsd commits them. An object that
        // cannot be opened to be synced is synced with its filesystem,
        // which takes the directory too: on btrfs a sync of the directory
        // alone kept a FIFO's new link count but not its ctime, which the
        // reply carries (`crash_tests`).
        let synced = if syncs_by_itself(&file) {
            calls::sync(canary, &[Sync::Itself(&dir), Sync::Itself(&file)])
        } else {
            calls::sync(canary, &[Sync::Filesystem(&dir)])
        };
        let (file_id, dir_id) = (file.id(), dir.id());
        debug!("LINK: an entry of {} -> {}", dir_id, file_id);
        durable((), synced, || format!("LINK of {file_id} in {dir_id}"))
    });
    Ok(Linked {
        file: file_after,
        dir: dir_around,
        done,
    })
}

/// SETATTR's work, in one trip, for [`Filesystem::setattr_checked`]
/// (and, judged by nothing, [`Filesystem::setattr`]):
///
/// 1. the object `handle` names held; with a judgment, its gate (the
///    kind, the export, `Want::Nothing`: [`Gate::judge`]) and the rules of
///    a change of attributes, the guard among them ([`access::may_set`]),
///    judged on what the open read, so that a caller refused takes no
///    stripe; on a symbolic link the mode is dropped first
///    ([`SetAttributes::for_object`]). Without one, a mode is refused on
///    a symbolic link and a size on what is no regular file, unset;
/// 2. the export root held, for an object that cannot be opened to be
///    synced (`calls::Sync`), before anything is changed; and, for a size,
///    the file opened for writing ([`calls::open_for_size`]: an open that
///    waits for a lease to be broken waits outside the section), what that
///    came to carried into the section;
/// 3. the object's section ([`Section`], exclusive: a WRITE of the file
///    takes its stripe shared, a change of a directory's entries the
///    directory's exclusive), and the gate and the rules judged again on
///    the section's own `fstat`: what decides is this judgment, and what
///    is set is what it gives ([`access::may_set`]: the set-gid bit as the
///    group the object has now allows). The guard is exact only here, as
///    nfsd compares it under the inode's lock since v6.12 (`nfsd_setattr`,
///    fs/nfsd/vfs.c v6.12, lines 553 to 565);
/// 4. the change ([`set_attributes`]), then the attributes after, read
///    before the section is given up ([`Section::ended`]);
/// 5. outside the section, the sync: the object by itself, or its
///    filesystem through the export root; none when the change failed,
///    part of the way or whole, and none for a checked change that the
///    section's judgment left with nothing to set. The export root is
///    opened for such a change all the same: whether anything is to be
///    set is known for certain only in the section, and the open keeps the
///    trips and the statuses of every SETATTR what they were.
///
/// What it answers. A handle that opens nothing, or an export root that
/// cannot be had, is [`Stopped::Failed`]. A refusal, before the section or
/// in it, is [`Stopped::Refused`] with the attributes judged, and nothing
/// before: nothing was changed. Anything once the change was attempted is
/// answered with both sides from the section ([`around`]): a success, a
/// change that failed part of the way (what it set is in its error,
/// [`Applied`]), one that failed whole, a sync that failed. nfsd v6.12 and
/// v7.0 send both then too (`fh_fill_pre_attrs` and `fh_fill_post_attrs`
/// around `__nfsd_setattr`, whatever it came to; v6.12 lines 554 and 602,
/// v7.0 lines 568 and 636); v6.8 sends none before.
fn setattr_held(
    pool: &pool::Opener,
    (canary, root): (&Canary, &FileHandle),
    handle: &FileHandle,
    judged: Option<(&Gate, Option<FileTime>)>,
    wanted: SetAttributes,
) -> Result<Changed<Durable<()>>, Stopped> {
    // Unjudged, a mode is for anything but a link, which has no mode of
    // its own that Linux would set; a size is for a regular file, which
    // the size, the first thing set, makes sure of itself
    // (`calls::set_size`). Either way an object of another kind is
    // refused before anything is set.
    let requires = match judged {
        Some(_) => Requires::Any,
        None if wanted.mode.is_some() => Requires::NotSymbolicLink,
        None => Requires::Any,
    };
    let object = pool.open(handle, requires).map_err(Stopped::Failed)?;
    let id = object.id();
    let fsid = pool
        .scheme()
        .fsids()
        .of(&object)
        .map_err(|error| Stopped::Failed(error.into()))?;
    let wanted = match judged {
        Some(_) => wanted.for_object(ftype_of(object.meta().file_type())),
        None => wanted,
    };
    // The judgment on `meta`, a read of the object: what is to be set, or
    // the refusal, with the attributes judged.
    let judge = |meta: &fs::Metadata| -> Result<SetAttributes, Stopped> {
        let Some((gate, guard)) = judged else {
            return Ok(wanted);
        };
        let now = LocalFilesystem::metadata_to_attr(meta, fsid);
        let refused = |refused| Stopped::Refused {
            refused,
            seen: Some(now.clone()),
        };
        // What SETATTR's gate asks (the kind, the export, no permission)
        // cannot change between the open and the section: an inode keeps
        // its kind, and the export's flag is the request's. It is judged
        // again in the section all the same, as every checked call judges
        // its gate there.
        let failed = |error: io::Error| Stopped::Failed(error.into());
        gate.judge(&subject(gate, &object, meta).map_err(failed)?)
            .map_err(refused)?;
        // The write a size or a touch asks, judged on the object as the
        // gate of that write reads it, its ACL included.
        let setting = Gate::setting(&gate.who, &wanted);
        let on = subject(&setting, &object, meta).map_err(failed)?;
        access::may_set(&now, &on, &gate.who, &wanted, guard).map_err(refused)
    };
    // The first judgment reads the object with no stripe held, so it can
    // see another SETATTR's change half made (`set_attributes` is up to
    // four system calls: a new mode with the old owner, say), and refuse
    // on that; what it lets through is judged again in the section, on
    // what no change of the server can be halfway through. Main judged on
    // such a read too, and only on it.
    let first = judge(object.meta())?;
    // What cannot be opened to be synced is synced with its filesystem,
    // through the export root, a directory of the same filesystem: the
    // handles of an export only ever reach its own (`calls::Sync`).
    let filesystem = if syncs_by_itself(&object) {
        None
    } else {
        Some(
            pool.open(root, Requires::Directory)
                .map_err(Stopped::Failed)?,
        )
    };
    // A size the first judgment let through: the file opened for writing
    // now, with no section held, since the open can wait for a lease to be
    // broken (`calls::open_for_size`). What it came to, a failure included
    // (ETXTBSY of a file being run; a FIFO, refused unopened, unjudged), is
    // answered in the section and only once its judgment has let the size
    // through, where main answered it; a refusal there closes the file
    // unused. Both judgments give a size exactly when `wanted` has one
    // (`access::may_set` keeps it as it was sent, or refuses).
    let opened = first.size.map(|_| calls::open_for_size(&object));
    let section = Section::of(&object).map_err(|error| Stopped::Failed(error.into()))?;
    let to_set = judge(section.before())?;
    let set = set_attributes(&section, to_set, opened);
    let ends = section.ended();
    let around = around(pool, &object, &ends, true);
    // Who asked, and what the section's judgment left to set, decide
    // together, here and only here, whether the answer waits for a sync.
    // The one arm that makes none is a checked call whose change came to
    // nothing (`Set::Nothing`: `set_attributes` made no call), which only
    // an empty change gives: no attribute asked, or a mode alone on a
    // symbolic link (`SetAttributes::for_object`). Every other answer is
    // synced, the unchecked call's of nothing included
    // (`Filesystem::setattr` and `Filesystem::setattr_checked` say why
    // the two differ).
    let done = match (set, judged) {
        (Ok(Set::Nothing), Some(_)) => {
            debug!("SETATTR: {} sets nothing", id);
            Ok(Durable::unchanged(()))
        }
        (set, _) => set
            .with_context(|| format!("Failed to set the attributes of {id}"))
            .and_then(|_| {
                let dir = filesystem.as_ref().unwrap_or(&object);
                let synced = calls::sync(canary, &[Sync::of(&object, dir)]);
                debug!("SETATTR: {} {:?}", id, to_set);
                durable((), synced, || format!("SETATTR of {id}"))
            }),
    };
    Ok(Changed { around, done })
}

/// REMOVE's and RMDIR's work, in one trip: the directory `dir_handle`
/// names held, `gate` judged on what its open read, then, in the
/// directory's section, the gate judged again and the sticky rule on the
/// entry held, and the entry `name` taken away with `unlinkat(2)` and the
/// flags `removing` gives ([`Removal::take_away`]); the sync after.
///
/// What it answers with. A handle that opens nothing is [`Stopped::Failed`].
/// A refusal by the gate, before the section or again inside it, is
/// [`Stopped::Refused`] with the directory's attributes as the `fstat`
/// that was judged read them, and nothing before (nfsd's "neither"
/// branch: `svcxdr_encode_wcc_data`, fs/nfsd/nfs3xdr.c). An entry that is
/// not there is NOENT with the directory's attributes after and none
/// before, as nfsd answers it: its lookup of the entry fails before
/// `fh_fill_pre_attrs` (`nfsd_unlink`, fs/nfsd/vfs.c v6.8, lines 1958 and
/// 1964), so its `fh_post_saved` is not set. Nothing changed then, so
/// attributes before would equal those after and tell the client nothing
/// more; they would only credit to a request that removed nothing a
/// change made behind the server between the section's two `fstat`s.
/// Anything else once the section is had is answered with both sides
/// from it ([`around`]), as nfsd sends them: a success, a refusal by the
/// sticky rule, NOTEMPTY, ISDIR or NOTDIR of the entry, an I/O error, a
/// sync that failed.
fn take_away_checked(
    pool: &pool::Opener,
    from: Removal<'_>,
    dir_handle: &FileHandle,
    gate: &Gate,
    name: &EntryName,
    (flags, failed): (AtFlags, &str),
) -> Result<Changed<Durable<()>>, Stopped> {
    let dir = opened_judged(pool, dir_handle, gate)?;
    let taken = from
        .take_away(&dir, name, flags, Some(gate))
        .map_err(|error| Stopped::Failed(anyhow::Error::from(error)))?;
    match taken {
        TakenAway::Refused(refused, seen) => {
            let seen = pool
                .scheme()
                .fsids()
                .of(&dir)
                .ok()
                .map(|fsid| LocalFilesystem::metadata_to_attr(&seen, fsid));
            Err(Stopped::Refused { refused, seen })
        }
        TakenAway::Came {
            done,
            ends,
            missing,
        } => Ok(Changed {
            around: around(pool, &dir, &ends, !missing),
            done: done.with_context(|| format!("{failed} {}", dir.id())),
        }),
    }
}

/// The attributes a section read of `object` ([`Ends`]), as an answer
/// carries them: the size and times before, when `vouched`, and the whole
/// attributes after, with the object's `fsid`. Without attributes after
/// (the `fstat` failed) nothing is vouched for, and neither side is
/// answered, as nfsd sends attributes before only with those after
/// (`fh_post_saved`).
fn around(pool: &pool::Opener, object: &Pinned, ends: &Ends, vouched: bool) -> Around {
    let fsid = pool.scheme().fsids().of(object);
    let after = match (ends.after(), fsid) {
        (Ok(after), Ok(fsid)) => LocalFilesystem::metadata_to_attr(after, fsid),
        _ => return Around::default(),
    };
    let before = ends.before();
    let time = |seconds: i64, nanoseconds: i64| FileTime {
        seconds,
        nseconds: nanoseconds as u32,
    };
    let before = vouched.then(|| Before {
        size: before.len(),
        mtime: time(before.mtime(), before.mtime_nsec()),
        ctime: time(before.ctime(), before.ctime_nsec()),
    });
    Around {
        before,
        after: Some(after),
    }
}

/// The directory `dir_handle` names, held, once `gate` lets the request
/// through on what its open read (the kind, the export, the caller's
/// permission: `Gate::judge`), before any section is taken, so that a
/// refused caller takes no stripe. A handle that opens nothing is
/// [`Stopped::Failed`]; a refusal is [`Stopped::Refused`] with the
/// directory's attributes as that open read them, and nothing before
/// (nfsd's "neither" branch: `svcxdr_encode_wcc_data`, fs/nfsd/nfs3xdr.c,
/// which sends fresh attributes after).
fn opened_judged(
    pool: &pool::Opener,
    dir_handle: &FileHandle,
    gate: &Gate,
) -> Result<Pinned, Stopped> {
    let dir = pool
        .open(dir_handle, Requires::Any)
        .map_err(Stopped::Failed)?;
    if let Err(stopped) = judged_held(gate, &dir, dir.meta()) {
        return Err(seeing(stopped, || attributes(pool, &dir).ok()));
    }
    Ok(dir)
}

/// `gate` judged again on the directory `dir` as `section` read it once
/// its stripe was had ([`Section::before`]): a chmod or chown of the
/// directory another request completed since the open is not missed. A
/// refusal is [`Stopped::Refused`] with those attributes, and nothing
/// before, as a refusal before the section is: nothing was changed.
fn judged_again(
    pool: &pool::Opener,
    dir: &Pinned,
    section: &Section<'_>,
    gate: &Gate,
) -> Result<(), Stopped> {
    judged_held(gate, dir, section.before()).map_err(|stopped| {
        seeing(stopped, || {
            let fsid = pool.scheme().fsids().of(dir).ok()?;
            Some(LocalFilesystem::metadata_to_attr(section.before(), fsid))
        })
    })
}

/// MKDIR's, SYMLINK's and MKNOD's work in their directory, in one trip:
/// the directory `dir_handle` names held, `gate` judged on what its open
/// read ([`opened_judged`]), then, in the directory's section, the gate
/// judged again on the section's own `fstat` ([`judged_again`]) and the
/// object made by `make`, which is given the section and the directory as
/// that `fstat` read it (the mode of a new object is judged on it:
/// `access::mode_for_new`). The section is given up before this answers,
/// with what it read of the directory around the making ([`Ends`]):
/// whatever the making came to, both sides, as nfsd sends them for these
/// three (`nfsd_create` and `nfsd_symlink`, fs/nfsd/vfs.c v6.8:
/// `fh_fill_pre_attrs` at lines 1572 and 1669, `fh_fill_post_attrs` at
/// 1576 and 1677, a failure of the making included).
///
/// The second judgment is nfsd's: under the directory's lock, MKDIR and
/// MKNOD ask `nfsd_permission(..., NFSD_MAY_CREATE)` (`nfsd_create_locked`,
/// line 1459), and the kernel's `vfs_mkdir`, `vfs_mknod` and
/// `vfs_symlink` ask `may_create` (fs/namei.c v6.8, lines 3016 to 3027:
/// `inode_permission(dir, MAY_WRITE | MAY_EXEC)`, after EEXIST), which
/// the making as the caller asks here too. nfsd answers a refusal there
/// with both sides (its check comes after `fh_fill_pre_attrs`); this
/// answers it as one before the section, with the attributes judged and
/// none before: nothing was changed, so they would tell the client
/// nothing.
fn make_checked<T>(
    pool: &pool::Opener,
    dir_handle: &FileHandle,
    gate: &Gate,
    make: impl FnOnce(&Section<'_>, &Object) -> T,
) -> Result<(Pinned, T, Ends), Stopped> {
    let dir = opened_judged(pool, dir_handle, gate)?;
    let (made, ends) = {
        let section = Section::of(&dir).map_err(|error| Stopped::Failed(error.into()))?;
        judged_again(pool, &dir, &section, gate)?;
        #[cfg(test)]
        before_making::now(dir.id());
        let now = object_of(section.before());
        let made = make(&section, &now);
        (made, section.ended())
    };
    Ok((dir, made, ends))
}

/// The kind of node MKNOD makes of `file_type`, its device number from
/// `rdev`, and what its failure says; anything but a FIFO, a device or a
/// socket is refused.
fn node_kind(
    file_type: FileType,
    rdev: (u32, u32),
) -> Result<(rustix::fs::FileType, rustix::fs::Dev, &'static str)> {
    Ok(match file_type {
        FileType::NamedPipe => (rustix::fs::FileType::Fifo, 0, "Failed to create FIFO"),
        FileType::CharDevice => (
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::makedev(rdev.0, rdev.1),
            "Failed to create device",
        ),
        FileType::BlockDevice => (
            rustix::fs::FileType::BlockDevice,
            rustix::fs::makedev(rdev.0, rdev.1),
            "Failed to create device",
        ),
        // A name and nothing behind it, as nfsd's `vfs_mknod` of an
        // `S_IFSOCK` makes one (`nfsd_create_locked`): nothing listens on
        // it. What a client's bind(2) of a UNIX socket on the export asks
        // the server for is this name; the socket itself lives in the
        // client's kernel. Made like a FIFO, as the caller, with no device
        // number.
        FileType::Socket => (rustix::fs::FileType::Socket, 0, "Failed to create socket"),
        _ => return Err(anyhow!("Invalid file type for MKNOD: {:?}", file_type)),
    })
}

/// The rest of what a creating procedure was sent, to be set on the
/// object it has just made, `new` ([`Rest::set`]).
struct Rest<'a> {
    pool: &'a pool::Opener,
    canary: &'a Canary,
    /// The export root, through which what cannot be synced by itself is
    /// synced with its filesystem, as SETATTR syncs it.
    root: &'a FileHandle,
    new: &'a Pinned,
}

impl<'a> Rest<'a> {
    fn of(
        pool: &'a pool::Opener,
        canary: &'a Canary,
        root: &'a FileHandle,
        new: &'a Pinned,
    ) -> Self {
        Rest {
            pool,
            canary,
            root,
            new,
        }
    }

    /// What of `sent` is set on the new object for `who`
    /// ([`access::rest_on_new`]), set, and the object's handle and
    /// attributes, read from the descriptor it is held by after the last
    /// change made to it. `made` is its making's answer, on stable
    /// storage.
    ///
    /// Nothing to set: `made` answers, with the attributes the object was
    /// held with once made. Otherwise, in the new object's own section,
    /// taken after the directory's was given up (a second set of stripes
    /// is never taken inside a first): the rest judged by
    /// [`access::may_set`], with no guard, on the object as the section
    /// read it, and set ([`set_attributes`], as SETATTR sets it). The
    /// change is made by the server, through `/proc`, which the kernel
    /// asks nothing of (`calls::set_times`); only the making was the
    /// caller's. So `may_set` is the one judgment of it: on an object the
    /// caller still owns it refuses only what `set_size` refuses by itself,
    /// but where the object stopped being the caller's between the two
    /// sections (another request's chown) it is what refuses the change
    /// (`Refused::NotOwner`). Then the section is given up; then the object synced as SETATTR syncs it (a
    /// directory or a regular file by itself, anything else with its
    /// filesystem through the export root), and the answer is that sync's.
    /// A refusal, or a change that failed having set nothing (EPERM,
    /// EINVAL), leaves the object as made and says so ([`Made::not_set`]);
    /// a change that set something and failed, or a sync that failed, is
    /// the error.
    ///
    /// Between the directory's section and the object's, another client
    /// that finds the new name (a READDIR, a LOOKUP) sees the object as it
    /// was made: its mode, its owner, a size of zero, the times of its
    /// making; and a WRITE or SETATTR of it can come in before the rest is
    /// set, which then sets over it. nfsd sets the rest under the parent's
    /// lock (`nfsd_create_setattr`, called from `nfsd3_create_file` and
    /// `nfsd_create_locked`), but its LOOKUP takes no lock
    /// (`lookup_one_len_unlocked`, `nfsd_lookup_dentry` in fs/nfsd/vfs.c
    /// v6.8, line 269), and the new entry is in the dentry cache from the
    /// making: the same window, without the sync in it.
    fn set(
        &self,
        made: Durable<FileHandle>,
        who: &Identity,
        sent: &SetAttributes,
    ) -> Result<Durable<Made>> {
        let new = self.new;
        let rest = access::rest_on_new(who, sent);
        let fsid = self.pool.scheme().fsids().of(new)?;
        let (answer, not_set, meta) = if rest.is_empty() {
            (made, None, Some(new.meta().clone()))
        } else {
            let filesystem = if syncs_by_itself(new) {
                None
            } else {
                Some(self.pool.open(self.root, Requires::Directory)?)
            };
            let section = Section::of(new)?;
            let now = LocalFilesystem::metadata_to_attr(section.before(), fsid);
            let on = subject(&Gate::setting(who, &rest), new, section.before())?;
            match access::may_set(&now, &on, who, &rest, None) {
                Err(refused) => {
                    let ends = section.ended();
                    (
                        made,
                        Some(anyhow::Error::new(refused)),
                        ends.after().ok().cloned(),
                    )
                }
                Ok(rest) => {
                    let set = set_attributes(&section, rest, None);
                    let ends = section.ended();
                    let meta = ends.after().ok().cloned();
                    match set {
                        Err(error) => {
                            let set_something =
                                crate::fsal::applied(&error).is_some_and(|set| !set.is_empty());
                            let error = error
                                .context(format!("Failed to set the attributes of {}", new.id()));
                            if set_something {
                                return Err(error);
                            }
                            (made, Some(error), meta)
                        }
                        // `rest` is not empty here; a new object is synced
                        // whatever was set, as nfsd commits it
                        // (`nfsd_create_setattr`).
                        Ok(Set::Changed | Set::Nothing) => {
                            let dir = filesystem.as_ref().unwrap_or(new);
                            let synced = calls::sync(self.canary, &[Sync::of(new, dir)]);
                            let set = durable((), synced, || format!("SETATTR of {}", new.id()))?;
                            (made.after(set), None, meta)
                        }
                    }
                }
            }
        };
        let attrs = meta.map(|meta| LocalFilesystem::metadata_to_attr(&meta, fsid));
        Ok(answer.map(|handle| Made {
            handle,
            attrs,
            not_set,
        }))
    }
}

/// For tests: what a test does in a making's section once the gate was
/// judged again (for CREATE, once the name was found free), before the
/// object is made: where something put at the name behind the server's
/// back (a process on the host) meets the making, or a change that only
/// the kernel, judging the making as the caller, then sees. Every hook added is called
/// (`handles::sections::hooks`): each acts only on its own directory.
#[cfg(test)]
pub(in crate::fsal::local) mod before_making {
    use super::ObjectId;
    use super::handles::sections::hooks::{Added, Hook, Hooks};

    static HOOKS: Hooks = Hooks::new();

    /// Do `hook` there until what this gives back is dropped.
    pub(in crate::fsal::local) fn add(hook: Hook) -> Added {
        HOOKS.add(hook)
    }

    /// Called with the directory a making makes its object in.
    pub(super) fn now(dir: ObjectId) {
        HOOKS.call(dir);
    }
}

/// CREATE's work once its directory is held and the search half of its
/// gate let it through ([`Filesystem::create_checked`]).
struct Creating<'a> {
    pool: &'a pool::Opener,
    canary: &'a Canary,
    root: &'a FileHandle,
    dir: &'a Pinned,
    name: &'a EntryName,
    gate: &'a Gate,
}

impl Creating<'_> {
    /// The directory's attributes now, and none before: what CREATE
    /// answers where it made nothing.
    fn after_only(&self) -> Around {
        let fsid = self.pool.scheme().fsids().of(self.dir).ok();
        let after = self.dir.meta_now().ok();
        Around {
            before: None,
            after: after
                .zip(fsid)
                .map(|(meta, fsid)| LocalFilesystem::metadata_to_attr(&meta, fsid)),
        }
    }

    /// `error`, as CREATE fails: in the context of its directory.
    fn failed(&self, error: anyhow::Error) -> anyhow::Error {
        error.context(format!("Failed to create file in {}", self.dir.id()))
    }

    /// The error of a name that is taken (GUARDED; EXCLUSIVE by another
    /// file, or in a read-only export), as the creating call answers it.
    fn exists(&self) -> anyhow::Error {
        self.failed(named(
            io::Error::from(io::ErrorKind::AlreadyExists),
            self.name,
        ))
    }

    /// The error of a look at the name that failed for anything but the
    /// name's not being there: the request's, neither "free" nor "taken".
    fn unseen(&self, error: io::Error) -> anyhow::Error {
        self.failed(anyhow::Error::from(error).context("Could not see the entry CREATE would make"))
    }

    /// Where the whole gate (write and search, an export that takes a
    /// change) refuses on what the open read: a name that is free is that
    /// refusal, before any section is taken; a name that is taken asks
    /// nothing more of the directory, as nfsd asks `NFSD_MAY_CREATE` only
    /// of a negative dentry (`nfsd3_create_file`, fs/nfsd/nfs3proc.c v6.8,
    /// lines 261 to 266), and is answered by the mode ([`taken`]), with
    /// the directory's attributes after and none before (nfsd fills none:
    /// lines 285 to 306 go to `out` before `fh_fill_pre_attrs`). The name
    /// is looked at without a section, nothing of the directory being
    /// changed, and fails closed: only its not being there is "free".
    ///
    /// EXCLUSIVE in a read-only export too: the file held is asked for
    /// the request's verifier and, carrying it, answered found and synced
    /// ([`found_exclusive`](Self::found_exclusive)), as nfsd compares the
    /// verifier of a positive dentry without asking `NFSD_MAY_CREATE`
    /// (nfs3proc.c v6.8, lines 261 to 265 and 298 to 303); nothing is made.
    ///
    /// [`taken`]: Self::taken
    fn refused_unless_taken(
        &self,
        refused: crate::fsal::Refused,
        how: CreateHow,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let held = match calls::hold(self.dir, self.name) {
            Ok(held) => held,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Stopped::Refused {
                    refused,
                    seen: attributes(self.pool, self.dir).ok(),
                });
            }
            Err(error) => {
                return Ok(Changed {
                    around: self.after_only(),
                    done: Err(self.unseen(error)),
                });
            }
        };
        Ok(Changed {
            around: self.after_only(),
            done: self.taken(held, how),
        })
    }

    /// CREATE in the directory's section: the name held, as nfsd looks it
    /// up under the directory's lock (`nfsd3_create_file`, line 255). A
    /// name that is taken gives the section up with nothing changed and is
    /// answered by the mode ([`taken`](Self::taken); EXCLUSIVE's verifier
    /// asked of the object held, in the section, as nfsd asks it under the
    /// lock), with the directory's attributes after and none before. A
    /// name that is free has the whole gate judged again on the section's
    /// own `fstat` (nfsd's `fh_verify(..., NFSD_MAY_CREATE)` under the
    /// lock, line 262; the kernel asks the same permission again in the
    /// `openat(O_CREAT)` made as the caller: `lookup_open` calls
    /// `may_o_create`, fs/namei.c v6.8 lines 3463 and 3318 to 3334,
    /// `inode_permission(dir, MAY_WRITE | MAY_EXEC)`, before
    /// `i_op->create` at 3500; nfsd's `vfs_create` asks it through
    /// `may_create`, 3191 and 3016 to 3027); a refusal is [`Stopped::Refused`] with those attributes
    /// and none before, as nfsd's comes before `fh_fill_pre_attrs` (line
    /// 311). Then the file is made as the caller, with the mode it was
    /// sent (`access::mode_for_new`, on the directory as the section read
    /// it), or with EXCLUSIVE's verifier in its times, and the section is
    /// given up: both sides once the file is made (lines 311 and 319),
    /// the directory after alone when the making failed (`vfs_create`
    /// failing goes to `out` before `fh_fill_post_attrs`, lines 315 to
    /// 317, so nfsd sends none before).
    fn in_section(&self, how: CreateHow) -> Result<Changed<Durable<Made>>, Stopped> {
        let section = Section::of(self.dir).map_err(|error| Stopped::Failed(error.into()))?;
        match calls::hold(self.dir, self.name) {
            Ok(held) => {
                let carries = match how {
                    CreateHow::Exclusive(verifier) => {
                        Some(calls::carries_verifier(&held, verifier))
                    }
                    CreateHow::Unchecked(_) | CreateHow::Guarded(_) => None,
                };
                let ends = section.ended();
                let done = match carries {
                    None => self.taken(held, how),
                    Some(Ok(true)) => self.found_exclusive(held),
                    Some(Ok(false)) => Err(self.exists()),
                    Some(Err(error)) => Err(self.unseen(error)),
                };
                return Ok(Changed {
                    around: around(self.pool, self.dir, &ends, false),
                    done,
                });
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                let ends = section.ended();
                return Ok(Changed {
                    around: around(self.pool, self.dir, &ends, false),
                    done: Err(self.unseen(error)),
                });
            }
            Err(_) => {}
        }
        judged_again(self.pool, self.dir, &section, self.gate)?;
        #[cfg(test)]
        before_making::now(self.dir.id());
        let now = object_of(section.before());
        let who = &self.gate.who;
        let made_as = Caller::of(who);
        let (made, sent) = match how {
            CreateHow::Unchecked(sent) | CreateHow::Guarded(sent) => {
                let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &now);
                let made = calls::create(&section, self.name, mode, &made_as);
                // Taken behind the server's back since the look (a process
                // on the host): what is there is held now, still in the
                // section, and UNCHECKED answers it as a name taken.
                if let (Err(error), CreateHow::Unchecked(_)) = (&made, how)
                    && error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|error| error.kind() == io::ErrorKind::AlreadyExists)
                {
                    let held = calls::hold(self.dir, self.name);
                    let ends = section.ended();
                    let done = held
                        .map_err(|error| self.unseen(error))
                        .and_then(|held| self.taken(held, how));
                    return Ok(Changed {
                        around: around(self.pool, self.dir, &ends, false),
                        done,
                    });
                }
                // "A newly created file already has a file size of zero"
                // (`nfsd3_create_file`, line 322): a size of 0 is not set
                // again.
                let sent = SetAttributes {
                    size: sent.size.filter(|size| *size != 0),
                    ..sent
                };
                (made.map(Exclusive::Made), sent)
            }
            // EXCLUSIVE was sent nothing; its times hold the verifier,
            // set on the file just made (`calls::create_exclusive`).
            CreateHow::Exclusive(verifier) => {
                let made = calls::create_exclusive(&section, self.name, &made_as, verifier);
                (made, SetAttributes::default())
            }
        };
        let ends = section.ended();
        let (vouched, done) = match made {
            Err(error) => (false, Err(self.failed(named(error, self.name)))),
            Ok(Exclusive::Made(made)) => (true, self.made(made, &sent)),
            // A file with the verifier, put at the name behind the
            // server's back since the look: nothing was made.
            Ok(Exclusive::Found(found)) => (false, self.found_exclusive(found)),
        };
        Ok(Changed {
            around: around(self.pool, self.dir, &ends, vouched),
            done,
        })
    }

    /// What follows a file made, outside the directory's section: the
    /// handle scheme told, the file synced and then its directory, then
    /// the rest of what was sent set ([`Rest::set`]).
    ///
    /// The file, then its directory, as nfsd commits them
    /// (`nfsd_create_setattr`: the child's `commit_metadata`, then the
    /// parent's), and a third sync of the file when the rest sets
    /// anything. That is deliberate. Measured 2026-12-08
    /// (`.claude/design/ganesha-bench-2026-12-08/`,
    /// `perf-remeasure-2026-12-08/`): arcticwolf and knfsd make about 4.1
    /// device flushes per created file (the file, the directory, and the
    /// file again on the client's SETATTR), NFS-Ganesha 2.1 (the directory
    /// only). The difference is a choice of durability, not a cost to
    /// remove: a file answered as made is on stable storage with its owner
    /// and mode, and so is the entry that names it.
    fn made(&self, made: handles::Reached, sent: &SetAttributes) -> Result<Durable<Made>> {
        let (dir, handles) = (self.dir, self.pool.scheme());
        let done = (|| {
            let new = handles.reached(made)?;
            created(handles, dir, self.name, &new);
            debug!("CREATE: {:?} in {}", self.name, dir.id());
            let synced = calls::sync(self.canary, &[Sync::Itself(&new), Sync::Itself(dir)]);
            let made = durable(handles.handle(&new)?, synced, || {
                format!("CREATE in {}", dir.id())
            })?;
            Rest::of(self.pool, self.canary, self.root, &new).set(made, &self.gate.who, sent)
        })();
        done.map_err(|error| self.failed(error))
    }

    /// A file EXCLUSIVE found at its name carrying its verifier: what an
    /// earlier request with the same verifier made, held, told nothing
    /// of, and synced, then its directory, before the answer (RFC 1813
    /// 3.3.8: "The verifier must be stored in stable storage"). nfsd
    /// answers such a file as it is, with no sync (`nfsd3_create_file`);
    /// this syncs it, as the request that made it may have failed its sync
    /// and answered so, and this one answers a success, which is to come
    /// from a sync that worked.
    fn found_exclusive(&self, found: handles::Reached) -> Result<Durable<Made>> {
        let (dir, handles) = (self.dir, self.pool.scheme());
        let done = (|| {
            let held = handles.reached(found)?;
            debug!(
                "CREATE EXCLUSIVE: {:?} in {} carries the verifier, retransmit",
                self.name,
                dir.id()
            );
            let synced = calls::sync(self.canary, &[Sync::Itself(&held), Sync::Itself(dir)]);
            let handle = handles.handle(&held)?;
            let attrs = attributes(self.pool, &held).ok();
            let answer = durable(handle, synced, || {
                format!("CREATE EXCLUSIVE in {}", dir.id())
            })?;
            Ok(answer.map(|handle| Made {
                handle,
                attrs,
                not_set: None,
            }))
        })();
        done.map_err(|error| self.failed(error))
    }

    /// CREATE of a name found taken by what `held` holds, by the mode
    /// (RFC 1813 3.3.8, as nfsd decides it in `nfsd3_create_file`):
    ///
    /// - UNCHECKED answers what is held as it is: what is no regular file
    ///   is left alone and not synced (`if (!d_is_reg(child)) break;`); a
    ///   regular file has the size it was sent set, as a change of the
    ///   file, with the file's own gate ([`Gate::writing`]: nfsd's
    ///   `nfsd_setattr` of the size, `NFSD_MAY_WRITE |
    ///   NFSD_MAY_OWNER_OVERRIDE`), judged on what the descriptor held
    ///   read and again in the file's own section, taken after the
    ///   directory's was given up; then the file is synced, and then its
    ///   directory, in two syncs, whether or not anything was set (nfsd's
    ///   `nfsd_create_setattr`: "Callers expect new file metadata to be
    ///   committed even if the attributes have not changed");
    /// - GUARDED is `AlreadyExists`;
    /// - EXCLUSIVE answers the file that carries its verifier, asked of
    ///   the descriptor held, and is `AlreadyExists` otherwise.
    ///
    /// What is acted on is the object held when the name was looked at,
    /// through that descriptor, never a second look by the name.
    fn taken(&self, held: handles::Reached, how: CreateHow) -> Result<Durable<Made>> {
        let sent = match how {
            CreateHow::Guarded(_) => return Err(self.exists()),
            CreateHow::Exclusive(verifier) => {
                return match calls::carries_verifier(&held, verifier) {
                    Ok(true) => self.found_exclusive(held),
                    Ok(false) => Err(self.exists()),
                    Err(error) => Err(self.unseen(error)),
                };
            }
            CreateHow::Unchecked(sent) => sent,
        };
        let (dir, handles, canary) = (self.dir, self.pool.scheme(), self.canary);
        let file = handles
            .reached(held)
            .map_err(|error| self.failed(error.into()))?;
        let handle = handles
            .handle(&file)
            .map_err(|error| self.failed(error.into()))?;
        if !file.meta().is_file() {
            return Ok(crate::fsal::by_parts::left_as_found(
                handle,
                attributes(self.pool, &file).ok(),
            ));
        }
        let writing = self.gate.writing();
        let mut meta = file.meta().clone();
        if let Some(size) = sent.size {
            // Judged on what the descriptor held read, before the file's
            // section, so that a caller refused takes no stripe; what
            // decides is the judgment in the section, on its own `fstat`.
            writing
                .judge(&subject(&writing, &file, file.meta())?)
                .map_err(anyhow::Error::new)?;
            let (set, ends) = within(&file, |section| {
                writing
                    .judge(&subject(&writing, &file, section.before())?)
                    .map_err(anyhow::Error::new)?;
                calls::set_size(section, size)
                    .with_context(|| format!("Failed to set the size to {size}"))
                    .with_context(|| format!("Failed to set the attributes of {}", file.id()))
            })?;
            set?;
            meta = ends.after().map_err(copy_of)?.clone();
        }
        // The file, then its directory, each in a sync of its own.
        let synced = calls::sync(canary, &[Sync::Itself(&file)]);
        let file_synced = durable((), synced, || format!("SETATTR of {}", file.id()))?;
        let synced = calls::sync(canary, &[Sync::Itself(dir)]);
        let dir_synced = durable((), synced, || format!("SETATTR of {}", dir.id()))?;
        let attrs = self
            .pool
            .scheme()
            .fsids()
            .of(&file)
            .ok()
            .map(|fsid| LocalFilesystem::metadata_to_attr(&meta, fsid));
        Ok(file_synced.after(dir_synced).carrying(Made {
            handle,
            attrs,
            not_set: None,
        }))
    }
}

/// LOOKUP's work in the directory `dir` holds: what `name` names, held.
///
/// The name is resolved once, to a descriptor of what it names, without
/// following it: a dangling symlink is still an entry the client may
/// READLINK, chown or remove. A failure keeps the OS error, which the
/// LOOKUP handler answers by: `ENOENT` is said of the name alone, there
/// being no such entry, since every other call here is on a descriptor
/// held.
///
/// For `..`, the scheme answers from the directory held: the root's parent
/// is the export root's boundary, and the parent of a directory not under
/// the root is refused with the boundary met, as is an entry across a
/// mount point when its handle is asked for. The LOOKUP handler answers
/// those ACCES, by their type (`fsal::boundary`), but for the export
/// root's own, which it answers with the root.
fn look_up_held(handles: &dyn HandleScheme, dir: &Pinned, name: &LookupName) -> Result<Pinned> {
    let found = match name {
        LookupName::Itself => calls::itself(dir).and_then(|fd| handles.reached(fd)),
        LookupName::Parent => handles.parent(dir),
        LookupName::Entry(entry) => calls::hold(dir, entry).and_then(|fd| handles.reached(fd)),
    };
    let object = found.map_err(|error| {
        let shown = format!("{name:?}");
        let failed = if error.kind() == io::ErrorKind::NotFound {
            format!("File not found in {}", dir.id())
        } else {
            format!("Could not hold an entry of {}", dir.id())
        };
        anyhow::Error::from(error).context(shown).context(failed)
    })?;
    debug!("LOOKUP: {:?} in {} -> {}", name, dir.id(), object.id());
    Ok(object)
}

/// LOOKUP's checked work, through the door of the read-only calls: the
/// directory `dir_handle` names, judged by `gate` on its attributes, and
/// `name` looked up in it; the object's handle and attributes, and the
/// directory's after the look.
fn look_up_checked(
    pool: &pool::Opener,
    dir_handle: &FileHandle,
    gate: &Gate,
    name: &LookupName,
) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
    // The directory's attributes the gate judges, whole, as GETATTR reads
    // them: what a look that answers with the directory itself answers
    // with.
    let (dir, attrs) = judged(pool, dir_handle, gate, |dir| attributes(pool, dir))?;
    let fsid = attrs.fsid;
    let handles = pool.scheme();
    let done = look_up_held(handles, &dir, name).and_then(|object| {
        let handle = handles.handle(&object)?;
        let object_fsid = handles.fsids().of(&object)?;
        let object_attrs = LocalFilesystem::metadata_to_attr(object.meta(), object_fsid);
        // The directory after the look, from the descriptor held; the
        // same object, and so the same `fsid`.
        let after = dir.meta_now().ok();
        let dir_after = after.map(|meta| LocalFilesystem::metadata_to_attr(&meta, fsid));
        Ok((handle, object_attrs, dir_after))
    });
    Ok(Checked { attrs, done })
}

/// READLINK's work: the object `handle` names held, `gate` judged on it, and
/// the text of the link it is read from it. The attributes the gate judged
/// go with a refusal, and with a link that could not be read; those of a
/// link that was read are asked of it after (the reading moves its atime).
fn read_link_checked(
    pool: &pool::Opener,
    handle: &FileHandle,
    gate: &Gate,
) -> Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped> {
    let link = pool.open(handle, Requires::Any).map_err(Stopped::Failed)?;
    let attrs = attributes(pool, &link).map_err(Stopped::Failed)?;
    if let Err(stopped) = judged_held(gate, &link, link.meta()) {
        return Err(seeing(stopped, || Some(attrs)));
    }
    let id = link.id();
    let read = calls::read_link(&link).context(format!("Failed to read symlink {id}"));
    // The text as it is stored, byte for byte, as nfsd sends it
    // (`nfs3svc_encode_readlinkres`, fs/nfsd/nfs3xdr.c): RFC 1813
    // section 3.3.5, the data "is not interpreted". A link holds no
    // empty text and no NUL, which `readlink(2)` could not give.
    let text = read.and_then(|text| {
        LinkText::new(&text).with_context(|| format!("Symlink {id} holds no text a link can"))
    });
    let done = text.map(|text| {
        debug!("READLINK: {} -> {}", id, text);
        // The same object, and so the same `fsid`.
        let after = link.meta_now().ok();
        let after = after.map(|meta| LocalFilesystem::metadata_to_attr(&meta, attrs.fsid));
        (text, after)
    });
    Ok(Checked { attrs, done })
}

/// The object `handle` names, held, once `gate` lets the request act on
/// it, and what `read` reads of it for the reply before the gate is asked
/// (its attributes, whole, for a call whose reply carries them whatever
/// it comes to): the one order of every checked call, open, read, judge,
/// and only then act. The gate is judged on what the open read of the
/// object (the kind, the export, the caller's permission, in that order:
/// `Gate::judge`). A handle that opens nothing, an object that cannot be
/// held, or a failure of `read`, is [`Stopped::Failed`] with its own
/// error, as GETATTR of the handle fails; a refusal is
/// [`Stopped::Refused`], which carries nothing of the object: the replies
/// of READ, WRITE, COMMIT and LOOKUP carry no attributes on a refusal.
/// Either way nothing is done.
fn judged<T>(
    pool: &pool::Opener,
    handle: &FileHandle,
    gate: &Gate,
    read: impl FnOnce(&Pinned) -> Result<T>,
) -> Result<(Pinned, T), Stopped> {
    let object = pool.open(handle, Requires::Any).map_err(Stopped::Failed)?;
    let read = read(&object).map_err(Stopped::Failed)?;
    judged_held(gate, &object, object.meta())?;
    Ok((object, read))
}

/// The attributes of `object`, whole, as GETATTR reads them: with its
/// `fsid`, which on btrfs can take a system call.
fn attributes(pool: &pool::Opener, object: &Pinned) -> Result<FileAttributes> {
    let fsid = pool.scheme().fsids().of(object)?;
    Ok(LocalFilesystem::metadata_to_attr(object.meta(), fsid))
}

/// The object whose `fstat` is `meta`, as the rules read it.
fn object_of(meta: &fs::Metadata) -> Object {
    Object {
        ftype: ftype_of(meta.file_type()),
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
    }
}

/// The object a request holds, as the source of its access ACL: read
/// from the object itself, through its descriptor, when it is asked for
/// (`calls::access_acl`).
struct Held<'a>(&'a Pinned);

impl access::AclSource for Held<'_> {
    fn access_acl(&self) -> io::Result<Option<access::Acl>> {
        calls::access_acl(self.0)
    }
}

/// What `gate` is judged on, of the object `held` holds as the `fstat`
/// `meta` read it: its ACL read now, from the object, where the rule asks
/// for it ([`Subject::of`]). Made anew for each judgment, the one in a
/// section on an ACL read in the section, never on one read before it.
fn subject(gate: &Gate, held: &Pinned, meta: &fs::Metadata) -> io::Result<Subject> {
    Subject::of(object_of(meta), gate, &Held(held))
}

/// `gate` judged on the object `held` holds as `meta` read it
/// ([`subject`]); the outer error is an ACL that could not be read, which
/// fails the request and refuses nothing.
fn judge_held(gate: &Gate, held: &Pinned, meta: &fs::Metadata) -> io::Result<Result<(), Refused>> {
    Ok(gate.judge(&subject(gate, held, meta)?))
}

/// [`judge_held`], as a checked call stops: a refusal with no attributes
/// ([`seeing`] gives it those it answers with), or a failure.
fn judged_held(gate: &Gate, held: &Pinned, meta: &fs::Metadata) -> Result<(), Stopped> {
    match judge_held(gate, held, meta) {
        Err(error) => Err(Stopped::Failed(error.into())),
        Ok(judged) => judged.map_err(|refused| Stopped::Refused {
            refused,
            seen: None,
        }),
    }
}

/// `stopped`, a refusal carrying the attributes `seen` gives; a failure
/// as it is.
fn seeing(stopped: Stopped, seen: impl FnOnce() -> Option<FileAttributes>) -> Stopped {
    match stopped {
        Stopped::Refused { refused, .. } => Stopped::Refused {
            refused,
            seen: seen(),
        },
        failed => failed,
    }
}

/// READ's work on the regular file `object` holds: up to the range's count
/// of bytes from its offset, through the descriptor kept for the file,
/// read to where they are wanted (after what `into` holds, and never
/// copied from there; no more than `limits::MAX_DATA` is made room for:
/// `ReadRange` holds no more), and the file's attributes, asked of the
/// same descriptor after the read: the file's the data came from, whatever
/// its handle would open by now, with no second look at the handle.
fn read_held(
    object: &Pinned,
    files: &OpenFiles,
    export: &Arc<Export>,
    into: Vec<u8>,
    range: ReadRange,
) -> Result<(Vec<u8>, FileAttributes)> {
    let id = object.id();
    let file = files
        .open(object, Access::Read, export)
        .context(format!("Failed to open file: {id}"))?;
    read_from(&file, id, into, range)
}

/// What a READ through the door acts on: `read`'s and `read_checked`'s
/// alike, `read`'s with no gate.
struct ReadCall {
    handle: FileHandle,
    gate: Option<Gate>,
    files: Arc<OpenFiles>,
    export: Arc<Export>,
    into: Vec<u8>,
    range: ReadRange,
}

/// What a READ through the door answers: `read_checked`'s answer.
type ReadAnswer = Result<Result<(Vec<u8>, FileAttributes)>, Stopped>;

/// READ's work through the door (`pool`, `LocalFilesystem::on_worker`),
/// the one for both READs: the file held (by `read`'s open, or judged by
/// `read_checked`'s gate first), then read: on the pool as [`read_held`];
/// on a worker as [`read_held_now`], which may send the whole call, its
/// state as it came, to the pool; on a worker of an export whose
/// filesystem refused a read without waiting, to the pool at once.
fn read_through_door(
    pool: &pool::Opener,
    call: ReadCall,
    here: Here<'_>,
) -> Reading<ReadAnswer, ReadCall> {
    // A filesystem that takes no read without waiting: to the pool at
    // once, nothing opened here.
    if let Here::Worker(place) = &here
        && call.export.reads_wait()
    {
        return Reading::ToThePool(call, place.decline());
    }
    let object = match &call.gate {
        Some(gate) => judged(pool, &call.handle, gate, |_| Ok(())).map(|(object, ())| object),
        None => pool
            .open(&call.handle, Requires::RegularFile)
            .map_err(Stopped::Failed),
    };
    let object = match object {
        Ok(object) => object,
        Err(stopped) => return Reading::Done(Err(stopped)),
    };
    let ReadCall {
        handle,
        gate,
        files,
        export,
        into,
        range,
    } = call;
    let Here::Worker(place) = here else {
        return Reading::Done(Ok(read_held(&object, &files, &export, into, range)));
    };
    match read_held_now(&object, &files, &export, into, range) {
        Now::Answered(done) => Reading::Done(Ok(done)),
        Now::Waits(into) => {
            let call = ReadCall {
                handle,
                gate,
                files,
                export,
                into,
                range,
            };
            Reading::ToThePool(call, place.decline())
        }
    }
}

/// READ's read of `file`, the descriptor kept for the object `id` or one
/// of its own: the bytes, and the file's attributes after, as
/// [`read_held`] answers them.
fn read_from(
    file: &OpenFile,
    id: ObjectId,
    mut into: Vec<u8>,
    range: ReadRange,
) -> Result<(Vec<u8>, FileAttributes)> {
    let (offset, count) = (range.offset(), range.count());
    let bytes_read = file
        .read_into(&mut into, count as usize, offset)
        .context("Failed to read file")?;
    let after = file
        .attributes()
        .context("Failed to read the attributes of the file read")?;
    debug!(
        "READ: {} offset={} count={} -> {} bytes",
        id, offset, count, bytes_read
    );
    Ok((into, after))
}

/// What READ's work on a runtime worker came to ([`read_held_now`]).
enum Now {
    /// Its answer, as the read on the pool would give it.
    Answered(Result<(Vec<u8>, FileAttributes)>),
    /// Not to be made here: the buffer as it came, for the whole READ to
    /// be made again where a thread may wait.
    Waits(Vec<u8>),
}

/// [`read_held`], on a runtime worker: the read made without waiting for a
/// device (`OpenFile::read_into_now`, which says what the kernel answers
/// on each kernel). Answered when memory holds every byte asked for, or
/// every byte to the end of the file; otherwise ([`Now::Waits`]) nothing
/// of it is kept, and the whole READ, from its own offset, is made again
/// on the pool: when taking a place in the table of kept files would
/// first sync a kept file (`OpenFiles::open_on_worker`), which the pool
/// does, as main always did; when the kernel refused or failed the read;
/// and when it read fewer bytes than asked while the file goes on past
/// them (the size the descriptor gives after the read). A file that grew
/// between the read and the size is read again; one that shrank is
/// answered to its new end, as the read on the pool would have.
fn read_held_now(
    object: &Pinned,
    files: &OpenFiles,
    export: &Arc<Export>,
    mut into: Vec<u8>,
    range: ReadRange,
) -> Now {
    let (offset, count) = (range.offset(), range.count());
    let id = object.id();
    let file = match files.open_on_worker(object, Access::Read, export) {
        Ok(Some(file)) => file,
        Ok(None) => return Now::Waits(into),
        Err(error) => {
            let failed = anyhow::Error::from(error).context(format!("Failed to open file: {id}"));
            return Now::Answered(Err(failed));
        }
    };
    let held = into.len();
    let Some(bytes_read) = file.read_into_now(&mut into, count as usize, offset) else {
        return Now::Waits(into);
    };
    let after = match file.attributes() {
        Ok(after) => after,
        Err(error) => {
            let failed = anyhow::Error::from(error)
                .context("Failed to read the attributes of the file read");
            return Now::Answered(Err(failed));
        }
    };
    let end = offset.saturating_add(bytes_read as u64);
    if bytes_read < count as usize && end < after.size {
        into.truncate(held);
        return Now::Waits(into);
    }
    debug!(
        "READ: {} offset={} count={} -> {} bytes, from memory",
        id, offset, count, bytes_read
    );
    Now::Answered(Ok((into, after)))
}

/// Who WRITE's `pwrite` of the object whose `fstat` the gate judged is
/// made as: the caller, `caller`, for a regular file with the set-uid or
/// set-gid bit, so that the kernel takes away what its rule says a write
/// by that caller takes (`as_caller::pwrite`); the daemon for every other
/// file, with no system call more. The rule itself is the kernel's: which
/// caller loses which bit is not asked here (a root caller keeps both, as
/// nfsd's uid 0 keeps `CAP_FSETID`; a set-gid file without group execute
/// keeps its bit for a member of its group), only whether there is a bit
/// the rule could take. Linux nfsd writes every file as the caller
/// (`nfsd_vfs_write`, fs/nfsd/vfs.c, under `nfsd_setuser`).
///
/// The mode is the one the gate read, before the write's section: a
/// SETATTR that gives the file a bit after that, and before the `pwrite`,
/// leaves the file as "the write, then the change of mode" would (its
/// data, and the bit). The gate's decision of the caller's permission is
/// taken on the same reading.
fn writer<'a>(judged: &fs::Metadata, caller: &'a Caller) -> Writer<'a> {
    // S_ISUID | S_ISGID.
    let set_id = judged.mode() & 0o6000 != 0;
    if judged.file_type().is_file() && set_id {
        Writer::Caller(caller)
    } else {
        Writer::Daemon
    }
}

/// WRITE's work on the regular file `object` holds, its `pwrite` made as
/// `by` says ([`writer`]).
///
/// No O_CREAT: the handle names a file that exists, and a file that
/// vanished must fail rather than reappear owned by the daemon. O_CREAT
/// would also trip fs.protected_regular, which refuses it to root on
/// another user's file in a world-writable sticky dir. The data is shared
/// with whoever holds it (a request's record), not copied, on its way here.
fn write_held(
    object: &Pinned,
    files: &OpenFiles,
    export: &Arc<Export>,
    at: WriteAt,
    by: Writer<'_>,
) -> Result<Written> {
    let (offset, data, how) = (at.offset(), at.shared(), at.how());
    let id = object.id();
    let file = files
        .open(object, Access::Write, export)
        .context(format!("Failed to open file for writing: {id}"))?;
    // Asked unsynced (NFSv3's UNSTABLE), the data goes into the file's
    // cache and no further: no sync, and no lock that another writer waits
    // for. The descriptor it went through is kept, and is synced before it
    // is ever closed (`handles::open_files`). One that is not kept is
    // closed with this request, so the write is synced now and says so.
    let written = if how == Stability::Unstable && file.kept() {
        file.write_unsynced(&data, offset, by)
            .context("Failed to write file")?
    } else {
        // Asked to be on stable storage, with the file's metadata or with
        // what it takes to read the data back (FILE_SYNC, DATA_SYNC): an
        // fsync of the file either way, answered as the stronger of the
        // two. RFC 1813 3.3.7: "The server implementor is free to
        // implement DATA_SYNC in the same fashion as FILE_SYNC", and a
        // server may answer more than was asked. NFS-Ganesha does the same
        // (`vfs_write2` and `nfs3_complete_write`, V15.13); nfsd syncs the
        // range written with its metadata for both and answers what was
        // asked (`nfsd_vfs_write`, `nfsd3_proc_write`). The Linux client
        // never asks for DATA_SYNC: it sends UNSTABLE or FILE_SYNC
        // (`nfs_pgio_rpcsetup`, fs/nfs/pagelist.c, v6.12).
        let (bytes_written, synced) = file
            .write_synced(&data, offset, by)
            .context("Failed to write file")?;
        let after = file.attributes();
        answered(
            synced,
            || format!("WRITE to {id}"),
            |synced| after.map(|after| Written::synced(bytes_written as u32, after, synced)),
        )?
        .context("Failed to read the attributes of the file written")?
    };
    debug!(
        "WRITE: {} offset={} count={} asked {:?} -> {} bytes, {:?}",
        id,
        offset,
        data.len(),
        how,
        written.count(),
        written.committed()
    );
    Ok(written)
}

/// COMMIT's work on the regular file `object` holds, and the file's
/// attributes once it is committed, from the descriptor it was synced
/// through (`None` when they cannot be had).
///
/// The whole file, data and attributes, whatever range was asked for
/// (Linux has no call that puts a range of a file on stable storage with
/// its metadata; NFS-Ganesha's `vfs_commit2` syncs the whole file too),
/// through the descriptor kept for it: the one the WRITEs answered
/// unsynced went through, which is kept until it is synced. When none is
/// kept, everything written through the server has been synced, or the
/// write verifier has changed since; the file is synced all the same, as
/// nfsd syncs it.
fn commit_held(
    object: &Pinned,
    files: &OpenFiles,
    export: &Arc<Export>,
    offset: u64,
    count: u32,
) -> Result<(Durable<Verifier>, Option<FileAttributes>)> {
    let id = object.id();
    let file = files
        .open(object, Access::Read, export)
        .context(format!("Failed to open file for commit: {id}"))?;
    let synced = file.sync();
    debug!("COMMIT: {} (offset={}, count={})", id, offset, count);
    let committed = answered(synced, || format!("COMMIT of {id}"), Durable::committed)?;
    Ok((committed, file.attributes().ok()))
}

/// What `work` comes to, its failure in the context `context` says: for
/// the work a backend call does once its objects are held, whose failures
/// say what the call was, where a handle that opened nothing is that
/// error alone, as it always has been.
fn in_context<T>(work: impl FnOnce() -> Result<T>, context: impl FnOnce() -> String) -> Result<T> {
    work().with_context(context)
}

/// Why a directory was not listed from `from`, as the FSAL says it: a
/// position the kernel refuses, as that ([`CookieRefused`]); a directory
/// removed since it was held (`ENOENT`), as a handle whose object is gone
/// ([`HandleError`]); any other failure, as the OS error it is.
fn not_listed(unlisted: calls::Unlisted, from: DirCookie) -> anyhow::Error {
    match unlisted {
        calls::Unlisted::Position => anyhow::Error::new(CookieRefused(from)),
        calls::Unlisted::Os(error) if error.kind() == io::ErrorKind::NotFound => {
            anyhow::Error::new(HandleError::gone(error))
        }
        calls::Unlisted::Os(error) => anyhow::Error::from(error),
    }
}

/// A directory being read out to a sink: each entry the kernel gives
/// becomes the entry the sink is offered, with a look at it for the
/// asking.
struct Offer<'a> {
    handles: &'a dyn HandleScheme,
    /// How the `fsid` of what is looked at is had.
    fsids: Anchor,
    dir: &'a Pinned,
    /// Whether `dir` is the export root, whose `..` is not told.
    at_root: bool,
    sink: &'a mut dyn DirSink,
    /// The looks that failed ([`NotLooked::Failed`]).
    looks_failed: usize,
}

impl calls::Reader for Offer<'_> {
    fn room(&self) -> usize {
        self.sink.room()
    }

    fn entry(&mut self, listed: &calls::Listed<'_>) -> bool {
        let which = match listed.name() {
            b"." => Which::Itself,
            b".." => Which::Parent,
            _ => Which::Entry,
        };
        // Above the export root is not the export's to tell of: its `..`
        // has the root's own number, as LOOKUP of `..` answers the root
        // there (`Boundary::ExportRoot`).
        let fileid = if self.at_root && which == Which::Parent {
            self.dir.meta().ino()
        } else {
            listed.ino
        };
        let entry = Entry {
            which,
            name: listed.name(),
            fileid,
            next: DirCookie::from_wire(listed.next),
        };
        let (handles, dir, fsids) = (self.handles, self.dir, &mut self.fsids);
        let failed = &mut self.looks_failed;
        let mut look = || {
            let looked = look(handles, fsids, dir, which, listed);
            *failed += usize::from(matches!(looked, Err(NotLooked::Failed(_))));
            looked
        };
        self.sink.entry(&entry, &mut look) == Taken::Yes
    }
}

/// A look at `listed`, an entry of `dir` read out as `which`: its handle
/// and its attributes, both of the one object held for it; or why not
/// ([`NotLooked`]).
///
/// An entry is held as LOOKUP holds it, itself and through the directory
/// held, and has to be the object the directory listed, by its number:
/// a name given to another object since the directory was read is given
/// neither handle nor attributes, which would be those of something the
/// listing did not name. That is nfsd's check (fs/nfsd/nfs3xdr.c,
/// `compose_entry_fh`: `dchild->d_inode->i_ino != ino`), and it also
/// refuses what is mounted on the entry, whose number is not the one the
/// directory has for the name; the scheme refuses that by its mount
/// first ([`Boundary::OtherFilesystem`]). The directory itself is the
/// object already held; its parent is not looked at
/// ([`NotLooked::Parent`] says why).
fn look(
    handles: &dyn HandleScheme,
    fsids: &mut Anchor,
    dir: &Pinned,
    which: Which,
    listed: &calls::Listed<'_>,
) -> Result<Looked, NotLooked> {
    let held;
    let object = match which {
        Which::Parent => return Err(NotLooked::Parent),
        Which::Itself => dir,
        Which::Entry => {
            held = listed
                .hold(dir)
                .and_then(|reached| handles.reached(reached))
                .map_err(not_looked)?;
            &held
        }
    };
    let handle = handles.handle(object).map_err(not_looked)?;
    if object.meta().ino() != listed.ino {
        return Err(NotLooked::Another);
    }
    let fsid = fsids.at(dir).and_then(|fsids| fsids.of(object));
    Ok(Looked {
        handle,
        attributes: LocalFilesystem::metadata_to_attr(object.meta(), fsid.map_err(not_looked)?),
    })
}

/// How a listing has the `fsid` of what it looks at: from the export
/// root's, until the first look, then from its directory's, asked once
/// for all its entries while it holds the directory
/// ([`Fsids::anchored_at`]).
enum Anchor {
    Root(Fsids),
    Dir(Fsids),
}

impl Anchor {
    /// Anchored at `dir`, the directory listed.
    fn at(&mut self, dir: &Pinned) -> io::Result<Fsids> {
        let anchored = match self {
            Anchor::Dir(fsids) => return Ok(*fsids),
            Anchor::Root(fsids) => fsids.anchored_at(dir)?,
        };
        *self = Anchor::Dir(anchored);
        Ok(anchored)
    }
}

/// Why a look that failed with `error` gave nothing.
fn not_looked(error: io::Error) -> NotLooked {
    let boundary = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Boundary>());
    if error.kind() == io::ErrorKind::NotFound {
        NotLooked::Gone
    } else if boundary == Some(&Boundary::OtherFilesystem) {
        NotLooked::Elsewhere
    } else {
        NotLooked::Failed(error.kind())
    }
}

/// The answer `value` of a change, made from `synced`, the syncs the change
/// takes ([`calls::sync`]). When one failed, the change has been made and
/// is not known to be on stable storage: that is the error, said at the
/// error level, since nothing a client can see says it, and the change is
/// left as it is (see `crate::fsal::durable` for what a client may assume
/// then). The error says so by its type ([`NotSynced`], the sync's OS
/// error underneath), which a front end answers by. `change` says what it
/// was, by the identities of the objects and never by an entry's name,
/// which is the client's to choose.
fn durable<T>(
    value: T,
    synced: io::Result<Synced>,
    change: impl FnOnce() -> String,
) -> Result<Durable<T>> {
    answered(synced, change, |synced| Durable::new(value, synced))
}

/// [`durable`], for any answer `answer` makes of the sync that worked: a
/// `Durable` of a `Synced`, a WRITE's `Written` of the sync that is the
/// write's own (`durable::WriteSynced`).
fn answered<S, A>(
    synced: io::Result<S>,
    change: impl FnOnce() -> String,
    answer: impl FnOnce(S) -> A,
) -> Result<A> {
    match synced {
        Ok(synced) => Ok(answer(synced)),
        Err(failed) => {
            let change = change();
            error!("{change} is made, but could not be synced to stable storage: {failed}");
            Err(anyhow::Error::from(failed).context(NotSynced(change)))
        }
    }
}

/// Whether the object `held` holds can be opened to be synced by itself:
/// a directory or a regular file ([`Sync::of`]).
fn syncs_by_itself(held: &Pinned) -> bool {
    matches!(Sync::of(held, held), Sync::Itself(_))
}

/// `change`, made in the section of `object` (`handles::sections`), and
/// what the section read of the object around it: the one way the
/// changes of an operation are made, its syncs after. The section is
/// given up before this answers, whatever `change` came to; one that
/// cannot be taken is the error, and nothing is changed.
fn within<T>(object: &Pinned, change: impl FnOnce(&Section<'_>) -> T) -> io::Result<(T, Ends)> {
    let section = Section::of(object)?;
    let done = change(&section);
    Ok((done, section.ended()))
}

/// `done`, with the name of the entry it was about in its error.
fn at<T, E: Into<anyhow::Error>>(done: Result<T, E>, name: &EntryName) -> Result<T> {
    done.map_err(|error| named(error, name))
}

/// `error`, with the name of the entry it was about ([`at`]): an OS
/// error, or an error that already holds one or a refusal, which stays
/// in its chain.
fn named(error: impl Into<anyhow::Error>, name: &EntryName) -> anyhow::Error {
    error.into().context(name.to_string())
}

/// Tell the handle scheme of `change`; if it fails to take note, say so.
/// The change stays made either way.
fn tell(handles: &dyn HandleScheme, change: Change) {
    if let Err(error) = handles.changed(change) {
        warn!("The handle scheme did not take note of a change: {}", error);
    }
}

/// Tell the handle scheme that `name` in `dir` is `made`, the object just
/// made there.
fn created(handles: &dyn HandleScheme, dir: &Pinned, name: &EntryName, made: &Pinned) {
    tell(
        handles,
        Change::Created {
            dir: dir.id(),
            name: name.clone(),
            object: made.id(),
        },
    );
}

/// The object `held` holds has just lost a name (a REMOVE of it, a RENAME
/// onto it): if that was the last name of a regular file, the descriptor
/// kept open for it is let go, so that its blocks are freed and its handle
/// stops answering once the requests using it are done
/// (`handles::open_files`). A file with another name keeps its entry.
///
/// How it is known: `st_nlink` of the object itself, asked of a descriptor
/// taken before the call, after it. Zero is final: the kernel refuses to
/// give a name to an inode that has none (`vfs_link`, fs/namei.c: ENOENT
/// when `i_nlink == 0`; measured on ext4, XFS and btrfs). When two
/// requests take the last two names at once, the one whose call came
/// second reads zero.
fn forget_unnamed(open_files: &OpenFiles, held: &handles::Reached) {
    match calls::links_of(held) {
        Ok(left) if left.regular && left.count == 0 => open_files.discard(left.object),
        Ok(_) => {}
        Err(error) => warn!("An object that lost a name could not be asked for its links: {error}"),
    }
}

/// What a removal came to, from its section ([`Removal::take_away`]).
enum TakenAway {
    /// Refused by the gate judged again on the directory as the section
    /// read it: nothing done. The directory as that `fstat` read it.
    Refused(crate::fsal::Refused, fs::Metadata),
    /// Attempted: what it came to (the sticky rule's refusal, or a failure
    /// to see the entry it judges, among its errors), what the section
    /// read of the directory, and whether `unlinkat` found no entry.
    Came {
        done: Result<Durable<()>>,
        ends: Ends,
        missing: bool,
    },
}

impl TakenAway {
    /// What an unchecked removal answers: what it came to. It judges no
    /// gate, so it is never refused.
    fn done(self) -> Result<Durable<()>> {
        match self {
            TakenAway::Came { done, .. } => done,
            TakenAway::Refused(refused, _) => Err(anyhow::Error::new(refused)),
        }
    }
}

/// What taking an entry away goes through ([`take_away`](Self::take_away)).
#[derive(Clone, Copy)]
struct Removal<'a> {
    handles: &'a dyn HandleScheme,
    canary: &'a Canary,
    open_files: &'a OpenFiles,
}

impl Removal<'_> {
    /// Take the entry `name` of `dir` away with `unlinkat(2)` and `flags`, and
    /// tell the handle scheme what it was and how many names it had: read
    /// just before, from the entry held by its name, as nothing can be read by
    /// the name after, so another request on the name in between can make
    /// that another object. When that could not be read the scheme is not
    /// told, and the removal still succeeds as it did. The entry stays held
    /// across the call, to be asked after it whether that was its last name
    /// ([`forget_unnamed`]).
    ///
    /// When `gate` is given, it is judged again, and the sticky rule with
    /// it, on the directory as the section read it once its stripe was had
    /// ([`Section::before`]). The caller judged the gate on what the open
    /// read, before the section, so that a refused caller takes no stripe;
    /// it is judged twice because a chmod or chown of the directory that
    /// another request completes in between would otherwise not stop the
    /// removal. nfsd's `vfs_unlink` asks the same again under the
    /// directory's lock, as the caller: `may_delete` (fs/namei.c v6.8,
    /// lines 2983 and 2988) calls `inode_permission(dir, MAY_WRITE |
    /// MAY_EXEC)` and `check_sticky`, after `fh_verify` asked before the
    /// lock. A refusal there is [`TakenAway::Refused`], nothing done.
    ///
    /// The sticky rule, where it has to see the entry, sees it held, and
    /// fails closed: an entry that is not there passes on to `unlinkat`,
    /// which answers NOENT; any other failure to see it (no descriptor,
    /// no memory) is the removal's error, and nothing is removed, since
    /// `unlinkat` needs no descriptor and a stranger's removal would
    /// otherwise go through. A refusal is the removal's error
    /// ([`Refused::Sticky`](crate::fsal::Refused::Sticky)).
    ///
    /// The entry is held, judged and taken away in the directory's section
    /// (`handles::sections`), which is given up before the sync: what is
    /// held is what the call takes away, against any other change the
    /// server makes, as nfsd looks the entry up under the directory's lock
    /// (`nfsd_unlink`, fs/nfsd/vfs.c). The outer error is a section that
    /// could not be had, before anything was done.
    fn take_away(
        &self,
        dir: &Pinned,
        name: &EntryName,
        flags: AtFlags,
        gate: Option<&Gate>,
    ) -> io::Result<TakenAway> {
        let section = Section::of(dir)?;
        let dir_now = object_of(section.before());
        if let Some(gate) = gate
            && let Err(refused) = judge_held(gate, dir, section.before())?
        {
            return Ok(TakenAway::Refused(refused, section.before().clone()));
        }
        let held = calls::hold(dir, name);
        let links = held.as_ref().map_err(copy_of).and_then(calls::links_of);
        if let Some(gate) = gate
            && crate::fsal::access::sticky_asks_owner(&dir_now, &gate.who)
        {
            let judged = match &links {
                Ok(entry) => crate::fsal::access::may_unname(&dir_now, entry.owner, &gate.who)
                    .map_err(anyhow::Error::new),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(anyhow::Error::from(copy_of(error))
                    .context("Could not see the entry the sticky rule judges")),
            };
            if let Err(error) = judged {
                let ends = section.ended();
                return Ok(TakenAway::Came {
                    done: Err(error),
                    ends,
                    missing: false,
                });
            }
        }
        let object = links.map(|held| (held.object, held.count));
        let unlinked = calls::unlink(&section, name, flags);
        let ends = section.ended();
        if let Err(error) = unlinked {
            let missing = error.kind() == io::ErrorKind::NotFound;
            return Ok(TakenAway::Came {
                done: at(Err(error), name),
                ends,
                missing,
            });
        }
        let done = self.taken_away(dir, name, held, object);
        Ok(TakenAway::Came {
            done,
            ends,
            missing: false,
        })
    }

    /// What follows an entry `name` of `dir` taken away, outside the
    /// section: the descriptor kept for it let go if that was its last
    /// name, the handle scheme told, the directory synced.
    fn taken_away(
        &self,
        dir: &Pinned,
        name: &EntryName,
        held: io::Result<handles::Reached>,
        object: io::Result<(ObjectId, u64)>,
    ) -> Result<Durable<()>> {
        let Removal {
            handles,
            canary,
            open_files,
        } = *self;
        if let Ok(held) = held {
            forget_unnamed(open_files, &held);
        }
        match object {
            Ok((object, links_before)) => tell(
                handles,
                Change::Removed {
                    dir: dir.id(),
                    name: name.clone(),
                    object,
                    links_before,
                },
            ),
            Err(error) => warn!(
                "{:?} was removed from {}, but not told to the handle scheme: {}",
                name,
                dir.id(),
                error
            ),
        }
        debug!("REMOVE: {:?} in {}", name, dir.id());
        // The directory the entry left, as nfsd commits it: the object's link
        // count, or its removal, changed with the entry.
        durable((), calls::sync(canary, &[Sync::Itself(dir)]), || {
            format!("REMOVE in {}", dir.id())
        })
    }
}

/// Set `attrs` on the object `within` is of, through the descriptor that
/// holds it and never by a path, one system call a part, in this order:
///
/// 1. The size, through the file opened for writing (`ftruncate(2)`),
///    which marks the mtime and ctime changed, whatever the size was: what
///    nfsd asks of its size change too (`ATTR_SIZE | ATTR_CTIME |
///    ATTR_MTIME`, `__nfsd_setattr` in fs/nfsd/vfs.c). Made as the
///    daemon, it keeps the set-uid and set-gid bits whoever asks, as
///    nfsd's does: nfsd asks no `ATTR_KILL_*` with it, where a process's
///    own `ftruncate` without `CAP_FSETID` would take them (`do_truncate`,
///    fs/open.c). A WRITE's is the kernel's rule (`writer`).
/// 2. The mode, then the owner. A change of owner of anything but a
///    directory clears the set-uid bit, and the set-gid bit of a
///    group-executable object, of the mode just set (fs/open.c
///    `chown_common`, fs/attr.c `setattr_should_drop_sgid`), which is what
///    nfsd does to a mode it sets with an owner (`nfsd_sanitize_attrs`).
/// 3. The times last (`utimensat(2)`), so they are what the object ends
///    with: a time set with a size is that time, not the moment of the
///    truncate.
///
/// nfsd makes the same change in two steps: the size in one
/// `notify_change`, then the mode, owner and times together in a second,
/// under the inode's lock, which applies all of them or none. Here those
/// are three calls, and the first that fails ends the change: what was set
/// before it stays set, as RFC 1813 3.3.2 allows ("SETATTR is not
/// guaranteed atomic. A failed SETATTR may partially change a file's
/// attributes"). The error then carries what was set ([`Applied`],
/// [`crate::fsal::applied`]).
///
/// Nothing here syncs: [`Filesystem::setattr`] syncs the object once the
/// whole change is made, as nfsd's `nfsd_setattr` ends with
/// `commit_metadata`. A change that failed part-way is not synced (nor is
/// nfsd's): the client is answered an error, not told it is made.
///
/// `attrs` that set nothing are [`Set::Nothing`], with no call made: the
/// one place that says a change came to nothing, so that a change that
/// sets something is never taken for one that does not.
///
/// `opened` is the file opened for writing for the size before the
/// section was had ([`calls::open_for_size`]), whatever that came to; with
/// none, a size is set through a file opened here.
fn set_attributes(
    within: &Section<'_>,
    attrs: SetAttributes,
    opened: Option<io::Result<calls::RegularFile>>,
) -> Result<Set> {
    if attrs.is_empty() {
        return Ok(Set::Nothing);
    }
    let SetAttributes {
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
    } = attrs;
    let mut applied = SetAttributes::default();
    let stop = |error: anyhow::Error, applied: SetAttributes| error.context(Applied(applied));
    if let Some(size) = size {
        match opened {
            Some(opened) => calls::set_size_through(within, opened, size),
            None => calls::set_size(within, size),
        }
        .with_context(|| format!("Failed to set the size to {size}"))
        .map_err(|error| stop(error, applied))?;
        applied.size = Some(size);
    }
    if let Some(mode) = mode {
        calls::set_mode(within, mode)
            .with_context(|| format!("Failed to set the mode {mode:o}"))
            .map_err(|error| stop(error, applied))?;
        applied.mode = Some(mode);
    }
    if uid.is_some() || gid.is_some() {
        // On the object held, so a link's own owner changes rather than
        // its target's. Changing the owner needs CAP_CHOWN: a daemon
        // without it fails here with EPERM.
        calls::chown(within, uid, gid)
            .with_context(|| format!("Failed to chown to {uid:?}:{gid:?}"))
            .map_err(|error| stop(error, applied))?;
        (applied.uid, applied.gid) = (uid, gid);
    }
    // Two times kept are two `UTIME_OMIT`, which the kernel answers
    // without touching the object ("Nothing to do, we must not even check
    // the path", fs/utimes.c): no need to leave the call out.
    calls::set_times(within, atime, mtime)
        .context("Failed to set the times")
        .map_err(|error| stop(error, applied))?;
    Ok(Set::Changed)
}

/// What [`set_attributes`] came to, when it did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    /// Nothing was asked: no call was made and nothing changed.
    Nothing,
    /// Everything asked is set: a change, to be synced before it is
    /// answered.
    Changed,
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
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::time::Duration;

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
    /// From now on, call `hook` with the identity of each object as it is
    /// held by its handle (`pool::Opener::open`), on the blocking pool,
    /// before the operation that asked goes on.
    fn when_pinned(&self, hook: impl FnMut(ObjectId) + Send + 'static) {
        *self.pinned_hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// The first time an object is held by its handle from now on, do
    /// `then`, once, on the blocking pool, before the call that held it
    /// goes on: to change the filesystem between a request's first look
    /// at its object and what it does with it.
    pub(crate) fn once_held(&self, then: impl FnOnce() + Send + 'static) {
        let mut then = Some(then);
        self.when_pinned(move |_| {
            if let Some(then) = then.take() {
                then();
            }
        });
    }

    /// From now on, count each object held by its handle:
    /// how many a handler makes the backend take, for a test of what a
    /// handler looks up.
    pub(crate) fn count_pins(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        self.when_pinned(move |_| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        count
    }
}

/// For tests outside the backend: do `then` in each making's section in
/// the directory at `dir`, once its gate was judged there and before the
/// object is made (`before_making`), until what this gives is dropped.
#[cfg(test)]
pub(crate) fn before_making_in(
    dir: &Path,
    then: impl Fn() + Send + std::marker::Sync + 'static,
) -> Hooked {
    let id = identity_at(dir).unwrap();
    Hooked(Some(before_making::add(Arc::new(move |of| {
        if of == id {
            then();
        }
    }))))
}

/// A hook of a test, there until this is dropped.
#[cfg(test)]
pub(crate) struct Hooked(Option<handles::sections::hooks::Added>);

#[cfg(test)]
impl Drop for Hooked {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

/// For tests: how many times the backend has read the access ACL of what
/// is at `path` itself, a link included, in this process.
#[cfg(test)]
pub(crate) fn acl_reads_of(path: &Path) -> usize {
    calls::acl_reads_of(path)
}

/// For tests: the identity of what is at `entry` itself, a link included.
#[cfg(test)]
fn identity_at(entry: &Path) -> io::Result<ObjectId> {
    fs::symlink_metadata(entry).map(|meta| ObjectId::of(&meta))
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

/// The object a handle names is its inode, as the export's scheme names it
/// from the handle alone (`HandleScheme::lock_key`); the arbiter is the
/// server's one ([`Shared`]).
impl Locking for LocalFilesystem {
    fn lock_object(&self, handle: &FileHandle) -> Result<LockObject> {
        let key = self.handles.lock_key(handle)?;
        let arbiter: Arc<MemoryArbiter> = Arc::clone(&self.locks);
        Ok(LockObject {
            key: LockKey::new(LOCK_KEYS, &key),
            arbiter,
        })
    }
}

#[cfg(test)]
mod crash_tests;
#[cfg(test)]
mod door_tests;
#[cfg(test)]
mod listing_tests;
#[cfg(test)]
mod rename_tests;
#[cfg(test)]
mod section_tests;
#[cfg(test)]
mod setattr_tests;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod test_environment;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::listing::{self, collect};
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{Refused, any_file, unchecked};
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Helper: Create a test filesystem with a temporary directory
    fn create_test_fs() -> (LocalFilesystem, TempDir) {
        let temp_dir = TempDir::new().expect("Failed to create temp dir");
        let fs = LocalFilesystem::new(temp_dir.path(), 1, crate::fsal::HandleKey::for_test())
            .expect("Failed to create filesystem");
        (fs, temp_dir)
    }

    /// chown to a different uid needs CAP_CHOWN, which the test process
    /// only has inside the root build container.
    fn running_as_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// A SETATTR of the size alone.
    fn size(size: u64) -> SetAttributes {
        SetAttributes {
            size: Some(size),
            ..Default::default()
        }
    }

    /// A SETATTR of the mode alone.
    fn mode(mode: u32) -> SetAttributes {
        SetAttributes {
            mode: Some(mode),
            ..Default::default()
        }
    }

    /// A SETATTR of the owner, the group, or both, alone.
    fn owner(uid: Option<u32>, gid: Option<u32>) -> SetAttributes {
        SetAttributes {
            uid,
            gid,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_setattr_owner_changes_uid_gid_without_following_symlinks() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let file = fs
            .create(
                &root,
                &checked_entry("owned"),
                0o644,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        let link = fs
            .symlink(
                &root,
                &checked_entry("link"),
                &crate::fsal::name::checked_text("owned"),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();

        fs.setattr(&file, &owner(Some(1000), Some(1001)))
            .await
            .unwrap();
        let meta = std::fs::metadata(temp_dir.path().join("owned")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (1000, 1001));

        // Only the gid, and only on the link itself.
        fs.setattr(&link, &owner(None, Some(2000))).await.unwrap();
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
        // A signed handle of tmpfs: 25 bytes and the kernel's 12.
        assert_eq!(root.len(), 37, "Root handle should be 37 bytes on tmpfs");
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
        let file = fs
            .create(
                &root,
                &checked_entry("gone"),
                0o644,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        std::fs::remove_file(temp_dir.path().join("gone")).unwrap();

        let err = fs
            .write(&file, WriteAt::new(0, b"late").unwrap())
            .await
            .unwrap_err();
        assert_eq!(HandleError::of(&err), Some(Unusable::Gone));
        assert_eq!(
            err.chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                .map(|e| e.kind()),
            Some(std::io::ErrorKind::StaleNetworkFileHandle)
        );
        assert!(!temp_dir.path().join("gone").exists());
    }

    /// What is synced before a write is answered, and how far the answer
    /// says the data got, for each level a client can ask for: asked
    /// unsynced (UNSTABLE), nothing is synced and the answer says so; asked
    /// for the data, or the data and the metadata, on stable storage
    /// (DATA_SYNC, FILE_SYNC), the file is synced after the data is in,
    /// and the answer is the stronger of the two. A COMMIT syncs what the
    /// unsynced writes left, and answers the verifier they were answered.
    #[tokio::test]
    async fn a_write_is_synced_as_far_as_it_is_asked_and_says_how_far() {
        use crate::fsal::durable::{Event, How, record};
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        std::fs::write(temp_dir.path().join("file"), b"").unwrap();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let id = record::at(&temp_dir.path().join("file"));
        let synced = Event::Synced(How::Fsync);

        for (asked, answered, events) in [
            (
                Stability::Unstable,
                Stability::Unstable,
                vec![Event::Changed],
            ),
            (
                Stability::DataSync,
                Stability::FileSync,
                vec![Event::Changed, synced],
            ),
            (
                Stability::FileSync,
                Stability::FileSync,
                vec![Event::Changed, synced],
            ),
        ] {
            let mark = record::mark();
            let write = WriteAt::new(0, b"data").unwrap().asking(asked);
            let written = fs.write(&file, write).await.unwrap();
            assert_eq!(
                (written.count(), written.committed()),
                (4, answered),
                "{asked:?}"
            );
            let done: Vec<Event> = record::since(mark, &[id])
                .into_iter()
                .map(|e| e.1)
                .collect();
            assert_eq!(done, events, "{asked:?}");
        }

        let unsynced = WriteAt::new(4, b"more")
            .unwrap()
            .asking(Stability::Unstable);
        let written = fs.write(&file, unsynced).await.unwrap();
        let mark = record::mark();
        let committed = fs.commit(&file, 0, 0).await.unwrap();
        assert_eq!(*committed, written.verifier());
        let done: Vec<Event> = record::since(mark, &[id])
            .into_iter()
            .map(|e| e.1)
            .collect();
        assert_eq!(done, [synced]);
        assert_eq!(
            std::fs::read(temp_dir.path().join("file")).unwrap(),
            b"datamore"
        );
    }

    /// A checked call its gate refuses does nothing: the order is open,
    /// judge, act, and the refusal comes before the act. A READ, a WRITE
    /// and a COMMIT of a stranger to a file 0600 leave no file open in the
    /// table of files kept, make no change and no sync, and leave the
    /// file as it was.
    #[tokio::test]
    async fn a_checked_call_its_gate_refuses_does_nothing() {
        use crate::fsal::Refused;
        use crate::fsal::access::{Gate, Identity, WRITE, Want};
        use crate::fsal::durable::record;
        let (fs, temp_dir) = create_test_fs();
        let path = temp_dir.path().join("file");
        std::fs::write(&path, b"content").unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let stranger = |want| Gate {
            kind: Requires::RegularFile,
            read_only: false,
            who: Identity::new(4242, 4242, []),
            want,
        };
        let refused = |stopped| {
            matches!(
                stopped,
                Stopped::Refused {
                    refused: Refused::Denied,
                    ..
                }
            )
        };
        let (id, mark) = (record::at(&path), record::mark());

        let range = ReadRange::clamped(0, 7);
        let read = fs.read_checked(&file, stranger(Want::Read), range, Vec::new());
        assert!(read.await.err().is_some_and(refused), "READ");
        let at = WriteAt::new(0, b"CHANGED").unwrap();
        let written = fs.write_checked(&file, stranger(Want::Io(WRITE)), at);
        assert!(written.await.err().is_some_and(refused), "WRITE");
        let committed = fs.commit_checked(&file, stranger(Want::Io(WRITE)), 0, 0);
        assert!(committed.await.err().is_some_and(refused), "COMMIT");

        assert_eq!(fs.open_files.kept_now(), 0, "a file was opened and kept");
        assert_eq!(record::since(mark, &[id]), vec![], "a change or a sync");
        assert_eq!(std::fs::read(&path).unwrap(), b"content");
    }

    /// A LOOKUP answers the attributes of its directory as they are after
    /// the look, read from the directory held, and those the gate judged
    /// beside them: a directory given a subdirectory once it is held, and
    /// before it is looked in, is answered with one more link.
    #[tokio::test]
    async fn a_lookup_answers_the_attributes_of_its_directory_after_the_look() {
        let (fs, temp_dir) = create_test_fs();
        let dir = temp_dir.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("entry"), b"").unwrap();
        let root = fs.root_file_handle();
        let handle = fs.lookup(&root, &checked_lookup("dir")).await.unwrap();
        let made = dir.join("made");
        fs.once_held(move || std::fs::create_dir(&made).unwrap());
        let gate = Gate::without_permission(Requires::Directory, false);
        let entry = checked_lookup("entry");
        let checked = fs.lookup_checked(&handle, gate, &entry).await.unwrap();
        let (_, entry, after) = checked.done.unwrap();
        assert_eq!(entry.ftype, FileType::RegularFile, "the entry's");
        assert_eq!(checked.attrs.nlink, 2, "the gate's");
        assert_eq!(after.map(|after| after.nlink), Some(3), "after the look");
    }

    /// A COMMIT answers the attributes of its file once its sync is made,
    /// from the descriptor it synced, and those the gate judged beside
    /// them: a file that grows as the sync starts is answered grown.
    #[tokio::test]
    async fn a_commit_answers_the_attributes_after_its_sync() {
        use std::io::Write;
        let (fs, temp_dir) = create_test_fs();
        let path = temp_dir.path().join("file");
        std::fs::write(&path, b"content").unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let grown = path.clone();
        fs.export.before_each_sync(move || {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&grown)
                .unwrap();
            file.write_all(b" grown").unwrap();
        });
        let checked = fs.commit_checked(&file, any_file(), 0, 0).await.unwrap();
        let (_, after) = checked.done.unwrap();
        assert_eq!(checked.attrs.size, 7, "the gate's");
        assert_eq!(after.map(|after| after.size), Some(13), "after the sync");
    }

    /// A WRITE's gate for the client `uid`, in its own group.
    fn writing(uid: u32) -> Gate {
        use crate::fsal::access::{Identity, WRITE, Want};
        Gate {
            kind: Requires::RegularFile,
            read_only: false,
            who: Identity::new(uid, uid, []),
            want: Want::Bits(WRITE),
        }
    }

    /// A file `name` of mode `mode`, anyone's to write, in the export of
    /// `fs` at `dir`: its handle.
    async fn file_of_mode(fs: &LocalFilesystem, dir: &Path, name: &str, mode: u32) -> FileHandle {
        std::fs::write(dir.join(name), b"content").unwrap();
        std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
        let root = fs.root_file_handle();
        fs.lookup(&root, &checked_lookup(name)).await.unwrap()
    }

    /// Only the WRITE of a file with the set-uid or set-gid bit is made as
    /// its caller: a client's WRITEs of a file with neither, sent UNSTABLE
    /// and FILE_SYNC, put no identity on a thread (not one system call
    /// more than before, `as_caller`'s six), and keep the file's mode; the
    /// same client's WRITE of a set-uid file, and of a set-gid one, each
    /// put one on, once, and the bits go.
    #[tokio::test]
    async fn only_the_write_of_a_set_id_file_is_made_as_its_caller() {
        if !running_as_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        let dir = temp_dir.path();
        let mut made = Vec::new();
        for (name, mode) in [("plain", 0o777), ("set-uid", 0o4777), ("set-gid", 0o2777)] {
            let file = file_of_mode(&fs, dir, name, mode).await;
            for how in [Stability::Unstable, Stability::FileSync] {
                let before = fs.export.writes_as_a_caller();
                let at = WriteAt::new(0, b"x").unwrap().asking(how);
                fs.write_checked(&file, writing(4321), at)
                    .await
                    .unwrap()
                    .unwrap();
                let acted = fs.export.writes_as_a_caller() - before;
                let mode = std::fs::metadata(dir.join(name)).unwrap().mode() & 0o7777;
                made.push((name, how, acted, mode));
            }
        }
        use Stability::{FileSync, Unstable};
        let wanted = [
            ("plain", Unstable, 0, 0o777),
            ("plain", FileSync, 0, 0o777),
            ("set-uid", Unstable, 1, 0o777),
            // The bit went with the first write: as the daemon again.
            ("set-uid", FileSync, 0, 0o777),
            ("set-gid", Unstable, 1, 0o777),
            ("set-gid", FileSync, 0, 0o777),
        ];
        assert_eq!(made, wanted);
    }

    /// A WRITE made as its caller, asked to be stable, is synced as the
    /// daemon: when its sync starts the thread that makes it has the
    /// daemon's identity, its capabilities included (the caller's is put
    /// on for the `pwrite` alone), and the write took the set-uid bit away.
    #[tokio::test]
    async fn a_write_made_as_its_caller_is_synced_as_the_daemon() {
        use super::handles::as_caller::tests::identity_of_this_thread;
        if !running_as_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        let file = file_of_mode(&fs, temp_dir.path(), "set-uid", 0o4777).await;
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let at_sync = Arc::clone(&seen);
        fs.export.before_each_sync(move || {
            at_sync.lock().unwrap().push(identity_of_this_thread());
        });
        // Every thread's but while it makes one call as a caller.
        let daemon = identity_of_this_thread();
        let at = WriteAt::new(0, b"x").unwrap().asking(Stability::FileSync);
        let written = fs
            .write_checked(&file, writing(4321), at)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(written.committed(), Stability::FileSync);
        assert_eq!(fs.export.writes_as_a_caller(), 1);
        assert_eq!(*seen.lock().unwrap(), vec![daemon]);
        let mode = std::fs::metadata(temp_dir.path().join("set-uid"))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o7777, 0o777);
    }

    /// What a READ and a WRITE answer about their file comes with the
    /// data, from the descriptor it went through: the attributes after
    /// (a READ's say where the file ends, a WRITE's that it grew), with no
    /// second look at the handle for them. So a READ or a WRITE takes hold
    /// of its handle once, for the checks made of the caller and the I/O
    /// alike (`Filesystem::read_checked`; twice when the checks were a
    /// GETATTR of their own, three times and four before that).
    #[tokio::test]
    async fn a_read_and_a_write_answer_the_attributes_of_the_descriptor() {
        use crate::metrics::Metrics;
        use crate::protocol::v3::rpc::RpcMessage;
        use crate::rpc::auth::Credentials;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (fs, temp_dir) = create_test_fs();
        std::fs::write(temp_dir.path().join("file"), b"content").unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let (read, after) = fs
            .read(&file, ReadRange::clamped(2, 100), Vec::new())
            .await
            .unwrap();
        assert_eq!(
            (&read[..], after.size, after.ftype),
            (&b"ntent"[..], 7, FileType::RegularFile)
        );
        let grown = fs
            .write(&file, WriteAt::new(7, b"s").unwrap())
            .await
            .unwrap();
        assert_eq!((grown.count(), grown.after().size), (1, 8));
        assert_eq!(grown.after().fileid, after.fileid);

        let pins = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&pins);
        fs.when_pinned(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_be_bytes()).collect()
        };
        let opaque = |bytes: &[u8]| {
            let mut wire = words(&[bytes.len() as u32]);
            wire.extend_from_slice(bytes);
            wire.resize(wire.len().next_multiple_of(4), 0);
            wire
        };
        let word =
            |reply: &[u8], at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        let metrics = Metrics::new();
        let mut asked = Vec::new();
        for (procedure, arguments) in [
            // READ: offset 0, count 100.
            (6, [&opaque(&file)[..], &words(&[0, 0, 100])].concat()),
            // WRITE: offset 8, count 4, UNSTABLE, "more".
            (
                7,
                [&opaque(&file)[..], &words(&[0, 8, 4, 0]), &opaque(b"more")].concat(),
            ),
        ] {
            let header = words(&[1, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0]);
            let call = RpcMessage::deserialize_call(&header).unwrap();
            pins.store(0, Ordering::SeqCst);
            let reply =
                crate::nfs::dispatch(&call, &arguments, &fs, &metrics, &Credentials::root())
                    .await
                    .unwrap();
            assert_eq!(word(&reply, 24), 0, "procedure {procedure}");
            asked.push((procedure, pins.load(Ordering::SeqCst), reply));
        }
        let [(_, read_pins, read), (_, write_pins, write)] = &asked[..] else {
            unreachable!()
        };
        assert_eq!((*read_pins, *write_pins), (1, 1));
        // READ3resok: the attributes (size at 20 of their 84 bytes), the
        // count, whether the end was reached.
        assert_eq!((word(read, 52), word(read, 56)), (0, 8), "the file's size");
        assert_eq!((word(read, 116), word(read, 120)), (8, 1));
        // WRITE3resok: no attributes before, the attributes after.
        assert_eq!(
            (word(write, 56), word(write, 60)),
            (0, 12),
            "grown by the write"
        );
        assert_eq!(word(write, 120), 4);
    }

    /// As the server shuts down, every file kept open with unsynced data
    /// is synced, whichever export it is of: how many could not be is
    /// what the server is told.
    #[tokio::test]
    async fn what_is_unsynced_is_synced_as_the_server_shuts_down() {
        use crate::fsal::durable::{Event, How, record};
        let export = TempDir::new().unwrap();
        let shared = Shared::keeping(8);
        let fs =
            LocalFilesystem::sharing(export.path(), 1, HandleKey::for_test(), &shared).unwrap();
        let root = fs.root_file_handle();
        let mut ids = Vec::new();
        for name in ["synced", "fails", "clean"] {
            std::fs::write(export.path().join(name), b"").unwrap();
            ids.push(record::at(&export.path().join(name)));
            let file = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            let how = if name == "clean" {
                Stability::FileSync
            } else {
                Stability::Unstable
            };
            let write = WriteAt::new(0, b"data").unwrap().asking(how);
            fs.write(&file, write).await.unwrap();
        }
        let mark = record::mark();
        let synced = |id| {
            let events = record::since(mark, &[id]);
            events
                .iter()
                .any(|(_, event)| *event == Event::Synced(How::Fsync))
        };
        {
            let _failing = record::fail_syncs_of(ids[1]);
            assert_eq!(shared.sync_open_files().await.unwrap(), 1);
        }
        assert!(synced(ids[0]) && !synced(ids[1]) && !synced(ids[2]));
        assert_eq!(
            shared.sync_open_files().await.unwrap(),
            0,
            "nothing is left"
        );
    }

    /// Which of two requests that share a sync of their file goes away
    /// while it is being made.
    #[derive(Clone, Copy, Debug)]
    enum Dropped {
        TheOneSyncing,
        TheOneWaiting,
        Both,
    }

    /// `found`, asked again and again until it is something, and not for
    /// ever: the tasks and the blocking pool go on meanwhile.
    async fn within_a_while<T>(mut found: impl FnMut() -> Option<T>) -> T {
        let waited = std::time::Instant::now();
        loop {
            if let Some(found) = found() {
                return found;
            }
            assert!(waited.elapsed() < std::time::Duration::from_secs(20));
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// Two WRITEs asked to be stable whose data went in while their file
    /// was being synced share the next sync, which the blocking pool's
    /// thread of one of them makes. `dropped` of the two requests go away
    /// while it is being made: their futures are dropped, as a
    /// connection that closes drops what it was serving.
    async fn requests_dropped_while_their_file_is_synced(dropped: Dropped) {
        use crate::fsal::durable::record;
        use std::sync::{Mutex, mpsc};
        let a_while = std::time::Duration::from_secs(20);
        let export = TempDir::new().unwrap();
        let path = export.path().join("file");
        std::fs::write(&path, [b'.'; 24]).unwrap();
        let fs = LocalFilesystem::new(export.path(), 1, crate::fsal::HandleKey::for_test());
        let fs = Arc::new(fs.unwrap());
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        let regular = crate::fsal::Requires::RegularFile;
        let object = handles::Pinned::open_for_test(&path, regular).unwrap().id();
        let (id, mark) = (record::at(&path), record::mark());

        // The thread each WRITE's data goes in on, in the order they go
        // in; and each sync held inside, its `fsync` answered and nobody
        // answered yet, until it is let go on.
        let threads = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&threads);
        fs.export
            .after_each_write(move || noted.lock().unwrap().push(std::thread::current().id()));
        let (is_inside, inside) = mpsc::channel();
        let (go_on, gone_on) = mpsc::channel::<()>();
        let gone_on = Mutex::new(gone_on);
        fs.export.in_each_sync(move || {
            if is_inside.send(std::thread::current().id()).is_ok() {
                let _ = gone_on.lock().unwrap().recv_timeout(a_while);
            }
        });
        let write = |data: &'static [u8], offset: u64| {
            let (fs, file) = (Arc::clone(&fs), file.clone());
            tokio::spawn(async move { fs.write(&file, WriteAt::new(offset, data).unwrap()).await })
        };
        let waiting = |so_many: usize| {
            let waiting = fs.open_files.waiting_for_the_next_sync(object);
            (waiting == Some(so_many)).then_some(())
        };

        let first = write(b"first---", 0);
        within_a_while(|| inside.try_recv().ok()).await;
        let second = write(b"second--", 8);
        within_a_while(|| waiting(1)).await;
        let third = write(b"third---", 16);
        within_a_while(|| waiting(2)).await;
        go_on.send(()).unwrap();
        let answered = tokio::time::timeout(a_while, first).await;
        let written = answered.unwrap().unwrap().unwrap();
        assert_eq!(written.committed(), Stability::FileSync);

        // The sync of the two is being made, on the thread of one.
        let syncing = within_a_while(|| inside.try_recv().ok()).await;
        let threads = threads.lock().unwrap().clone();
        assert_eq!(threads.len(), 3);
        assert!(syncing == threads[1] || syncing == threads[2]);
        let (the_one_syncing, the_one_waiting) = if syncing == threads[1] {
            (second, third)
        } else {
            (third, second)
        };
        let (gone, left) = match dropped {
            Dropped::TheOneSyncing => (vec![the_one_syncing], vec![the_one_waiting]),
            Dropped::TheOneWaiting => (vec![the_one_waiting], vec![the_one_syncing]),
            Dropped::Both => (vec![the_one_syncing, the_one_waiting], vec![]),
        };
        for request in gone {
            request.abort();
            let ended = tokio::time::timeout(a_while, request).await.unwrap();
            assert!(ended.unwrap_err().is_cancelled(), "{dropped:?}");
        }
        go_on.send(()).unwrap();
        for request in left {
            let answered = tokio::time::timeout(a_while, request).await;
            let written = answered.expect("answered").unwrap().unwrap();
            assert_eq!(written.committed(), Stability::FileSync, "{dropped:?}");
        }

        // The sync ended, whoever was left to answer: the next WRITE is
        // served, by a sync of its own, and nobody waits for one.
        fs.export.in_each_sync(|| {});
        let after = tokio::time::timeout(a_while, write(b"after---", 0)).await;
        let written = after.expect("served").unwrap().unwrap();
        assert_eq!(written.committed(), Stability::FileSync, "{dropped:?}");
        assert_eq!(
            fs.open_files.waiting_for_the_next_sync(object),
            Some(0),
            "{dropped:?}"
        );
        assert_eq!(fs.open_files.unsynced(object), Some(false), "{dropped:?}");
        let syncs = record::synced_on(mark, &[id]).len();
        assert_eq!(
            syncs, 3,
            "{dropped:?}: the first's, the one shared, the last"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"after---second--third---");
    }

    /// A request that goes away while its file is synced takes nobody's
    /// answer with it, and leaves nobody waiting: the sync it had
    /// started goes on to its end on the blocking pool, the request that
    /// shared it is answered FILE_SYNC, the data of both is synced, and
    /// the next WRITE is served. Whether the one that goes is the one
    /// whose thread makes the sync, the one that waits for it, or both.
    #[tokio::test]
    async fn a_request_dropped_while_its_file_is_synced_takes_no_answer_with_it() {
        for dropped in [
            Dropped::TheOneSyncing,
            Dropped::TheOneWaiting,
            Dropped::Both,
        ] {
            requests_dropped_while_their_file_is_synced(dropped).await;
        }
    }

    /// The sweep runs as a task for as long as the server does, each
    /// sweep on the blocking pool: what a client wrote unsynced and never
    /// committed is synced, and its file closed, once it has gone unused
    /// for `UNUSED_SWEEPS` sweeps; and the task ends when it is told to.
    #[tokio::test(start_paused = true)]
    async fn the_files_kept_open_are_swept_while_the_server_runs() {
        use crate::fsal::durable::{Event, How, record};
        use handles::open_files::{SWEEP_EVERY, UNUSED_SWEEPS};
        let export = TempDir::new().unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        let shared = Shared::keeping(8);
        let fs =
            LocalFilesystem::sharing(export.path(), 1, HandleKey::for_test(), &shared).unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        let id = record::at(&export.path().join("file"));
        let mark = record::mark();
        let unsynced = WriteAt::new(0, b"unsynced")
            .unwrap()
            .asking(Stability::Unstable);
        let written = fs.write(&file, unsynced).await.unwrap();

        let stop = tokio_util::sync::CancellationToken::new();
        let sweeper = {
            let (shared, stop) = (shared.clone(), stop.clone());
            tokio::spawn(async move { shared.keep_swept(stop.cancelled()).await })
        };
        // Time is the test's: each sweep is waited for, as it runs on the
        // blocking pool, whose work the paused clock does not wait for.
        let synced = || {
            let events = record::since(mark, &[id]);
            events
                .iter()
                .any(|(_, event)| *event == Event::Synced(How::Fsync))
        };
        // (How many sweeps it takes, and no fewer, is the table's own
        // test to say: `the_sweep_syncs_and_closes_what_nobody_uses_any_more`.)
        assert!(!synced(), "nothing is synced by the write");
        for _ in 0..=UNUSED_SWEEPS + 1 {
            tokio::time::sleep(SWEEP_EVERY).await;
            for _ in 0..200 {
                tokio::task::yield_now().await;
                std::thread::sleep(std::time::Duration::from_millis(1));
                if shared.kept_open() == 0 {
                    break;
                }
            }
        }
        assert!(synced(), "what nobody committed is synced");
        assert_eq!(shared.kept_open(), 0, "and its file closed");
        let committed = fs.commit(&file, 0, 0).await.unwrap();
        assert_eq!(*committed, written.verifier(), "the verifier is as it was");

        stop.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(60), sweeper)
            .await
            .expect("the sweep ends when it is told to")
            .unwrap();
    }

    crate::test_volumes::volume_test! {
    /// REMOVE of the last name of a file with unsynced data does not write
    /// the data out: the descriptor kept for it is let go unsynced, and
    /// what the file took is free again when REMOVE answers, with nothing
    /// waiting for a place in the table to be given up. A file that has a
    /// second name keeps its unsynced data, and a COMMIT then syncs it.
    /// On a filesystem of the test's own (ext4), whose free space nobody
    /// else changes.
    fn remove_of_the_last_name_drops_unsynced_data_without_writing_it() {
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let volume = crate::test_volumes::Volume::make("ext4", base.path(), "blocks");
        let fs = LocalFilesystem::new(&volume.at, 1, HandleKey::for_test()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(unsynced_data_removed(&fs, &volume.at));
        // The export gone before its filesystem is unmounted, where it
        // may wait for the disk.
        crate::fsal::durable::waiting(|| drop(fs));
    }
    }

    async fn unsynced_data_removed(fs: &LocalFilesystem, path: &Path) {
        use crate::fsal::durable::{Event, How, record};
        const SIZE: usize = 64 << 20;
        let root = fs.root_file_handle();
        let free = || {
            let filesystem = rustix::fs::statvfs(path).unwrap();
            filesystem.f_bfree * filesystem.f_frsize
        };
        let megabyte = vec![b'u'; 1 << 20];
        let mut ids = Vec::new();
        let mut handles = Vec::new();
        let before = free();
        for name in ["last", "linked"] {
            std::fs::write(path.join(name), b"").unwrap();
            ids.push(record::at(&path.join(name)));
            let file = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            for at in (0..SIZE as u64).step_by(megabyte.len()) {
                let unsynced = WriteAt::new(at, &megabyte)
                    .unwrap()
                    .asking(Stability::Unstable);
                let written = fs.write(&file, unsynced).await.unwrap();
                assert_eq!(written.committed(), Stability::Unstable);
            }
            handles.push(file);
        }
        std::fs::hard_link(path.join("linked"), path.join("second")).unwrap();
        assert!(before - free() >= 2 * SIZE as u64, "both files take room");

        let mark = record::mark();
        fs.remove(&root, &checked_entry("last")).await.unwrap();
        fs.remove(&root, &checked_entry("linked")).await.unwrap();
        let synced = |id| {
            let events = record::since(mark, &[id]);
            events
                .iter()
                .any(|(_, event)| *event == Event::Synced(How::Fsync))
        };
        assert!(!synced(ids[0]) && !synced(ids[1]), "nothing is written out");
        let taken = before - free();
        assert!(
            (SIZE as u64..SIZE as u64 + (8 << 20)).contains(&taken),
            "{taken} bytes still taken: the removed file's are not free"
        );
        assert_eq!(fs.open_files.kept_now(), 1);

        let committed = fs.commit(&handles[1], 0, 0).await;
        assert!(committed.is_ok() && synced(ids[1]), "{committed:?}");
        assert_eq!(
            std::fs::metadata(path.join("second")).unwrap().len(),
            SIZE as u64
        );
    }

    /// The descriptor kept open for a file is let go when REMOVE, or a
    /// RENAME onto it, takes its last name: its handle is stale from then
    /// on, as it would be with no descriptor kept (a descriptor held keeps
    /// an unlinked file's handle answering). A file that has another name
    /// keeps its descriptor, and its handle goes on answering.
    #[tokio::test]
    async fn a_file_that_loses_its_last_name_is_kept_open_no_longer() {
        let (fs, temp_dir) = create_test_fs();
        let (root, path) = (fs.root_file_handle(), temp_dir.path());
        for name in ["last", "linked", "replaced", "mover"] {
            std::fs::write(path.join(name), b"content").unwrap();
        }
        std::fs::hard_link(path.join("linked"), path.join("second")).unwrap();
        let mut handles = Vec::new();
        for name in ["last", "linked", "replaced"] {
            let handle = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            fs.write(&handle, WriteAt::new(0, b"W").unwrap())
                .await
                .unwrap();
            handles.push(handle);
        }
        let [last, linked, replaced] = &handles[..] else {
            unreachable!()
        };
        assert_eq!(fs.open_files.kept_now(), 3);

        fs.remove(&root, &checked_entry("last")).await.unwrap();
        assert_eq!(fs.open_files.kept_now(), 2);
        let stale = fs
            .read(last, ReadRange::clamped(0, 8), Vec::new())
            .await
            .map(|read| read.0)
            .unwrap_err();
        assert_eq!(HandleError::of(&stale), Some(Unusable::Gone));

        fs.remove(&root, &checked_entry("linked")).await.unwrap();
        assert_eq!(fs.open_files.kept_now(), 2, "it has another name");
        let read = fs
            .read(linked, ReadRange::clamped(0, 8), Vec::new())
            .await
            .map(|read| read.0)
            .unwrap();
        assert_eq!(read, b"Wontent");

        fs.rename(
            &root,
            &checked_entry("mover"),
            &root,
            &checked_entry("replaced"),
        )
        .await
        .unwrap();
        assert_eq!(fs.open_files.kept_now(), 1);
        let stale = fs.commit(replaced, 0, 0).await.unwrap_err();
        assert_eq!(HandleError::of(&stale), Some(Unusable::Gone));

        // A name taken outside the server: the next request finds no
        // link left, lets go of what is kept, and is still answered, as a
        // file someone holds open is.
        std::fs::remove_file(path.join("second")).unwrap();
        let read = fs
            .read(linked, ReadRange::clamped(0, 1), Vec::new())
            .await
            .map(|read| read.0)
            .unwrap();
        assert_eq!((fs.open_files.kept_now(), &read[..]), (0, &b"W"[..]));
        let stale = fs
            .read(linked, ReadRange::clamped(0, 1), Vec::new())
            .await
            .map(|read| read.0)
            .unwrap_err();
        assert_eq!(HandleError::of(&stale), Some(Unusable::Gone));
    }

    #[tokio::test]
    async fn test_create_refuses_existing_file() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let taken = temp_dir.path().join("taken");
        std::fs::write(&taken, b"keep me").unwrap();
        std::fs::set_permissions(&taken, fs::Permissions::from_mode(0o644)).unwrap();

        let err = fs
            .create(
                &root,
                &checked_entry("taken"),
                0o600,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap_err();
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
            .create(
                &root,
                &checked_entry("test.txt"),
                0o644,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create file");

        // Lookup the file
        let lookup_handle = fs
            .lookup(&root, &checked_lookup("test.txt"))
            .await
            .expect("Failed to lookup file");

        assert_eq!(*file_handle, lookup_handle, "Handles should match");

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
            .create(
                &root,
                &checked_entry("data.txt"),
                0o644,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create file");

        // Write data
        let data = b"Hello, NFS World!";
        let written = fs
            .write(&file_handle, WriteAt::new(0, data).unwrap())
            .await
            .expect("Failed to write");
        assert_eq!(written.count(), data.len() as u32, "Should write all bytes");

        // Read data back
        let read_data = fs
            .read(
                &file_handle,
                ReadRange::clamped(0, data.len() as u32),
                Vec::new(),
            )
            .await
            .map(|read| read.0)
            .expect("Failed to read");
        assert_eq!(read_data, data, "Read data should match written data");

        // Read partial data
        let partial = fs
            .read(&file_handle, ReadRange::clamped(7, 3), Vec::new())
            .await
            .map(|read| read.0)
            .expect("Failed to read partial");
        assert_eq!(partial, b"NFS", "Partial read should work");
    }

    #[tokio::test]
    async fn test_mkdir_and_lookup() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create directory
        let dir_handle = fs
            .mkdir(
                &root,
                &checked_entry("subdir"),
                0o755,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create directory");

        // Lookup directory
        let lookup_handle = fs
            .lookup(&root, &checked_lookup("subdir"))
            .await
            .expect("Failed to lookup directory");

        assert_eq!(*dir_handle, lookup_handle, "Handles should match");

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
            .mkdir(
                &root,
                &checked_entry("dir1"),
                0o755,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create dir1");

        let dir2 = fs
            .mkdir(
                &dir1,
                &checked_entry("dir2"),
                0o755,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create dir2");

        // Create file in nested directory
        let file = fs
            .create(
                &dir2,
                &checked_entry("nested.txt"),
                0o644,
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .expect("Failed to create nested file");

        // Write and read
        fs.write(&file, WriteAt::new(0, b"nested content").unwrap())
            .await
            .expect("Failed to write");

        let content = fs
            .read(&file, ReadRange::clamped(0, 100), Vec::new())
            .await
            .map(|read| read.0)
            .expect("Failed to read");
        assert_eq!(content, b"nested content");
    }

    #[tokio::test]
    async fn test_remove_file() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create and remove file
        fs.create(
            &root,
            &checked_entry("temp.txt"),
            0o644,
            &crate::fsal::Caller::DAEMON,
        )
        .await
        .expect("Failed to create file");

        fs.remove(&root, &checked_entry("temp.txt"))
            .await
            .expect("Failed to remove file");

        // Lookup should fail
        let result = fs.lookup(&root, &checked_lookup("temp.txt")).await;
        assert!(result.is_err(), "Lookup should fail after removal");
    }

    #[tokio::test]
    async fn test_rmdir() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create and remove directory
        fs.mkdir(
            &root,
            &checked_entry("tempdir"),
            0o755,
            &crate::fsal::Caller::DAEMON,
        )
        .await
        .expect("Failed to create directory");

        fs.rmdir(&root, &checked_entry("tempdir"))
            .await
            .expect("Failed to remove directory");

        // Lookup should fail
        let result = fs.lookup(&root, &checked_lookup("tempdir")).await;
        assert!(result.is_err(), "Lookup should fail after rmdir");
    }

    /// A path is no name: the backend cannot be given one to create, as
    /// no `EntryName` holds it.
    #[test]
    fn test_path_traversal_prevention() {
        for path in ["../etc/passwd", "subdir/../file", "dir/file", ".."] {
            assert!(EntryName::new(path.as_bytes()).is_err(), "{path}");
        }
    }

    #[tokio::test]
    async fn test_lookup_nonexistent() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        let result = fs.lookup(&root, &checked_lookup("nonexistent.txt")).await;
        assert!(result.is_err(), "Lookup should fail for nonexistent file");
    }

    /// `.` is the directory itself, `..` its parent, and `..` of the
    /// export root the export root's boundary: nothing above the export
    /// has a handle (NFSv3's LOOKUP answers the root itself for it).
    #[tokio::test]
    async fn lookup_of_dot_and_dot_dot_stays_in_the_export() {
        let (fs, temp_dir) = create_test_fs();
        std::fs::create_dir_all(temp_dir.path().join("dir/sub")).unwrap();
        let root = fs.root_file_handle();
        let dir = fs.lookup(&root, &checked_lookup("dir")).await.unwrap();
        let sub = fs.lookup(&dir, &checked_lookup("sub")).await.unwrap();

        assert_eq!(fs.lookup(&dir, &checked_lookup(".")).await.unwrap(), dir);
        assert_eq!(fs.lookup(&sub, &checked_lookup("..")).await.unwrap(), dir);
        assert_eq!(fs.lookup(&dir, &checked_lookup("..")).await.unwrap(), root);
        assert_eq!(fs.lookup(&root, &checked_lookup(".")).await.unwrap(), root);
        let above = fs.lookup(&root, &checked_lookup("..")).await.unwrap_err();
        assert_eq!(
            crate::fsal::boundary(&above),
            Some(crate::fsal::Boundary::ExportRoot)
        );
    }

    /// The export root is the root the backend holds, whatever stands at
    /// the root's path: renamed away and another directory made there,
    /// `..` of the root handle is still the export root's boundary, and
    /// nothing beside the export, at its old place or at its new, is
    /// listed, read or made through the root handle.
    #[tokio::test]
    async fn lookup_of_dot_dot_stays_in_the_root_held() {
        let base = TempDir::new().unwrap();
        let path = base.path().join("export");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"inside").unwrap();
        std::fs::write(base.path().join("secret"), b"beside the export").unwrap();
        let fs = LocalFilesystem::new(&path, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let held = std::fs::metadata(&path).unwrap().ino();

        std::fs::rename(&path, base.path().join("export-was")).unwrap();
        std::fs::create_dir(&path).unwrap();

        let up = checked_lookup("..");
        let above = fs.lookup(&root, &up).await.unwrap_err();
        assert_eq!(
            crate::fsal::boundary(&above),
            Some(crate::fsal::Boundary::ExportRoot)
        );
        let parent = root.clone();
        assert_eq!(fs.getattr(&parent).await.unwrap().fileid, held);
        let names = collect::names(&fs, &parent).await.unwrap();
        assert_eq!(names, ["inside"]);
        assert!(fs.lookup(&parent, &checked_lookup("secret")).await.is_err());
        fs.create(
            &parent,
            &checked_entry("planted"),
            0o644,
            &crate::fsal::Caller::DAEMON,
        )
        .await
        .unwrap();
        assert!(base.path().join("export-was/planted").exists());
        assert!(!path.join("planted").exists());
        assert!(!base.path().join("planted").exists());
    }

    /// Each kind of node MKNOD makes is made as that kind, a socket
    /// included, and a kind that is no node is refused.
    #[tokio::test]
    async fn mknod_makes_each_kind_it_is_asked_for() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let mut kinds = vec![FileType::NamedPipe, FileType::Socket];
        if running_as_root() {
            kinds.extend([FileType::CharDevice, FileType::BlockDevice]);
        }
        for (index, kind) in kinds.into_iter().enumerate() {
            let name = format!("node-{index}");
            let node = fs
                .mknod(
                    &root,
                    &checked_entry(&name),
                    kind,
                    0o600,
                    (1, 3),
                    &crate::fsal::Caller::DAEMON,
                )
                .await;
            let attributes = fs.getattr(&node.unwrap()).await.unwrap();
            assert_eq!(attributes.ftype, kind, "{name}");
            assert_eq!(attributes.mode & 0o7777, 0o600, "{name}");
        }
        let error = fs
            .mknod(
                &root,
                &checked_entry("file"),
                FileType::RegularFile,
                0o600,
                (0, 0),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Invalid file type"), "{error:#}");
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
        // By its type, which the NFS fsstat handler answers by.
        assert_eq!(
            HandleError::of(&err),
            Some(Unusable::Malformed),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_handle_idempotency() {
        let (fs, _temp_dir) = create_test_fs();
        let root = fs.root_file_handle();

        // Create file
        fs.create(
            &root,
            &checked_entry("file.txt"),
            0o644,
            &crate::fsal::Caller::DAEMON,
        )
        .await
        .expect("Failed to create file");

        // Lookup multiple times should return same handle
        let handle1 = fs
            .lookup(&root, &checked_lookup("file.txt"))
            .await
            .expect("Failed to lookup");
        let handle2 = fs
            .lookup(&root, &checked_lookup("file.txt"))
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

        let handle = fs.lookup(&root, &checked_lookup("dangle")).await.unwrap();
        let attrs = fs.getattr(&handle).await.unwrap();
        assert_eq!(attrs.ftype, FileType::SymbolicLink);
        assert_eq!(attrs.size, "/nowhere".len() as u64);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// Each creating call makes its object its caller's, in the caller's
    /// group, and with the mode asked for, set-id bits included: the
    /// moment it exists (what a test sees between the making and the
    /// first sync, `calls::between`), and when the call has answered.
    /// Nothing is given to anyone after.
    /// In a process of its own: what is done between is the process's.
    fn every_new_object_is_its_callers_from_the_moment_it_exists(_alone) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (fs, temp_dir) = create_test_fs();
            std::fs::set_permissions(temp_dir.path(), PermissionsExt::from_mode(0o777)).unwrap();
            let root = fs.root_file_handle();
            let made_as = &Caller::client(1000, 1001, vec![1002]);

            // What every entry of the export is, each time an object has just
            // been made (and again before each first sync).
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (dir, noted) = (temp_dir.path().to_path_buf(), Arc::clone(&seen));
            handles::calls::between::set(Some(Box::new(move || {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let entry = entry.unwrap();
                    let meta = std::fs::symlink_metadata(entry.path()).unwrap();
                    let name = entry.file_name().into_string().unwrap();
                    let is = (meta.uid(), meta.gid(), meta.mode() & 0o7777);
                    noted.lock().unwrap().push((name, is));
                }
            })));
            fs.create(&root, &checked_entry("f"), 0o6755, made_as)
                .await
                .unwrap();
            fs.create_exclusive(&root, &checked_entry("x"), made_as, [3; 8])
                .await
                .unwrap();
            fs.mkdir(&root, &checked_entry("d"), 0o2750, made_as)
                .await
                .unwrap();
            fs.symlink(&root, &checked_entry("l"), &crate::fsal::name::checked_text("f"), made_as)
                .await
                .unwrap();
            let fifo = FileType::NamedPipe;
            fs.mknod(&root, &checked_entry("p"), fifo, 0o4600, (0, 0), made_as)
                .await
                .unwrap();
            handles::calls::between::set(None);

            // The directory's set-id bits are dropped by mkdir(2) itself, as
            // they are for nfsd: a directory is set-gid only by a set-gid
            // parent (fs/namei.c, `vfs_mkdir`; fs/inode.c, `inode_init_owner`).
            let wanted = [
                ("f", 0o6755),
                ("x", 0),
                ("d", 0o750),
                ("l", 0o777),
                ("p", 0o4600),
            ];
            let seen = seen.lock().unwrap();
            for (name, mode) in wanted {
                let every: Vec<_> = seen.iter().filter(|(seen, _)| seen == name).collect();
                // When it was made, and before its first sync, at the least.
                assert!(every.len() >= 2, "{name}: {seen:?}");
                for (_, is) in every {
                    assert_eq!(*is, (1000, 1001, mode), "{name}, when seen");
                }
                let meta = std::fs::symlink_metadata(temp_dir.path().join(name)).unwrap();
                let is = (meta.uid(), meta.gid(), meta.mode() & 0o7777);
                assert_eq!(is, (1000, 1001, mode), "{name}");
            }

        });
    }
    }

    /// The filesystem judges the caller, whatever was checked before the
    /// backend was asked: in a directory the caller may not write, each
    /// creating call is refused as access denied (the kernel's EACCES,
    /// `Refused::Denied`, not EPERM) and nothing is made; a device is
    /// refused to anyone but the superuser, as not permitted (EPERM,
    /// `Refused::NotPermitted`). In a directory the caller may write and
    /// search but not read, the object is made, and synced: the syncs
    /// open the directory as the server.
    #[tokio::test]
    async fn the_filesystem_refuses_a_caller_what_it_would_refuse_a_process() {
        if !running_as_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let (fs, temp_dir) = create_test_fs();
        std::fs::set_permissions(temp_dir.path(), PermissionsExt::from_mode(0o755)).unwrap();
        let blind = temp_dir.path().join("blind");
        std::fs::create_dir(&blind).unwrap();
        std::os::unix::fs::chown(&blind, Some(1000), Some(1001)).unwrap();
        std::fs::set_permissions(&blind, PermissionsExt::from_mode(0o300)).unwrap();
        let root = fs.root_file_handle();
        let blind_h = fs.lookup(&root, &checked_lookup("blind")).await.unwrap();
        let made_as = &Caller::client(1000, 1001, Vec::new());
        let fifo = FileType::NamedPipe;
        let name = checked_entry;

        let refused = [
            fs.create(&root, &name("f"), 0o644, made_as).await,
            fs.create_exclusive(&root, &name("x"), made_as, [3; 8])
                .await,
            fs.mkdir(&root, &name("d"), 0o755, made_as).await,
            fs.symlink(
                &root,
                &name("l"),
                &crate::fsal::name::checked_text("f"),
                made_as,
            )
            .await,
            fs.mknod(&root, &name("p"), fifo, 0o600, (0, 0), made_as)
                .await,
        ];
        for refused in refused {
            let error = refused.err().expect("made where the caller may not write");
            assert_eq!(refusal_of(&error), Some(Refused::Denied), "{error:#}");
        }
        let entries: Vec<_> = std::fs::read_dir(temp_dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1, "{entries:?}");

        let device = FileType::CharDevice;
        let refused = fs
            .mknod(&blind_h, &name("chr"), device, 0o600, (1, 3), made_as)
            .await;
        let error = refused.err().expect("a device made by a client");
        let refused = refusal_of(&error);
        assert_eq!(refused, Some(Refused::NotPermitted), "{error:#}");

        fs.create(&blind_h, &name("f"), 0o644, made_as)
            .await
            .unwrap();
        fs.mkdir(&blind_h, &name("d"), 0o755, made_as)
            .await
            .unwrap();
        fs.symlink(
            &blind_h,
            &name("l"),
            &crate::fsal::name::checked_text("f"),
            made_as,
        )
        .await
        .unwrap();
        fs.mknod(&blind_h, &name("p"), fifo, 0o600, (0, 0), made_as)
            .await
            .unwrap();
        let mut made: Vec<_> = std::fs::read_dir(&blind)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        made.sort();
        assert_eq!(made, ["d", "f", "l", "p"]);
    }

    #[tokio::test]
    async fn test_create_exclusive_stores_the_verifier_and_accepts_a_retransmit() {
        let (fs, temp_dir) = create_test_fs();
        let root = fs.root_file_handle();
        let verf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let first = fs
            .create_exclusive(
                &root,
                &checked_entry("x"),
                &crate::fsal::Caller::DAEMON,
                verf,
            )
            .await
            .unwrap();
        let meta = std::fs::metadata(temp_dir.path().join("x")).unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.mtime(), 0x0102_0304);
        assert_eq!(meta.atime(), 0x0506_0708);

        // The same verifier is a retransmit and yields the same file.
        let again = fs
            .create_exclusive(
                &root,
                &checked_entry("x"),
                &crate::fsal::Caller::DAEMON,
                verf,
            )
            .await
            .unwrap();
        assert_eq!(*again, *first);
        // A different one is a genuine collision.
        let other = [0x11, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let err = fs
            .create_exclusive(
                &root,
                &checked_entry("x"),
                &crate::fsal::Caller::DAEMON,
                other,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        // So is the same verifier once the file holds data.
        std::fs::write(temp_dir.path().join("x"), b"data").unwrap();
        assert!(
            fs.create_exclusive(
                &root,
                &checked_entry("x"),
                &crate::fsal::Caller::DAEMON,
                verf
            )
            .await
            .is_err()
        );
    }

    // ===== A handle is never taken for what a link points at =====

    /// The refusal `error` carries in its chain, if any.
    fn refusal_of(error: &anyhow::Error) -> Option<Refused> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Refused>())
            .copied()
    }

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
            let fs =
                LocalFilesystem::new(export.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
            let root = fs.root_file_handle();
            Self {
                fs,
                export,
                outside,
                root,
            }
        }

        /// The handle of a new link `name` in the export root that holds
        /// `text`, from the `symlink` that makes it.
        async fn link(&self, name: &str, text: &str) -> FileHandle {
            self.fs
                .symlink(
                    &self.root,
                    &checked_entry(name),
                    &crate::fsal::name::checked_text(text),
                    &crate::fsal::Caller::DAEMON,
                )
                .await
                .unwrap()
                .into_inner()
        }

        /// The path of `name` in the tree beside the export, as text.
        fn outside(&self, name: &str) -> String {
            self.outside.path().join(name).to_str().unwrap().to_string()
        }

        async fn handle(&self, name: &str) -> FileHandle {
            self.fs
                .lookup(&self.root, &checked_lookup(name))
                .await
                .unwrap()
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
                (
                    "lookup",
                    fs.lookup(handle, &checked_lookup("entry")).await.err(),
                ),
                ("readdir", collect::whole(fs, handle, 100).await.err()),
                (
                    "create",
                    fs.create(
                        handle,
                        &checked_entry("new"),
                        0o644,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await
                    .err(),
                ),
                (
                    "create_exclusive",
                    fs.create_exclusive(
                        handle,
                        &checked_entry("new"),
                        &crate::fsal::Caller::DAEMON,
                        [7; 8],
                    )
                    .await
                    .err(),
                ),
                (
                    "remove",
                    fs.remove(handle, &checked_entry("entry")).await.err(),
                ),
                (
                    "mkdir",
                    fs.mkdir(
                        handle,
                        &checked_entry("new"),
                        0o755,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await
                    .err(),
                ),
                ("rmdir", fs.rmdir(handle, &checked_entry("sub")).await.err()),
                (
                    "rename from",
                    fs.rename(
                        handle,
                        &checked_entry("entry"),
                        &trees.root,
                        &checked_entry("new"),
                    )
                    .await
                    .err(),
                ),
                (
                    "rename to",
                    fs.rename(
                        &trees.root,
                        &checked_entry("file"),
                        handle,
                        &checked_entry("new"),
                    )
                    .await
                    .err(),
                ),
                (
                    "symlink",
                    fs.symlink(
                        handle,
                        &checked_entry("new"),
                        &crate::fsal::name::checked_text("anywhere"),
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await
                    .err(),
                ),
                (
                    "link",
                    fs.link(&file, handle, &checked_entry("new")).await.err(),
                ),
                (
                    "mknod",
                    fs.mknod(
                        handle,
                        &checked_entry("new"),
                        pipe,
                        0o644,
                        (0, 0),
                        &crate::fsal::Caller::DAEMON,
                    )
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
                (
                    "read",
                    fs.read(handle, ReadRange::clamped(0, 16), Vec::new())
                        .await
                        .map(|read| read.0)
                        .err(),
                ),
                (
                    "write",
                    fs.write(handle, WriteAt::new(0, b"written").unwrap())
                        .await
                        .err(),
                ),
                ("setattr size", fs.setattr(handle, &size(0)).await.err()),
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
            .mknod(
                &root,
                &checked_entry("fifo"),
                FileType::NamedPipe,
                0o600,
                (0, 0),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        let path = temp_dir.path().join("fifo");

        let refused = [
            (
                "read",
                answer_without_opening(
                    &path,
                    fs.read(&fifo, ReadRange::clamped(0, 16), Vec::new()),
                )
                .await
                .err(),
            ),
            (
                "write",
                answer_without_opening(
                    &path,
                    fs.write(&fifo, WriteAt::new(0, b"written").unwrap()),
                )
                .await
                .err(),
            ),
            (
                "setattr size",
                answer_without_opening(&path, fs.setattr(&fifo, &size(0)))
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

        fs.setattr(&trees.handle("file").await, &mode(0o640))
            .await
            .unwrap();
        fs.setattr(&trees.handle("dir").await, &mode(0o750))
            .await
            .unwrap();
        let mode_of = |name: &str| std::fs::metadata(export.join(name)).unwrap().mode() & 0o7777;
        assert_eq!((mode_of("file"), mode_of("dir")), (0o640, 0o750));

        let links = [
            trees.link("to-file", "file").await,
            trees.link("to-dir", "dir").await,
            trees.link("out-file", &trees.outside("file")).await,
            trees.link("dangling", "nothing").await,
        ];
        let before = trees.both();
        for link in &links {
            let error = fs.setattr(link, &mode(0o600)).await.unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::InvalidInput),
                "{error:#}"
            );
        }
        // Neither the links nor what they point at.
        assert_eq!(trees.both(), before);
    }

    /// Times are set on the object the handle names, whatever its type:
    /// a link's on the link, whether it points in the export, out of it
    /// or at nothing, and never on what it points at.
    #[tokio::test]
    async fn times_are_set_on_the_object_itself_and_never_through_a_link() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let export = trees.export.path();
        let times_of = |path: &Path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            (
                (meta.atime(), meta.atime_nsec()),
                (meta.mtime(), meta.mtime_nsec()),
            )
        };
        let stamp = |seconds: i64| SetAttributes {
            atime: crate::fsal::SetTime::ClientTime(FileTime {
                seconds,
                nseconds: 1,
            }),
            mtime: crate::fsal::SetTime::ClientTime(FileTime {
                seconds: seconds + 1,
                nseconds: 2,
            }),
            ..Default::default()
        };
        let pipe = FileType::NamedPipe;
        fs.mknod(
            &trees.root,
            &checked_entry("fifo"),
            pipe,
            0o600,
            (0, 0),
            &crate::fsal::Caller::DAEMON,
        )
        .await
        .unwrap();
        let objects = [
            ("file", trees.handle("file").await),
            ("dir", trees.handle("dir").await),
            ("fifo", trees.handle("fifo").await),
            ("to-file", trees.link("to-file", "file").await),
            (
                "out-file",
                trees.link("out-file", &trees.outside("file")).await,
            ),
            ("dangling", trees.link("dangling", "nothing").await),
        ];
        let outside = trees.outside.path().join("file");
        let (file_before, outside_before) = (times_of(&export.join("file")), times_of(&outside));

        for (seconds, (name, handle)) in (100..).step_by(10).zip(&objects) {
            fs.setattr(handle, &stamp(seconds)).await.unwrap();
            let wanted = ((seconds, 1), (seconds + 1, 2));
            assert_eq!(times_of(&export.join(name)), wanted, "{name}");
        }
        // What the links point at kept their own (the file had its own
        // turn first).
        assert_eq!(times_of(&export.join("file")), ((100, 1), (101, 2)));
        assert_ne!(times_of(&export.join("file")), file_before);
        assert_eq!(times_of(&outside), outside_before);
    }

    /// A change that fails at its last step leaves what came before it set,
    /// and its error says what that was (`fsal::applied`): a time whose
    /// nanoseconds no `utimensat(2)` takes fails after the size, the mode
    /// and the owner.
    #[tokio::test]
    async fn a_change_that_fails_part_way_names_what_it_set() {
        let (fs, temp_dir) = create_test_fs();
        let path = temp_dir.path().join("file");
        std::fs::write(&path, b"0123456789").unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let set = SetAttributes {
            size: Some(4),
            mode: Some(0o600),
            uid: Some(uid),
            gid: Some(gid),
            ..Default::default()
        };
        let bad_time = SetAttributes {
            mtime: crate::fsal::SetTime::ClientTime(FileTime {
                seconds: 5,
                nseconds: 1_000_000_000,
            }),
            ..set
        };

        let error = fs.setattr(&file, &bad_time).await.unwrap_err();
        assert_eq!(kind_of(&error), Some(io::ErrorKind::InvalidInput));
        assert_eq!(crate::fsal::applied(&error), Some(set));
        // And the log, which shows the whole chain, says so too.
        let logged = format!("{error:#}");
        assert!(logged.contains("having set SetAttributes {"), "{logged}");
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!((meta.len(), meta.mode() & 0o7777), (4, 0o600));
        assert_ne!(meta.mtime(), 5);
        // One that fails at its first step set nothing.
        let error = fs.setattr(&fs.root_file_handle(), &set).await.unwrap_err();
        assert_eq!(crate::fsal::applied(&error), Some(SetAttributes::default()));
    }

    #[tokio::test]
    async fn a_second_name_goes_to_the_object_the_handle_names() {
        let trees = Trees::new();
        let fs = &trees.fs;
        let export = trees.export.path();

        // A directory gets none.
        let error = fs
            .link(
                &trees.handle("dir").await,
                &trees.root,
                &checked_entry("again"),
            )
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

            fs.link(&link, &trees.root, &checked_entry(&again))
                .await
                .unwrap();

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
            let error = fs
                .link(&file, &trees.root, &checked_entry(taken))
                .await
                .unwrap_err();
            assert_eq!(
                kind_of(&error),
                Some(io::ErrorKind::AlreadyExists),
                "{taken}: {error:#}"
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
            assert_eq!(
                crate::fsal::text_of(fs, &link).await.unwrap(),
                crate::fsal::name::checked_text(text),
                "{name}"
            );
        }

        for name in ["file", "dir"] {
            let handle = trees.handle(name).await;
            let error = crate::fsal::text_of(fs, &handle).await.unwrap_err();
            let ftype = fs.getattr(&handle).await.unwrap().ftype;
            assert_eq!(
                refusal_of(&error),
                Some(Refused::Kind(io::ErrorKind::InvalidInput, ftype)),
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
                .symlink(
                    &trees.root,
                    &checked_entry(taken),
                    &crate::fsal::name::checked_text("elsewhere"),
                    &crate::fsal::Caller::DAEMON,
                )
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
        let held = Pinned::open_for_test(&export.join("file"), Requires::RegularFile).unwrap();
        std::fs::rename(export.join("file"), export.join("moved")).unwrap();
        std::fs::write(trees.outside("file"), b"the other file").unwrap();
        std::os::unix::fs::symlink(trees.outside("file"), export.join("file")).unwrap();
        // Sections are taken where the blocking pool takes them, on a
        // thread that may wait, never on a runtime's.
        crate::fsal::durable::waiting(|| calls::set_size(&Section::of(&held).unwrap(), 3)).unwrap();
        assert_eq!(std::fs::read(export.join("moved")).unwrap(), b"con");
        assert_eq!(
            std::fs::read(trees.outside("file")).unwrap(),
            b"the other file"
        );

        // A directory gives way to a link to another directory.
        let held = Pinned::open_for_test(&export.join("dir"), Requires::Directory).unwrap();
        std::fs::rename(export.join("dir"), export.join("moved-dir")).unwrap();
        std::os::unix::fs::symlink(trees.outside("dir"), export.join("dir")).unwrap();
        crate::fsal::durable::waiting(|| {
            calls::create(
                &Section::of(&held).unwrap(),
                &EntryName::new(b"new").unwrap(),
                0o644,
                &Caller::DAEMON,
            )
        })
        .unwrap();
        assert!(export.join("moved-dir/new").exists());
        assert!(!trees.outside.path().join("dir/new").exists());
        assert_eq!(calls::names(&held), ["entry", "new", "sub"]);
    }

    // ===== The modes of new objects =====

    /// Every call that makes an object (CREATE, CREATE EXCLUSIVE, MKDIR,
    /// SYMLINK, MKNOD) ends with the mode nfsd would give it: made as the
    /// client, with no umask, by the kernel's rules (`calls`, "The mode of
    /// a new object"). Set-id bits the client asked for are given to the
    /// object, which is the client's; `mkdir(2)` drops them and a set-gid parent gives
    /// its set-gid; EXCLUSIVE makes mode 0. Under a restrictive and a
    /// permissive inherited umask, in a child that, like the daemon, has
    /// cleared it first (`startup::clear_umask`); each child is started
    /// under its umask (`test_children::under_umasks`): this process's
    /// umask is not changed.
    #[test]
    fn every_new_object_has_the_mode_nfsd_gives_it_under_any_umask() {
        let Some(mask) = crate::test_children::under_umasks(&["077", "000"]) else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (fs, temp_dir) = create_test_fs();
            let at = |name: &str| temp_dir.path().join(name);
            std::fs::set_permissions(temp_dir.path(), PermissionsExt::from_mode(0o777)).unwrap();
            std::fs::create_dir(at("sgid")).unwrap();
            std::fs::set_permissions(at("sgid"), PermissionsExt::from_mode(0o2777)).unwrap();
            let root = fs.root_file_handle();
            let sgid = fs.lookup(&root, &checked_lookup("sgid")).await.unwrap();
            // Made as nobody, as a squashed client's objects are; a device
            // as the superuser, who alone may make one.
            let nobody = &Caller::client(65534, 65534, Vec::new());
            let superuser = &Caller::client(0, 0, Vec::new());
            let mode_of = |name: &str| std::fs::symlink_metadata(at(name)).unwrap().mode() & 0o7777;
            let mut seen = Vec::new();

            for (name, mode) in [("file", 0o666), ("suid", 0o4755), ("sgid-file", 0o2755)] {
                fs.create(&root, &checked_entry(name), mode, nobody)
                    .await
                    .unwrap();
                seen.push(("CREATE", name, mode_of(name), mode));
            }

            fs.create_exclusive(&root, &checked_entry("exclusive"), nobody, [7; 8])
                .await
                .unwrap();
            seen.push(("CREATE EXCLUSIVE", "exclusive", mode_of("exclusive"), 0));

            // (where, name, its path, mode asked, what mkdir(2) gives)
            for (dir, name, path, mode, gives) in [
                (&root, "dir", "dir", 0o777, 0o777),
                (&root, "sticky", "sticky", 0o1777, 0o1777),
                (&root, "set-id-asked", "set-id-asked", 0o6755, 0o755),
                (&sgid, "in-sgid", "sgid/in-sgid", 0o755, 0o2755),
            ] {
                fs.mkdir(dir, &checked_entry(name), mode, nobody)
                    .await
                    .unwrap();
                seen.push(("MKDIR", path, mode_of(path), gives));
            }

            fs.symlink(
                &root,
                &checked_entry("link"),
                &crate::fsal::name::checked_text("file"),
                nobody,
            )
            .await
            .unwrap();
            // A symbolic link's own mode is always 0777 on Linux.
            seen.push(("SYMLINK", "link", mode_of("link"), 0o777));

            let mut nodes = vec![
                ("fifo", FileType::NamedPipe, 0o666),
                ("suid-fifo", FileType::NamedPipe, 0o4666),
            ];
            if running_as_root() {
                nodes.extend([
                    ("chr", FileType::CharDevice, 0o660),
                    ("blk", FileType::BlockDevice, 0o660),
                ]);
            }
            for (name, kind, mode) in nodes {
                let made_as = if kind == FileType::NamedPipe {
                    nobody
                } else {
                    superuser
                };
                fs.mknod(&root, &checked_entry(name), kind, mode, (1, 3), made_as)
                    .await
                    .unwrap();
                seen.push(("MKNOD", name, mode_of(name), mode));
            }

            let wrong: Vec<_> = seen
                .iter()
                .filter(|(_, _, got, gives)| got != gives)
                .map(|(call, name, got, gives)| format!("{call} {name}: {got:o}, not {gives:o}"))
                .collect();
            assert!(wrong.is_empty(), "under umask {mask:03o}: {wrong:?}");
        });
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::WithoutChown,
    /// A daemon that cannot change an owner (no `CAP_CHOWN`) makes its
    /// clients' objects all the same: each is made as its caller, and
    /// nothing is given after. A file and a FIFO asked for 04755 and
    /// 04644 are the client's, with those modes.
    fn a_daemon_without_cap_chown_makes_objects_that_are_their_callers(_alone) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (fs, temp_dir) = create_test_fs();
            std::fs::set_permissions(temp_dir.path(), PermissionsExt::from_mode(0o777)).unwrap();
            let root = fs.root_file_handle();
            let nobody = &Caller::client(65534, 65533, Vec::new());
            fs.create(&root, &checked_entry("file"), 0o4755, nobody)
                .await
                .unwrap();
            fs.mknod(
                &root,
                &checked_entry("fifo"),
                FileType::NamedPipe,
                0o4644,
                (0, 0),
                nobody,
            )
            .await
            .unwrap();
            for (name, mode) in [("file", 0o4755), ("fifo", 0o4644)] {
                let meta = std::fs::symlink_metadata(temp_dir.path().join(name)).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (65534, 65533), "{name}");
                assert_eq!(meta.mode() & 0o7777, mode, "{name}");
            }
        });
    }
    }

    // ===== Where /proc does not lead to the object =====

    /// The variable that tells a test it is the child of itself, and which
    /// directory to make its root.
    const JAIL: &str = "ARCTICWOLF_TEST_JAIL";

    /// Run the calling test again in a process of its own, which is to
    /// make `jail` its root directory: what that does to a process must
    /// not happen to the one the other tests run in. The child finds
    /// `jail` in its environment and takes the other branch of the same
    /// test.
    fn in_a_process_of_its_own(jail: &Path) {
        crate::test_children::rerun(
            crate::test_children::Setup::Plain,
            &[(JAIL, jail.as_os_str())],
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
            in_a_process_of_its_own(jail.path());
            return;
        };

        // The child: a root directory with an export in it and no /proc.
        std::os::unix::fs::chroot(&jail).unwrap();
        std::env::set_current_dir("/").unwrap();
        assert!(!Path::new("/proc").exists());

        let error = LocalFilesystem::new("/export", 1, crate::fsal::HandleKey::for_test())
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
            in_a_process_of_its_own(jail.path());
            return;
        };

        std::os::unix::fs::chroot(&jail).unwrap();
        std::env::set_current_dir("/").unwrap();

        let error = LocalFilesystem::new("/export", 1, crate::fsal::HandleKey::for_test())
            .err()
            .expect("an export was built on a /proc that leads elsewhere");

        let said = format!("{error:#}");
        assert!(said.contains("needs /proc"), "{said}");
        assert!(
            said.contains("is not the object it was opened for"),
            "{said}"
        );
    }

    /// `..` of a directory moved out of the export is refused even where
    /// the walk up from it meets the top of the filesystem tree it can
    /// see without leaving its filesystem: in a process whose root
    /// directory is on the export's filesystem, `..` of that root is the
    /// root itself.
    #[test]
    fn a_directory_moved_out_is_refused_its_parent_at_the_top() {
        let Some(jail) = std::env::var_os(JAIL) else {
            if !running_as_root() {
                eprintln!("skipping: needs root to change the root directory");
                return;
            }
            let jail = TempDir::new().unwrap();
            std::fs::create_dir_all(jail.path().join("export/dir")).unwrap();
            in_a_process_of_its_own(jail.path());
            return;
        };

        // The child: the export is built while /proc is there, then the
        // root directory is the jail, on the same filesystem.
        let jail = PathBuf::from(jail);
        let fs = LocalFilesystem::new(jail.join("export"), 1, crate::fsal::HandleKey::for_test())
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let root = fs.root_file_handle();
        let dir = runtime
            .block_on(fs.lookup(&root, &checked_lookup("dir")))
            .unwrap();
        std::os::unix::fs::chroot(&jail).unwrap();
        std::env::set_current_dir("/").unwrap();
        std::fs::rename("/export/dir", "/dir").unwrap();

        // On a thread of its own, so that a walk up that never ends fails
        // the test instead of hanging it.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let up = runtime.block_on(fs.lookup(&dir, &checked_lookup("..")));
            let _ = sender.send(up.map_err(|error| crate::fsal::boundary(&error)));
        });
        let answer = receiver
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the walk up from the directory did not end");
        assert_eq!(
            answer.err(),
            Some(Some(crate::fsal::Boundary::OutsideExport))
        );
    }

    // ===== What stands at the path once the object is held =====

    pub(super) use crate::fsal::faulty::operation_after;
    use crate::fsal::faulty::{Making, Op, make_as};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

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
            | Op::RenameChecked
            | Op::Symlink
            | Op::Mknod
            | Op::LookupChecked
            | Op::RemoveChecked
            | Op::RmdirChecked
            | Op::CreateChecked
            | Op::MkdirChecked
            | Op::SymlinkChecked
            | Op::MknodChecked => Held::Dir,
            Op::Link | Op::LinkChecked if second => Held::Dir,
            Op::Readlink => Held::Link,
            Op::Link
            | Op::LinkChecked
            | Op::Getattr
            | Op::Look
            | Op::Read
            | Op::Write
            | Op::Setattr
            | Op::SetattrChecked
            | Op::Commit
            | Op::FsStats
            | Op::ReadChecked
            | Op::WriteChecked
            | Op::CommitChecked => Held::File,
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
        /// The export root, as the backend has it: its canonical path.
        root_path: PathBuf,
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

            let fs = LocalFilesystem::new(e, 1, crate::fsal::HandleKey::for_test()).unwrap();
            let root = fs.root_file_handle();
            Self {
                file: fs.lookup(&root, &checked_lookup("file")).await.unwrap(),
                dir: fs.lookup(&root, &checked_lookup("dir")).await.unwrap(),
                link: fs.lookup(&root, &checked_lookup("link")).await.unwrap(),
                spare: fs.lookup(&root, &checked_lookup("spare")).await.unwrap(),
                root,
                fs,
                root_path: e.canonicalize().unwrap(),
                _export: export,
                outside,
            }
        }

        /// The path the handle of `held` stands for.
        fn path_of(&self, held: Held) -> PathBuf {
            self.root_path.join(match held {
                Held::File => "file",
                Held::Dir => "dir",
                Held::Link => "link",
            })
        }

        fn path_of_decoy(&self, held: Held, decoy: Decoy) -> PathBuf {
            self.root_path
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
            // Every directory is walked once: a LOOKUP that gave a
            // directory's own handle, or one walked already, for an entry
            // would walk this in circles, and fails here at once instead.
            let mut walked = std::collections::BTreeSet::new();
            while let Some((dir, path)) = pending.pop() {
                assert!(walked.insert(dir.clone()), "{path:?} walked twice");
                let looking = collect::Collector::looking(1000);
                let listing = listing::list(&self.fs, &dir, DirCookie::START, looking);
                for entry in listing.await.unwrap().sink.seen {
                    // `.` and `..`, which LOOKUP takes, would walk this
                    // in circles.
                    if entry.which != Which::Entry {
                        continue;
                    }
                    // Every entry has one, a link out of the export too.
                    let found = self
                        .fs
                        .lookup(&dir, &checked_lookup(&entry.name()))
                        .await
                        .unwrap();
                    let name = path.join(entry.name());
                    if found == *handle {
                        names.push(name.clone());
                    }
                    let looked = entry.looked.unwrap().unwrap();
                    assert_eq!(looked.handle, found, "{name:?}");
                    if looked.attributes.ftype == FileType::Directory {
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
            let handle = |found: Result<FileHandle>| found.map(Answer::Gave);
            let made = |made: Result<Durable<FileHandle>>| {
                made.map(|made| Answer::Gave(made.into_inner()))
            };
            let done =
                |result: Result<Durable<()>>| result.map(|_| Answer::Said("done".to_string()));
            let said = |result: Result<String>| result.map(Answer::Said);
            let pipe = FileType::NamedPipe;
            let outcome = match op {
                Op::Lookup => handle(fs.lookup(dir, &checked_lookup("held-only")).await),
                Op::LookupChecked => {
                    let gate = Gate::without_permission(Requires::Directory, false);
                    let name = checked_lookup("held-only");
                    let looked = fs.lookup_checked(dir, gate, &name);
                    let looked = looked
                        .await
                        .map(|checked| checked.done.map(|found| found.0));
                    handle(unchecked(looked))
                }
                Op::Look => said(
                    fs.look(file, &Gate::without_permission(Requires::Any, false))
                        .await
                        .map(|(is, _)| format!("{:?} {:o}", is.ftype, is.mode)),
                ),
                Op::Getattr => said(fs.getattr(file).await.map(|is| {
                    let whose = format!("{}:{}", is.uid, is.gid);
                    format!(
                        "{:?} {:o} {} bytes x{} {whose}",
                        is.ftype, is.mode, is.size, is.nlink
                    )
                })),
                Op::Read => said(
                    fs.read(file, ReadRange::clamped(0, 4096), Vec::new())
                        .await
                        .map(|read| read.0)
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
                ),
                Op::Readdir => said(
                    collect::names(fs, dir)
                        .await
                        .map(|names| format!("{names:?}")),
                ),
                Op::Write => said(
                    fs.write(file, WriteAt::new(4, b"WRITTEN").unwrap())
                        .await
                        .map(|written| format!("{} bytes", written.count())),
                ),
                Op::Setattr | Op::SetattrChecked => {
                    // Someone else when that can be done, which takes root.
                    let (uid, gid) = if running_as_root() {
                        (1234, 1234)
                    } else {
                        (
                            nix::unistd::geteuid().as_raw(),
                            nix::unistd::getegid().as_raw(),
                        )
                    };
                    let attrs = SetAttributes {
                        mode: Some(0o640),
                        uid: Some(uid),
                        gid: Some(gid),
                        size: Some(3),
                        atime: crate::fsal::SetTime::ServerTime,
                        mtime: crate::fsal::SetTime::ClientTime(FileTime {
                            seconds: 1_000_000,
                            nseconds: 0,
                        }),
                    };
                    done(crate::fsal::faulty::setattr_as(op, fs, file, &attrs).await)
                }
                Op::Create | Op::CreateChecked => {
                    made(make_as(op, fs, dir, &checked_entry("new"), Making::File(0o644)).await)
                }
                Op::CreateExclusive => made(
                    fs.create_exclusive(
                        dir,
                        &checked_entry("new"),
                        &crate::fsal::Caller::DAEMON,
                        [7; 8],
                    )
                    .await,
                ),
                Op::Remove | Op::RemoveChecked => done(
                    crate::fsal::faulty::take_away_as(op, fs, dir, &checked_entry("entry")).await,
                ),
                Op::Mkdir | Op::MkdirChecked => made(
                    make_as(op, fs, dir, &checked_entry("new"), Making::Directory(0o755)).await,
                ),
                Op::Rmdir | Op::RmdirChecked => done(
                    crate::fsal::faulty::take_away_as(op, fs, dir, &checked_entry("sub")).await,
                ),
                Op::Rename | Op::RenameChecked if second => done(
                    crate::fsal::faulty::rename_as(
                        op,
                        fs,
                        (root, &checked_entry("spare")),
                        (dir, &checked_entry("new")),
                    )
                    .await,
                ),
                Op::Rename | Op::RenameChecked => done(
                    crate::fsal::faulty::rename_as(
                        op,
                        fs,
                        (dir, &checked_entry("entry")),
                        (root, &checked_entry("new")),
                    )
                    .await,
                ),
                Op::Symlink | Op::SymlinkChecked => made(
                    make_as(
                        op,
                        fs,
                        dir,
                        &checked_entry("new"),
                        Making::Symlink("anywhere"),
                    )
                    .await,
                ),
                Op::Readlink => said(
                    crate::fsal::text_of(fs, &self.link)
                        .await
                        .map(|text| text.to_string()),
                ),
                Op::Link | Op::LinkChecked if second => made(
                    crate::fsal::faulty::link_as(op, fs, &self.spare, dir, &checked_entry("new"))
                        .await,
                ),
                Op::Link | Op::LinkChecked => made(
                    crate::fsal::faulty::link_as(op, fs, file, root, &checked_entry("new")).await,
                ),
                Op::Commit => said(fs.commit(file, 0, 0).await.map(|_| "done".to_string())),
                Op::ReadChecked => said(
                    unchecked(
                        fs.read_checked(file, any_file(), ReadRange::clamped(0, 4096), Vec::new())
                            .await,
                    )
                    .map(|read| String::from_utf8_lossy(&read.0).into_owned()),
                ),
                Op::WriteChecked => said(
                    unchecked(
                        fs.write_checked(file, any_file(), WriteAt::new(4, b"WRITTEN").unwrap())
                            .await,
                    )
                    .map(|written| format!("{} bytes", written.count())),
                ),
                Op::CommitChecked => said(
                    unchecked(
                        fs.commit_checked(file, any_file(), 0, 0)
                            .await
                            .map(|checked| checked.done),
                    )
                    .map(|_| "done".to_string()),
                ),
                Op::Mknod | Op::MknodChecked => made(
                    make_as(
                        op,
                        fs,
                        dir,
                        &checked_entry("new"),
                        Making::Node(pipe, 0o644, (0, 0)),
                    )
                    .await,
                ),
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
            self.tree(&self.root_path)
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
        let outside = stage.outside_tree();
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
        // Every operation, whatever is put at the path: no operation looks
        // at the path of what it holds any more, so none refuses because
        // the path leads out of the export.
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
                if second
                    && !matches!(
                        op,
                        Op::Rename | Op::RenameChecked | Op::Link | Op::LinkChecked
                    )
                {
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

        // Thirty-two operations, four of them with two handles.
        assert_eq!(cases, 36);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    /// The kernel's scheme, issuing its root handle in a format no
    /// `Format` lists: a second scheme that was not registered.
    struct Unlisted(KernelHandles);

    impl HandleScheme for Unlisted {
        fn root(&self) -> FileHandle {
            let mut root = self.0.root();
            root[handle_layout::VERSION_AT] = 9;
            root
        }
        fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened> {
            self.0.open(handle, requires)
        }
        fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
            self.0.check(handle)
        }
        fn lock_key(&self, handle: &FileHandle) -> Result<Vec<u8>, HandleError> {
            self.0.lock_key(handle)
        }
        fn reached(&self, reached: handles::Reached) -> io::Result<Pinned> {
            self.0.reached(reached)
        }
        fn parent(&self, dir: &Pinned) -> io::Result<Pinned> {
            self.0.parent(dir)
        }
        fn is_root(&self, dir: &Pinned) -> bool {
            self.0.is_root(dir)
        }
        fn handle(&self, object: &Pinned) -> io::Result<FileHandle> {
            self.0.handle(object)
        }
        fn changed(&self, change: Change) -> io::Result<()> {
            self.0.changed(change)
        }
        fn volume(&self) -> String {
            self.0.volume()
        }
        fn filesystem(&self) -> Option<Vec<u8>> {
            None
        }
        fn fsids(&self) -> handles::fsid::Fsids {
            self.0.fsids()
        }

        fn volume_warning(&self) -> Option<String> {
            self.0.volume_warning()
        }
    }

    use crate::fsal::handle as handle_layout;

    /// An export whose scheme issues handles of a format the FSAL does
    /// not list is refused when it is built, saying so: the router would
    /// refuse every one of its handles as malformed.
    #[test]
    fn a_scheme_of_an_unlisted_format_cannot_serve() {
        let export = TempDir::new().unwrap();
        let refused = LocalFilesystem::with_handles(export.path(), |root| {
            let scheme: Arc<dyn HandleScheme> = Arc::new(Unlisted(KernelHandles::new(
                1,
                root,
                crate::fsal::HandleKey::for_test(),
            )?));
            Ok(scheme)
        })
        .err()
        .unwrap();
        let said = refused.to_string();
        assert!(said.contains("is of no format listed"), "{said}");
        assert!(said.contains("format version 9"), "{said}");
    }

    /// The kernel's scheme, sharing as the export root's descriptor one of
    /// a regular file, where no unnamed file can be made (ENOTDIR): the
    /// seam for a filesystem without `O_TMPFILE` (EOPNOTSUPP), as none the
    /// tests can make, and serve, lacks it.
    struct NoTmpfile(KernelHandles, Arc<std::os::fd::OwnedFd>);

    impl HandleScheme for NoTmpfile {
        fn root(&self) -> FileHandle {
            self.0.root()
        }
        fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened> {
            self.0.open(handle, requires)
        }
        fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
            self.0.check(handle)
        }
        fn lock_key(&self, handle: &FileHandle) -> Result<Vec<u8>, HandleError> {
            self.0.lock_key(handle)
        }
        fn reached(&self, reached: handles::Reached) -> io::Result<Pinned> {
            self.0.reached(reached)
        }
        fn parent(&self, dir: &Pinned) -> io::Result<Pinned> {
            self.0.parent(dir)
        }
        fn is_root(&self, dir: &Pinned) -> bool {
            self.0.is_root(dir)
        }
        fn handle(&self, object: &Pinned) -> io::Result<FileHandle> {
            self.0.handle(object)
        }
        fn changed(&self, change: Change) -> io::Result<()> {
            self.0.changed(change)
        }
        fn volume(&self) -> String {
            self.0.volume()
        }
        fn filesystem(&self) -> Option<Vec<u8>> {
            None
        }
        fn fsids(&self) -> handles::fsid::Fsids {
            self.0.fsids()
        }

        fn volume_warning(&self) -> Option<String> {
            self.0.volume_warning()
        }
        fn held_root(&self) -> Option<Arc<std::os::fd::OwnedFd>> {
            Some(Arc::clone(&self.1))
        }
    }

    /// An export where no canary can be made, for anything but a
    /// read-only mount or want of room, is refused when it is made, saying
    /// why: every change would be made there and answered an error.
    #[test]
    fn an_export_where_no_canary_can_be_made_is_refused() {
        let export = TempDir::new().unwrap();
        let file = export.path().join("not-a-directory");
        std::fs::write(&file, b"").unwrap();
        let held = Arc::new(std::os::fd::OwnedFd::from(
            std::fs::File::open(&file).unwrap(),
        ));
        let refused = LocalFilesystem::with_handles(export.path(), |root| {
            let kernel = KernelHandles::new(1, root, crate::fsal::HandleKey::for_test())?;
            let scheme: Arc<dyn HandleScheme> = Arc::new(NoTmpfile(kernel, held));
            Ok(scheme)
        })
        .err()
        .unwrap();
        let said = format!("{refused:#}");
        assert!(
            said.contains("no unnamed file (O_TMPFILE) can be made in its root"),
            "{said}"
        );
        assert!(said.contains("Not a directory"), "{said}");
    }
}

/// [`DESCRIPTORS_PER_REQUEST`] held to: every operation of the backend
/// works with that many descriptors free, in the form of it that holds the
/// most, and LOOKUP of `..`, which holds the most, fails with one fewer.
/// The operations come from `faulty::Op` through a match with no
/// catch-all, so an operation added to the backend is one this test does
/// not compile without; a change that makes one hold more fails here.
#[cfg(test)]
pub(crate) mod descriptors_per_request {
    use super::*;
    use crate::fsal::SetTime;
    use crate::fsal::faulty::{Op, operation_after};
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{any_file, unchecked};

    /// Lowers this process's soft descriptor limit so that exactly `free`
    /// more descriptors can be opened; the limit as it was.
    pub(crate) fn leave_free(free: usize) -> libc::rlimit {
        // SAFETY: F_GETFD only asks whether a descriptor is open.
        let is_open = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
        let mut numbers = (0..).filter(|fd| !is_open(*fd));
        let last_free = numbers.nth(free - 1).unwrap();
        let mut was = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `was` is a valid rlimit for getrlimit to fill in.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
        let lowered = libc::rlimit {
            rlim_cur: last_free as u64 + 1,
            rlim_max: was.rlim_max,
        };
        // SAFETY: a valid rlimit, for this process, which runs this test
        // alone.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
        was
    }

    pub(crate) fn restore(was: libc::rlimit) {
        // SAFETY: the limit as it was.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
    }

    /// The gate of the daemon making an entry: this process, which asks
    /// no permission but search.
    pub(super) fn daemon_making() -> Gate {
        Gate {
            kind: Requires::Directory,
            read_only: false,
            who: crate::fsal::Identity::new(
                nix::unistd::geteuid().as_raw(),
                nix::unistd::getegid().as_raw(),
                [],
            ),
            want: crate::fsal::Want::Nothing,
        }
    }

    /// Times a client sets, and nothing else.
    pub(super) fn client_times() -> SetAttributes {
        let time = SetTime::ClientTime(FileTime {
            seconds: 1_000_000,
            nseconds: 0,
        });
        SetAttributes {
            atime: time,
            mtime: time,
            ..SetAttributes::default()
        }
    }

    /// A creating checked call's answer, as an error when it made nothing
    /// or set less than it was sent.
    pub(super) fn made(answer: Result<Changed<Durable<Made>>, Stopped>) -> Result<()> {
        let made = unchecked(answer.map(|changed| changed.done))?;
        anyhow::ensure!(made.not_set.is_none(), "not set: {:?}", made.not_set);
        Ok(())
    }

    /// An export to run every operation in, and the handles they need.
    struct Stage {
        _export: tempfile::TempDir,
        fs: LocalFilesystem,
        root: FileHandle,
        /// `a/b/c`, three directories down, for LOOKUP of `..`.
        deep: FileHandle,
        /// `a/b`, its parent.
        parent: FileHandle,
        dir: FileHandle,
        file: FileHandle,
        link: FileHandle,
    }

    impl Stage {
        async fn new() -> Self {
            let export = tempfile::TempDir::new().unwrap();
            let path = export.path();
            std::fs::create_dir_all(path.join("a/b/c")).unwrap();
            std::fs::create_dir(path.join("d")).unwrap();
            std::fs::create_dir(path.join("d/empty")).unwrap();
            std::fs::create_dir(path.join("d/empty-checked")).unwrap();
            std::fs::write(path.join("d/f"), b"data").unwrap();
            std::fs::write(path.join("d/gone"), b"").unwrap();
            std::fs::write(path.join("d/gone-checked"), b"").unwrap();
            std::fs::write(path.join("taken"), b"replaced").unwrap();
            std::fs::write(path.join("taken-checked"), b"replaced").unwrap();
            std::os::unix::fs::symlink("f", path.join("d/l")).unwrap();
            let fs = LocalFilesystem::new(path, 1, crate::fsal::HandleKey::for_test()).unwrap();
            let root = fs.root_file_handle();
            let a = fs.lookup(&root, &checked_lookup("a")).await.unwrap();
            let parent = fs.lookup(&a, &checked_lookup("b")).await.unwrap();
            let deep = fs.lookup(&parent, &checked_lookup("c")).await.unwrap();
            let dir = fs.lookup(&root, &checked_lookup("d")).await.unwrap();
            let file = fs.lookup(&dir, &checked_lookup("f")).await.unwrap();
            let link = fs.lookup(&dir, &checked_lookup("l")).await.unwrap();
            // The blocking pool's thread, started before any limit.
            fs.getattr(&root).await.unwrap();
            Self {
                _export: export,
                fs,
                root,
                deep,
                parent,
                dir,
                file,
                link,
            }
        }

        /// `op`, in the form of it that holds the most descriptors.
        async fn perform(&self, op: Op) -> Result<()> {
            let (fs, dir, file) = (&self.fs, &self.dir, &self.file);
            let entry = checked_entry;
            match op {
                Op::Lookup => {
                    let up = fs.lookup(&self.deep, &checked_lookup("..")).await?;
                    anyhow::ensure!(up == self.parent, "LOOKUP .. gave another directory");
                }
                Op::Getattr => {
                    fs.getattr(file).await?;
                }
                Op::Look => {
                    fs.look(file, &Gate::without_permission(Requires::Any, false))
                        .await?;
                }
                Op::Read => {
                    fs.read(file, ReadRange::clamped(0, 4), Vec::new())
                        .await
                        .map(|read| read.0)?;
                }
                Op::Readdir => {
                    // Every entry looked at: the directory held, opened
                    // to be read, and the entry held, three at once.
                    let looked = looking(fs, dir).await?;
                    anyhow::ensure!(
                        looked.looks_failed == 0 && looked.sink.seen.len() > 2,
                        "READDIR: {} looks failed of {} entries",
                        looked.looks_failed,
                        looked.sink.seen.len()
                    );
                    for entry in &looked.sink.seen {
                        let given = matches!(entry.looked, Some(Ok(_)));
                        anyhow::ensure!(
                            given == (entry.which != Which::Parent),
                            "READDIR: the look at {} gave {:?}",
                            entry.name(),
                            entry.looked
                        );
                    }
                }
                Op::Write => {
                    fs.write(file, WriteAt::new(0, b"DATA").unwrap()).await?;
                }
                Op::Setattr | Op::SetattrChecked => {
                    let every = SetAttributes {
                        mode: Some(0o640),
                        uid: Some(nix::unistd::geteuid().as_raw()),
                        gid: Some(nix::unistd::getegid().as_raw()),
                        size: Some(2),
                        atime: SetTime::ServerTime,
                        mtime: SetTime::ServerTime,
                    };
                    crate::fsal::faulty::setattr_as(op, fs, file, &every).await?;
                }
                Op::Create => {
                    fs.create(dir, &entry("new"), 0o644, &crate::fsal::Caller::DAEMON)
                        .await?;
                }
                Op::CreateExclusive => {
                    fs.create_exclusive(dir, &entry("excl"), &crate::fsal::Caller::DAEMON, [7; 8])
                        .await?;
                }
                Op::Remove | Op::RemoveChecked => {
                    // An entry of its own for each, the stage being one.
                    let gone = if op == Op::Remove {
                        "gone"
                    } else {
                        "gone-checked"
                    };
                    crate::fsal::faulty::take_away_as(op, fs, dir, &entry(gone)).await?;
                }
                Op::Mkdir => {
                    fs.mkdir(dir, &entry("sub"), 0o755, &crate::fsal::Caller::DAEMON)
                        .await?;
                }
                Op::Rmdir | Op::RmdirChecked => {
                    let empty = if op == Op::Rmdir {
                        "empty"
                    } else {
                        "empty-checked"
                    };
                    crate::fsal::faulty::take_away_as(op, fs, dir, &entry(empty)).await?;
                }
                Op::Rename | Op::RenameChecked => {
                    // Between two directories, onto a name that is taken
                    // by a file kept open: the entry replaced is held
                    // across the call, beside the two directories.
                    let name = if op == Op::Rename {
                        "taken"
                    } else {
                        "taken-checked"
                    };
                    let taken = fs.lookup(&self.root, &checked_lookup(name)).await?;
                    fs.read(&taken, ReadRange::clamped(0, 4), Vec::new())
                        .await
                        .map(|read| read.0)?;
                    let (f, taken) = (entry("f"), entry(name));
                    crate::fsal::faulty::rename_as(op, fs, (dir, &f), (&self.root, &taken)).await?;
                    crate::fsal::faulty::rename_as(op, fs, (&self.root, &taken), (dir, &f)).await?;
                }
                Op::Symlink => {
                    fs.symlink(
                        dir,
                        &entry("sym"),
                        &crate::fsal::name::checked_text("f"),
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await?;
                }
                Op::Readlink => {
                    crate::fsal::text_of(fs, &self.link).await?;
                }
                Op::Link | Op::LinkChecked => {
                    crate::fsal::faulty::link_as(
                        op,
                        fs,
                        file,
                        &self.root,
                        &entry(if op == Op::Link {
                            "second"
                        } else {
                            "second-checked"
                        }),
                    )
                    .await?;
                }
                Op::Commit => {
                    fs.commit(file, 0, 0).await?;
                }
                Op::ReadChecked => {
                    let range = ReadRange::clamped(0, 4);
                    unchecked(fs.read_checked(file, any_file(), range, Vec::new()).await)?;
                }
                Op::WriteChecked => {
                    let at = WriteAt::new(0, b"DATA").unwrap();
                    unchecked(fs.write_checked(file, any_file(), at).await)?;
                }
                Op::CommitChecked => {
                    fs.commit_checked(file, any_file(), 0, 0).await?.done?;
                }
                Op::LookupChecked => {
                    let gate = Gate::without_permission(Requires::Directory, false);
                    fs.lookup_checked(dir, gate, &checked_lookup("f"))
                        .await?
                        .done?;
                }
                Op::Mknod => {
                    let fifo = FileType::NamedPipe;
                    fs.mknod(
                        dir,
                        &entry("fifo"),
                        fifo,
                        0o644,
                        (0, 0),
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await?;
                }
                // The creating checked calls with the rest set: the
                // directory, the new object, and for what cannot be synced
                // by itself the export root, all held at once; CREATE also
                // a regular file found at its name, its size set, and
                // EXCLUSIVE's retransmission, its verifier asked of the
                // file held.
                Op::CreateChecked => {
                    use crate::fsal::CreateHow::{Exclusive, Unchecked};
                    let gate = daemon_making;
                    let sent = SetAttributes {
                        size: Some(1),
                        ..client_times()
                    };
                    made(
                        fs.create_checked(dir, gate(), &entry("new-c"), Unchecked(sent))
                            .await,
                    )?;
                    made(
                        fs.create_checked(dir, gate(), &entry("f"), Unchecked(sent))
                            .await,
                    )?;
                    for _ in 0..2 {
                        let how = Exclusive([7; 8]);
                        made(fs.create_checked(dir, gate(), &entry("excl-c"), how).await)?;
                    }
                }
                Op::MkdirChecked => {
                    let sent = client_times();
                    made(
                        fs.mkdir_checked(dir, daemon_making(), &entry("sub-c"), sent)
                            .await,
                    )?;
                }
                Op::SymlinkChecked => {
                    let (name, sent) = (entry("sym-c"), client_times());
                    made(
                        fs.symlink_checked(
                            dir,
                            daemon_making(),
                            &name,
                            &crate::fsal::name::checked_text("f"),
                            sent,
                        )
                        .await,
                    )?;
                }
                Op::MknodChecked => {
                    let (name, sent) = (entry("fifo-c"), client_times());
                    let node = (FileType::NamedPipe, (0, 0));
                    made(
                        fs.mknod_checked(dir, daemon_making(), &name, node, sent)
                            .await,
                    )?;
                }
                Op::FsStats => {
                    fs.fs_stats(dir).await?;
                }
            }
            Ok(())
        }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// [`DESCRIPTORS_PER_EXPORT`] held to, as the connection budget counts
    /// it: an export made holds that many descriptors more (its root and
    /// its canary, made with it), none to come, as many after a change,
    /// and none once it is gone.
    fn an_export_holds_descriptors_per_export(_alone) {
        let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let export = tempfile::TempDir::new().unwrap();
        let before = count();
        let fs = LocalFilesystem::new(export.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        assert_eq!(count() - before, DESCRIPTORS_PER_EXPORT);
        assert_eq!(fs.descriptors_to_come(), 0);
        let root = fs.root_file_handle();
        let made = runtime.block_on(fs.create(&root, &checked_entry("new"), 0o644, &crate::fsal::Caller::DAEMON));
        assert!(made.is_ok(), "{:#}", made.err().unwrap());
        assert_eq!(count() - before, DESCRIPTORS_PER_EXPORT);
        drop(fs);
        assert_eq!(count(), before);
    }
    }

    /// The directory `dir` listed whole, every entry looked at.
    async fn looking(
        fs: &LocalFilesystem,
        dir: &FileHandle,
    ) -> Result<Listing<crate::fsal::listing::collect::Collector>> {
        use crate::fsal::listing::collect::Collector;
        crate::fsal::listing::list(fs, dir, DirCookie::START, Collector::looking(100)).await
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A listing whose looks fail goes on, each entry given without what
    /// the look was for, and says how many failed: with the two
    /// descriptors a listing takes for the directory and none for an
    /// entry, every look at an entry fails, and is counted; `.` needs
    /// none, and `..` is not looked at. With a third, none fails. With
    /// one, the directory cannot be read at all.
    fn a_look_that_fails_is_counted_and_the_listing_goes_on(_alone) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stage = Stage::new().await;
            let with = |free: usize| {
                let stage = &stage;
                async move {
                    let was = leave_free(free);
                    let looked = looking(&stage.fs, &stage.dir).await;
                    restore(was);
                    looked
                }
            };
            assert!(with(1).await.is_err());

            let short = with(2).await.unwrap();
            assert_eq!(short.ended, Ended::EndOfDirectory);
            assert_eq!(short.sink.seen.len(), 8);
            assert_eq!(short.looks_failed, 6);
            for entry in &short.sink.seen {
                let looked = entry.looked.as_ref().unwrap();
                match entry.which {
                    Which::Itself => assert!(looked.is_ok()),
                    Which::Parent => assert!(matches!(looked, Err(NotLooked::Parent))),
                    Which::Entry => {
                        assert!(matches!(looked, Err(NotLooked::Failed(_))), "{looked:?}");
                    }
                }
            }

            let enough = with(3).await.unwrap();
            assert_eq!(enough.looks_failed, 0);
            let given = |entry: &crate::fsal::listing::collect::Seen| {
                matches!(entry.looked, Some(Ok(_)))
            };
            assert_eq!(enough.sink.seen.iter().filter(|entry| given(entry)).count(), 7);
        });
    }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The files kept open are never more than their bound, which is what
    /// the connection budget counts for them
    /// (`crate::startup::connection_budget`): with more files read and
    /// written than the bound, the process holds exactly the bound's
    /// descriptors more. And with the table full, a request still needs no
    /// more than [`DESCRIPTORS_PER_REQUEST`] beside it: every operation is
    /// served with that many free, READ and WRITE of files not kept yet,
    /// which take a place from another, among them.
    fn the_files_kept_open_hold_their_bound_and_no_more(_alone) {
        const BOUND: usize = 4;
        let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let export = tempfile::TempDir::new().unwrap();
            let shared = Shared::keeping(BOUND);
            assert_eq!(shared.open_files(), BOUND);
            let key = crate::fsal::HandleKey::for_test();
            let fs = LocalFilesystem::sharing(export.path(), 1, key, &shared).unwrap();
            let root = fs.root_file_handle();
            let mut files = Vec::new();
            for name in 0..3 * BOUND {
                std::fs::write(export.path().join(name.to_string()), b"data").unwrap();
                let name = name.to_string();
                files.push(fs.lookup(&root, &checked_lookup(&name)).await.unwrap());
            }
            let before = count();
            for (number, file) in files.iter().enumerate() {
                if number % 2 == 0 {
                    fs.read(file, ReadRange::clamped(0, 4), Vec::new()).await.map(|read| read.0).unwrap();
                } else {
                    fs.write(file, WriteAt::new(0, b"DATA").unwrap()).await.unwrap();
                }
                assert!(count() <= before + BOUND, "{} more", count() - before);
            }
            assert_eq!(count(), before + BOUND);
            assert_eq!(fs.open_files.kept_now(), BOUND);

            let mut failed = Vec::new();
            for (number, file) in files.iter().enumerate() {
                let was = leave_free(DESCRIPTORS_PER_REQUEST);
                let outcome = match number % 3 {
                    0 => fs.read(file, ReadRange::clamped(0, 4), Vec::new()).await.map(|read| read.0).map(|_| ()),
                    1 => fs.write(file, WriteAt::new(0, b"DATA").unwrap()).await.map(|_| ()),
                    _ => fs.commit(file, 0, 0).await.map(|_| ()),
                };
                restore(was);
                if let Err(error) = outcome {
                    failed.push(format!("file {number}: {error:#}"));
                }
            }
            assert!(failed.is_empty(), "\n{}\n", failed.join("\n"));
            assert_eq!(count(), before + BOUND);
            fs.retire();
            assert_eq!(count(), before, "an export removed keeps nothing open");
        });
    }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// Every operation of the backend.
    fn no_request_holds_more_than_descriptors_per_request(_alone) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let k = DESCRIPTORS_PER_REQUEST;
            let stage = Stage::new().await;
            let was = leave_free(k - 1);
            let short = stage.perform(Op::Lookup).await;
            restore(was);
            assert!(short.is_err(), "LOOKUP .. with {} free", k - 1);

            let mut failed = Vec::new();
            let mut done = 0;
            let mut next = operation_after(None);
            while let Some(op) = next {
                next = operation_after(Some(op));
                let was = leave_free(k);
                let outcome = stage.perform(op).await;
                restore(was);
                if let Err(error) = outcome {
                    failed.push(format!("{op:?} with {k} descriptors free: {error:#}"));
                }
                done += 1;
            }
            assert_eq!(done, 32, "every operation of the backend");
            assert!(failed.is_empty(), "\n{}\n", failed.join("\n"));
        });
    }
    }
}

/// One trip to the blocking pool for each call of the backend (`pool`):
/// what a call opens by its handles and the work it does on them, in one
/// closure on one thread. Each operation comes from `faulty::Op` through a
/// match with no catch-all, so an operation added to the backend is one
/// this test does not compile without; a call that came to make a second
/// trip (an object opened in one and acted on in the next) fails here.
#[cfg(test)]
mod trips {
    use super::descriptors_per_request::{client_times, daemon_making, made};
    use super::*;
    use crate::fsal::faulty::{Op, operation_after};
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{any_file, unchecked};
    use std::os::unix::ffi::OsStringExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// The trips a call of the backend makes.
    const TRIPS: usize = 1;

    /// How many objects `op` opens by their handles, in its one trip, in
    /// the form [`Stage::perform`] calls it in.
    fn opened(op: Op) -> usize {
        match op {
            Op::Lookup
            | Op::Getattr
            | Op::Look
            | Op::Read
            | Op::Readdir
            | Op::Write
            | Op::Create
            | Op::CreateExclusive
            | Op::Remove
            | Op::Mkdir
            | Op::Rmdir
            | Op::Symlink
            | Op::Readlink
            | Op::Commit
            | Op::Mknod
            | Op::FsStats
            | Op::ReadChecked
            | Op::WriteChecked
            | Op::CommitChecked
            | Op::LookupChecked
            | Op::RemoveChecked
            | Op::RmdirChecked
            | Op::CreateChecked
            | Op::MkdirChecked => 1,
            // The FIFO, and the export root it is synced through; the two
            // directories; the file and the directory of its new name; the
            // directory, and the export root a new link or FIFO is synced
            // through once the rest is set on it.
            Op::Setattr
            | Op::SetattrChecked
            | Op::Rename
            | Op::RenameChecked
            | Op::Link
            | Op::LinkChecked
            | Op::SymlinkChecked
            | Op::MknodChecked => 2,
        }
    }

    /// An export, the handles the operations need, and what the objects
    /// opened by their handles came to: how many, and whether one was
    /// opened anywhere but on the blocking pool.
    struct Stage {
        export: tempfile::TempDir,
        fs: LocalFilesystem,
        root: FileHandle,
        dir: FileHandle,
        file: FileHandle,
        link: FileHandle,
        fifo: FileHandle,
        opens: Arc<AtomicUsize>,
        off_the_pool: Arc<AtomicBool>,
        /// Of `opens`, those made by a call on a runtime worker (the door
        /// of the read-only calls, `pool::Place`).
        on_a_worker: Arc<AtomicUsize>,
    }

    impl Stage {
        async fn new() -> Self {
            let export = tempfile::TempDir::new().unwrap();
            let path = export.path();
            std::fs::create_dir(path.join("d")).unwrap();
            std::fs::create_dir(path.join("d/empty")).unwrap();
            std::fs::create_dir(path.join("d/empty-checked")).unwrap();
            std::fs::write(path.join("d/gone-checked"), b"").unwrap();
            std::fs::write(path.join("d/f"), b"data").unwrap();
            std::fs::write(path.join("d/gone"), b"").unwrap();
            std::os::unix::fs::symlink("f", path.join("d/l")).unwrap();
            let fifo = std::ffi::CString::new(path.join("d/p").into_os_string().into_vec());
            // SAFETY: a path that ends with its NUL, for mkfifo to read.
            assert_eq!(unsafe { libc::mkfifo(fifo.unwrap().as_ptr(), 0o644) }, 0);
            let fs = LocalFilesystem::new(path, 1, crate::fsal::HandleKey::for_test()).unwrap();
            let root = fs.root_file_handle();
            let dir = fs.lookup(&root, &checked_lookup("d")).await.unwrap();
            let file = fs.lookup(&dir, &checked_lookup("f")).await.unwrap();
            let link = fs.lookup(&dir, &checked_lookup("l")).await.unwrap();
            let fifo = fs.lookup(&dir, &checked_lookup("p")).await.unwrap();
            let opens = Arc::new(AtomicUsize::new(0));
            let off_the_pool = Arc::new(AtomicBool::new(false));
            let on_a_worker = Arc::new(AtomicUsize::new(0));
            let (counted, seen) = (Arc::clone(&opens), Arc::clone(&off_the_pool));
            let worker = Arc::clone(&on_a_worker);
            fs.when_pinned(move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
                if crate::fsal::durable::is_on_a_worker() {
                    worker.fetch_add(1, Ordering::SeqCst);
                } else if !crate::fsal::durable::may_wait() {
                    seen.store(true, Ordering::SeqCst);
                }
            });
            Self {
                export,
                fs,
                root,
                dir,
                file,
                link,
                fifo,
                opens,
                off_the_pool,
                on_a_worker,
            }
        }

        /// What `call` came to, the trips it made and the objects it
        /// opened by their handles.
        async fn counted<T>(
            &self,
            call: impl Future<Output = Result<T>>,
        ) -> (Result<T>, usize, usize) {
            self.opens.store(0, Ordering::SeqCst);
            let (done, trips) = pool::trips_of(call).await;
            (done, trips, self.opens.load(Ordering::SeqCst))
        }

        /// Handles whose objects are gone: a directory, and a FIFO (which
        /// cannot be opened to be synced), both made in the export root and
        /// removed.
        async fn gone(&self) -> (FileHandle, FileHandle) {
            let (fs, root, daemon) = (&self.fs, &self.root, &crate::fsal::Caller::DAEMON);
            let (dir, fifo) = (checked_entry("doomed"), checked_entry("doomed-fifo"));
            let made = fs.mkdir(root, &dir, 0o755, daemon).await;
            let dir = made.unwrap().into_inner();
            let pipe = FileType::NamedPipe;
            let made = fs.mknod(root, &fifo, pipe, 0o644, (0, 0), daemon).await;
            let fifo = made.unwrap().into_inner();
            std::fs::remove_dir(self.export.path().join("doomed")).unwrap();
            std::fs::remove_file(self.export.path().join("doomed-fifo")).unwrap();
            (dir, fifo)
        }

        /// `op`, one call of the backend.
        async fn perform(&self, op: Op) -> Result<()> {
            let (fs, dir, file) = (&self.fs, &self.dir, &self.file);
            let entry = checked_entry;
            let daemon = &crate::fsal::Caller::DAEMON;
            match op {
                Op::Lookup => {
                    fs.lookup(dir, &checked_lookup("f")).await?;
                }
                Op::Getattr => {
                    fs.getattr(file).await?;
                }
                Op::Look => {
                    fs.look(file, &Gate::without_permission(Requires::Any, false))
                        .await?;
                }
                Op::Read => {
                    fs.read(file, ReadRange::clamped(0, 4), Vec::new()).await?;
                }
                Op::Readdir => {
                    use crate::fsal::listing::collect::Collector;
                    let sink = Collector::looking(100);
                    crate::fsal::listing::list(fs, dir, DirCookie::START, sink).await?;
                }
                Op::Write => {
                    fs.write(file, WriteAt::new(0, b"DATA").unwrap()).await?;
                }
                Op::Setattr | Op::SetattrChecked => {
                    // A FIFO cannot be opened to be synced: it is synced
                    // with its filesystem, through the export root, which
                    // is opened by its handle in the same trip.
                    let mode = SetAttributes {
                        mode: Some(0o600),
                        ..Default::default()
                    };
                    crate::fsal::faulty::setattr_as(op, fs, &self.fifo, &mode).await?;
                }
                Op::Create => {
                    fs.create(dir, &entry("new"), 0o644, daemon).await?;
                }
                Op::CreateExclusive => {
                    fs.create_exclusive(dir, &entry("excl"), daemon, [7; 8])
                        .await?;
                }
                Op::Remove | Op::RemoveChecked => {
                    // An entry of its own for each, the stage being one.
                    let gone = if op == Op::Remove {
                        "gone"
                    } else {
                        "gone-checked"
                    };
                    crate::fsal::faulty::take_away_as(op, fs, dir, &entry(gone)).await?;
                }
                Op::Mkdir => {
                    fs.mkdir(dir, &entry("sub"), 0o755, daemon).await?;
                }
                Op::Rmdir | Op::RmdirChecked => {
                    let empty = if op == Op::Rmdir {
                        "empty"
                    } else {
                        "empty-checked"
                    };
                    crate::fsal::faulty::take_away_as(op, fs, dir, &entry(empty)).await?;
                }
                Op::Rename => {
                    fs.rename(dir, &entry("new"), &self.root, &entry("moved"))
                        .await?;
                }
                Op::RenameChecked => {
                    // Back where the unchecked call took it from.
                    let (moved, new) = (entry("moved"), entry("new"));
                    let from = (&self.root, &moved);
                    crate::fsal::faulty::rename_as(op, fs, from, (dir, &new)).await?;
                }
                Op::Symlink => {
                    fs.symlink(
                        dir,
                        &entry("sym"),
                        &crate::fsal::name::checked_text("f"),
                        daemon,
                    )
                    .await?;
                }
                Op::Readlink => {
                    crate::fsal::text_of(fs, &self.link).await?;
                }
                Op::Link => {
                    fs.link(file, &self.root, &entry("second")).await?;
                }
                Op::LinkChecked => {
                    let second = entry("second-checked");
                    crate::fsal::faulty::link_as(op, fs, file, &self.root, &second).await?;
                }
                Op::Commit => {
                    fs.commit(file, 0, 0).await?;
                }
                Op::ReadChecked => {
                    let range = ReadRange::clamped(0, 4);
                    unchecked(fs.read_checked(file, any_file(), range, Vec::new()).await)?;
                }
                Op::WriteChecked => {
                    let at = WriteAt::new(0, b"DATA").unwrap();
                    unchecked(fs.write_checked(file, any_file(), at).await)?;
                }
                Op::CommitChecked => {
                    fs.commit_checked(file, any_file(), 0, 0).await?.done?;
                }
                Op::LookupChecked => {
                    let gate = Gate::without_permission(Requires::Directory, false);
                    fs.lookup_checked(dir, gate, &checked_lookup("f"))
                        .await?
                        .done?;
                }
                Op::Mknod => {
                    let fifo = FileType::NamedPipe;
                    fs.mknod(dir, &entry("fifo"), fifo, 0o644, (0, 0), daemon)
                        .await?;
                }
                // The creating checked calls, the rest set on what each
                // makes in the same trip: a link and a FIFO, which cannot
                // be synced by themselves, with the export root opened by
                // its handle beside the directory.
                Op::CreateChecked => {
                    let sent = SetAttributes {
                        size: Some(1),
                        ..client_times()
                    };
                    let how = crate::fsal::CreateHow::Unchecked(sent);
                    made(
                        fs.create_checked(dir, daemon_making(), &entry("new-c"), how)
                            .await,
                    )?;
                }
                Op::MkdirChecked => {
                    let sent = client_times();
                    made(
                        fs.mkdir_checked(dir, daemon_making(), &entry("sub-c"), sent)
                            .await,
                    )?;
                }
                Op::SymlinkChecked => {
                    let (name, sent) = (entry("sym-c"), client_times());
                    made(
                        fs.symlink_checked(
                            dir,
                            daemon_making(),
                            &name,
                            &crate::fsal::name::checked_text("f"),
                            sent,
                        )
                        .await,
                    )?;
                }
                Op::MknodChecked => {
                    let (name, sent) = (entry("fifo-c"), client_times());
                    let node = (FileType::NamedPipe, (0, 0));
                    made(
                        fs.mknod_checked(dir, daemon_making(), &name, node, sent)
                            .await,
                    )?;
                }
                Op::FsStats => {
                    fs.fs_stats(dir).await?;
                }
            }
            Ok(())
        }
    }

    /// Every operation, in turn: one trip each, in which every object it
    /// acts on is opened by its handle, on the pool.
    #[tokio::test]
    async fn every_backend_call_makes_one_trip_to_the_pool() {
        let stage = Stage::new().await;
        let mut made = Vec::new();
        let mut next = operation_after(None);
        while let Some(op) = next {
            next = operation_after(Some(op));
            let (done, trips, opens) = stage.counted(stage.perform(op)).await;
            assert!(done.is_ok(), "{op:?}: {:#}", done.err().unwrap());
            made.push((op, trips, opens));
        }
        let stated: Vec<_> = made
            .iter()
            .map(|&(op, _, _)| (op, TRIPS, opened(op)))
            .collect();
        assert_eq!(made, stated);
        assert_eq!(made.len(), 32, "every operation of the backend");

        // The forms that take another way through their call: a WRITE
        // answered unsynced, through the descriptor kept since the calls
        // above, and a LOOKUP of `..`, which the scheme answers.
        let (fs, file, dir) = (&stage.fs, &stage.file, &stage.dir);
        let unstable = WriteAt::new(0, b"more")
            .unwrap()
            .asking(Stability::Unstable);
        let (written, trips, opens) = stage.counted(fs.write(file, unstable)).await;
        let committed = written.unwrap().committed();
        assert_eq!((committed, trips, opens), (Stability::Unstable, TRIPS, 1));
        let up = stage.counted(fs.lookup(dir, &checked_lookup(".."))).await;
        assert_eq!((up.0.unwrap(), up.1, up.2), (stage.root.clone(), TRIPS, 1));
        assert!(
            !stage.off_the_pool.load(Ordering::SeqCst),
            "an object was opened by its handle off the blocking pool"
        );
    }

    /// The read-only calls but `readdir` go through the door: on the
    /// daemon's runtime, with a place free, every object they open is
    /// opened on the worker that asked, and they make no trip; every other
    /// call, `readdir` and each one that changes something, makes its one
    /// trip as everywhere, and opens nothing on a worker.
    #[test]
    fn on_the_daemons_runtime_a_read_only_call_makes_no_trip() {
        let (runtime, places) = daemons_runtime_for_test(4, 3);
        let made = on_a_worker_of(&runtime, async {
            let stage = Stage::new().await;
            let mut made = Vec::new();
            let mut next = operation_after(None);
            while let Some(op) = next {
                next = operation_after(Some(op));
                stage.on_a_worker.store(0, Ordering::SeqCst);
                let (done, trips, opens) = stage.counted(stage.perform(op)).await;
                assert!(done.is_ok(), "{op:?}: {:#}", done.err().unwrap());
                made.push((op, trips, opens, stage.on_a_worker.load(Ordering::SeqCst)));
            }
            assert!(!stage.off_the_pool.load(Ordering::SeqCst));
            made
        });
        let door = [
            Op::Lookup,
            Op::Getattr,
            Op::Look,
            Op::Read,
            Op::Readlink,
            Op::FsStats,
            Op::ReadChecked,
            Op::LookupChecked,
        ];
        // The export is on tmpfs, which takes no read without waiting: the
        // first READ opens its file on the worker, is refused, and is made
        // again on the pool; every READ after it goes to the pool at once.
        let stated: Vec<_> = made
            .iter()
            .map(|&(op, _, _, _)| match op {
                Op::Read => (op, TRIPS, 2, 1),
                Op::ReadChecked => (op, TRIPS, 1, 0),
                op if door.contains(&op) => (op, 0, opened(op), opened(op)),
                op => (op, TRIPS, opened(op), 0),
            })
            .collect();
        assert_eq!(made, stated);
        assert_eq!(made.len(), 32, "every operation of the backend");
        assert_eq!(places.taken(), 0);
        let on_worker = places.counted().on_worker_total.load(Ordering::SeqCst);
        assert!(on_worker >= door.len() as u64, "{on_worker}");
    }

    /// A call whose handle opens nothing is that error, as it was, from
    /// its one trip, and its objects are opened in the order they always
    /// were: a handle whose object is gone, as the only object of a
    /// GETATTR and of a SETATTR (the object before the export root it may
    /// be synced through), as the first directory of a RENAME and as its
    /// second, which is opened after the first and leaves the entry where
    /// it was; as the directory of a LINK (nothing opened) and as its file
    /// (the directory opened first, as nfsd verifies the directory first:
    /// `nfsd_link`, fs/nfsd/vfs.c).
    #[tokio::test]
    async fn a_call_whose_handle_opens_nothing_makes_one_trip() {
        let stage = Stage::new().await;
        let (fs, dir, file) = (&stage.fs, &stage.dir, &stage.file);
        let (f, g) = (checked_entry("f"), checked_entry("g"));
        let (doomed, gone_fifo) = stage.gone().await;
        let why = |done: Result<()>| done.err().as_ref().and_then(HandleError::of);
        let gone = Some(Unusable::Gone);

        let (done, trips, opens) = stage.counted(fs.getattr(&doomed)).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 0));

        let mode = SetAttributes {
            mode: Some(0o600),
            ..Default::default()
        };
        let (done, trips, opens) = stage.counted(fs.setattr(&gone_fifo, &mode)).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 0));

        let first = fs.rename(&doomed, &f, dir, &g);
        let (done, trips, opens) = stage.counted(first).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 0));

        let second = fs.rename(dir, &f, &doomed, &g);
        let (done, trips, opens) = stage.counted(second).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 1));
        assert!(stage.export.path().join("d/f").exists());

        let (done, trips, opens) = stage.counted(fs.link(file, &doomed, &g)).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 0));
        let (done, trips, opens) = stage.counted(fs.link(&gone_fifo, dir, &g)).await;
        assert_eq!((why(done.map(drop)), trips, opens), (gone, 1, 1));
        assert!(!stage.export.path().join("d/g").exists());
    }

    /// What a call says when it fails, for the log: no front end answers by
    /// the words. Held here:
    ///
    /// - a handle that opens nothing is the open's own error, with no
    ///   context of the call around it: what GETATTR, which gives none,
    ///   says of the same handle, but for the kind of object required;
    /// - a failure of the work starts with the call's own context, which
    ///   names the directory by its identity, never by the name the client
    ///   chose.
    #[tokio::test]
    async fn a_call_says_what_failed_in_its_own_words() {
        let stage = Stage::new().await;
        let (fs, dir, root) = (&stage.fs, &stage.dir, &stage.root);
        let daemon = &crate::fsal::Caller::DAEMON;
        let (doomed, _) = stage.gone().await;
        let e = checked_entry;
        let words =
            |error: &anyhow::Error| error.chain().map(|c| c.to_string()).collect::<Vec<_>>();
        let unopened = words(&fs.getattr(&doomed).await.unwrap_err());
        let failed = |name: &str, done: Result<()>| (name.to_string(), words(&done.unwrap_err()));

        let opened_nothing = [
            failed(
                "LOOKUP",
                fs.lookup(&doomed, &checked_lookup("f")).await.map(drop),
            ),
            failed(
                "CREATE",
                fs.create(&doomed, &e("n"), 0o644, daemon).await.map(drop),
            ),
            failed(
                "MKDIR",
                fs.mkdir(&doomed, &e("n"), 0o755, daemon).await.map(drop),
            ),
            failed(
                "SYMLINK",
                fs.symlink(
                    &doomed,
                    &e("n"),
                    &crate::fsal::name::checked_text("t"),
                    daemon,
                )
                .await
                .map(drop),
            ),
            failed("REMOVE", fs.remove(&doomed, &e("n")).await.map(drop)),
            failed("RMDIR", fs.rmdir(&doomed, &e("n")).await.map(drop)),
            failed(
                "RENAME",
                fs.rename(&doomed, &e("n"), dir, &e("m")).await.map(drop),
            ),
            failed(
                "READLINK",
                crate::fsal::text_of(fs, &doomed).await.map(drop),
            ),
            failed("FSSTAT", fs.fs_stats(&doomed).await.map(drop)),
        ];
        for (call, said) in opened_nothing {
            // The kind the call required is in the open's words; the rest
            // is GETATTR's, and nothing more.
            let shape = |said: &[String]| (said.len(), said.first().cloned(), said.last().cloned());
            assert_eq!(shape(&said), shape(&unopened), "{call}: {said:?}");
        }

        // A name the client chose, which no failure is to say.
        let chosen = "client-chosen-name";
        std::fs::write(stage.export.path().join("d").join(chosen), b"").unwrap();
        let taken = e(chosen);
        let work_failed = [
            (
                "File not found in ",
                fs.lookup(dir, &checked_lookup("client-chosen-missing"))
                    .await
                    .map(drop),
            ),
            (
                "Failed to create file in ",
                fs.create(dir, &taken, 0o644, daemon).await.map(drop),
            ),
            (
                "Failed to create directory in ",
                fs.mkdir(dir, &taken, 0o755, daemon).await.map(drop),
            ),
            (
                "Failed to create symlink in ",
                fs.symlink(dir, &taken, &crate::fsal::name::checked_text("t"), daemon)
                    .await
                    .map(drop),
            ),
            (
                "Failed to rename an entry of ",
                fs.rename(dir, &e("client-chosen-missing"), root, &e("m"))
                    .await
                    .map(drop),
            ),
        ];
        for (context, done) in work_failed {
            let said = done.unwrap_err().to_string();
            assert!(said.starts_with(context), "{context:?}: {said:?}");
            assert!(!said.contains("client-chosen"), "{context:?}: {said:?}");
        }
    }
}
