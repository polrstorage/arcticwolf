// How the handles of a local export work
//
// The line between the local backend and its file handles. Everything the
// backend does that concerns a handle goes through [`HandleScheme`]: the
// handle of the export root, from a handle to the object it names, the
// handle of an entry it has reached, and the changes to the export's names
// that a scheme keeping a table of where objects are would want to hear
// of. How a scheme gets from a handle to an object, and from an object to
// a handle, is its own business: nothing outside this module knows that
// today's handles stand for paths.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use super::Pinned;
use crate::fsal::Requires;
use crate::fsal::handle::{FileHandle, HANDLE_LEN, OPAQUE_LEN};

/// The kind of the error [`HandleScheme::open`] gives for a handle that is
/// malformed or that the scheme never issued: nothing can be said about an
/// object for it. No OS error is of this kind, so it never stands for what
/// happened to an object. The kind is all that counts: the backend answers
/// such a handle with words of its own, whatever the scheme's are.
///
/// Every other error of `open` is about the object the handle was issued
/// for, and keeps the kind it has, which the NFS layer answers by: the
/// object is not of the kind required ([`Requires::check`]), the OS
/// refused to reach it, or the object is gone. Today's scheme says a gone
/// object by `NotFound`, or by `NotADirectory` when a directory on its
/// way is one no more; those two are what `classify_handle_error` answers
/// as `NFS3ERR_STALE`. Any other kind for a gone object is answered as
/// something else (`StaleNetworkFileHandle`, for one, is `NFS3ERR_IO`
/// there), so a scheme that says it otherwise changes the answers.
pub(super) const NOT_ISSUED: io::ErrorKind = io::ErrorKind::InvalidData;

/// What a scheme that keeps a table can key an object by: the filesystem
/// it is on and its number there, as `stat(2)` gives them.
///
/// The number of an object that is gone is given to the next one made,
/// and the notifications ([`Change`]) do not reliably say when an object
/// is gone: a record keyed by it may come to stand for another object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct ObjectId {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

impl ObjectId {
    pub(super) fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// A change to the names of the export, told to the scheme after the
/// filesystem call that made it succeeded.
///
/// Nothing is told when the operation fails, and that includes the
/// failures that come after the name was made: a new object whose owner
/// or mode could not be set, or (CREATE EXCLUSIVE) whose verifier could
/// not be stored, is left with its name and is not told. A CREATE
/// EXCLUSIVE that finds what an earlier request made tells nothing either.
///
/// What is exact. The directory of every change is read from the
/// descriptor of the directory the operation holds, so it is always the
/// directory the change was made in. The object is exact in three of
/// them:
///
/// - CREATE and CREATE EXCLUSIVE read the new object from the descriptor
///   the creating `open(2)` returned;
/// - LINK reads it from the descriptor the operation took hold of.
///
/// What is read by name. Everywhere else the object is read by the name,
/// through the directory held, just before or just after the call:
///
/// - MKDIR, SYMLINK and MKNOD read the new object by its name just after
///   the call (MKDIR opens it and checks it is a directory of the
///   daemon's, which a directory made meanwhile by another request also
///   is);
/// - REMOVE and RMDIR read the object, and its link count, by its name
///   just before the call;
/// - RENAME reads `object` and `replaced` by the two names just before the
///   call.
///
/// When that read fails the operation still succeeds as it did, and the
/// change is not told. Nothing holds other requests off between the read,
/// the call and the notification, and nothing orders the notifications of
/// two requests. So while two requests change the same name at once, the
/// notifications can be:
///
/// - missing: the name stood for nothing when it was read (a REMOVE whose
///   name another request had just taken away, then put back);
/// - about the wrong object: the name stood for another object when it
///   was read than when the call acted on it, so an object is told to
///   have lost a name twice (a REMOVE and a RENAME onto the name, both
///   reading the same object before either acted), or never;
/// - out of order: a change told before one that was made before it (a
///   REMOVE told before the CREATE of the object it removed);
/// - with a wrong `replaced`: what stood at the new name when it was read
///   is not what the rename replaced.
///
/// Names given or taken outside the server are never told: a scheme
/// learns of those objects when [`HandleScheme::entry_handle`] reaches
/// them.
///
/// So a scheme that keeps a table can take a notification as a hint and
/// not as the whole truth. Whenever it uses a record, it has to check that
/// the object it finds is the one the record is for (its identity, and
/// whatever more it keeps to tell a reused number from the object that
/// had it), and treat a record that does not check out as stale. For the
/// notifications to be exact, the call and its notification would have to
/// be made as one step that no other request on the same names comes
/// between; this interface does not provide that yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Change {
    /// `object` was made, as the entry `name` of the directory `dir`.
    Created {
        dir: ObjectId,
        name: String,
        object: ObjectId,
    },
    /// The entry `from_name` of `from_dir` is now the entry `to_name` of
    /// `to_dir`. `object` is what stood at the old name, and `replaced`
    /// what stood at the new one, if anything did: it has lost that name
    /// as with [`Change::Removed`], and its link count is not carried.
    /// Both are read before the call. The two are the same object when
    /// both names were links to it: then the call changed nothing.
    Renamed {
        from_dir: ObjectId,
        from_name: String,
        to_dir: ObjectId,
        to_name: String,
        object: ObjectId,
        replaced: Option<ObjectId>,
    },
    /// The entry `name` of `dir`, which was `object`, is gone. Told
    /// whether or not the object has other names: `links_before` is its
    /// link count as read with its identity, just before the call (1 for
    /// a file's last name; a directory's count has its own "." and the
    /// ".." of each directory in it too, on most filesystems). Read by
    /// name like the object, it is as racy: another request can add or
    /// take a name of the object between the read and the call.
    Removed {
        dir: ObjectId,
        name: String,
        object: ObjectId,
        links_before: u64,
    },
    /// `object` has the second name `name` in the directory `dir`; the
    /// names it had, it keeps.
    Linked {
        object: ObjectId,
        dir: ObjectId,
        name: String,
    },
}

/// How the handles of one export work.
///
/// The backend holds an object open ([`Pinned`]) for everything it does,
/// so the scheme is given and gives held objects, never paths. Where each
/// method runs today: [`open`](Self::open) on tokio's blocking pool;
/// [`entry_handle`](Self::entry_handle) and [`changed`](Self::changed) on
/// the runtime thread of the request, after the operation's blocking work;
/// [`root`](Self::root) wherever the backend's root handle is asked for,
/// which is synchronous code. Only `open` may block: a scheme that blocks
/// in the others holds up a runtime thread and every request on it.
pub(super) trait HandleScheme: Send + Sync {
    /// The handle of the export root.
    fn root(&self) -> FileHandle;

    /// The object `handle` names, held, if it is of the kind `requires`.
    /// The one way from a handle to an object. A handle that is malformed
    /// or was never issued is refused with [`NOT_ISSUED`]; any other
    /// error is about the object, by the kind the OS gave.
    fn open(&self, handle: &FileHandle, requires: Requires) -> io::Result<Pinned>;

    /// The handle of the entry `name` of the directory `dir` held: an
    /// object the backend has just found or made there.
    fn entry_handle(&self, dir: &Pinned, name: &str) -> io::Result<FileHandle>;

    /// `change` has been made to the names of the export. See [`Change`]
    /// for what that does and does not say.
    fn changed(&self, change: Change);
}

/// Today's scheme: a handle is the export's uid and random bytes, and
/// stands for the path it was issued for, in two maps held in memory.
///
/// It does nothing with the [`Change`]s it is told of: the
/// path stays with the handle whatever becomes of the object. That is why
/// a handle goes stale when its object is renamed (the path leads nowhere,
/// or to something else), and why a path used again by a new object gives
/// back the old object's handle, which then names the new object. Nothing
/// survives a restart.
pub(super) struct PathHandles {
    manager: HandleManager,
    root: FileHandle,
}

impl PathHandles {
    /// The scheme for the export whose root is `root`, held.
    pub(super) fn new(export_uid: u32, root: &Pinned) -> io::Result<Self> {
        let manager = HandleManager::new(export_uid);
        let root = manager.create_handle(root.path.clone())?;
        Ok(Self { manager, root })
    }
}

impl HandleScheme for PathHandles {
    fn root(&self) -> FileHandle {
        self.root.clone()
    }

    fn open(&self, handle: &FileHandle, requires: Requires) -> io::Result<Pinned> {
        let path = self.manager.lookup_path(handle).ok_or_else(|| {
            io::Error::new(NOT_ISSUED, "Invalid handle: not found in handle manager")
        })?;
        let context = format!("Cannot use {:?} where {:?} is required", path, requires);
        Pinned::open(path, requires).map_err(|error| Within::wrap(context, error))
    }

    fn entry_handle(&self, dir: &Pinned, name: &str) -> io::Result<FileHandle> {
        self.manager.create_handle(dir.path.join(name))
    }

    fn changed(&self, _change: Change) {}
}

/// An OS error with what was being done when it came: what `anyhow`'s
/// `context` says, in an [`io::Error`] that keeps the kind. Shown as the
/// context, with the OS error as its cause, so that a message reads as it
/// did when the backend added the context itself.
#[derive(Debug)]
struct Within {
    context: String,
    cause: io::Error,
}

impl Within {
    fn wrap(context: String, cause: io::Error) -> io::Error {
        io::Error::new(cause.kind(), Within { context, cause })
    }
}

impl fmt::Display for Within {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.context)
    }
}

impl std::error::Error for Within {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// The two maps of [`PathHandles`]: from handle to path and back.
///
/// Thread-safe for concurrent access. Bound to a single export uid; every
/// handle it produces carries that uid in its first 4 bytes, so the
/// multi-export router can dispatch by them.
#[derive(Clone)]
struct HandleManager {
    /// Export uid embedded in every handle produced by this manager.
    export_uid: u32,
    /// Map from file handle to path
    handle_to_path: Arc<RwLock<HashMap<FileHandle, PathBuf>>>,
    /// Map from path to file handle (for quick lookups)
    path_to_handle: Arc<RwLock<HashMap<PathBuf, FileHandle>>>,
}

impl HandleManager {
    /// Create a new handle manager bound to `export_uid`.
    fn new(export_uid: u32) -> Self {
        Self {
            export_uid,
            handle_to_path: Arc::new(RwLock::new(HashMap::new())),
            path_to_handle: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Generate a new file handle for a path
    ///
    /// If the path already has a handle, return the existing one.
    /// Otherwise, create a new handle whose first 4 bytes encode the
    /// manager's export uid and whose remaining 28 bytes are random.
    ///
    /// Fails only if the kernel cannot supply random bytes.
    fn create_handle(&self, path: PathBuf) -> io::Result<FileHandle> {
        // Check if path already has a handle
        {
            let path_map = self
                .path_to_handle
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(handle) = path_map.get(&path) {
                return Ok(handle.clone());
            }
        }

        // `getrandom(2)` allocates no descriptor, so the NFS hot path does
        // not pay an `open("/dev/urandom")` for every new handle.
        let mut opaque = [0u8; OPAQUE_LEN];
        getrandom::fill(&mut opaque)
            .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
        let mut handle = Vec::with_capacity(HANDLE_LEN);
        handle.extend_from_slice(&self.export_uid.to_be_bytes());
        handle.extend_from_slice(&opaque);

        // Store mappings
        {
            let mut handle_map = self
                .handle_to_path
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let mut path_map = self
                .path_to_handle
                .write()
                .unwrap_or_else(PoisonError::into_inner);

            handle_map.insert(handle.clone(), path.clone());
            path_map.insert(path.clone(), handle.clone());
        }

        tracing::debug!("Created file handle for path: {:?}", path);
        Ok(handle)
    }

    /// Look up the path for a file handle
    fn lookup_path(&self, handle: &FileHandle) -> Option<PathBuf> {
        let handle_map = self
            .handle_to_path
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        handle_map.get(handle).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::handle::{EXPORT_UID_LEN, FileHandleExt};

    #[test]
    fn test_create_and_lookup() {
        let manager = HandleManager::new(1);
        let path = PathBuf::from("/test/file.txt");

        let handle = manager.create_handle(path.clone()).unwrap();
        assert_eq!(manager.lookup_path(&handle), Some(path));
    }

    #[test]
    fn test_idempotent_create() {
        let manager = HandleManager::new(1);
        let path = PathBuf::from("/test/file.txt");

        let handle1 = manager.create_handle(path.clone()).unwrap();
        let handle2 = manager.create_handle(path.clone()).unwrap();

        assert_eq!(handle1, handle2);
    }

    #[test]
    fn test_handle_layout_round_trip() {
        let manager = HandleManager::new(5);
        let handle = manager.create_handle(PathBuf::from("/x")).unwrap();
        assert_eq!(handle.len(), HANDLE_LEN);
        assert_eq!(handle.export_uid().unwrap(), 5);
    }

    #[test]
    fn test_distinct_uids_distinct_prefix() {
        let m1 = HandleManager::new(1);
        let m2 = HandleManager::new(2);
        let h1 = m1.create_handle(PathBuf::from("/a")).unwrap();
        let h2 = m2.create_handle(PathBuf::from("/a")).unwrap();
        assert_ne!(&h1[..EXPORT_UID_LEN], &h2[..EXPORT_UID_LEN]);
        assert_eq!(h1.export_uid().unwrap(), 1);
        assert_eq!(h2.export_uid().unwrap(), 2);
    }

    #[test]
    fn test_same_uid_shared_prefix_distinct_tail() {
        // Two paths within one export get the same uid prefix but different
        // (random) tails — collision probability is 2^-224.
        let manager = HandleManager::new(7);
        let h1 = manager.create_handle(PathBuf::from("/a")).unwrap();
        let h2 = manager.create_handle(PathBuf::from("/b")).unwrap();
        assert_eq!(&h1[..EXPORT_UID_LEN], &h2[..EXPORT_UID_LEN]);
        assert_ne!(&h1[EXPORT_UID_LEN..], &h2[EXPORT_UID_LEN..]);
    }

    // ===== From a handle to the object =====

    use super::super::tests::{exchange, operation_after};
    use super::super::{LocalFilesystem, identity_at};
    use crate::fsal::faulty::Op;
    use crate::fsal::{FileType, Filesystem};
    use std::sync::Mutex;
    use tempfile::TempDir;

    /// The export root of `export`, held.
    fn held_root(export: &TempDir) -> Pinned {
        Pinned::open(export.path().canonicalize().unwrap(), Requires::Directory).unwrap()
    }

    /// A handle the scheme never issued is told from one whose object is
    /// gone by the kind of the error, and only that kind says "never
    /// issued".
    #[test]
    fn a_handle_never_issued_is_told_from_one_whose_object_is_gone() {
        let export = TempDir::new().unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        std::fs::create_dir(export.path().join("dir")).unwrap();
        std::fs::write(export.path().join("dir/entry"), b"").unwrap();
        let root = held_root(&export);
        let scheme = PathHandles::new(7, &root).unwrap();
        let other = PathHandles::new(8, &root).unwrap();

        // What it issued, it opens.
        let held = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        assert_eq!(ObjectId::of(&held.meta), ObjectId::of(&root.meta));
        let file = scheme.entry_handle(&root, "file").unwrap();
        let held = scheme.open(&file, Requires::RegularFile).unwrap();
        let at = identity_at(&export.path().join("file")).unwrap();
        assert_eq!(ObjectId::of(&held.meta), at);

        // Malformed, or never issued by this scheme.
        let mut unknown = 7u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; OPAQUE_LEN]);
        for handle in [Vec::new(), vec![0, 0, 0, 7], unknown, other.root()] {
            let error = scheme.open(&handle, Requires::Any).err().unwrap();
            assert_eq!(error.kind(), NOT_ISSUED, "{handle:?}: {error}");
            assert!(error.to_string().starts_with("Invalid handle"), "{error}");
        }

        // Issued, for an object of another kind.
        let dir = scheme.entry_handle(&root, "dir").unwrap();
        let error = scheme.open(&dir, Requires::RegularFile).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::IsADirectory);

        // Issued, for an object that is gone; or whose directory is a
        // directory no more.
        let held_dir = scheme.open(&dir, Requires::Directory).unwrap();
        let entry = scheme.entry_handle(&held_dir, "entry").unwrap();
        drop(held_dir);
        std::fs::remove_file(export.path().join("file")).unwrap();
        let error = scheme.open(&file, Requires::Any).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
        std::fs::remove_dir_all(export.path().join("dir")).unwrap();
        std::fs::write(export.path().join("dir"), b"").unwrap();
        let error = scheme.open(&entry, Requires::Any).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{error}");
    }

    /// At the backend, a handle never issued keeps the message it has
    /// always had and no OS error, which the NFS handlers would answer by
    /// its kind; an object that is gone keeps the kind and the message
    /// with what was being done.
    #[tokio::test]
    async fn the_backend_answers_by_the_kind_the_scheme_gives() {
        let export = TempDir::new().unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        let fs = LocalFilesystem::new(export.path(), 1).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, "file").await.unwrap();

        let mut unknown = 1u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; OPAQUE_LEN]);
        let error = fs.getattr(&unknown).await.unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Invalid handle: not found in handle manager"
        );
        assert!(
            error.chain().all(|cause| !cause.is::<io::Error>()),
            "{error:?}"
        );

        std::fs::remove_file(export.path().join("file")).unwrap();
        let error = fs.getattr(&file).await.unwrap_err();
        let kind = error.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
        assert!(error.to_string().starts_with("Cannot use "), "{error}");
        assert!(
            error.to_string().ends_with("where Any is required"),
            "{error}"
        );
        assert!(format!("{error:#}").contains("(os error 2)"), "{error:#}");
    }

    // ===== What the scheme is told =====

    /// Today's scheme, with a record of every change it is told of.
    struct Recording {
        inner: PathHandles,
        told: Arc<Mutex<Vec<Change>>>,
    }

    impl HandleScheme for Recording {
        fn root(&self) -> FileHandle {
            self.inner.root()
        }

        fn open(&self, handle: &FileHandle, requires: Requires) -> io::Result<Pinned> {
            self.inner.open(handle, requires)
        }

        fn entry_handle(&self, dir: &Pinned, name: &str) -> io::Result<FileHandle> {
            self.inner.entry_handle(dir, name)
        }

        fn changed(&self, change: Change) {
            self.told.lock().unwrap().push(change.clone());
            self.inner.changed(change);
        }
    }

    /// An export whose scheme records what it is told: a file `file` with
    /// something in it, a directory `dir` with a file `entry` and an empty
    /// directory `empty` in it, an empty directory `empty`, a link `link`,
    /// a file `other`, and a directory `decoy` with entries of the same
    /// names as `dir`'s, to be put in its place.
    struct Told {
        fs: LocalFilesystem,
        export: TempDir,
        told: Arc<Mutex<Vec<Change>>>,
        root: FileHandle,
        file: FileHandle,
        dir: FileHandle,
        link: FileHandle,
    }

    impl Told {
        async fn new() -> Self {
            let export = TempDir::new().unwrap();
            let e = export.path();
            std::fs::write(e.join("file"), b"content").unwrap();
            for dir in ["dir", "decoy"] {
                std::fs::create_dir(e.join(dir)).unwrap();
                std::fs::write(e.join(dir).join("entry"), b"").unwrap();
                std::fs::create_dir(e.join(dir).join("empty")).unwrap();
            }
            std::fs::create_dir(e.join("empty")).unwrap();
            std::os::unix::fs::symlink("file", e.join("link")).unwrap();
            std::fs::write(e.join("other"), b"").unwrap();

            let told = Arc::new(Mutex::new(Vec::new()));
            let record = told.clone();
            let fs = LocalFilesystem::with_handles(e, move |root| {
                let scheme: Arc<dyn HandleScheme> = Arc::new(Recording {
                    inner: PathHandles::new(1, root)?,
                    told: record,
                });
                Ok(scheme)
            })
            .unwrap();
            let root = fs.root_file_handle();
            Self {
                file: fs.lookup(&root, "file").await.unwrap(),
                dir: fs.lookup(&root, "dir").await.unwrap(),
                link: fs.lookup(&root, "link").await.unwrap(),
                root,
                fs,
                export,
                told,
            }
        }

        /// The identity of `name` in the export, as it is now.
        fn id(&self, name: &str) -> ObjectId {
            identity_at(&self.export.path().join(name)).unwrap()
        }

        /// What the scheme has been told since this was last asked.
        fn take(&self) -> Vec<Change> {
            std::mem::take(&mut *self.told.lock().unwrap())
        }

        /// What a request that has to work told.
        fn worked<T>(&self, done: anyhow::Result<T>) -> Result<Vec<Change>, String> {
            done.map_err(|error| format!("did not work: {error:#}"))?;
            Ok(self.take())
        }

        /// What a request that has to fail told.
        fn failed<T>(&self, done: anyhow::Result<T>) -> Result<Vec<Change>, String> {
            if done.is_ok() {
                return Err("worked where it has to fail".to_string());
            }
            Ok(self.take())
        }

        /// From now on: the moment `dir` is first held, `decoy` stands at
        /// its path and `dir` at the decoy's. Comes with whether that has
        /// happened.
        fn exchange_dir_once_held(&self) -> Arc<std::sync::atomic::AtomicBool> {
            use std::sync::atomic::{AtomicBool, Ordering};
            let export = self.export.path();
            let (path, other) = (export.join("dir"), export.join("decoy"));
            let held = self.id("dir");
            let happened = Arc::new(AtomicBool::new(false));
            let seen = happened.clone();
            self.fs.when_pinned(move |pinned| {
                if pinned == held && !seen.swap(true, Ordering::SeqCst) {
                    exchange(&path, &other).unwrap();
                }
            });
            happened
        }
    }

    /// What `op` has to tell when it works, what it told when it worked,
    /// and what it told when it failed.
    type Telling = (Vec<Change>, Vec<Change>, Vec<Change>);

    /// `op` run on an export of its own: once where it works, and once
    /// where it fails at the filesystem call that makes the change, or
    /// where an operation that changes no name fails.
    async fn telling(op: Op) -> Result<Telling, String> {
        let t = Told::new().await;
        let (fs, root, file, dir) = (&t.fs, &t.root, &t.file, &t.dir);
        let after_setup = t.take();
        if !after_setup.is_empty() {
            return Err(format!("setting up told {after_setup:?}"));
        }
        let never_issued: FileHandle = vec![0xAA; HANDLE_LEN];
        let (uid, gid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        let fifo = FileType::NamedPipe;
        let created = |dir: ObjectId, name: &str, object: ObjectId| Change::Created {
            dir,
            name: name.to_string(),
            object,
        };
        let nothing = Vec::new();

        Ok(match op {
            Op::Lookup => (
                nothing,
                t.worked(fs.lookup(root, "file").await)?,
                t.failed(fs.lookup(root, "missing").await)?,
            ),
            Op::Getattr => (
                nothing,
                t.worked(fs.getattr(file).await)?,
                t.failed(fs.getattr(&never_issued).await)?,
            ),
            Op::Read => (
                nothing,
                t.worked(fs.read(file, 0, 100).await)?,
                t.failed(fs.read(dir, 0, 100).await)?,
            ),
            Op::Readdir => (
                nothing,
                t.worked(fs.readdir(root, 0, 100).await)?,
                t.failed(fs.readdir(file, 0, 100).await)?,
            ),
            Op::Write => (
                nothing,
                t.worked(fs.write(file, 0, b"written").await)?,
                t.failed(fs.write(dir, 0, b"written").await)?,
            ),
            Op::SetattrSize => (
                nothing,
                t.worked(fs.setattr_size(file, 1).await)?,
                t.failed(fs.setattr_size(dir, 1).await)?,
            ),
            Op::SetattrMode => (
                nothing,
                t.worked(fs.setattr_mode(file, 0o600).await)?,
                t.failed(fs.setattr_mode(&t.link, 0o600).await)?,
            ),
            Op::SetattrOwner => (
                nothing,
                t.worked(fs.setattr_owner(file, Some(uid), Some(gid)).await)?,
                t.failed(fs.setattr_owner(&never_issued, Some(uid), Some(gid)).await)?,
            ),
            Op::Create => {
                let worked = t.worked(fs.create(root, "new", 0o644, None).await)?;
                (
                    vec![created(t.id("."), "new", t.id("new"))],
                    worked,
                    t.failed(fs.create(root, "file", 0o644, None).await)?,
                )
            }
            Op::CreateExclusive => {
                let verifier = [7; 8];
                let mut worked = t.worked(fs.create_exclusive(dir, "new", None, verifier).await)?;
                // A retransmit makes nothing, and tells nothing.
                worked.extend(t.worked(fs.create_exclusive(dir, "new", None, verifier).await)?);
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(fs.create_exclusive(root, "file", None, verifier).await)?,
                )
            }
            Op::Remove => {
                // Told whether or not the object keeps a name, with the
                // count of its names before.
                let was = t.id("dir/entry");
                let export = t.export.path();
                std::fs::hard_link(export.join("dir/entry"), export.join("dir/again")).unwrap();
                let removed = |name: &str, links_before| Change::Removed {
                    dir: t.id("dir"),
                    name: name.to_string(),
                    object: was,
                    links_before,
                };
                let wanted = vec![removed("entry", 2), removed("again", 1)];
                let mut worked = t.worked(fs.remove(dir, "entry").await)?;
                worked.extend(t.worked(fs.remove(dir, "again").await)?);
                (wanted, worked, t.failed(fs.remove(root, "missing").await)?)
            }
            Op::Mkdir => {
                let worked = t.worked(fs.mkdir(dir, "new", 0o755, None).await)?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(fs.mkdir(root, "dir", 0o755, None).await)?,
                )
            }
            Op::Rmdir => {
                let was = t.id("empty");
                (
                    vec![Change::Removed {
                        dir: t.id("."),
                        name: "empty".to_string(),
                        object: was,
                        // Its name in the root and its own "." on most
                        // filesystems, but not on all: as it is.
                        links_before: std::fs::symlink_metadata(t.export.path().join("empty"))
                            .unwrap()
                            .nlink(),
                    }],
                    t.worked(fs.rmdir(root, "empty").await)?,
                    t.failed(fs.rmdir(root, "dir").await)?,
                )
            }
            Op::Rename => {
                let (moved, entry, other) = (t.id("file"), t.id("dir/entry"), t.id("other"));
                let mut worked = t.worked(fs.rename(root, "file", dir, "moved").await)?;
                worked.extend(t.worked(fs.rename(dir, "entry", root, "other").await)?);
                (
                    vec![
                        Change::Renamed {
                            from_dir: t.id("."),
                            from_name: "file".to_string(),
                            to_dir: t.id("dir"),
                            to_name: "moved".to_string(),
                            object: moved,
                            replaced: None,
                        },
                        Change::Renamed {
                            from_dir: t.id("dir"),
                            from_name: "entry".to_string(),
                            to_dir: t.id("."),
                            to_name: "other".to_string(),
                            object: entry,
                            replaced: Some(other),
                        },
                    ],
                    worked,
                    t.failed(fs.rename(root, "missing", dir, "moved").await)?,
                )
            }
            Op::Symlink => {
                let worked = t.worked(fs.symlink(dir, "new", "anywhere", None).await)?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(fs.symlink(root, "file", "anywhere", None).await)?,
                )
            }
            Op::Readlink => (
                nothing,
                t.worked(fs.readlink(&t.link).await)?,
                t.failed(fs.readlink(file).await)?,
            ),
            Op::Link => {
                // A name too long for the filesystem gets past every check
                // and fails at link(2) itself.
                let too_long = "n".repeat(300);
                (
                    vec![Change::Linked {
                        object: t.id("file"),
                        dir: t.id("dir"),
                        name: "second".to_string(),
                    }],
                    t.worked(fs.link(file, dir, "second").await)?,
                    t.failed(fs.link(file, dir, &too_long).await)?,
                )
            }
            Op::Commit => (
                nothing,
                t.worked(fs.commit(file, 0, 0).await)?,
                t.failed(fs.commit(dir, 0, 0).await)?,
            ),
            Op::Mknod => {
                let worked = t.worked(fs.mknod(dir, "new", fifo, 0o644, (0, 0), None).await)?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(fs.mknod(root, "file", fifo, 0o644, (0, 0), None).await)?,
                )
            }
            Op::FsStats => (
                nothing,
                t.worked(fs.fs_stats(root).await)?,
                t.failed(fs.fs_stats(&never_issued).await)?,
            ),
        })
    }

    /// Every operation of the backend tells the handle scheme exactly the
    /// changes to the names of the export it made, each once it is made:
    /// one that changes no name tells nothing, and one that fails tells
    /// nothing either. The cases come from `faulty::Op` through a match
    /// with no catch-all, so an operation added to the backend is one this
    /// test does not compile without.
    #[tokio::test]
    async fn every_change_to_the_names_is_told_once_it_is_made() {
        let mut failures = Vec::new();
        let mut cases = 0;
        let mut next = operation_after(None);
        while let Some(op) = next {
            next = operation_after(Some(op));
            cases += 1;
            match telling(op).await {
                Err(found) => failures.push(format!("{op:?} {found}")),
                Ok((wanted, worked, failed)) => {
                    if worked != wanted {
                        failures.push(format!("{op:?} told {worked:?}, not {wanted:?}"));
                    }
                    if !failed.is_empty() {
                        failures.push(format!("{op:?} failed and told {failed:?}"));
                    }
                }
            }
        }

        assert_eq!(cases, 20);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    /// What `op` has to tell and told, run with `dir` given to another
    /// directory the moment it is held; `None` for an operation that
    /// changes no name.
    async fn told_with_dir_exchanged(op: Op) -> Result<Option<(Vec<Change>, Vec<Change>)>, String> {
        let t = Told::new().await;
        let (fs, root, file, dir) = (&t.fs, &t.root, &t.file, &t.dir);
        // The directory held, and what it holds, before anything moves.
        let (held, entry, empty) = (t.id("dir"), t.id("dir/entry"), t.id("dir/empty"));
        let empty_links = std::fs::symlink_metadata(t.export.path().join("dir/empty"))
            .unwrap()
            .nlink();
        let exchanged = t.exchange_dir_once_held();
        let fifo = FileType::NamedPipe;
        // Once exchanged, the directory held is at the decoy's path.
        let made = |t: &Told| Change::Created {
            dir: held,
            name: "new".to_string(),
            object: t.id("decoy/new"),
        };

        let (wanted, told) = match op {
            Op::Lookup
            | Op::Getattr
            | Op::Read
            | Op::Readdir
            | Op::Write
            | Op::SetattrSize
            | Op::SetattrMode
            | Op::SetattrOwner
            | Op::Readlink
            | Op::Commit
            | Op::FsStats => return Ok(None),
            Op::Create => {
                let told = t.worked(fs.create(dir, "new", 0o644, None).await)?;
                (vec![made(&t)], told)
            }
            Op::CreateExclusive => {
                let told = t.worked(fs.create_exclusive(dir, "new", None, [7; 8]).await)?;
                (vec![made(&t)], told)
            }
            Op::Mkdir => {
                let told = t.worked(fs.mkdir(dir, "new", 0o755, None).await)?;
                (vec![made(&t)], told)
            }
            Op::Symlink => {
                let told = t.worked(fs.symlink(dir, "new", "anywhere", None).await)?;
                (vec![made(&t)], told)
            }
            Op::Mknod => {
                let told = t.worked(fs.mknod(dir, "new", fifo, 0o644, (0, 0), None).await)?;
                (vec![made(&t)], told)
            }
            Op::Remove => (
                vec![Change::Removed {
                    dir: held,
                    name: "entry".to_string(),
                    object: entry,
                    links_before: 1,
                }],
                t.worked(fs.remove(dir, "entry").await)?,
            ),
            Op::Rmdir => (
                vec![Change::Removed {
                    dir: held,
                    name: "empty".to_string(),
                    object: empty,
                    links_before: empty_links,
                }],
                t.worked(fs.rmdir(dir, "empty").await)?,
            ),
            Op::Rename => {
                // From the directory held; then, on an export of its own,
                // onto a name in it.
                let mut told = t.worked(fs.rename(dir, "entry", root, "moved").await)?;
                let onto = Told::new().await;
                let (onto_held, onto_entry) = (onto.id("dir"), onto.id("dir/entry"));
                let other = onto.id("other");
                let onto_exchanged = onto.exchange_dir_once_held();
                let done = onto
                    .fs
                    .rename(&onto.root, "other", &onto.dir, "entry")
                    .await;
                told.extend(onto.worked(done)?);
                if !onto_exchanged.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err("never took hold of the directory onto".to_string());
                }
                (
                    vec![
                        Change::Renamed {
                            from_dir: held,
                            from_name: "entry".to_string(),
                            to_dir: t.id("."),
                            to_name: "moved".to_string(),
                            object: entry,
                            replaced: None,
                        },
                        Change::Renamed {
                            from_dir: onto.id("."),
                            from_name: "other".to_string(),
                            to_dir: onto_held,
                            to_name: "entry".to_string(),
                            object: other,
                            replaced: Some(onto_entry),
                        },
                    ],
                    told,
                )
            }
            Op::Link => (
                vec![Change::Linked {
                    object: t.id("file"),
                    dir: held,
                    name: "second".to_string(),
                }],
                t.worked(fs.link(file, dir, "second").await)?,
            ),
        };
        if !exchanged.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("never took hold of the directory".to_string());
        }
        Ok(Some((wanted, told)))
    }

    /// What the scheme is told is about the objects the operation held,
    /// not about what stands at their paths by then: run with the
    /// directory it holds given to another one the moment it is held,
    /// every operation that changes a name tells of the directory held and
    /// of the objects in it.
    #[tokio::test]
    async fn what_is_told_is_about_the_objects_held() {
        let mut failures = Vec::new();
        let mut cases = 0;
        let mut next = operation_after(None);
        while let Some(op) = next {
            next = operation_after(Some(op));
            match told_with_dir_exchanged(op).await {
                Err(found) => failures.push(format!("{op:?} {found}")),
                Ok(None) => {}
                Ok(Some((wanted, told))) => {
                    cases += 1;
                    if told != wanted {
                        failures.push(format!("{op:?} told {told:?}, not {wanted:?}"));
                    }
                }
            }
        }

        // The nine operations that change a name.
        assert_eq!(cases, 9);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    // ===== What the backend says of a handle never issued =====

    /// Today's scheme, with other words for a handle it never issued.
    struct Reworded(PathHandles);

    impl HandleScheme for Reworded {
        fn root(&self) -> FileHandle {
            self.0.root()
        }

        fn open(&self, handle: &FileHandle, requires: Requires) -> io::Result<Pinned> {
            self.0.open(handle, requires).map_err(|error| {
                if error.kind() == NOT_ISSUED {
                    io::Error::new(NOT_ISSUED, "no such handle here")
                } else {
                    error
                }
            })
        }

        fn entry_handle(&self, dir: &Pinned, name: &str) -> io::Result<FileHandle> {
            self.0.entry_handle(dir, name)
        }

        fn changed(&self, change: Change) {
            self.0.changed(change);
        }
    }

    /// One NFSv3 request of `procedure` with `arguments`, to `backend`:
    /// the reply's bytes.
    async fn reply(backend: &LocalFilesystem, procedure: u32, arguments: &[u8]) -> Vec<u8> {
        use crate::metrics::Metrics;
        use crate::protocol::v3::rpc::RpcMessage;
        use crate::rpc::auth::Credentials;

        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        crate::nfs::dispatch(
            &call,
            arguments,
            backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap()
        .to_vec()
    }

    /// Whatever words a scheme has for a handle it never issued, a client
    /// gets the same answer to it: the backend says it in its own words,
    /// which the NFS handlers answer by.
    #[tokio::test]
    async fn a_handle_never_issued_is_answered_the_same_whatever_the_scheme_says() {
        use xdr_codec::Pack;

        let export = TempDir::new().unwrap();
        std::fs::create_dir(export.path().join("dir")).unwrap();
        let today = LocalFilesystem::new(export.path(), 1).unwrap();
        let reworded = LocalFilesystem::with_handles(export.path(), |root| {
            let scheme: Arc<dyn HandleScheme> = Arc::new(Reworded(PathHandles::new(1, root)?));
            Ok(scheme)
        })
        .unwrap();

        let mut unknown = 1u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; OPAQUE_LEN]);
        // XDR: the handle, words, a name, an empty sattr3.
        let fh = |wire: &mut Vec<u8>| {
            xdr_codec::pack_opaque_flex(&unknown, None, wire).unwrap();
        };
        let word = |wire: &mut Vec<u8>, value: u32| {
            value.pack(wire).unwrap();
        };
        let long = |wire: &mut Vec<u8>, value: u64| {
            value.pack(wire).unwrap();
        };
        let name = |wire: &mut Vec<u8>| {
            xdr_codec::pack_opaque_flex(b"name", None, wire).unwrap();
        };
        let sattr = |wire: &mut Vec<u8>| {
            for _ in 0..6 {
                0u32.pack(wire).unwrap();
            }
        };
        let mut requests: Vec<(&str, u32, Vec<u8>)> = Vec::new();
        let mut add = |label, procedure, build: &dyn Fn(&mut Vec<u8>)| {
            let mut wire = Vec::new();
            build(&mut wire);
            requests.push((label, procedure, wire));
        };
        add("GETATTR", 1, &|w| fh(w));
        add("SETATTR", 2, &|w| {
            fh(w);
            sattr(w);
            word(w, 0);
        });
        add("LOOKUP", 3, &|w| {
            fh(w);
            name(w);
        });
        add("ACCESS", 4, &|w| {
            fh(w);
            word(w, 0x3f);
        });
        add("READLINK", 5, &|w| fh(w));
        add("READ", 6, &|w| {
            fh(w);
            long(w, 0);
            word(w, 4096);
        });
        add("WRITE", 7, &|w| {
            fh(w);
            long(w, 0);
            word(w, 4);
            word(w, 2);
            xdr_codec::pack_opaque_flex(b"data", None, w).unwrap();
        });
        add("CREATE", 8, &|w| {
            fh(w);
            name(w);
            word(w, 0);
            sattr(w);
        });
        add("MKDIR", 9, &|w| {
            fh(w);
            name(w);
            sattr(w);
        });
        add("SYMLINK", 10, &|w| {
            fh(w);
            name(w);
            sattr(w);
            name(w);
        });
        add("MKNOD", 11, &|w| {
            fh(w);
            name(w);
            word(w, 7);
            sattr(w);
        });
        add("REMOVE", 12, &|w| {
            fh(w);
            name(w);
        });
        add("RMDIR", 13, &|w| {
            fh(w);
            name(w);
        });
        add("RENAME", 14, &|w| {
            fh(w);
            name(w);
            fh(w);
            name(w);
        });
        add("LINK", 15, &|w| {
            fh(w);
            fh(w);
            name(w);
        });
        add("READDIR", 16, &|w| {
            fh(w);
            long(w, 0);
            long(w, 0);
            word(w, 4096);
        });
        add("READDIRPLUS", 17, &|w| {
            fh(w);
            long(w, 0);
            long(w, 0);
            word(w, 4096);
            word(w, 4096);
        });
        add("FSSTAT", 18, &|w| fh(w));
        add("FSINFO", 19, &|w| fh(w));
        add("PATHCONF", 20, &|w| fh(w));
        add("COMMIT", 21, &|w| {
            fh(w);
            long(w, 0);
            word(w, 0);
        });

        let stale = 70i32.to_be_bytes();
        let mut differ = Vec::new();
        for (label, procedure, arguments) in &requests {
            let (said_today, said_reworded) = (
                reply(&today, *procedure, arguments).await,
                reply(&reworded, *procedure, arguments).await,
            );
            if said_today != said_reworded {
                differ.push(format!(
                    "{label}: {said_today:02x?} today, {said_reworded:02x?} reworded"
                ));
            }
            // Those that answer by the words: they say STALE.
            if ["GETATTR", "ACCESS", "READ", "WRITE", "FSINFO"].contains(label) {
                assert_eq!(said_today.get(24..28), Some(&stale[..]), "{label}");
            }
        }
        assert_eq!(requests.len(), 21);
        assert!(differ.is_empty(), "\n{}\n", differ.join("\n"));
    }
}
