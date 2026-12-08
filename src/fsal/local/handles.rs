// How the handles of a local export work, and what is done to the objects
// they name
//
// The line between the local backend and its file handles. Everything the
// backend does that concerns a handle goes through [`HandleScheme`]: the
// handle of the export root, from a handle to the object it names, from an
// object the backend has reached to its handle, the parent of a directory
// held, and the changes to the export's names that a scheme keeping a
// table of where objects are would want to hear of. How a scheme gets
// from a handle to an object, and from an object to a handle, is its own
// business: nothing outside this module knows that today's handles are
// the kernel's (`kernel`, the one scheme).
//
// The object held ([`Pinned`]) is defined here for that reason: only a
// scheme makes one. Its descriptor is private to this module and the
// modules below it, which make every call there is on a descriptor:
// `calls`, the calls on an object held and on the entries of a directory
// held; `as_caller`, the four that make an object, made as the caller;
// `proc_fd`, the three that have to go through /proc; `fh`, the
// kernel's handle calls. The operations (`super`) compose the functions
// of `calls`, and never have a descriptor to make a call of their own
// with.

pub(super) mod as_caller;
pub(super) mod calls;
pub(super) mod fh;
pub(super) mod fsid;
mod journal;
pub(super) mod kernel;
pub(super) mod open_files;
mod proc_fd;
pub(super) mod sections;
pub(super) mod startup;
mod volume;
pub(super) mod wire;

use std::fmt;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
#[cfg(test)]
use std::path::Path;

use rustix::fs::OFlags;

use crate::fsal::handle::{FileHandle, HandleError};

use crate::fsal::{FileType, Requires};

/// Why [`HandleScheme::open`] holds no object: the handle reaches none,
/// or the object it reaches cannot be held for the operation. Two types,
/// so that no kind of OS error ever stands for a handle refused, and no
/// refusal is told by its words. (The one OS error that does say
/// something of a handle is the OS's own `ESTALE`, a gone object, which
/// `HandleError::of` reads as such; it is never made up to stand for a
/// handle malformed or not ours.)
#[derive(Debug)]
pub(super) enum Unopened {
    /// The handle reaches no object, and why, in the FSAL's words
    /// ([`HandleError`]): malformed or not this scheme's, said before the
    /// kernel is asked anything; or issued, for an object that is gone,
    /// which only the kernel can say (the kernel's scheme: `ESTALE` from
    /// `open_by_handle_at(2)`, as the cause).
    Handle(HandleError),
    /// The handle reaches an object that is not of the kind required
    /// ([`Requires::check`]), or that the OS refused to hold: by the kind
    /// the OS gave, which the NFS layer answers by.
    Object(io::Error),
}

#[cfg(test)]
impl Unopened {
    /// For tests: why the handle reaches no object, if that is why.
    pub(super) fn why(&self) -> Option<crate::fsal::Unusable> {
        match self {
            Self::Handle(error) => Some(error.why()),
            Self::Object(_) => None,
        }
    }

    /// For tests: the kind of the OS error underneath (an object's, or
    /// `ESTALE` under a gone one); `Other` where there is none.
    pub(super) fn kind(&self) -> io::ErrorKind {
        use std::error::Error;
        match self {
            Self::Object(error) => error.kind(),
            Self::Handle(error) => error
                .source()
                .and_then(|cause| cause.downcast_ref::<io::Error>())
                .map_or(io::ErrorKind::Other, io::Error::kind),
        }
    }
}

#[cfg(test)]
impl fmt::Display for Unopened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handle(error) => error.fmt(f),
            Self::Object(error) => error.fmt(f),
        }
    }
}

/// How an object is held: `O_PATH`, which holds the object itself without
/// reading, writing or waiting on it (a FIFO does not block, a device is
/// not touched) and needs no permission on it; `O_NOFOLLOW`, so that a
/// symbolic link is held as the link it is. `calls::tests` holds what
/// each set of flags does.
const HOLD: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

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
    /// The identity `meta` gives: where an identity is made, with
    /// [`of_statx`](Self::of_statx).
    pub(super) fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    /// The identity `statx(2)` gives: the same as [`of`](Self::of) makes
    /// from the same object, whose `Metadata` is read from the same call.
    pub(super) fn of_statx(stat: &rustix::fs::Statx) -> Self {
        Self {
            dev: rustix::fs::makedev(stat.stx_dev_major, stat.stx_dev_minor),
            ino: stat.stx_ino,
        }
    }
}

/// How messages and logs name an object: by its identity, which is true
/// of it whatever the scheme and wherever its names are. Never a path.
impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "object {}:{}", self.dev, self.ino)
    }
}

/// Map an `std` file type onto the FSAL's.
pub(super) fn ftype_of(ft: fs::FileType) -> FileType {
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

/// An object of the export, held open: what every operation acts on.
///
/// A handle names an object, and the scheme gives the backend that object
/// held ([`HandleScheme::open`]); an entry the backend reaches from a
/// directory it holds, `calls` holds by the descriptor it reached it with
/// ([`Reached`]), and the scheme makes a `Pinned` of it
/// ([`HandleScheme::reached`]); the parent of a directory is the scheme's
/// to say ([`HandleScheme::parent`]). Nothing else makes one: there is no
/// way from a path to a `Pinned` outside this module, no way to read a
/// path out of one, and no way to its descriptor outside this module and
/// the modules below it.
///
/// The descriptor is opened with [`HOLD`] (by the kernel's handle, or
/// relative to a directory held), or is the descriptor that made the
/// object (a new file's, opened to write it; a new directory's, opened to
/// list it). What it says the object is ([`meta`](Self::meta)) is read
/// from it once, when it is held. Whatever is put at the object's names
/// meanwhile is another object the operation never sees.
pub(super) struct Pinned {
    /// The descriptor.
    file: fs::File,
    /// What the descriptor says the object is.
    meta: fs::Metadata,
    /// Neither `Send` nor `Sync`: an object is held, acted on and let go
    /// on the one thread of the blocking pool its call runs on
    /// (`crate::fsal::local::pool`), never opened on a runtime's thread
    /// and moved into a trip, nor handed out of one.
    on_this_thread: PhantomData<*const ()>,
}

impl Pinned {
    /// Hold `fd`.
    fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let file = fs::File::from(fd);
        let meta = file.metadata()?;
        Ok(Self {
            file,
            meta,
            on_this_thread: PhantomData,
        })
    }

    /// The descriptor, for the calls of this module and those below it:
    /// on the object, or on its entries. Nothing above has it.
    fn fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    /// What the descriptor said the object is when it was held.
    pub(super) fn meta(&self) -> &fs::Metadata {
        &self.meta
    }

    /// What the descriptor says the object is now (`fstat(2)`): the
    /// attributes of an object held across a call, after it.
    pub(super) fn meta_now(&self) -> io::Result<fs::Metadata> {
        self.file.metadata()
    }

    /// The identity of the object.
    pub(super) fn id(&self) -> ObjectId {
        ObjectId::of(&self.meta)
    }

    /// For tests of the backend: hold what is at `path`, which has to be
    /// of the kind `requires`.
    #[cfg(test)]
    pub(super) fn open_for_test(path: &Path, requires: Requires) -> io::Result<Self> {
        let fd = rustix::fs::open(path, HOLD, rustix::fs::Mode::empty())?;
        let held = Self::from_fd(fd)?;
        requires.check(ftype_of(held.meta.file_type()))?;
        Ok(held)
    }
}

/// An object `calls` reached from a directory held, by the descriptor it
/// was reached with: for the scheme to make a [`Pinned`] of
/// ([`HandleScheme::reached`]). Nobody above this module can open the
/// descriptor or make a call on it.
pub(super) struct Reached(OwnedFd);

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
/// directory the change was made in. The object is exact in six of them:
///
/// - CREATE and CREATE EXCLUSIVE read the new object from the descriptor
///   the creating `open(2)` returned;
/// - MKDIR, SYMLINK and MKNOD read it from the descriptor they take of
///   the object just after the call, through the directory held, and
///   check that it is of the kind made and the daemon's;
/// - LINK reads it from the descriptor the operation took hold of.
///
/// (A MKDIR, SYMLINK or MKNOD whose name another request takes away and
/// gives to an object of the same kind of the daemon's, between the call
/// and the descriptor, tells of that object.)
///
/// What is read by name. Everywhere else the object is read by the name,
/// through the directory held, just before the call:
///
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
/// learns of those objects when [`HandleScheme::reached`] is given them.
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
/// method runs: [`root`](Self::root) wherever the backend's root handle is
/// asked for, which is synchronous code, and so has to be at hand without
/// a system call; every other method on tokio's blocking pool, in the
/// same task as the operation's own calls, so a scheme may make system
/// calls in them (the kernel's file handles take one for each).
pub(super) trait HandleScheme: Send + Sync {
    /// The handle of the export root.
    fn root(&self) -> FileHandle;

    /// The object `handle` names, held, if it is of the kind `requires`.
    /// The one way from a handle to an object. A handle that reaches no
    /// object is refused with [`Unopened::Handle`], which says why; any
    /// other error is about the object ([`Unopened::Object`]).
    fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened>;

    /// Whether `handle` is one the scheme would open, as far as can be
    /// told without the kernel: refused as [`open`](Self::open) refuses a
    /// handle malformed or not the scheme's, and nothing else. Makes no
    /// system call, so it runs wherever it is asked. The kernel's scheme
    /// keeps the two in agreement by giving both one function
    /// (`wire::open`); a token that only `check` makes and `open` takes
    /// would carry the scheme's own decoded handle through this trait,
    /// which names no scheme's types, so it is not used.
    fn check(&self, handle: &FileHandle) -> Result<(), HandleError>;

    /// The object the backend reached from a directory it holds, held by
    /// `reached`, which `calls` opened through that directory without
    /// following a link: as a [`Pinned`]. Fails when the descriptor cannot
    /// say what it holds. Whether the object may have a handle is for
    /// [`handle`](Self::handle) to say.
    fn reached(&self, reached: Reached) -> io::Result<Pinned>;

    /// The parent of the directory `dir`, held: what LOOKUP of `..`
    /// answers. For the export root (the one the scheme holds, whatever
    /// stands at its path now) it answers [`crate::fsal::Boundary::ExportRoot`],
    /// for the protocol layer to answer as its protocol says; no other
    /// directory's parent is above it, and a directory that is not under
    /// the root has none to give (refused with the boundary met).
    /// Which object is the root, and which is a directory's parent, is the
    /// scheme's to know, so it is the scheme's to answer, not the
    /// operation's.
    fn parent(&self, dir: &Pinned) -> io::Result<Pinned>;

    /// Whether `dir` is the export root: the one the scheme holds,
    /// whatever stands at its path now, as [`parent`](Self::parent) tells
    /// it. For a listing of the root, whose `..` is given the root's own
    /// number: the number of the directory above an export's root is not
    /// told.
    fn is_root(&self, dir: &Pinned) -> bool;

    /// The handle of `object`, an object the backend holds; refused as
    /// [`crate::fsal::Boundary::OtherFilesystem`] for one across a mount
    /// point.
    fn handle(&self, object: &Pinned) -> io::Result<FileHandle>;

    /// `change` has been made to the names of the export. See [`Change`]
    /// for what that does and does not say. A scheme that fails to take
    /// note says so; the change stays made, and the backend logs it.
    fn changed(&self, change: Change) -> io::Result<()>;

    /// The identity of the filesystem the export is on, as a person can
    /// compare it with `blkid`, and how it was had.
    fn volume(&self) -> String;

    /// What to warn of at startup about that identity, if anything.
    fn volume_warning(&self) -> Option<String>;

    /// The descriptor the scheme holds the export root by, shared: the
    /// canary is made there (`crate::fsal::durable::Canary`), with no
    /// descriptor of its own for the root. `None` when the scheme holds
    /// none; the backend then holds one for it.
    fn held_root(&self) -> Option<std::sync::Arc<OwnedFd>> {
        None
    }

    /// The identity of the filesystem the export is on, as bytes: the
    /// same for every export, subvolume and bind mount of one filesystem
    /// (one superblock), and what the exports of a filesystem share their
    /// write verifier by (`crate::fsal::durable::WriteVerifiers`). `None`
    /// when the scheme knows none; the export then has a verifier of its
    /// own.
    fn filesystem(&self) -> Option<Vec<u8>>;

    /// How the `fsid` of the export's objects is had ([`fsid::Fsids`]):
    /// from the identity of the filesystem, by the space of inode numbers
    /// an object is in. Worked out when the scheme is made, from the root
    /// it holds.
    fn fsids(&self) -> fsid::Fsids;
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

#[cfg(test)]
mod tests {
    use super::kernel::KernelHandles;
    use super::volume;
    use super::wire::HandleKey;
    use super::*;
    use crate::fsal::Boundary;
    use crate::fsal::name::{EntryName, checked_entry, checked_lookup};
    use crate::test_volumes::{Volume, held_as_a_root, tmpfs_shown, volume_test, whole_uuid};

    use super::super::tests::{exchange, operation_after};
    use super::super::{LocalFilesystem, identity_at};
    use crate::fsal::faulty::Op;
    use crate::fsal::listing::collect;
    use crate::fsal::{FileType, Filesystem, ReadRange, WriteAt};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    /// The scheme for an export at `path`, signed with the tests' key.
    fn scheme(uid: u32, path: &Path) -> KernelHandles {
        KernelHandles::new(uid, path, HandleKey::for_test()).unwrap()
    }

    /// The entry `name` of the directory `dir`, held as the backend holds
    /// it: through the directory, given to the scheme.
    fn entry(scheme: &KernelHandles, dir: &Pinned, name: &str) -> io::Result<Pinned> {
        let name = EntryName::new(name).unwrap();
        let fd = rustix::fs::openat(dir.fd(), name.as_str(), HOLD, rustix::fs::Mode::empty())?;
        scheme.reached(Reached(fd))
    }

    /// The handle of the entry `name` of the directory `dir`.
    fn entry_handle(scheme: &KernelHandles, dir: &Pinned, name: &str) -> FileHandle {
        scheme.handle(&entry(scheme, dir, name).unwrap()).unwrap()
    }

    /// A handle the scheme never issued is told from one whose object is
    /// gone by the kind of the error, and only that kind says "never
    /// issued".
    #[test]
    fn a_handle_never_issued_is_told_from_one_whose_object_is_gone() {
        let export = TempDir::new().unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        std::fs::create_dir(export.path().join("dir")).unwrap();
        let path = export.path().canonicalize().unwrap();
        let scheme = scheme(7, &path);
        let other = KernelHandles::new(8, &path, HandleKey::for_test()).unwrap();
        let other_key =
            KernelHandles::new(7, &path, HandleKey::from_bytes(&[3; 32]).unwrap()).unwrap();

        // What it issued, it opens.
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        assert_eq!(root.id(), identity_at(&path).unwrap());
        let file = entry_handle(&scheme, &root, "file");
        let held = scheme.open(&file, Requires::RegularFile).unwrap();
        let at = identity_at(&export.path().join("file")).unwrap();
        assert_eq!(held.id(), at);

        // Malformed: too short, of a version byte no handle has (bytes
        // made up); never issued by this scheme: another export's, one
        // signed with another key.
        use crate::fsal::Unusable::{Malformed, NotOurs};
        let mut unknown = 7u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; 28]);
        for (handle, why) in [
            (Vec::new(), Malformed),
            (vec![0, 0, 0, 7], Malformed),
            (unknown, Malformed),
            (other.root(), NotOurs),
            (other_key.root(), NotOurs),
        ] {
            let error = scheme.open(&handle, Requires::Any).err().unwrap();
            assert_eq!(error.why(), Some(why), "{handle:?}: {error}");
            assert!(error.to_string().starts_with("Invalid handle"), "{error}");
        }

        // Issued, for an object of another kind.
        let dir = entry_handle(&scheme, &root, "dir");
        let error = scheme.open(&dir, Requires::RegularFile).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
        assert_eq!(error.why(), None);

        // Issued, for an object that is gone: ESTALE, as the kernel says.
        drop(held);
        std::fs::remove_file(export.path().join("file")).unwrap();
        let gone = |handle: &FileHandle, path: &Path| match scheme.open(handle, Requires::Any) {
            Ok(still) => {
                drop(still);
                panic!(
                    "{} was removed, and still opens; held by: {}",
                    path.display(),
                    crate::test_children::holders_of(&path.to_string_lossy())
                )
            }
            Err(error) => error,
        };
        let error = gone(&file, &path.join("file"));
        assert_eq!(error.why(), Some(crate::fsal::Unusable::Gone), "{error}");
        assert_eq!(
            error.kind(),
            io::ErrorKind::StaleNetworkFileHandle,
            "{error}"
        );
        std::fs::remove_dir(export.path().join("dir")).unwrap();
        let error = gone(&dir, &path.join("dir"));
        assert_eq!(
            error.kind(),
            io::ErrorKind::StaleNetworkFileHandle,
            "{error}"
        );
    }

    /// Messages name an object by its identity, and by nothing else.
    #[test]
    fn an_object_is_named_by_its_identity() {
        let id = ObjectId {
            dev: 64769,
            ino: 42,
        };
        assert_eq!(id.to_string(), "object 64769:42");
    }

    /// The handle of an object is the handle of what it is, however it was
    /// reached: by name, as `.`, as the parent of a directory in it.
    #[test]
    fn an_object_reached_has_the_handle_of_what_it_is() {
        let export = TempDir::new().unwrap();
        std::fs::create_dir_all(export.path().join("dir/sub")).unwrap();
        let path = export.path().canonicalize().unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        let dir_handle = entry_handle(&scheme, &root, "dir");
        let dir = scheme.open(&dir_handle, Requires::Directory).unwrap();
        let sub = entry_handle(&scheme, &dir, "sub");
        let held_sub = scheme.open(&sub, Requires::Directory).unwrap();
        assert_eq!(held_sub.id(), identity_at(&path.join("dir/sub")).unwrap());

        let again = |held: &Pinned| Reached(held.fd().try_clone_to_owned().unwrap());
        let itself = scheme.reached(again(&dir)).unwrap();
        assert_eq!(scheme.handle(&itself).unwrap(), dir_handle);
        let parent = |held: &Pinned| {
            let parent = scheme.parent(held).unwrap();
            (scheme.handle(&parent).unwrap(), parent.id())
        };
        assert_eq!(parent(&held_sub), (dir_handle.clone(), dir.id()));
        assert_eq!(parent(&dir), (scheme.root(), root.id()));
        // The root's parent is above the export: what to answer for it is
        // the protocol's.
        let boundary = scheme.parent(&root).err().unwrap();
        assert_eq!(boundary_of(&boundary), Some(Boundary::ExportRoot));
    }

    /// The boundary inside an error of the scheme, if there is one.
    fn boundary_of(error: &io::Error) -> Option<Boundary> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Boundary>())
            .copied()
    }

    /// A symbolic link is held by its handle as the link, never followed:
    /// to a file, to a directory, to nothing.
    #[test]
    fn a_link_is_held_by_its_handle_as_the_link() {
        let export = TempDir::new().unwrap();
        let e = export.path();
        std::fs::write(e.join("file"), b"").unwrap();
        std::fs::create_dir(e.join("dir")).unwrap();
        std::os::unix::fs::symlink("file", e.join("to-file")).unwrap();
        std::os::unix::fs::symlink("dir", e.join("to-dir")).unwrap();
        std::os::unix::fs::symlink("nothing", e.join("dangling")).unwrap();
        let path = e.canonicalize().unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        for link in ["to-file", "to-dir", "dangling"] {
            let handle = entry_handle(&scheme, &root, link);
            let held = scheme.open(&handle, Requires::Any).unwrap();
            assert!(held.meta().file_type().is_symlink(), "{link}");
            assert_eq!(held.id(), identity_at(&path.join(link)).unwrap(), "{link}");
            let error = scheme.open(&handle, Requires::Directory).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{link}");
        }
    }

    /// What tmpfs gives, measured: a kernel handle of 12 bytes, so a
    /// handle of 37 bytes.
    #[test]
    fn a_tmpfs_handle_is_37_bytes() {
        let export = TempDir::new().unwrap();
        let path = export.path().canonicalize().unwrap();
        let root = Pinned::open_for_test(&path, Requires::Directory).unwrap();
        let (filesystem, _) = startup::filesystem_of(root.fd());
        assert_eq!(filesystem, "tmpfs");
        let (kernel, _) = fh::name_to_handle(root.fd()).unwrap();
        assert_eq!(kernel.bytes.len(), 12);
        assert_eq!(scheme(7, &path).root().len(), 37);
    }

    /// The root's parent is the root the scheme holds, whatever stands at
    /// the root's path by now: renamed away, and another directory made
    /// there, the root is still the one held: its parent is the export
    /// root's boundary, and the new directory's (reached by name from
    /// above the export, as no handle reaches it) is no root at all.
    #[test]
    fn the_parent_of_the_root_is_the_root_held() {
        let base = TempDir::new().unwrap();
        let path = base.path().canonicalize().unwrap().join("export");
        std::fs::create_dir_all(path.join("dir")).unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        let held = root.id();

        std::fs::rename(&path, base.path().join("was-export")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(root.id(), held);
        let boundary = scheme.parent(&root).err().unwrap();
        assert_eq!(boundary_of(&boundary), Some(Boundary::ExportRoot));
        let new = Pinned::open_for_test(&path, Requires::Directory).unwrap();
        let error = scheme.parent(&new).err().unwrap();
        assert_eq!(boundary_of(&error), Some(Boundary::OutsideExport));
    }

    /// The directory checked is the directory returned: `..` is held once,
    /// and what the walk up from it finds is said of that very descriptor.
    /// Here the directory is moved to another parent (in the export) right
    /// after its `..` is first held: the parent given is the first one, not
    /// what `..` leads to by then.
    #[test]
    fn the_parent_checked_is_the_parent_given() {
        let export = TempDir::new().unwrap();
        let path = export.path().canonicalize().unwrap();
        std::fs::create_dir_all(path.join("first/dir")).unwrap();
        std::fs::create_dir(path.join("second")).unwrap();
        let scheme = scheme(7, &path);
        let dir = Pinned::open_for_test(&path.join("first/dir"), Requires::Directory).unwrap();
        let first = identity_at(&path.join("first")).unwrap();
        let (from, to) = (path.join("first/dir"), path.join("second/dir"));
        scheme.after_first_step_up(move || std::fs::rename(&from, &to).unwrap());
        let parent = scheme.parent(&dir).unwrap();
        assert_eq!(parent.id(), first);
        assert!(path.join("second/dir").exists());
    }

    /// A directory moved out of the export, on the same filesystem, keeps
    /// its handle, as with nfsd without `subtree_check`; but its `..` is
    /// refused, so that it cannot be climbed out of. A directory moved
    /// within the export keeps its `..`, the directory it is in now.
    #[test]
    fn a_directory_moved_out_of_the_export_cannot_be_climbed() {
        let base = TempDir::new().unwrap();
        let path = base.path().canonicalize().unwrap().join("export");
        std::fs::create_dir_all(path.join("dir/sub/deeper")).unwrap();
        std::fs::create_dir(path.join("other")).unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        let dir = scheme
            .open(&entry_handle(&scheme, &root, "dir"), Requires::Directory)
            .unwrap();
        let sub = entry_handle(&scheme, &dir, "sub");
        let held = scheme.open(&sub, Requires::Directory).unwrap();
        let deeper = entry_handle(&scheme, &held, "deeper");
        drop(held);

        // Moved within the export: `..` is where it is now.
        std::fs::rename(path.join("dir/sub"), path.join("other/sub")).unwrap();
        let held = scheme.open(&sub, Requires::Directory).unwrap();
        let up = scheme.parent(&held).unwrap();
        assert_eq!(up.id(), identity_at(&path.join("other")).unwrap());
        drop((held, up));

        // Moved out of it: still reached by its handle, and refused a way up.
        std::fs::rename(path.join("other/sub"), base.path().join("sub")).unwrap();
        for handle in [&sub, &deeper] {
            let held = scheme.open(handle, Requires::Directory).unwrap();
            if handle == &deeper {
                assert_eq!(
                    held.id(),
                    identity_at(&base.path().join("sub/deeper")).unwrap()
                );
            }
            let error = scheme.parent(&held).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert_eq!(boundary_of(&error), Some(Boundary::OutsideExport));
        }
    }

    /// A filesystem mounted inside the export: what is reached across the
    /// mount point gets no handle; the directory under the mount point's
    /// name in the export is not reached either, as no handle can name it.
    #[test]
    fn nothing_across_a_mount_point_gets_a_handle() {
        let export = TempDir::new().unwrap();
        let mount_point = export.path().join("mnt");
        std::fs::create_dir(&mount_point).unwrap();
        let mounted = Mounted::tmpfs(&mount_point);
        std::fs::write(mount_point.join("file"), b"on another filesystem").unwrap();
        let path = export.path().canonicalize().unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();

        let across = entry(&scheme, &root, "mnt").unwrap();
        assert_ne!(across.id().dev, root.id().dev);
        let error = scheme.handle(&across).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(
            error.to_string(),
            "Refused to reach an object across a mount point"
        );
        assert_eq!(boundary_of(&error), Some(Boundary::OtherFilesystem));
        // Nor what is in it.
        let file = entry(&scheme, &across, "file").unwrap();
        assert!(scheme.handle(&file).is_err());
        drop((across, file));
        drop(mounted);
        // Once unmounted, the directory is the export's, and has one.
        assert!(
            scheme
                .handle(&entry(&scheme, &root, "mnt").unwrap())
                .is_ok()
        );
    }

    /// A mount point among the entries of a directory that is listed: it
    /// is listed by the number of the directory mounted on, and a look at
    /// it gives nothing of what is mounted there.
    #[tokio::test]
    async fn a_mount_point_is_listed_by_what_it_is_mounted_on_and_not_looked_into() {
        use crate::fsal::listing::{self, DirCookie, NotLooked, Which, collect::Collector};
        let export = TempDir::new().unwrap();
        let mount_point = export.path().join("mnt");
        std::fs::create_dir(&mount_point).unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        let under = std::fs::metadata(&mount_point).unwrap().ino();
        let mounted = Mounted::tmpfs(&mount_point);
        assert_ne!(std::fs::metadata(&mount_point).unwrap().ino(), under);
        let fs = LocalFilesystem::new(export.path(), 7, HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let listing = listing::list(&fs, &root, DirCookie::START, Collector::looking(100))
            .await
            .unwrap();
        let looked = |name: &str| {
            let entry = listing
                .sink
                .seen
                .iter()
                .find(|entry| entry.which == Which::Entry && entry.name() == name)
                .unwrap();
            let looked = entry.looked.clone().unwrap();
            (entry.fileid, looked.map(|looked| looked.attributes.fileid))
        };
        assert_eq!(looked("mnt"), (under, Err(NotLooked::Elsewhere)));
        let file = std::fs::metadata(export.path().join("file")).unwrap().ino();
        assert_eq!(looked("file"), (file, Ok(file)));
        drop(mounted);
    }

    /// A tmpfs mounted at a path, unmounted when this is dropped.
    struct Mounted(std::ffi::CString);

    impl Mounted {
        fn tmpfs(at: &Path) -> Self {
            use std::os::unix::ffi::OsStrExt;
            let target = std::ffi::CString::new(at.as_os_str().as_bytes()).unwrap();
            // SAFETY: NUL-terminated strings, and no data.
            let rc = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            assert_eq!(rc, 0, "mount: {}", io::Error::last_os_error());
            Self(target)
        }

        /// `source` bind-mounted at `at`.
        fn bind(source: &Path, at: &Path) -> Self {
            use std::os::unix::ffi::OsStrExt;
            let source = std::ffi::CString::new(source.as_os_str().as_bytes()).unwrap();
            let target = std::ffi::CString::new(at.as_os_str().as_bytes()).unwrap();
            // SAFETY: NUL-terminated strings, and no data.
            let rc = unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            assert_eq!(rc, 0, "mount --bind: {}", io::Error::last_os_error());
            Self(target)
        }
    }

    /// The export's root is a bind mount of a directory of the tests'
    /// filesystem: a directory moved out of the bound subtree, but still
    /// on the filesystem, keeps its handle, and its `..`, which the kernel
    /// answers `ENOENT` for (it is outside the mount), is refused as every
    /// other way out of the export.
    #[test]
    fn a_directory_that_left_a_bind_mounted_root_cannot_be_climbed() {
        let base = TempDir::new().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        std::fs::create_dir_all(base_path.join("subtree/dir")).unwrap();
        std::fs::create_dir(base_path.join("export")).unwrap();
        let mounted = Mounted::bind(&base_path.join("subtree"), &base_path.join("export"));
        let scheme = scheme(7, &base_path.join("export"));
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();
        let dir = entry_handle(&scheme, &root, "dir");
        std::fs::rename(base_path.join("subtree/dir"), base_path.join("left")).unwrap();
        let held = scheme.open(&dir, Requires::Directory).unwrap();
        let error = scheme.parent(&held).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(
            error.to_string(),
            "Refused to reach the parent of a directory outside the export"
        );
        assert_eq!(boundary_of(&error), Some(Boundary::OutsideExport));
        drop((held, root, scheme));
        drop(mounted);
    }

    /// Directories `depth` levels below `top`, each named `d`, made one
    /// below the other through descriptors (a path to the deepest would be
    /// longer than `PATH_MAX`): the deepest, held.
    fn deep(top: &Pinned, depth: usize) -> Pinned {
        let mut at = rustix::fs::openat(top.fd(), ".", HOLD, rustix::fs::Mode::empty()).unwrap();
        for _ in 0..depth {
            rustix::fs::mkdirat(&at, "d", rustix::fs::Mode::from_raw_mode(0o755)).unwrap();
            at = rustix::fs::openat(&at, "d", HOLD, rustix::fs::Mode::empty()).unwrap();
        }
        Pinned::from_fd(at).unwrap()
    }

    /// `..` is given for a directory as deep below the root as one path
    /// of `PATH_MAX` bytes can name (`MAX_STEPS_UP`, 2048 levels), and
    /// refused one level deeper: one LOOKUP of `..` takes at most that
    /// many steps up, however deep the tree.
    #[test]
    fn the_walk_up_for_dot_dot_is_bounded() {
        use super::kernel::MAX_STEPS_UP;
        assert_eq!(MAX_STEPS_UP, 2048);
        let export = TempDir::new().unwrap();
        let path = export.path().canonicalize().unwrap();
        std::fs::create_dir(path.join("a")).unwrap();
        std::fs::create_dir(path.join("b")).unwrap();
        let scheme = scheme(7, &path);
        let root = scheme.open(&scheme.root(), Requires::Directory).unwrap();

        let within = deep(&entry(&scheme, &root, "a").unwrap(), MAX_STEPS_UP - 1);
        let up = scheme.parent(&within).unwrap();
        assert_ne!(up.id(), within.id());
        let deeper = deep(&entry(&scheme, &root, "b").unwrap(), MAX_STEPS_UP);
        let error = scheme.parent(&deeper).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(boundary_of(&error), Some(Boundary::TooDeep));
    }

    /// The startup check opens the root by its own handle and compares the
    /// object it gets with the root held: given the kernel handle of
    /// another directory, it refuses the export, saying so.
    #[test]
    fn the_startup_check_compares_what_the_root_handle_opens() {
        let export = TempDir::new().unwrap();
        let path = export.path().canonicalize().unwrap();
        std::fs::create_dir(path.join("other")).unwrap();
        let mount = std::fs::File::open(&path).unwrap();
        let other = Pinned::open_for_test(&path.join("other"), Requires::Directory).unwrap();
        let (other_fh, _) = fh::name_to_handle(other.fd()).unwrap();
        let error = super::kernel::for_tests::confirm_with(&path, mount.as_fd(), &other_fh)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("opened another object"),
            "{error}"
        );
        let (root_fh, _) = fh::name_to_handle(mount.as_fd()).unwrap();
        assert!(super::kernel::for_tests::confirm_with(&path, mount.as_fd(), &root_fh).is_ok());
    }

    /// tmpfs checks the generation in a kernel handle: the kernel handle of
    /// a file with its generation set to 0 is stale, not the file. (ext4
    /// and btrfs accept a generation of 0 for any inode, one of the reasons
    /// every handle is signed; see the scheme's description.)
    #[test]
    fn tmpfs_refuses_a_made_up_generation_of_zero() {
        let export = TempDir::new().unwrap();
        let path = export.path().canonicalize().unwrap();
        std::fs::write(path.join("file"), b"").unwrap();
        let mount = std::fs::File::open(&path).unwrap();
        let file = Pinned::open_for_test(&path.join("file"), Requires::Any).unwrap();
        let (mut kernel, _) = fh::name_to_handle(file.fd()).unwrap();
        assert!(fh::open_by_handle(mount.as_fd(), &kernel, HOLD).is_ok());
        // shmem_encode_fh: the generation is the first word of the bytes.
        kernel.bytes[..4].copy_from_slice(&[0; 4]);
        let error = fh::open_by_handle(mount.as_fd(), &kernel, HOLD).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ESTALE), "{error}");
    }

    impl Drop for Mounted {
        fn drop(&mut self) {
            // SAFETY: a NUL-terminated string.
            unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
        }
    }

    /// At the backend, a handle never issued keeps the message it has
    /// always had and no OS error, which the NFS handlers would answer by
    /// its kind; an object that is gone keeps the kind, ESTALE, and the
    /// message with what was being done.
    #[tokio::test]
    async fn the_backend_answers_by_the_kind_the_scheme_gives() {
        let export = TempDir::new().unwrap();
        std::fs::write(export.path().join("file"), b"").unwrap();
        let fs = LocalFilesystem::new(export.path(), 1, HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();

        let mut unknown = 1u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; 28]);
        use crate::fsal::Unusable;
        let error = fs.getattr(&unknown).await.unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Invalid handle: not found in handle manager"
        );
        assert_eq!(HandleError::of(&error), Some(Unusable::Malformed));
        assert!(
            error.chain().all(|cause| !cause.is::<io::Error>()),
            "{error:?}"
        );
        let mut other_key = fs.root_file_handle();
        if let Some(last) = other_key.last_mut() {
            *last ^= 1;
        }
        let error = fs.getattr(&other_key).await.unwrap_err();
        assert_eq!(HandleError::of(&error), Some(Unusable::NotOurs));
        assert_eq!(
            error.to_string(),
            "Invalid handle: not found in handle manager"
        );

        std::fs::remove_file(export.path().join("file")).unwrap();
        let error = fs.getattr(&file).await.unwrap_err();
        assert_eq!(HandleError::of(&error), Some(Unusable::Gone));
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::StaleNetworkFileHandle));
        let said = format!("{error:#}");
        assert!(
            said.starts_with(
                "The object the handle names is gone: Cannot use the object of the handle \
                 where Any is required"
            ),
            "{said}"
        );
        assert!(said.contains("(os error 116)"), "{said}");
    }

    /// The key a handle is signed with is the server's: a handle signed
    /// with another key is never issued, and one sealed for a file outside
    /// the export with the right key opens (which is why the key is kept
    /// secret).
    #[test]
    fn the_signature_is_what_keeps_a_made_up_handle_out() {
        let base = TempDir::new().unwrap();
        let path = base.path().canonicalize().unwrap().join("export");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"inside").unwrap();
        std::fs::write(base.path().join("outside"), b"outside").unwrap();
        let kernel_of = |name: &Path| {
            let held = Pinned::open_for_test(name, Requires::Any).unwrap();
            fh::name_to_handle(held.fd()).unwrap().0
        };
        let root = kernel_of(&path);
        let elsewhere = kernel_of(base.path());
        let other = HandleKey::from_bytes(&[3; 32]).unwrap();
        let held = held_as_a_root(&path);
        let ours = volume::of(held.as_fd(), "tmpfs").unwrap().bytes;
        let made_up_on = |volume: &[u8], name: &Path, root: &fh::KernelFh, key: &HandleKey| {
            let export = wire::Export {
                uid: 7,
                volume,
                root,
            };
            wire::seal(export, &kernel_of(name), key).unwrap()
        };
        let made_up =
            |name: &Path, root: &fh::KernelFh, key: &HandleKey| made_up_on(&ours, name, root, key);
        let signed = scheme(7, &path);
        let outside = base.path().join("outside");
        let inside = path.join("inside");
        for (what, handle) in [
            ("outside, another key", made_up(&outside, &root, &other)),
            ("inside, another key", made_up(&inside, &root, &other)),
            // The key and the uid, but bound to another root (the
            // directory above the export): what a uid given to another
            // directory meets.
            (
                "inside, another root",
                made_up(&inside, &elsewhere, &HandleKey::for_test()),
            ),
            // The key, the uid and the root, but bound to another volume:
            // what a uid pointed at another filesystem, whose root has the
            // same kernel handle, meets.
            (
                "inside, another volume",
                made_up_on(&[0x5a; 8], &inside, &root, &HandleKey::for_test()),
            ),
        ] {
            let error = signed.open(&handle, Requires::Any).err().unwrap();
            assert_eq!(error.why(), Some(crate::fsal::Unusable::NotOurs), "{what}");
        }
        let opened = signed.open(
            &made_up(&inside, &root, &HandleKey::for_test()),
            Requires::Any,
        );
        assert_eq!(opened.unwrap().id(), identity_at(&inside).unwrap());
    }

    /// The identity of a filesystem, as the scheme gets it (asked through
    /// a descriptor held as the scheme holds a root): two tmpfs mounts have
    /// two (tmpfs makes a UUID at each mount); one mount, the same one each
    /// time it is asked: its `f_fsid`, 8 bytes; what the scheme shows is
    /// it, with the UUID it is the fold of where this kernel gives that
    /// whole (6.9 and later), and nothing else.
    #[test]
    fn two_filesystems_have_two_identities() {
        let base = TempDir::new().unwrap();
        let (one, two) = (base.path().join("one"), base.path().join("two"));
        std::fs::create_dir(&one).unwrap();
        std::fs::create_dir(&two).unwrap();
        let mounted = (Mounted::tmpfs(&one), Mounted::tmpfs(&two));
        let identity = |at: &Path| volume::of(held_as_a_root(at).as_fd(), "tmpfs").unwrap();
        let (first, second) = (identity(&one), identity(&two));
        assert_ne!(first, second);
        assert_eq!(identity(&one), first);
        let fsid = rustix::fs::statvfs(&one).unwrap().f_fsid;
        assert_eq!(first.bytes, fsid.to_be_bytes());
        assert_eq!(first.source, "statvfs f_fsid");
        assert_eq!(first.uuid, whole_uuid(&one).map(Vec::from));
        assert_ne!(identity(base.path()), first);
        assert_eq!(first.to_string(), tmpfs_shown(&one));
        assert_eq!(scheme(7, &one).volume(), first.to_string());
        // A handle issued on one is never issued on the other, though the
        // two roots are alike: same uid, same key.
        let a = scheme(7, &one);
        let b = scheme(7, &two);
        let error = b.open(&a.root(), Requires::Any).err().unwrap();
        assert_eq!(error.why(), Some(crate::fsal::Unusable::NotOurs));
        drop((a, b));
        drop(mounted);
        // Where nothing gives an identity, nothing is served: /proc.
        let said = volume::of(held_as_a_root(Path::new("/proc")).as_fd(), "proc").unwrap_err();
        assert!(said.starts_with("proc gives no stable identity"), "{said}");
    }

    volume_test! {
    /// On real filesystems, made fresh on loop devices: two volumes of the
    /// same kind have the same root kernel handle (ext4: inode 2; btrfs:
    /// the top subvolume's directory 256; XFS as it happens), so only the
    /// volume's identity tells their handles apart: one issued on one is
    /// never issued on the other, same uid, same key. The identity is the
    /// UUID `blkid` reads, the same after the volume is unmounted and
    /// mounted again, and a handle issued before still opens after.
    fn a_handle_of_one_volume_is_refused_on_another_of_the_same_kind() {
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let kernel_of = |name: &Path| {
            let held = Pinned::open_for_test(name, Requires::Any).unwrap();
            fh::name_to_handle(held.fd()).unwrap().0
        };
        // What the scheme shows for a volume whose `blkid` UUID is `uuid`:
        // ext4's identity is its `f_fsid`, the fold of the UUID (each half
        // a little-endian u64, XORed), with the UUID beside it, where this
        // kernel gives it whole (6.0 and later; the tests run on later).
        let shown = |kind: &str, uuid: String| match kind {
            "ext4" => {
                let hex = uuid.replace('-', "");
                let half = |at: usize| {
                    let bytes = u64::from_str_radix(&hex[at..at + 16], 16).unwrap();
                    bytes.swap_bytes()
                };
                format!(
                    "{:016x} (statvfs f_fsid; the fold of UUID {uuid})",
                    half(0) ^ half(16)
                )
            }
            "xfs" => format!("{uuid} (XFS_IOC_FSGEOMETRY)"),
            _ => format!("{uuid} (BTRFS_IOC_FS_INFO)"),
        };
        for kind in ["ext4", "xfs", "btrfs"] {
            let dir = base.path().join(kind);
            fs::create_dir(&dir).unwrap();
            let mut one = Volume::make(kind, &dir, "one");
            let two = Volume::make(kind, &dir, "two");
            assert_eq!(kernel_of(&one.at), kernel_of(&two.at), "{kind}");
            let (a, b) = (scheme(7, &one.at), scheme(7, &two.at));
            assert_ne!(a.volume(), b.volume(), "{kind}");
            assert_eq!(a.volume(), shown(kind, one.blkid()), "{kind}");
            assert_eq!(b.volume(), shown(kind, two.blkid()), "{kind}");
            fs::write(one.at.join("file"), b"one").unwrap();
            let root = a.root();
            let file = entry_handle(&a, &a.open(&root, Requires::Directory).unwrap(), "file");
            for handle in [&root, &file] {
                let error = b.open(handle, Requires::Any).err().unwrap();
                assert_eq!(error.why(), Some(crate::fsal::Unusable::NotOurs), "{kind}");
            }
            let before = a.volume();
            drop((a, b));
            one.unmount();
            one.mount();
            let again = scheme(7, &one.at);
            assert_eq!(again.volume(), before, "{kind}");
            assert_eq!(again.root(), root, "{kind}");
            again.open(&file, Requires::Any).unwrap();
        }
    }
    }

    volume_test! {
    /// btrfs, a block-level copy mounted before its original: the original,
    /// mounted second, runs under a temporary identity (btrfs `temp_fsid`,
    /// a random UUID gone at its next mount), and its export is refused,
    /// naming both devices and its own UUID. The copy, mounted first, has
    /// the UUID `blkid` shows, and is served. The original mounted alone
    /// again has its own UUID, and is served.
    fn a_btrfs_volume_under_a_temporary_identity_is_refused() {
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let mut original = Volume::make("btrfs", base.path(), "original");
        let uuid = original.blkid();
        original.unmount();
        let copy = original.copy(base.path(), "copy");
        original.mount();
        let said = KernelHandles::new(7, &original.at, HandleKey::for_test())
            .err()
            .unwrap()
            .to_string();
        let expected = format!(
            "btrfs runs this volume ({}) under a temporary identity, ",
            original.device.node.display()
        );
        assert!(said.contains(&expected), "{said}");
        let expected = format!(
            "not its own UUID {uuid}: a copy of the same filesystem ({}) was mounted \
             before it",
            copy.device.node.display()
        );
        assert!(said.contains(&expected), "{said}");
        assert_eq!(
            scheme(7, &copy.at).volume(),
            format!("{uuid} (BTRFS_IOC_FS_INFO)")
        );
        drop(copy);
        original.unmount();
        original.mount();
        assert_eq!(
            scheme(7, &original.at).volume(),
            format!("{uuid} (BTRFS_IOC_FS_INFO)")
        );
    }
    }

    volume_test! {
    /// A filesystem that decodes kernel handles but gives no identity this
    /// server reads (FAT: no UUID of 16 bytes, no call of its own known
    /// here) is not served: the export is refused when it is built, naming
    /// the filesystem and what was tried, and nothing is put in its place.
    fn an_export_on_a_filesystem_without_an_identity_is_refused() {
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let fat = Volume::make("vfat", base.path(), "fat");
        let held = Pinned::open_for_test(&fat.at, Requires::Directory).unwrap();
        // It does decode handles: identity is all it lacks.
        let (kernel, _) = fh::name_to_handle(held.fd()).unwrap();
        let root = fs::File::open(&fat.at).unwrap();
        fh::open_by_handle(root.as_fd(), &kernel, HOLD).unwrap();
        let said = KernelHandles::new(7, &fat.at, HandleKey::for_test())
            .err()
            .unwrap()
            .to_string();
        assert!(
            said.starts_with(&format!(
                "The export {} cannot be served: ",
                fat.at.display()
            )),
            "{said}"
        );
        assert!(
            said.contains(
                "a filesystem with magic 0x4d44 gives no stable identity to bind file handles \
                 to; tried FS_IOC_GETFSUUID ("
            ),
            "{said}"
        );
        assert!(said.contains("and no call of its own known here"), "{said}");
    }
    }

    // ===== What the scheme is told =====

    /// The kernel's scheme, with a record of every change it is told of.
    struct Recording {
        inner: KernelHandles,
        told: Arc<Mutex<Vec<Change>>>,
    }

    impl HandleScheme for Recording {
        fn root(&self) -> FileHandle {
            self.inner.root()
        }

        fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened> {
            self.inner.open(handle, requires)
        }

        fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
            self.inner.check(handle)
        }

        fn reached(&self, fd: Reached) -> io::Result<Pinned> {
            self.inner.reached(fd)
        }

        fn parent(&self, dir: &Pinned) -> io::Result<Pinned> {
            self.inner.parent(dir)
        }

        fn is_root(&self, dir: &Pinned) -> bool {
            self.inner.is_root(dir)
        }

        fn handle(&self, object: &Pinned) -> io::Result<FileHandle> {
            self.inner.handle(object)
        }

        fn changed(&self, change: Change) -> io::Result<()> {
            self.told.lock().unwrap().push(change.clone());
            self.inner.changed(change)
        }

        fn volume(&self) -> String {
            self.inner.volume()
        }

        fn filesystem(&self) -> Option<Vec<u8>> {
            None
        }

        fn fsids(&self) -> fsid::Fsids {
            self.inner.fsids()
        }

        fn volume_warning(&self) -> Option<String> {
            self.inner.volume_warning()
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
                    inner: KernelHandles::new(1, root, HandleKey::for_test())?,
                    told: record,
                });
                Ok(scheme)
            })
            .unwrap();
            let root = fs.root_file_handle();
            Self {
                file: fs.lookup(&root, &checked_lookup("file")).await.unwrap(),
                dir: fs.lookup(&root, &checked_lookup("dir")).await.unwrap(),
                link: fs.lookup(&root, &checked_lookup("link")).await.unwrap(),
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
        let never_issued: FileHandle = vec![0xAA; 32];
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
                t.worked(fs.lookup(root, &checked_lookup("file")).await)?,
                t.failed(fs.lookup(root, &checked_lookup("missing")).await)?,
            ),
            Op::LookupChecked => {
                let (there, missing) = (checked_lookup("file"), checked_lookup("missing"));
                let look = |name| {
                    let gate = crate::fsal::Gate::without_permission(Requires::Directory, false);
                    fs.lookup_checked(root, gate, name)
                };
                let done = |answer: std::result::Result<crate::fsal::Checked<_>, _>| {
                    crate::fsal::unchecked(answer.map(|checked| checked.done))
                };
                (
                    nothing,
                    t.worked(done(look(&there).await))?,
                    t.failed(done(look(&missing).await))?,
                )
            }
            Op::Getattr => (
                nothing,
                t.worked(fs.getattr(file).await)?,
                t.failed(fs.getattr(&never_issued).await)?,
            ),
            Op::Read => (
                nothing,
                t.worked(
                    fs.read(file, ReadRange::clamped(0, 100), Vec::new())
                        .await
                        .map(|read| read.0),
                )?,
                t.failed(
                    fs.read(dir, ReadRange::clamped(0, 100), Vec::new())
                        .await
                        .map(|read| read.0),
                )?,
            ),
            Op::Readdir => (
                nothing,
                t.worked(collect::whole(fs, root, 100).await)?,
                t.failed(collect::whole(fs, file, 100).await)?,
            ),
            Op::Write => (
                nothing,
                t.worked(fs.write(file, WriteAt::new(0, b"written").unwrap()).await)?,
                t.failed(fs.write(dir, WriteAt::new(0, b"written").unwrap()).await)?,
            ),
            Op::Setattr => {
                let every = crate::fsal::SetAttributes {
                    mode: Some(0o600),
                    uid: Some(uid),
                    gid: Some(gid),
                    size: Some(1),
                    atime: crate::fsal::SetTime::ServerTime,
                    mtime: crate::fsal::SetTime::ServerTime,
                };
                let size = crate::fsal::SetAttributes {
                    size: Some(1),
                    ..Default::default()
                };
                let mode = crate::fsal::SetAttributes {
                    mode: Some(0o600),
                    ..Default::default()
                };
                let owner = crate::fsal::SetAttributes {
                    uid: Some(uid),
                    gid: Some(gid),
                    ..Default::default()
                };
                let worked = t.worked(fs.setattr(file, &every).await)?;
                // A size of a directory, a mode of a link, and anything of
                // a handle never issued.
                let mut failed = t.failed(fs.setattr(dir, &size).await)?;
                failed.extend(t.failed(fs.setattr(&t.link, &mode).await)?);
                failed.extend(t.failed(fs.setattr(&never_issued, &owner).await)?);
                (nothing, worked, failed)
            }
            Op::Create => {
                let worked = t.worked(
                    fs.create(
                        root,
                        &checked_entry("new"),
                        0o644,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (
                    vec![created(t.id("."), "new", t.id("new"))],
                    worked,
                    t.failed(
                        fs.create(
                            root,
                            &checked_entry("file"),
                            0o644,
                            &crate::fsal::Caller::DAEMON,
                        )
                        .await,
                    )?,
                )
            }
            Op::CreateExclusive => {
                let verifier = [7; 8];
                let mut worked = t.worked(
                    fs.create_exclusive(
                        dir,
                        &checked_entry("new"),
                        &crate::fsal::Caller::DAEMON,
                        verifier,
                    )
                    .await,
                )?;
                // A retransmit makes nothing, and tells nothing.
                worked.extend(
                    t.worked(
                        fs.create_exclusive(
                            dir,
                            &checked_entry("new"),
                            &crate::fsal::Caller::DAEMON,
                            verifier,
                        )
                        .await,
                    )?,
                );
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(
                        fs.create_exclusive(
                            root,
                            &checked_entry("file"),
                            &crate::fsal::Caller::DAEMON,
                            verifier,
                        )
                        .await,
                    )?,
                )
            }
            Op::Remove | Op::RemoveChecked => {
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
                let remove = async |dir, name| {
                    crate::fsal::faulty::take_away_as(op, fs, dir, &checked_entry(name)).await
                };
                let mut worked = t.worked(remove(dir, "entry").await)?;
                worked.extend(t.worked(remove(dir, "again").await)?);
                (wanted, worked, t.failed(remove(root, "missing").await)?)
            }
            Op::Mkdir => {
                let worked = t.worked(
                    fs.mkdir(
                        dir,
                        &checked_entry("new"),
                        0o755,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(
                        fs.mkdir(
                            root,
                            &checked_entry("dir"),
                            0o755,
                            &crate::fsal::Caller::DAEMON,
                        )
                        .await,
                    )?,
                )
            }
            Op::Rmdir | Op::RmdirChecked => {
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
                    t.worked(
                        crate::fsal::faulty::take_away_as(op, fs, root, &checked_entry("empty"))
                            .await,
                    )?,
                    t.failed(
                        crate::fsal::faulty::take_away_as(op, fs, root, &checked_entry("dir"))
                            .await,
                    )?,
                )
            }
            Op::Rename => {
                let (moved, entry, other) = (t.id("file"), t.id("dir/entry"), t.id("other"));
                let mut worked = t.worked(
                    fs.rename(root, &checked_entry("file"), dir, &checked_entry("moved"))
                        .await,
                )?;
                worked.extend(
                    t.worked(
                        fs.rename(dir, &checked_entry("entry"), root, &checked_entry("other"))
                            .await,
                    )?,
                );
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
                    t.failed(
                        fs.rename(
                            root,
                            &checked_entry("missing"),
                            dir,
                            &checked_entry("moved"),
                        )
                        .await,
                    )?,
                )
            }
            Op::Symlink => {
                let worked = t.worked(
                    fs.symlink(
                        dir,
                        &checked_entry("new"),
                        "anywhere",
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(
                        fs.symlink(
                            root,
                            &checked_entry("file"),
                            "anywhere",
                            &crate::fsal::Caller::DAEMON,
                        )
                        .await,
                    )?,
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
                    t.worked(fs.link(file, dir, &checked_entry("second")).await)?,
                    t.failed(fs.link(file, dir, &checked_entry(&too_long)).await)?,
                )
            }
            Op::Commit => (
                nothing,
                t.worked(fs.commit(file, 0, 0).await)?,
                t.failed(fs.commit(dir, 0, 0).await)?,
            ),
            Op::ReadChecked => {
                use crate::fsal::{any_file, unchecked};
                let range = || ReadRange::clamped(0, 100);
                (
                    nothing,
                    t.worked(unchecked(
                        fs.read_checked(file, any_file(), range(), Vec::new()).await,
                    ))?,
                    t.failed(unchecked(
                        fs.read_checked(dir, any_file(), range(), Vec::new()).await,
                    ))?,
                )
            }
            Op::WriteChecked => {
                use crate::fsal::{any_file, unchecked};
                let at = || WriteAt::new(0, b"written").unwrap();
                (
                    nothing,
                    t.worked(unchecked(fs.write_checked(file, any_file(), at()).await))?,
                    t.failed(unchecked(fs.write_checked(dir, any_file(), at()).await))?,
                )
            }
            Op::CommitChecked => {
                use crate::fsal::any_file;
                let commit = |handle| fs.commit_checked(handle, any_file(), 0, 0);
                let done = |answer: std::result::Result<crate::fsal::Checked<_>, _>| {
                    crate::fsal::unchecked(answer.map(|checked| checked.done))
                };
                (
                    nothing,
                    t.worked(done(commit(file).await))?,
                    t.failed(done(commit(dir).await))?,
                )
            }
            Op::Mknod => {
                let worked = t.worked(
                    fs.mknod(
                        dir,
                        &checked_entry("new"),
                        fifo,
                        0o644,
                        (0, 0),
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (
                    vec![created(t.id("dir"), "new", t.id("dir/new"))],
                    worked,
                    t.failed(
                        fs.mknod(
                            root,
                            &checked_entry("file"),
                            fifo,
                            0o644,
                            (0, 0),
                            &crate::fsal::Caller::DAEMON,
                        )
                        .await,
                    )?,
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

        assert_eq!(cases, 24);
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
            | Op::Setattr
            | Op::Readlink
            | Op::Commit
            | Op::FsStats
            | Op::ReadChecked
            | Op::WriteChecked
            | Op::CommitChecked
            | Op::LookupChecked => return Ok(None),
            Op::Create => {
                let told = t.worked(
                    fs.create(
                        dir,
                        &checked_entry("new"),
                        0o644,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (vec![made(&t)], told)
            }
            Op::CreateExclusive => {
                let told = t.worked(
                    fs.create_exclusive(
                        dir,
                        &checked_entry("new"),
                        &crate::fsal::Caller::DAEMON,
                        [7; 8],
                    )
                    .await,
                )?;
                (vec![made(&t)], told)
            }
            Op::Mkdir => {
                let told = t.worked(
                    fs.mkdir(
                        dir,
                        &checked_entry("new"),
                        0o755,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (vec![made(&t)], told)
            }
            Op::Symlink => {
                let told = t.worked(
                    fs.symlink(
                        dir,
                        &checked_entry("new"),
                        "anywhere",
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (vec![made(&t)], told)
            }
            Op::Mknod => {
                let told = t.worked(
                    fs.mknod(
                        dir,
                        &checked_entry("new"),
                        fifo,
                        0o644,
                        (0, 0),
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await,
                )?;
                (vec![made(&t)], told)
            }
            Op::Remove | Op::RemoveChecked => (
                vec![Change::Removed {
                    dir: held,
                    name: "entry".to_string(),
                    object: entry,
                    links_before: 1,
                }],
                t.worked(
                    crate::fsal::faulty::take_away_as(op, fs, dir, &checked_entry("entry")).await,
                )?,
            ),
            Op::Rmdir | Op::RmdirChecked => (
                vec![Change::Removed {
                    dir: held,
                    name: "empty".to_string(),
                    object: empty,
                    links_before: empty_links,
                }],
                t.worked(
                    crate::fsal::faulty::take_away_as(op, fs, dir, &checked_entry("empty")).await,
                )?,
            ),
            Op::Rename => {
                // From the directory held; then, on an export of its own,
                // onto a name in it.
                let mut told = t.worked(
                    fs.rename(dir, &checked_entry("entry"), root, &checked_entry("moved"))
                        .await,
                )?;
                let onto = Told::new().await;
                let (onto_held, onto_entry) = (onto.id("dir"), onto.id("dir/entry"));
                let other = onto.id("other");
                let onto_exchanged = onto.exchange_dir_once_held();
                let done = onto
                    .fs
                    .rename(
                        &onto.root,
                        &checked_entry("other"),
                        &onto.dir,
                        &checked_entry("entry"),
                    )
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
                t.worked(fs.link(file, dir, &checked_entry("second")).await)?,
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

        // The eleven operations that change a name.
        assert_eq!(cases, 11);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    // ===== What the backend says of a handle never issued =====

    /// The kernel's scheme, with other words for a handle it never issued.
    struct Reworded(KernelHandles);

    impl HandleScheme for Reworded {
        fn root(&self) -> FileHandle {
            self.0.root()
        }

        fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened> {
            use crate::fsal::Unusable;
            self.0
                .open(handle, requires)
                .map_err(|unopened| match unopened {
                    Unopened::Handle(error) => Unopened::Handle(match error.why() {
                        Unusable::Malformed => HandleError::malformed("no such handle here"),
                        Unusable::NotOurs => HandleError::not_ours("no such handle here"),
                        Unusable::Gone => error,
                    }),
                    other => other,
                })
        }

        fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
            self.0.check(handle)
        }

        fn reached(&self, fd: Reached) -> io::Result<Pinned> {
            self.0.reached(fd)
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

        fn fsids(&self) -> fsid::Fsids {
            self.0.fsids()
        }

        fn volume_warning(&self) -> Option<String> {
            self.0.volume_warning()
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
        let today = LocalFilesystem::new(export.path(), 1, HandleKey::for_test()).unwrap();
        let reworded = LocalFilesystem::with_handles(export.path(), |root| {
            let scheme: Arc<dyn HandleScheme> = Arc::new(Reworded(KernelHandles::new(
                1,
                root,
                HandleKey::for_test(),
            )?));
            Ok(scheme)
        })
        .unwrap();

        let mut unknown = 1u32.to_be_bytes().to_vec();
        unknown.extend_from_slice(&[0xAA; 28]);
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

        // Malformed (its version byte), and so BADHANDLE to every one.
        let badhandle = 10001i32.to_be_bytes();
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
            assert_eq!(said_today.get(24..28), Some(&badhandle[..]), "{label}");
        }
        assert_eq!(requests.len(), 21);
        assert!(differ.is_empty(), "\n{}\n", differ.join("\n"));
    }
}
