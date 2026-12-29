// Filesystem Abstraction Layer (FSAL)
//
// Provides a common interface for filesystem operations, abstracting the
// underlying storage backend (local filesystem, network filesystem, etc.)

pub mod access;
pub mod by_parts;
pub mod durable;
#[cfg(test)]
pub mod faulty;
pub mod handle;
pub mod listing;
pub mod local;
pub mod locks;
pub mod multi_export;
pub mod name;
pub mod state;
pub mod transfer;

// Future backends (uncomment when implemented)
// #[cfg(feature = "s3")]
// pub mod s3;
// #[cfg(feature = "ceph")]
// pub mod ceph;
// #[cfg(test)]
// pub mod memory;

use anyhow::Result;
use async_trait::async_trait;
use serde::Serialize;

use crate::config::{AnonId, DEFAULT_ANON_ID, Squash};

pub use access::{Gate, Identity, Object, Refused, Subject, Want};
pub use durable::{Durable, NotSynced, Stability, Synced, Verifier, Written, not_synced};
pub use handle::{FileHandle, FileHandleExt, Format, HandleError, Unusable};
pub use listing::{CookieRefused, DirCookie, DirSink, Listing};
pub use local::{HandleKey, LocalFilesystem};
pub use multi_export::MultiExportFilesystem;
pub use name::{EntryName, LinkText, LookupName, NameRefused, Refusal, TextRefused};
pub use transfer::{PastMaxFileSize, ReadRange, WriteAt};

/// A boundary of the export that a request met, as a value a front end
/// can act on: the backend says it as the error inside an OS error of kind
/// `PermissionDenied` ([`boundary`] finds it). What each protocol answers
/// is the protocol layer's to decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    /// The parent of the export root was asked for. NFSv3's LOOKUP of
    /// `..` answers the root itself (nfsd's convention); NFSv4's LOOKUPP
    /// would answer the pseudo filesystem's directory above it, or
    /// NFS4ERR_NOENT at the top (RFC 8881 18.14.3).
    ExportRoot,
    /// What a name leads to is on another mounted filesystem (a mount
    /// point inside the export, or a bind mount). RFC 1813 3.3.3: LOOKUP
    /// does not cross a mount point; RFC 8881 7.7 has NFSv4 answer the
    /// mounted filesystem's root. It carries nothing of what was reached;
    /// an NFSv4 front end, which answers that root, will need it to.
    OtherFilesystem,
    /// The parent of a directory that is not under the export root (moved
    /// out of it, or out of a bind-mounted root's subtree).
    OutsideExport,
    /// The parent of a directory deeper below the export root than one
    /// request may walk (`MAX_STEPS_UP` in the local backend).
    TooDeep,
}

impl std::fmt::Display for Boundary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Boundary::ExportRoot => "The parent of the export root is above the export",
            Boundary::OtherFilesystem => "Refused to reach an object across a mount point",
            Boundary::OutsideExport => {
                "Refused to reach the parent of a directory outside the export"
            }
            Boundary::TooDeep => {
                "Refused to reach the parent of a directory deeper than one request may walk"
            }
        })
    }
}

impl std::error::Error for Boundary {}

/// The [`Boundary`] `error` met, if one is somewhere in its chain: on its
/// own, or as the error inside an OS error.
pub fn boundary(error: &anyhow::Error) -> Option<Boundary> {
    error.chain().find_map(|cause| {
        cause.downcast_ref::<Boundary>().copied().or_else(|| {
            cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .and_then(|inner| inner.downcast_ref::<Boundary>())
                .copied()
        })
    })
}

/// Whether `error` is the OS refusing an operation as not permitted
/// (`EPERM`: not the owner, no privilege, an immutable file), somewhere in
/// its chain, as opposed to denying access (`EACCES`), which the standard
/// library gives the same kind (`PermissionDenied`). Protocols tell them
/// apart: NFSv3's NFS3ERR_PERM and NFS3ERR_ACCES, NFSv4's NFS4ERR_PERM and
/// NFS4ERR_ACCESS.
pub fn not_permitted(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.raw_os_error() == Some(libc::EPERM))
}

/// An OS error that the standard library's kind does not tell from
/// another, or gives no kind of its own, told by its number ([`of`]):
/// for a protocol that answers each as its own (NFSv3's and NFSv4's
/// statuses, as nfsd's `nfserrno` answers them, fs/nfsd/vfs.c), without
/// naming the OS itself.
///
/// [`of`]: Unkinded::of
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unkinded {
    /// `EPERM`, which has the kind of `EACCES`: not the owner, no
    /// privilege, an immutable or append-only file.
    NotPermitted,
    /// `ENOKEY`: a file or directory encrypted with fscrypt whose key is
    /// not loaded.
    NoKey,
    /// `ENOSYS`, which has the kind of `EOPNOTSUPP`: a system call the
    /// kernel or the filesystem does not have.
    NoSuchCall,
    /// `ENXIO`: no such device or address.
    NoSuchAddress,
    /// `ENODEV`: no such device.
    NoSuchDevice,
    /// `ENFILE`: the system's table of open files is full.
    FileTableFull,
}

impl Unkinded {
    /// What `error` is, when it is one of these; `None` for any other
    /// error, which its kind says. An error with words of its own around
    /// the OS error has no number itself, and is what its cause is.
    pub fn of(error: &std::io::Error) -> Option<Self> {
        Some(match errno_of(error)? {
            libc::EPERM => Self::NotPermitted,
            libc::ENOKEY => Self::NoKey,
            libc::ENOSYS => Self::NoSuchCall,
            libc::ENXIO => Self::NoSuchAddress,
            libc::ENODEV => Self::NoSuchDevice,
            libc::ENFILE => Self::FileTableFull,
            _ => return None,
        })
    }
}

/// The number of the OS error `error` is, or, when it has words of its own
/// around one, of the first under it that has a number.
fn errno_of(error: &std::io::Error) -> Option<i32> {
    use std::error::Error;
    error.raw_os_error().or_else(|| {
        std::iter::successors(error.source(), |&cause| cause.source())
            .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
            .find_map(std::io::Error::raw_os_error)
    })
}

/// `error` again, for one that is borrowed: an [`std::io::Error`] cannot
/// be cloned. By its number, so that the copy is answered as the error is
/// ([`Unkinded`]: the kind alone makes an `EPERM` an `EACCES`); by its kind
/// and its words where it has none. The one place that copies one
/// (`tests/test_architecture.rs`).
pub(crate) fn copy_of(error: &std::io::Error) -> std::io::Error {
    match errno_of(error) {
        Some(errno) => std::io::Error::from_raw_os_error(errno),
        None => std::io::Error::new(error.kind(), error.to_string()),
    }
}

/// What a [`Filesystem::setattr`] that failed part-way had set before the
/// failure: the context its error carries ([`applied`]). NFSv4's SETATTR
/// reports that set in `attrsset` on failure too (RFC 8881 18.30.4),
/// which names the attributes set and carries no values: so this says
/// which were set (each one `Some`, or a time not `Keep`), with the values
/// asked for. A value is not always what the object ends with: when the
/// owner, set after the mode in the same call, was set too, the mode has
/// lost its set-uid bit, and its set-gid bit if group-executable, to that
/// change (see `fsal::local`); the attributes of the object say what it
/// has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied(pub SetAttributes);

impl std::fmt::Display for Applied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "having set {:?}", self.0)
    }
}

/// What the failed [`Filesystem::setattr`] whose error is `error` had set
/// before it failed: `None` when it does not say, which a backend that
/// sets everything in one step, or nothing, need not.
pub fn applied(error: &anyhow::Error) -> Option<SetAttributes> {
    error.downcast_ref::<Applied>().map(|applied| applied.0)
}

/// The filesystem an object is on, as a client is told it: NFSv4's
/// `fsid4` (RFC 8881 5.8.1.9, RFC 7530 5.8.1.9: "unique file system
/// identifier for the file system holding this object", two `uint64`,
/// `major` then `minor`), which is the form the FSAL keeps. NFSv3's
/// `fattr3.fsid` is one `uint64`: the fold `major ^ minor`, made only
/// where a `fattr3` is encoded
/// (`crate::protocol::v3::nfs::NfsMessage::fsal_to_fattr3`), as nfsd folds
/// the 16 bytes it sends NFSv4 into the 8 it sends NFSv3 (fs/nfsd/nfs3xdr.c,
/// `svcxdr_encode_fattr3`). An NFSv4 front end sends both halves, and nothing
/// here changes for it.
///
/// What it promises: one value for each space of inode numbers, so that
/// `(fsid, fileid)` names one object to a client (an ext4 or XFS volume,
/// whatever exports it; on btrfs a subvolume or a snapshot, each having
/// numbers of its own); the same value after a restart, a reboot, or the
/// volume attached to another node. How a backend makes it is the
/// backend's (the local one: `local::handles::fsid`). What it is not: an
/// identity the server may decide anything by. Two handles are compared
/// for that ([`Filesystem`]), never `(fsid, fileid)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fsid {
    pub major: u64,
    pub minor: u64,
}

/// File attributes
///
/// Represents metadata about a file or directory.
/// Maps to NFSv3 fattr3 structure.
#[derive(Debug, Clone)]
pub struct FileAttributes {
    /// File type
    pub ftype: FileType,
    /// The permission bits of the mode, with set-uid, set-gid and sticky
    /// (`0o7777`), and never the file type, which is [`ftype`](Self::ftype).
    /// RFC 1813 2.5 defines `fattr3.mode` as these bits alone, and nfsd
    /// sends `stat->mode & S_IALLUGO` (fs/nfsd/nfs3xdr.c,
    /// `svcxdr_encode_fattr3`); NFSv4's `mode` attribute is the same 12
    /// bits (RFC 8881 6.2.4).
    pub mode: u32,
    /// Number of hard links
    pub nlink: u32,
    /// User ID
    pub uid: u32,
    /// Group ID
    pub gid: u32,
    /// File size in bytes
    pub size: u64,
    /// Disk space used (in bytes)
    pub used: u64,
    /// The device a character or block special file stands for, as its
    /// major and minor numbers; `(0, 0)` for anything else. RFC 1813 2.5
    /// carries them as `specdata1` and `specdata2`, nfsd as `MAJOR(rdev)`
    /// and `MINOR(rdev)`; NFSv4 as `rawdev`'s `specdata1` and `specdata2`.
    pub rdev: (u32, u32),
    /// The filesystem the object is on, as a client is told it
    /// ([`Fsid`]).
    pub fsid: Fsid,
    /// File ID (inode number)
    pub fileid: u64,
    /// Last access time
    pub atime: FileTime,
    /// Last modification time
    pub mtime: FileTime,
    /// Last status change time
    pub ctime: FileTime,
}

/// Filesystem-wide statistics for a single export.
///
/// Maps to the union of NFSv3 `fsstat3` / `fsinfo3` / `pathconf3` reply fields
/// that vary per backend (the static, server-wide constants in `fsinfo3` —
/// `rtmax`, `wtmax`, `dtpref`, etc. — stay in their handler since they don't
/// depend on the export). The values here are derived from `statvfs(2)` plus
/// the `pathconf(2)` `_PC_*` queries on the export's root path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStats {
    /// Total bytes of storage in the filesystem.
    pub total_bytes: u64,
    /// Free bytes (visible to root).
    pub free_bytes: u64,
    /// Bytes available to non-privileged users.
    pub avail_bytes: u64,
    /// Total inode count.
    pub total_files: u64,
    /// Free inodes (visible to root).
    pub free_files: u64,
    /// Inodes available to non-privileged users.
    pub avail_files: u64,
    /// Preferred I/O block size in bytes.
    pub block_size: u32,
    /// Maximum length of a single path component (`_PC_NAME_MAX`).
    pub max_name_len: u32,
    /// Maximum number of hard links to a single file (`_PC_LINK_MAX`).
    pub link_max: u32,
    /// If true, the server rejects names longer than `max_name_len` rather
    /// than silently truncating them (`_PC_NO_TRUNC`).
    pub no_truncate: bool,
    /// True if filename lookups ignore case.
    pub case_insensitive: bool,
    /// True if the server stores filenames with their original case.
    pub case_preserving: bool,
}

/// File type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    RegularFile = 1,
    Directory = 2,
    BlockDevice = 3,
    CharDevice = 4,
    SymbolicLink = 5,
    Socket = 6,
    NamedPipe = 7,
}

/// The kind of object an operation takes for one of its file handles.
///
/// A handle names whatever object it was made for, of any type, and
/// nothing in it says which. So whoever is about to act on a handle states
/// the kind the operation is for: the NFS handlers for every handle
/// argument they check (`crate::nfs::access_check`), and a backend for
/// every handle it turns into an object. [`check`](Self::check) is the one
/// place that says what an object of another kind is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requires {
    /// A directory: whatever looks up, lists, adds or removes entries.
    Directory,
    /// A regular file: reading, writing, committing, setting the size.
    RegularFile,
    /// A symbolic link: reading the text stored in one.
    SymbolicLink,
    /// Anything but a directory: what a hard link gives a second name to.
    NotDirectory,
    /// Anything but a symbolic link, which has no mode of its own to set.
    NotSymbolicLink,
    /// Any object: attributes, ownership, what the filesystem reports.
    Any,
}

impl Requires {
    /// Whether an object of type `found` is of this kind. When it is not,
    /// the kind of OS error that says what is wrong with it, which
    /// `crate::nfs::error` turns into the status of RFC 1813 section 2.6:
    ///
    /// - `NotADirectory` (`NFS3ERR_NOTDIR`): "The caller specified a
    ///   non-directory in a directory operation";
    /// - `IsADirectory` (`NFS3ERR_ISDIR`): "The caller specified a
    ///   directory in a non-directory operation";
    /// - `InvalidInput` (`NFS3ERR_INVAL`): "Invalid argument or
    ///   unsupported argument for an operation", for everything else.
    ///
    /// These are also what Linux nfsd answers in NFSv3 (`nfsd_mode_check`
    /// in nfsfh.c, through `nfsd3_map_status`), but for a directory where
    /// a symbolic link is required: nfsd says `NFS3ERR_ISDIR`, and RFC
    /// 1813 makes READLINK of anything but a link its example of
    /// `NFS3ERR_INVAL`.
    pub fn check(self, found: FileType) -> Result<(), std::io::ErrorKind> {
        use std::io::ErrorKind::{InvalidInput, IsADirectory, NotADirectory};
        match (self, found) {
            (Requires::Any, _) => Ok(()),
            (Requires::Directory, FileType::Directory) => Ok(()),
            (Requires::Directory, _) => Err(NotADirectory),
            (Requires::RegularFile, FileType::RegularFile) => Ok(()),
            (Requires::RegularFile | Requires::NotDirectory, FileType::Directory) => {
                Err(IsADirectory)
            }
            (Requires::RegularFile, _) => Err(InvalidInput),
            (Requires::NotDirectory, _) => Ok(()),
            (Requires::SymbolicLink, FileType::SymbolicLink) => Ok(()),
            (Requires::SymbolicLink, _) => Err(InvalidInput),
            (Requires::NotSymbolicLink, FileType::SymbolicLink) => Err(InvalidInput),
            (Requires::NotSymbolicLink, _) => Ok(()),
        }
    }
}

/// Who a new object is made as: the caller of the request, as the
/// export's squash policy leaves it, by its uid, its gid and its
/// supplementary groups. Every method that makes an object takes one, and
/// a backend makes the object as that caller, so that it is the caller's
/// from the moment it exists and the filesystem's own rules are the
/// caller's (who may add an entry to the directory, the group a set-gid
/// directory gives, quota): the local backend puts the identity on its
/// thread for the one system call that makes the object
/// (`local::handles::as_caller`). No owner is set after.
///
/// Numbers, whatever the front end: NFSv3's AUTH_SYS sends them (at most
/// 16 groups), and an NFSv4 front end maps what it is sent (a principal,
/// `owner` and `owner_group` as `name@domain`) to them before it asks; the
/// list of groups is not bounded here, since a server-side lookup can
/// give more than 16.
///
/// An id of `u32::MAX` is `-1`, no id, and no caller has one: the front
/// end maps it away (`crate::squash::identity_for`), and a
/// backend refuses a caller that has one (`InvalidInput`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller(Who);

/// What a [`Caller`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Who {
    /// A client, by its ids.
    Client {
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
    },
    /// The daemon itself: what it makes is its own.
    #[cfg(any(test, feature = "test-util"))]
    Daemon,
}

impl Caller {
    /// The client whose uid, gid and supplementary groups these are.
    pub fn client(uid: u32, gid: u32, groups: Vec<u32>) -> Self {
        Self(Who::Client { uid, gid, groups })
    }

    /// The client `who` is: who an object the caller makes is made as,
    /// the caller as the export's squash leaves it, with its
    /// supplementary groups, the way nfsd makes it under the credentials
    /// `fh_verify` put on its thread (fs/nfsd/auth.c, `nfsd_setuser`). The
    /// object is then the caller's from the moment it exists, and what
    /// the filesystem decides for a new object it decides for the caller:
    /// the group of a set-gid directory, its set-gid bit for a directory
    /// made in it, quota.
    pub fn of(who: &Identity) -> Self {
        Self::client(who.uid, who.gid, who.groups.as_slice().to_vec())
    }

    /// For tests: the daemon itself, for an object whose owner the test
    /// does not look at, made with no change of identity. Not in a build
    /// that ships: there every object is made as the caller that asked
    /// for it, and there is no other way to ask.
    #[cfg(any(test, feature = "test-util"))]
    pub const DAEMON: Caller = Caller(Who::Daemon);

    /// The uid, the gid and the supplementary groups of the client this
    /// is; `None` for the daemon itself, which only tests have.
    pub fn ids(&self) -> Option<(u32, u32, &[u32])> {
        match &self.0 {
            Who::Client { uid, gid, groups } => Some((*uid, *gid, groups)),
            #[cfg(any(test, feature = "test-util"))]
            Who::Daemon => None,
        }
    }
}

/// A time of a file: seconds since the epoch, signed, as `time_t` and
/// NFSv4's `nfstime4` have them (a file can have a time before 1970), and
/// nanoseconds below a second. A protocol whose times have a narrower
/// range converts at its own edge (NFSv3's `nfstime3`:
/// `NfsMessage::fsal_to_fattr3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTime {
    pub seconds: i64,
    pub nseconds: u32,
}

/// How one time of an object is to be set: what NFSv3's `set_atime` and
/// `set_mtime` (RFC 1813 2.5, `time_how`) and NFSv4's `settime4` (RFC
/// 8881 3.3.3, for `time_access_set` and `time_modify_set`) can ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetTime {
    /// Left as it is (NFSv3's `DONT_CHANGE`; NFSv4 does not name the
    /// attribute).
    #[default]
    Keep,
    /// The server's own time, when the change is made.
    ServerTime,
    /// The time the client gives. Its nanoseconds are below a second:
    /// whoever makes one from a request refuses any other.
    ClientTime(FileTime),
}

impl SetTime {
    /// Whether this sets a time the client chose. Only the owner, or the
    /// superuser, may do that; setting the server's time also takes write
    /// permission ([`access::may_set`] has the rules).
    pub fn is_client_time(self) -> bool {
        matches!(self, SetTime::ClientTime(_))
    }
}

/// Every attribute a client may set on an object, in one value: what an
/// NFSv3 `sattr3` carries (RFC 1813 2.5), field for field, and what the
/// `mode`, `owner`, `owner_group`, `size`, `time_access_set` and
/// `time_modify_set` bits of an NFSv4 SETATTR bitmap (RFC 8881 18.30)
/// carry. `None` and [`SetTime::Keep`] leave that attribute as it is.
///
/// [`Filesystem::setattr`] takes all of it at once, so a front end hands
/// over the whole request and cannot apply half of it; and it is made from
/// a request in one place (for NFSv3, `NfsMessage::sattr3_to_fsal`), which
/// names every field of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetAttributes {
    /// The permission bits (`0o7777`) to set.
    pub mode: Option<u32>,
    /// The owner to give the object.
    pub uid: Option<u32>,
    /// The group to give the object.
    pub gid: Option<u32>,
    /// The size to cut or extend a regular file to.
    pub size: Option<u64>,
    /// The last access time.
    pub atime: SetTime,
    /// The last modification time.
    pub mtime: SetTime,
}

impl SetAttributes {
    /// Whether this sets nothing at all.
    pub fn is_empty(&self) -> bool {
        *self == SetAttributes::default()
    }

    /// This, as it applies to an object of type `ftype`: on a symbolic
    /// link the mode is dropped. A link has no mode of its own that Linux
    /// would set, and the mode of what it points at is not the request's
    /// to change: nfsd drops it and goes on with the rest ("Ignore mode
    /// updates on symlinks", `nfsd_sanitize_attrs` in fs/nfsd/vfs.c), so
    /// that is done before anyone is asked for the right to set it.
    pub fn for_object(self, ftype: FileType) -> SetAttributes {
        if ftype == FileType::SymbolicLink {
            SetAttributes { mode: None, ..self }
        } else {
            self
        }
    }
}

#[cfg(test)]
impl SetAttributes {
    /// For tests: every attribute, each alone, that applies to an object
    /// of `ftype` (a size to a regular file only; no mode to a symbolic
    /// link, where it is dropped), a time both as a client's and as the
    /// server's; an owner `uid` and a group `gid`. Made from a
    /// destructuring that names every field, so that a field added to
    /// `SetAttributes` does not compile here until it has a case.
    pub(crate) fn each_alone(ftype: FileType, uid: u32, gid: u32) -> Vec<(&'static str, Self)> {
        let client = SetTime::ClientTime(FileTime {
            seconds: 1_000_000,
            nseconds: 7,
        });
        let SetAttributes {
            mode,
            uid: owner,
            gid: group,
            size,
            atime,
            mtime,
        } = SetAttributes {
            mode: Some(0o640),
            uid: Some(uid),
            gid: Some(gid),
            size: Some(3),
            atime: client,
            mtime: client,
        };
        let none = SetAttributes::default();
        let mut cases = vec![
            ("the mode", SetAttributes { mode, ..none }),
            ("the owner", SetAttributes { uid: owner, ..none }),
            ("the group", SetAttributes { gid: group, ..none }),
            (
                "the access time, a client's",
                SetAttributes { atime, ..none },
            ),
            (
                "the access time, the server's",
                SetAttributes {
                    atime: SetTime::ServerTime,
                    ..none
                },
            ),
            (
                "the modification time, a client's",
                SetAttributes { mtime, ..none },
            ),
            (
                "the modification time, the server's",
                SetAttributes {
                    mtime: SetTime::ServerTime,
                    ..none
                },
            ),
        ];
        if ftype == FileType::RegularFile {
            cases.push(("the size", SetAttributes { size, ..none }));
        }
        cases.retain(|(_, wanted)| !wanted.for_object(ftype).is_empty());
        cases
    }
}

/// Why a checked call ([`Filesystem::read_checked`] and the others) did
/// not start its operation: the object it was to act on could not be had,
/// or the [`Gate`] it was handed refused it. Nothing was done.
#[derive(Debug)]
pub enum Stopped {
    /// The gate refused, on the attributes of the object held. (The
    /// sticky rule of REMOVE and RMDIR, [`Refused::Sticky`], is judged on
    /// the entry once the removal is under way, and its refusal is the
    /// operation's error, [`Changed::done`], not this.)
    Refused {
        refused: Refused,
        /// The attributes of the object the gate judged, whole, as they
        /// were read for it: for a call whose reply carries them on a
        /// refusal too (REMOVE's and RMDIR's directory, which nfsd
        /// answers with fresh attributes after, and none before:
        /// `svcxdr_encode_wcc_data`, fs/nfsd/nfs3xdr.c; what a
        /// READLINK names that is no link). `None` for the calls whose
        /// replies do not (READ, WRITE, COMMIT, LOOKUP).
        seen: Option<FileAttributes>,
    },
    /// The object could not be held: a handle that reaches nothing, by
    /// why ([`HandleError`]); any other failure to open it, with the kind
    /// the OS gave; or the trip itself. What a front end answered a
    /// failed GETATTR of the handle with is what it answers this with.
    Failed(anyhow::Error),
}

impl From<Stopped> for anyhow::Error {
    fn from(stopped: Stopped) -> Self {
        match stopped {
            Stopped::Refused { refused, .. } => anyhow::Error::new(refused),
            Stopped::Failed(error) => error,
        }
    }
}

/// What a checked call came to, once its gate let it through: the
/// attributes of the object as the gate judged them, read as it was
/// opened, and what the operation came to. For a call whose reply carries
/// the object's attributes whatever the operation came to (COMMIT's on a
/// failure, LOOKUP's of the directory for `..` at the export root).
#[derive(Debug)]
pub struct Checked<T> {
    pub attrs: FileAttributes,
    pub done: Result<T>,
}

/// The size and the times of an object as they were before a change: what
/// NFSv3's `wcc_attr` carries (RFC 1813 2.6: "Size is the file size in
/// bytes of the object before the operation. Mtime is the time of last
/// modification of the object before the operation. Ctime is the time of
/// last change to the attributes of the object before the operation").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Before {
    pub size: u64,
    pub mtime: FileTime,
    pub ctime: FileTime,
}

/// An object's attributes around a change: before it and after it.
///
/// `before` is there only when the backend vouches that nothing else
/// changed the object between the two reads: it read both inside one
/// section that every change it makes of the object takes
/// (`local::handles::sections`). A backend that cannot vouch answers
/// `None`, and a client then cannot tell its own change from another's.
/// `after` is the object as it was read once the change was made, or
/// refused; `None` when it could not be read.
///
/// What a protocol does with it. NFSv3 sends it as `wcc_data` (RFC 1813
/// 2.6), `pre_op_attr` from `before` and `post_op_attr` from `after`.
/// NFSv4 sends a directory's `change_info4` (RFC 8881 3.3.8) with CREATE,
/// LINK, OPEN, REMOVE and RENAME, whose `atomic` is `before.is_some()`
/// (RFC 8881 10.8.1: "the server must report the pre- and post-operation
/// change attribute values atomically. When the server is unable to
/// report the before and after values atomically with respect to the
/// directory operation, the server must indicate that fact in the
/// change_info4 return value. When the information is not atomically
/// reported, the client should not assume that other clients have not
/// changed the directory.").
///
/// What NFSv4 needs that this type does not have yet, to be added with
/// it: a change value in [`Before`] (and after), which cannot be the ctime
/// held here, two changes within one tick of the kernel's coarse clock
/// leaving one ctime (RFC 8881 5.8.1.4), so a counter of the server's own,
/// advanced inside the section; a value before whether or not it is
/// vouched for, since `change_info4` always carries one and says `atomic`
/// false when it is not, which `before: None` cannot say; and two of
/// these for RENAME, `source_cinfo` and `target_cinfo`.
#[derive(Debug, Clone, Default)]
pub struct Around {
    pub before: Option<Before>,
    pub after: Option<FileAttributes>,
}

/// What a checked call that changes an object came to, once its gate let
/// it through: what its operation came to, and the attributes around the
/// change of the object whose attributes its reply carries (REMOVE's and
/// RMDIR's directory; SETATTR's object).
#[derive(Debug)]
pub struct Changed<T> {
    pub around: Around,
    pub done: Result<T>,
}

/// Which of the two objects of a call that takes two stopped it
/// ([`StoppedAt`]), in the order the call judges them, which is nfsd's:
///
/// - [`Filesystem::rename_checked`]: `First` is the directory the entry
///   leaves, `Second` the one it goes to (`nfsd_rename`, fs/nfsd/vfs.c:
///   `fh_verify` of `ffhp`, then of `tfhp`);
/// - [`Filesystem::link_checked`]: `First` is the directory the new name
///   goes in, `Second` the object that gets it (`nfsd_link`: `fh_verify`
///   of the directory, then of the file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    First,
    Second,
}

/// Why a call of two objects (RENAME's two directories, LINK's directory
/// and file) did not start its operation: which object stopped it and
/// why ([`Stopped`]: refused by its gate, with the attributes judged, or
/// not to be had), and, when the second stopped it, the first's attributes
/// as its gate judged them (`other`). Nothing was done, so neither object
/// carries attributes from before.
///
/// So each object carries what nfsd's reply carries of it: one its gates
/// reached, its attributes; one they never reached, nothing. nfsd sends
/// fresh attributes after for a handle it verified, and none for one it
/// never verified (`svcxdr_encode_wcc_data` and
/// `svcxdr_encode_post_op_attr`, fs/nfsd/nfs3xdr.c v6.8: a handle with no
/// dentry is "neither", with no attributes).
#[derive(Debug)]
pub struct StoppedAt {
    pub at: Which,
    pub stopped: Stopped,
    /// The first object's attributes as its gate judged them: only when
    /// `at` is [`Which::Second`], and then whether the second was refused
    /// or could not be had.
    pub other: Option<FileAttributes>,
}

impl StoppedAt {
    /// Stopped by the first object: nothing of the second.
    pub fn first(stopped: Stopped) -> Self {
        StoppedAt {
            at: Which::First,
            stopped,
            other: None,
        }
    }

    /// Stopped by the second object, the first having been judged with
    /// the attributes `other`.
    pub fn second(stopped: Stopped, other: Option<FileAttributes>) -> Self {
        StoppedAt {
            at: Which::Second,
            stopped,
            other,
        }
    }
}

impl From<StoppedAt> for anyhow::Error {
    fn from(stopped: StoppedAt) -> Self {
        stopped.stopped.into()
    }
}

/// What RENAME's checked call came to once both gates let it through:
/// what the rename came to, and the attributes around it of the directory
/// the entry left (`from`) and of the one it went to (`to`). Within one
/// directory the two are one: `to` is `from`, read once, as nfsd fills
/// both of its file handles of one directory under one lock
/// (`nfsd_rename`, fs/nfsd/vfs.c v6.8, lines 1838 and 1841), and as the
/// Linux client folds them one after the other into one inode
/// (`nfs3_proc_rename_done`, fs/nfs/nfs3proc.c): the second, being the
/// first again, finds the change it says already taken and undoes nothing.
#[derive(Debug)]
pub struct Renamed<T> {
    pub from: Around,
    pub to: Around,
    pub done: Result<T>,
}

/// What LINK's checked call came to once both gates let it through: what
/// the link came to, the file's attributes read after it (on a failure
/// too; `None` when they could not be read), and the directory's around
/// it. The file's are attributes after only: NFSv3 has no `wcc_data` for
/// it (`LINK3res`, RFC 1813 3.3.15).
#[derive(Debug)]
pub struct Linked<T> {
    pub file: Option<FileAttributes>,
    pub dir: Around,
    pub done: Result<T>,
}

/// One end of a RENAME: the directory, the gate the request is judged by
/// on it (its export's squash and read-only flag are its own), and the
/// entry's name.
#[derive(Debug, Clone)]
pub struct RenameEnd<'a> {
    pub dir: &'a FileHandle,
    pub gate: Gate,
    pub name: &'a EntryName,
}

/// How CREATE makes its file (RFC 1813 3.3.8, `createhow3`), with what
/// each mode carries. NFSv4's OPEN with CREATE has the same three modes
/// and a fourth (`EXCLUSIVE4_1`, a verifier with attributes), which this
/// does not have yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateHow {
    /// Made, or an existing file kept, with these attributes.
    Unchecked(SetAttributes),
    /// Made with these attributes, or refused if the name is taken.
    Guarded(SetAttributes),
    /// Made with no attributes, and the verifier.
    Exclusive([u8; 8]),
}

/// The mtime and atime seconds CREATE EXCLUSIVE's verifier is stored as:
/// its first and second four bytes, each without its high bit, as nfsd
/// stores them (`nfsd3_create_file`, fs/nfsd/nfs3proc.c v6.8, lines 274 to
/// 283: "Solaris 7 gets confused (bugid 4218508) if these have the high
/// bit set, as do xfs filesystems without the "bigtime" feature. So just
/// clear the high bits"). A time of 2^31 seconds or more is past 2038,
/// which a filesystem whose times end there clamps when it stores it, so
/// a retransmission would find another time than it asks for and its own
/// file answered EXIST. The Linux client's first word is `jiffies`
/// (fs/nfs/nfs3proc.c v6.8, line 361), whose high bit is set half the
/// time. (nfsd reads each word in the host's byte order, this one
/// big-endian: which bits go to which time is the server's own, as only
/// it reads them back.) The one place both what is stored and what a
/// retransmission is compared with come from ([`carries_verifier`]), so
/// that the two cannot differ.
pub fn verifier_times(verifier: [u8; 8]) -> (u32, u32) {
    const LOW_31: u32 = 0x7fff_ffff;
    let [m0, m1, m2, m3, a0, a1, a2, a3] = verifier;
    (
        u32::from_be_bytes([m0, m1, m2, m3]) & LOW_31,
        u32::from_be_bytes([a0, a1, a2, a3]) & LOW_31,
    )
}

/// Whether an object of the type `ftype`, the size `size` and the mtime
/// and atime seconds `times` is what CREATE EXCLUSIVE with `verifier`
/// made: an empty regular file whose times are the verifier's
/// ([`verifier_times`]), as nfsd tells a retransmission
/// (`nfsd3_create_file`, fs/nfsd/nfs3proc.c v6.8, lines 298 to 303: the
/// mtime's and the atime's seconds, and `i_size == 0`).
pub fn carries_verifier(verifier: [u8; 8], ftype: FileType, size: u64, times: (i64, i64)) -> bool {
    let (mtime, atime) = verifier_times(verifier);
    ftype == FileType::RegularFile && size == 0 && times == (i64::from(mtime), i64::from(atime))
}

/// What a creating checked call (`create_checked`, `mkdir_checked`,
/// `symlink_checked`, `mknod_checked`) answers with once it is made: the
/// object it made, or the one CREATE found at the name, held.
#[derive(Debug)]
pub struct Made {
    /// The handle of the object, from the descriptor it is held by.
    pub handle: FileHandle,
    /// The object's attributes, read from that descriptor after the last
    /// change made to it (after the rest of what was sent is set, when
    /// any is); `None` when they could not be read.
    pub attrs: Option<FileAttributes>,
    /// The rest of what the request was sent ([`access::rest_on_new`]),
    /// refused with nothing of it set: the object stands as it was made,
    /// and the answer (`Durable`) is that of its making. One of:
    /// - a refusal by [`access::may_set`], judged on the new object as
    ///   its own section read it ([`Refused::Kind`] for a size on what is
    ///   no regular file, [`Refused::TooLarge`]; and, where the object has
    ///   stopped being the caller's between the directory's section and
    ///   its own, [`Refused::NotOwner`] or [`Refused::Denied`]. The rest
    ///   is set by the server, which the kernel asks nothing of, so this
    ///   judgment is the only one it gets);
    /// - the OS error of a change that failed having set nothing and
    ///   synced nothing (EPERM, EINVAL);
    /// - by parts ([`by_parts`]) only: the new object's attributes, to
    ///   judge them on, that could not be had.
    ///
    /// A change that set something and failed, or whose sync failed, is
    /// no `Made`: the call's `done` is that error, since nothing of the
    /// object is then known to be on stable storage.
    pub not_set: Option<anyhow::Error>,
}

/// For tests: a checked call's answer as the call it checks answers it,
/// what was not done as the error it was.
#[cfg(test)]
pub fn unchecked<T>(answer: std::result::Result<Result<T>, Stopped>) -> Result<T> {
    answer.map_err(anyhow::Error::from).and_then(|done| done)
}

/// For tests: the gate of the daemon itself on a regular file, which
/// refuses nothing but another kind of object.
#[cfg(test)]
pub fn any_file() -> Gate {
    Gate::without_permission(Requires::RegularFile, false)
}

/// For tests: the text of the link `handle` names, read by `fs` through a
/// gate that asks for a link and nothing of the caller; what was not done
/// as the error it was.
#[cfg(test)]
pub async fn text_of<F: Filesystem + ?Sized>(fs: &F, handle: &FileHandle) -> Result<LinkText> {
    let gate = Gate::without_permission(Requires::SymbolicLink, false);
    let read = fs.readlink(handle, gate).await.map(|read| read.done);
    unchecked(read).map(|(text, _)| text)
}

/// Filesystem trait
///
/// This trait defines the interface that all filesystem backends must implement.
/// It provides operations for file/directory access, metadata queries, and I/O.
///
/// Note: root handles for individual exports are obtained via
/// [`ExportRegistry::root_handle_for`] — they don't live on `Filesystem`
/// because a multi-export backend has no single "the" root handle.
///
/// Every method that changes something answers a [`Durable`]: its change
/// is on stable storage before it returns, as RFC 1813 has every modifying
/// procedure (1.6, 4.7). A sync that fails after the change was made is the
/// method's error, and the change stays made (see [`durable`]).
///
/// A backend never gives two objects one handle (RFC 1813 2.5, Basic
/// Data Types, `nfs_fh3`: "If two file handles from the same server are
/// equal, they must refer to the same file, but if they are not equal, no
/// conclusions can be drawn"), and gives an object one handle whatever
/// name or way it was reached by (hard links, `.`, `..`, a rename in
/// between) while its filesystem stays mounted as it was. One exception
/// is known: an XFS mounted again with `inode32` gives a directory a
/// handle of another type and length (33 bytes, where it was 37), and both
/// open it (measured). Equal handles of one export are one object, then;
/// unequal ones almost always two. That is how the NFS layer tells
/// whether two handles are one object where a permission decision rests
/// on it (`crate::nfs::access_check`), erring towards refusing in the
/// exception, and not by the attributes it reports, `fsid` and `fileid`,
/// which are chosen for the client.
#[async_trait]
pub trait Filesystem: Send + Sync {
    /// Look up a name in a directory
    ///
    /// Given a directory handle and a filename, return the file handle
    /// for the named entry.
    ///
    /// Every method that names an entry takes the name already checked:
    /// an [`EntryName`], or here a [`LookupName`], which also stands for
    /// `.` and `..`. The NFS layer makes them as it decodes a request,
    /// before it looks at any handle (`crate::nfs::error::entry_name`), so
    /// no backend sees a name that is no name of an entry.
    ///
    /// # Arguments
    /// * `dir_handle` - File handle of the directory
    /// * `name` - Name to look up: an entry, the directory itself, or its
    ///   parent, which is never above the export root
    ///
    /// # Returns
    /// File handle of the found entry
    ///
    /// Judges no gate: who may search the directory is not asked. LOOKUP
    /// calls [`lookup_checked`](Self::lookup_checked); this is for a
    /// handler that has judged its caller on the directory already (the
    /// look CREATE makes of a name, the entries of the sticky rule) and
    /// for what has no caller (the backend's own tests, a measure).
    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle>;

    /// Get file attributes
    ///
    /// # Arguments
    /// * `handle` - File handle
    ///
    /// # Returns
    /// File attributes
    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes>;

    /// GETATTR, and the object as `gate` judges it ([`Subject::of`]), in
    /// one look at the object: its attributes and, where the rule asks for
    /// it, its access ACL read with them. No default: every backend says
    /// where its ACLs come from (`access::NoAcls` for one that has none).
    /// What the gates of a front end that judge on attributes judge on
    /// (NFSv3's READDIR, READDIRPLUS and ACCESS); GETATTR itself, which
    /// asks no permission, reads no ACL.
    async fn look(&self, handle: &FileHandle, gate: &Gate) -> Result<(FileAttributes, Subject)>;

    /// Read data from a file
    ///
    /// # Arguments
    /// * `handle` - File handle
    /// * `range` - Where, and how many bytes: never more than
    ///   `crate::limits::MAX_DATA`, which is the most a backend allocates
    /// * `into` - What the bytes read are put after: a front end hands
    ///   over the reply it is building, with room for the range, so that
    ///   the data is read into its place and never copied; `Vec::new()`
    ///   for the data alone
    ///
    /// # Returns
    /// `into`, with the bytes read after what it held (fewer than the
    /// range if EOF is reached), and the file's attributes after the read, from the
    /// descriptor it was read through: what says whether the read reached
    /// the end of the file, and what a reply carries
    ///
    /// Judges no gate: who may read is not asked. A front end serving a
    /// client calls [`read_checked`](Self::read_checked); this is for
    /// what has no caller to judge (the backend's own tests, a measure).
    async fn read(
        &self,
        handle: &FileHandle,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<(Vec<u8>, FileAttributes)>;

    /// List a directory from a position, into a sink.
    ///
    /// The directory `dir_handle` names is held, and `sink` is offered
    /// each entry after `from`, in the directory's own order, until it
    /// takes no more or the directory ends (`listing` has the whole of
    /// it: what a position is and what it promises, `.` and `..`, a look
    /// at an entry). The sink comes back in the answer, with how the
    /// listing ended; [`listing::list`] gives it back as the type it was.
    ///
    /// No number of entries and no size is passed: what a reply may hold
    /// is the sink's to know, and it ends the listing by refusing an
    /// entry. A backend reads the directory as far as the sink takes it,
    /// and little further ([`DirSink::room`]); it builds no list.
    ///
    /// A position the backend cannot take is refused with
    /// [`CookieRefused`]; a directory removed while it is listed is a
    /// handle whose object is gone ([`HandleError`]).
    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        from: DirCookie,
        sink: Box<dyn DirSink>,
    ) -> Result<Listing>;

    /// Write data to a file
    ///
    /// # Arguments
    /// * `handle` - File handle
    /// * `at` - Where, and what: never more than `crate::limits::MAX_DATA`
    ///   bytes, never past `crate::limits::MAX_FILE_SIZE`
    ///
    /// * `at` also says how far the write is asked to get before it is
    ///   answered ([`WriteAt::how`]): unsynced, in the server's cache
    ///   (NFSv3's UNSTABLE), or on stable storage
    ///
    /// # Returns
    /// Number of bytes actually written, how far they got, which is never
    /// less far than was asked and may be further, the write verifier
    /// of the filesystem ([`durable`]), and the file's attributes after
    /// the write
    ///
    /// Judges no gate: who may write is not asked. A front end serving a
    /// client calls [`write_checked`](Self::write_checked); this is for
    /// what has no caller to judge (the backend's own tests, a measure).
    async fn write(&self, handle: &FileHandle, at: WriteAt) -> Result<Written>;

    /// Set every attribute `attrs` sets on the object `handle` names, and
    /// leave the rest as they are.
    ///
    /// Nothing is checked for the caller here: a front end serving a
    /// client calls [`setattr_checked`](Self::setattr_checked), which
    /// judges who may set what on the object it sets it on; this is for
    /// what has no caller to judge (a creating call by parts, the
    /// backend's own tests). A size is set on a regular
    /// file only and a mode on anything but a symbolic link; an object of
    /// another kind is refused before anything is set, with the kind of
    /// OS error [`Requires::check`] gives. A size change marks the mtime
    /// and ctime changed, as `truncate(2)` does; a time set in the same
    /// call is what the object ends with. A backend that cannot make the
    /// whole change one step says in what order it applies the parts and
    /// what is left when one fails (RFC 1813 3.3.2: "SETATTR is not
    /// guaranteed atomic. A failed SETATTR may partially change a file's
    /// attributes"); the local backend's is in `fsal::local`. Its error
    /// then says what was set before the failure ([`applied`]), which an
    /// NFSv4 SETATTR reports as `attrsset`.
    ///
    /// The object is synced once the whole change is made, a change of
    /// nothing included: a SETATTR of nothing changes nothing and puts the
    /// object on stable storage, which is how a front end answers an object
    /// it did not change but which an earlier request, whose sync may have
    /// failed, made (CREATE UNCHECKED on a name that is taken). A client's
    /// SETATTR of nothing, through [`setattr_checked`](Self::setattr_checked),
    /// syncs nothing: it owes nothing, where this call is asked for the sync.
    async fn setattr(&self, handle: &FileHandle, attrs: &SetAttributes) -> Result<Durable<()>>;

    /// Create a file
    ///
    /// The file is opened `O_CREAT | O_EXCL`: a name that already exists
    /// is an error (`std::io::ErrorKind::AlreadyExists`) and the existing
    /// file is left untouched, so a success always means a brand-new file.
    /// It is made as `made_as` ([`Caller`]): the caller's from the moment
    /// it exists, and refused where the filesystem would refuse that
    /// caller, whatever the front end checked before: a backend that makes
    /// it as the caller carries the refusal as the error's [`Refused`]
    /// (`Denied` for EACCES, `NotPermitted` for EPERM).
    ///
    /// # Arguments
    /// * `dir_handle` - Directory handle
    /// * `name` - Name of new file
    /// * `mode` - File permissions
    /// * `made_as` - Who makes the file, and so whose it is
    ///
    /// # Returns
    /// File handle of created file
    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>>;

    /// Create a file for NFS CREATE EXCLUSIVE (RFC 1813 §3.3.8).
    ///
    /// Like [`create`](Self::create) with mode 0644, but the eight-byte
    /// `verifier` is stored in the file's mtime and atime (first and
    /// second four bytes, big-endian, as knfsd does). If `name` already
    /// exists as an empty regular file carrying the same verifier, it is
    /// the result of an earlier attempt whose reply was lost: its handle
    /// is returned instead of `AlreadyExists`. Either way the file, and its
    /// verifier, are on stable storage when it returns (RFC 1813 3.3.8:
    /// "The verifier must be stored in stable storage").
    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        made_as: &Caller,
        verifier: [u8; 8],
    ) -> Result<Durable<FileHandle>>;

    /// Remove a file
    ///
    /// # Arguments
    /// * `dir_handle` - Directory handle
    /// * `name` - Name of file to remove
    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>>;

    /// Create a directory
    ///
    /// # Arguments
    /// * `dir_handle` - Parent directory handle
    /// * `name` - Name of new directory
    /// * `mode` - Directory permissions
    /// * `made_as` - Who makes the directory, as for [`create`](Self::create);
    ///   an entry a concurrent rename swapped into its place is reported as
    ///   an error
    ///
    /// # Returns
    /// File handle of created directory
    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>>;

    /// Remove a directory
    ///
    /// # Arguments
    /// * `dir_handle` - Parent directory handle
    /// * `name` - Name of directory to remove
    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>>;

    /// Rename a file or directory
    ///
    /// # Arguments
    /// * `from_dir_handle` - Source directory handle
    /// * `from_name` - Source name
    /// * `to_dir_handle` - Target directory handle
    /// * `to_name` - Target name
    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<Durable<()>>;

    /// Create a symbolic link
    ///
    /// # Arguments
    /// * `dir_handle` - Parent directory handle
    /// * `name` - Symlink name
    /// * `target` - Target path the symlink points to
    /// * `made_as` - Who makes the link, as for [`mkdir`](Self::mkdir)
    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &LinkText,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>>;

    /// Read a symbolic link, once `gate` lets it through.
    ///
    /// A checked call (below, [`read_checked`](Self::read_checked) and the
    /// others), and the only way to read a link: there is no form that
    /// judges no gate, and so no default body. What stopped it is apart
    /// from what it came to: a link that could not be had is
    /// [`Stopped::Failed`], one held that could not be read is the error
    /// in [`Checked::done`].
    ///
    /// # Arguments
    /// * `handle` - Symlink file handle
    /// * `gate` - Asks for a symbolic link ([`Requires::SymbolicLink`])
    ///
    /// # Returns
    /// The text the link holds, and the link's attributes once it was
    /// read, from the link held (`None` when they cannot be had then). A
    /// refusal carries the object's attributes, and so does a link that
    /// could not be read ([`Checked::attrs`]): READLINK's reply has them
    /// in both arms (RFC 1813 3.3.5).
    async fn readlink(
        &self,
        handle: &FileHandle,
        gate: Gate,
    ) -> Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped>;

    /// Create a hard link
    ///
    /// # Arguments
    /// * `file_handle` - Source file handle
    /// * `dir_handle` - Target directory handle
    /// * `name` - New link name
    ///
    /// # Returns
    /// The file handle (should be the same as source file handle since they share the same inode)
    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<Durable<FileHandle>>;

    /// Commit cached data to stable storage
    ///
    /// Ensures that all data for the specified file that was written with WRITE
    /// procedure calls with stable=UNSTABLE are committed to stable storage.
    /// A backend may commit more than the range asked for (the local one
    /// syncs the whole file).
    ///
    /// # Arguments
    /// * `handle` - File handle
    /// * `offset` - Starting offset (0 means from beginning)
    /// * `count` - Number of bytes (0 means to end of file)
    ///
    /// # Returns
    /// The write verifier of the filesystem, read once the data was
    /// committed to stable storage ([`durable`])
    ///
    /// Judges no gate: who may commit is not asked. A front end serving a
    /// client calls [`commit_checked`](Self::commit_checked); this is for
    /// what has no caller to judge (the backend's own tests, a measure).
    async fn commit(
        &self,
        handle: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<Durable<Verifier>>;

    /// Create a special file (device, FIFO, socket)
    ///
    /// # Arguments
    /// * `dir_handle` - Parent directory handle
    /// * `name` - Name of special file to create
    /// * `file_type` - Type of special file (BlockDevice, CharDevice, Socket, NamedPipe)
    /// * `mode` - File permissions
    /// * `rdev` - Device numbers (major, minor) for device files, ignored for FIFO/Socket
    /// * `made_as` - Who makes the node, as for [`mkdir`](Self::mkdir)
    ///
    /// # Returns
    /// File handle of created special file
    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>>;

    /// Report filesystem-wide statistics for the export that owns `handle`.
    ///
    /// Backs the NFS `FSSTAT` / `FSINFO` / `PATHCONF` procedures: each one
    /// needs values that depend on the underlying filesystem (free space,
    /// inode counts, name length limits, etc.) rather than server-wide
    /// constants. A multi-export wrapper dispatches by the uid prefix
    /// embedded in `handle`, so the answer is per-export, not per-server.
    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats>;

    // The checked calls: the object opened, the request's [`Gate`] judged
    // on what the open read of it (`access::Gate::judge`: its kind, the
    // export, the caller's permission), and the operation done on the
    // object held, in one call (for the local backend, one trip to the
    // blocking pool). What was a GETATTR for the gate and the operation
    // after it is one look at the object: the permission is decided on the
    // very object acted on, and an object held cannot be gone by the time
    // it is acted on. Each answers `Err(Stopped)` when nothing was done,
    // and otherwise what its operation came to, as the unchecked call
    // would have answered it.
    //
    // Each has a default body made of the unchecked calls ([`by_parts`]):
    // the attributes had, the gate judged on them, the operation, the
    // attributes read again. A backend that overrides none of them is
    // correct, in several trips, and vouches for nothing (no attributes
    // before a change, [`Around`]).

    /// [`read`](Self::read), once `gate` lets it through.
    async fn read_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
        by_parts::read(self, handle, gate, range, into).await
    }

    /// [`write`](Self::write), once `gate` lets it through.
    async fn write_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        at: WriteAt,
    ) -> Result<Result<Written>, Stopped> {
        by_parts::write(self, handle, gate, at).await
    }

    /// [`commit`](Self::commit), once `gate` lets it through, with the
    /// file's attributes once it is committed, from the descriptor it was
    /// synced through (`None` when they cannot be had then).
    async fn commit_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        offset: u64,
        count: u32,
    ) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
        by_parts::commit(self, handle, gate, offset, count).await
    }

    /// [`lookup`](Self::lookup), once `gate` lets it through, with what a
    /// reply carries of the two objects: the handle of the object reached
    /// and its attributes, read from it as it is held, and the directory's
    /// attributes after the look, from the directory held (`None` when they
    /// cannot be had then). The [`Checked`] attributes are the directory's
    /// as the gate judged them: for a look that answers with the directory
    /// itself (`..` of the export root, [`Boundary::ExportRoot`]).
    async fn lookup_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &LookupName,
    ) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
        by_parts::lookup(self, dir_handle, gate, name).await
    }

    /// [`remove`](Self::remove), once `gate` lets it through on the
    /// directory and the sticky rule on the entry
    /// ([`access::may_unname`]), with the directory's attributes around
    /// the removal ([`Changed`], [`Around`]). A refusal by the gate
    /// carries the directory's attributes as the gate judged them
    /// ([`Stopped::Refused`]); one by the sticky rule is the operation's
    /// error ([`Refused::Sticky`]), with the attributes around it.
    async fn remove_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        by_parts::take_away(self, dir_handle, gate, name, by_parts::Unnamed::File).await
    }

    /// [`rmdir`](Self::rmdir), as [`remove_checked`](Self::remove_checked)
    /// is [`remove`](Self::remove).
    async fn rmdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        by_parts::take_away(self, dir_handle, gate, name, by_parts::Unnamed::Directory).await
    }

    /// [`create`](Self::create) or [`create_exclusive`](Self::create_exclusive),
    /// as `how` says, once `gate` lets it through, with the rest of the
    /// attributes `how` carries set on the new file
    /// ([`access::rest_on_new`]), and the directory's attributes around
    /// the change ([`Changed`], [`Around`]).
    ///
    /// `gate` is the gate of making a file: a directory, an export that
    /// takes a change, write and search permission. It is asked in two
    /// halves, as nfsd asks it (`nfsd3_create_file`, fs/nfsd/nfs3proc.c:
    /// `fh_verify` with `NFSD_MAY_EXEC`, then, for a name that is free,
    /// with `NFSD_MAY_CREATE`): first [`Gate::searching`], then the whole
    /// gate only where the name is free. A name that is taken asks
    /// nothing more of the directory: UNCHECKED answers what is there (a
    /// regular file with its size set, when one was sent, as a change of
    /// the file: its own gate, [`Gate::writing`]), GUARDED is
    /// `AlreadyExists`, EXCLUSIVE answers the file that carries its
    /// verifier and is `AlreadyExists` otherwise (in a read-only export,
    /// always: [`by_parts::create`] says why).
    async fn create_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        how: CreateHow,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        by_parts::create(self, dir_handle, gate, name, how).await
    }

    /// [`mkdir`](Self::mkdir), once `gate` lets it through, with the mode
    /// `sent` gives ([`access::mode_for_new`]), the rest of `sent` set on
    /// the new directory ([`access::rest_on_new`]), and the directory's
    /// attributes around the change.
    async fn mkdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        by_parts::mkdir(self, dir_handle, gate, name, sent).await
    }

    /// [`symlink`](Self::symlink), as [`mkdir_checked`](Self::mkdir_checked)
    /// is [`mkdir`](Self::mkdir) (a link has no mode of its own).
    async fn symlink_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        target: &LinkText,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        by_parts::symlink(self, dir_handle, gate, name, target, sent).await
    }

    /// [`mknod`](Self::mknod) of the kind and device numbers `node` gives,
    /// as [`mkdir_checked`](Self::mkdir_checked) is [`mkdir`](Self::mkdir).
    async fn mknod_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        node: (FileType, (u32, u32)),
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        by_parts::mknod(self, dir_handle, gate, name, node, sent).await
    }

    /// [`rename`](Self::rename) of `from`'s entry to `to`'s, once each
    /// directory's gate lets it through (`from`'s first), and the rules
    /// that judge the entries: the sticky rule on the entry moved and on
    /// the entry it replaces ([`access::may_unname`]), and write
    /// permission on a directory moved to another parent
    /// ([`access::may_reparent`]), as `from`'s gate's caller. With both
    /// directories' attributes around the change ([`Renamed`]).
    ///
    /// A refusal by a gate, or a directory not to be had, is
    /// [`StoppedAt`]; a refusal by a rule is the operation's error
    /// ([`Refused::Sticky`], [`Refused::Denied`]), with the attributes
    /// around it, and so is the kernel's refusal of a backend that makes
    /// the rename as the caller ([`Refused::Denied`] for EACCES,
    /// [`Refused::NotPermitted`] for EPERM).
    async fn rename_checked(
        &self,
        from: RenameEnd<'_>,
        to: RenameEnd<'_>,
    ) -> Result<Renamed<Durable<()>>, StoppedAt> {
        by_parts::rename(self, from, to).await
    }

    /// [`setattr`](Self::setattr) of `wanted` on the object `handle`
    /// names, once `gate` lets it through (the kind: a regular file when a
    /// size is set; the export; `Want::Nothing`) and the rules of a change
    /// of attributes do ([`access::may_set`]: write permission, the guard,
    /// a size a file can have, ownership, in nfsd's order), on the object
    /// as it is held: what is set is what they give (the set-gid bit as
    /// the object's group allows). `guard` is the ctime the caller expects
    /// the object to have (NFSv3's `sattrguard3`), or `None`. On a symbolic
    /// link the mode is dropped before anything is judged
    /// ([`SetAttributes::for_object`]). With the object's attributes
    /// around the change ([`Changed`], [`Around`]), on a change that failed
    /// too, part of the way ([`applied`]) or whole.
    ///
    /// A refusal, by the gate or by a rule, is [`Stopped::Refused`] with the
    /// attributes judged, and nothing was set.
    ///
    /// A change that comes to nothing to set, once the mode is dropped on a
    /// link and the rules have judged it (no attribute sent; a mode alone
    /// on a symbolic link), sets nothing and syncs nothing: answered with
    /// the attributes around it, as [`Durable::unchanged`]. Nothing is
    /// owed. Every change this server answered before was on stable
    /// storage before its answer; data written UNSTABLE is the client's to
    /// COMMIT (RFC 1813 3.3.7, 3.3.21), and a change made behind the server
    /// was never answered by it. A SETATTR asks no permission of a change
    /// that sets nothing, so a sync there would let anyone with a handle
    /// flush the export as often as they like (a `syncfs(2)` for a link or
    /// a FIFO). nfsd sets nothing either (`__nfsd_setattr`: `if
    /// (!iap->ia_valid) return 0;`, fs/nfsd/vfs.c v6.8 line 467, v6.12
    /// line 468) and still calls `commit_metadata` (v6.8 line 590, v6.12
    /// line 609), which commits only the inode's own last metadata
    /// transaction where it is not yet on disk: ext4's
    /// `ext4_nfs_commit_metadata` commits `i_sync_tid` (fs/ext4/super.c,
    /// `ext4_write_inode`), XFS's `xfs_log_force_inode` does nothing for an
    /// unpinned inode, and `sync_inode_metadata` nothing for a clean one
    /// (`writeback_single_inode`, fs/fs-writeback.c); never the file's
    /// data and never a whole filesystem. The unchecked
    /// [`setattr`](Self::setattr) of nothing does sync: a creating call by
    /// parts asks it for that sync of an object an earlier request made,
    /// as nfsd's `nfsd_create_setattr` commits whether or not anything
    /// changed.
    async fn setattr_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        wanted: SetAttributes,
        guard: Option<FileTime>,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        by_parts::setattr(self, handle, gate, wanted, guard).await
    }

    /// [`link`](Self::link) of the object `file` names to `name` in the
    /// directory `dir` names, once `dir_gate` lets it through on the
    /// directory and then `file_gate` on the object (its kind, its
    /// export), with the object's attributes after and the directory's
    /// around the change ([`Linked`]). A refusal by a gate, or an object
    /// not to be had, is [`StoppedAt`], the directory being the first.
    async fn link_checked(
        &self,
        file: &FileHandle,
        file_gate: Gate,
        dir: &FileHandle,
        dir_gate: Gate,
        name: &EntryName,
    ) -> Result<Linked<Durable<()>>, StoppedAt> {
        by_parts::link(self, file, file_gate, dir, dir_gate, name).await
    }
}

/// Metadata describing a single configured export.
///
/// Returned by [`ExportRegistry::list_exports`] so MOUNT EXPORT (and startup
/// banners) can enumerate exports without touching backend internals.
///
/// `#[non_exhaustive]` so future per-export metadata (e.g. squash policy,
/// auth flavor) can land without breaking out-of-crate consumers. Same-crate
/// destructuring is unaffected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ExportInfo {
    /// Export path as advertised to NFS clients (e.g. `/data`).
    pub name: String,
    /// Non-zero export uid embedded in every file handle for this export.
    pub uid: u32,
    /// True if writes are denied against this export.
    pub read_only: bool,
    /// Identity squashing mode (`root` / `all` / `none`).
    pub squash: Squash,
    /// uid used for squashed and anonymous callers.
    pub anonuid: AnonId,
    /// gid used for squashed and anonymous callers.
    pub anongid: AnonId,
    /// Short FSAL discriminator (`"local"` today). Forward-compatible: when
    /// other backends land, this becomes their variant name.
    pub fsal: String,
    /// The hosts that may use it, as written (`crate::clients`): EXPORT's
    /// groups.
    pub clients: Vec<String>,
    /// Whether it takes calls from ports of 1024 or more.
    pub insecure_ports: bool,
}

/// Per-export identity mapping, resolved from `ExportConfig`.
///
/// Consumed by `crate::nfs::access_check` to turn the RPC credential into
/// the identity that permission checks and new-file ownership use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquashPolicy {
    pub squash: Squash,
    pub anonuid: AnonId,
    pub anongid: AnonId,
}

impl SquashPolicy {
    /// Trust the credential as sent (`squash = "none"`). Used by the
    /// single-export test registry on `LocalFilesystem`.
    pub const NONE: SquashPolicy = SquashPolicy {
        squash: Squash::None,
        anonuid: DEFAULT_ANON_ID,
        anongid: DEFAULT_ANON_ID,
    };
}

impl Default for SquashPolicy {
    /// `root` squash to `nobody`, the same default as `exportfs(8)` and
    /// as an `[[exports]]` entry that omits the squash keys.
    fn default() -> Self {
        SquashPolicy {
            squash: Squash::Root,
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
        }
    }
}

/// Registry of NFS exports, decoupled from per-handle filesystem operations.
///
/// MOUNT MNT and MOUNT EXPORT operate against this view; the NFS write-class
/// handlers consult [`is_read_only`](Self::is_read_only) through the gates
/// of `crate::nfs::access_check` (`ReadOnly::Refuses`) to refuse mutations
/// against read-only exports. [`export_for_handle`](Self::export_for_handle) is
/// exposed mostly for diagnostics and tests.
pub trait ExportRegistry: Send + Sync {
    /// Look up the root file handle for the export advertised as `name`.
    ///
    /// Returns `None` if no export matches.
    fn root_handle_for(&self, name: &str) -> Option<FileHandle>;

    /// The root handle of the export advertised as `name`, as the caller
    /// may mount it, or why not: what MNT answers
    /// (`crate::mount::mnt`). By default, any export found.
    fn mount(&self, name: &str) -> Result<FileHandle, Unmountable> {
        self.root_handle_for(name).ok_or(Unmountable::NotExported)
    }

    /// List every configured export in deterministic order.
    fn list_exports(&self) -> Vec<ExportInfo>;

    /// Report whether the export that owns `handle` is read-only.
    ///
    /// Returns `false` for handles whose export uid prefix is unknown or
    /// missing — write paths should treat that as a stale-handle error
    /// elsewhere; this method only answers the read-only question.
    fn is_read_only(&self, handle: &FileHandle) -> bool;

    /// Identity-mapping policy of the export that owns `handle`.
    ///
    /// Returns the conservative [`SquashPolicy::default`] (root squash to
    /// `nobody`) for handles whose export uid prefix is unknown or
    /// missing; the backend call that follows fails them with
    /// `NFS3ERR_STALE` anyway.
    fn squash_policy(&self, handle: &FileHandle) -> SquashPolicy;

    /// Decode the export uid embedded in `handle`'s prefix, if present.
    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32>;

    /// List uids that were live during this daemon's run and have since
    /// been removed. Sorted ascending. Defaults to empty so backends that
    /// don't track retirement (e.g. test doubles) don't have to implement it.
    fn retired_uids(&self) -> Vec<u32> {
        Vec::new()
    }
}

/// Why an MNT of a name gives no handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmountable {
    /// No export is advertised under it.
    NotExported,
    /// The export may not be used by the caller (`crate::clients`).
    Refused(crate::clients::Refusal),
}

/// Combined trait used by [`crate::rpc::server::RpcServer`].
///
/// The server holds a single `Arc<dyn NfsBackend>` and hands each dispatcher
/// the trait view it needs: MOUNT receives `&dyn ExportRegistry`, NFS still
/// receives `&dyn Filesystem`, and NLM the backend's [`locks::Locking`]
/// with them, the object a handle names for locking.
pub trait NfsBackend: Filesystem + ExportRegistry + locks::Locking {}

impl<T: Filesystem + ExportRegistry + locks::Locking> NfsBackend for T {}

/// FSAL-side backend configuration.
///
/// Mirrors [`crate::config::BackendConfig`] one variant at a time. v1 only
/// ships the `Local` variant; future S3/Ceph backends gain their own
/// variants here so [`BackendConfig::create_filesystem`] can dispatch by
/// `match self`.
///
/// Phase 3 moved the production translation into
/// [`MultiExportFilesystem::build_from_config`], so this enum is now
/// referenced only from the per-operation NFS unit tests in `src/nfs/*.rs`,
/// and is in test builds alone: its backends sign their handles with the
/// tests' key ([`HandleKey::for_test`]).
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum BackendConfig {
    /// Local filesystem backend rooted at `path`.
    Local { path: std::path::PathBuf },
}

#[cfg(test)]
impl BackendConfig {
    /// Build the backend for this configuration, binding it to `export_uid`
    /// so every file handle it produces carries that uid in its prefix.
    ///
    /// Returns a `Box<LocalFilesystem>` (concrete) rather than a
    /// `Box<dyn Filesystem>`: the per-op NFS unit tests need the inherent
    /// `LocalFilesystem::root_file_handle()` to seed their test handles, and
    /// no longer have a `Filesystem::root_handle()` trait method to fall
    /// back on. When a second backend variant lands, this signature widens
    /// to `Result<Box<dyn FilesystemWithRoot>>` or similar — for now the
    /// concrete return keeps the test surface minimal.
    pub fn create_filesystem(&self, export_uid: u32) -> Result<Box<LocalFilesystem>> {
        match self {
            BackendConfig::Local { path } => {
                let fs = LocalFilesystem::new(path, export_uid, HandleKey::for_test())?;
                Ok(Box::new(fs))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::{InvalidInput, IsADirectory, NotADirectory};

    /// EXCLUSIVE's verifier is stored without the high bit of either word,
    /// as nfsd stores it, and a retransmission is compared with what is
    /// stored, not with all 32 bits: a file whose times are the masked
    /// words carries the verifier; one whose times are the whole words
    /// (beyond 2^31) does not.
    #[test]
    fn a_verifier_loses_its_high_bits_where_it_is_stored_and_compared() {
        let verifier = [0x80, 0, 0, 1, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(verifier_times(verifier), (1, 0x7fff_ffff));
        assert_eq!(
            verifier_times([0x12, 0x34, 0x56, 0x78, 0, 0, 0, 2]),
            (0x1234_5678, 2)
        );
        let regular = FileType::RegularFile;
        assert!(carries_verifier(verifier, regular, 0, (1, 0x7fff_ffff)));
        assert!(!carries_verifier(
            verifier,
            regular,
            0,
            (0x8000_0001, 0xffff_ffff)
        ));
        assert!(!carries_verifier(verifier, regular, 1, (1, 0x7fff_ffff)));
        assert!(!carries_verifier(verifier, regular, 0, (1, 0)));
        assert!(!carries_verifier(
            verifier,
            FileType::Directory,
            0,
            (1, 0x7fff_ffff)
        ));
    }

    /// Every kind against every type of object, written out: a kind that
    /// took one type too many would let an operation act on it.
    #[test]
    fn every_kind_takes_its_types_and_names_what_is_wrong_with_the_others() {
        use FileType::{
            BlockDevice, CharDevice, Directory, NamedPipe, RegularFile, Socket, SymbolicLink,
        };
        let expected = [
            (Requires::Directory, Directory, Ok(())),
            (Requires::Directory, RegularFile, Err(NotADirectory)),
            (Requires::Directory, SymbolicLink, Err(NotADirectory)),
            (Requires::Directory, NamedPipe, Err(NotADirectory)),
            (Requires::Directory, Socket, Err(NotADirectory)),
            (Requires::Directory, CharDevice, Err(NotADirectory)),
            (Requires::Directory, BlockDevice, Err(NotADirectory)),
            (Requires::RegularFile, Directory, Err(IsADirectory)),
            (Requires::RegularFile, RegularFile, Ok(())),
            (Requires::RegularFile, SymbolicLink, Err(InvalidInput)),
            (Requires::RegularFile, NamedPipe, Err(InvalidInput)),
            (Requires::RegularFile, Socket, Err(InvalidInput)),
            (Requires::RegularFile, CharDevice, Err(InvalidInput)),
            (Requires::RegularFile, BlockDevice, Err(InvalidInput)),
            (Requires::SymbolicLink, Directory, Err(InvalidInput)),
            (Requires::SymbolicLink, RegularFile, Err(InvalidInput)),
            (Requires::SymbolicLink, SymbolicLink, Ok(())),
            (Requires::SymbolicLink, NamedPipe, Err(InvalidInput)),
            (Requires::SymbolicLink, Socket, Err(InvalidInput)),
            (Requires::SymbolicLink, CharDevice, Err(InvalidInput)),
            (Requires::SymbolicLink, BlockDevice, Err(InvalidInput)),
            (Requires::NotDirectory, Directory, Err(IsADirectory)),
            (Requires::NotDirectory, RegularFile, Ok(())),
            (Requires::NotDirectory, SymbolicLink, Ok(())),
            (Requires::NotDirectory, NamedPipe, Ok(())),
            (Requires::NotDirectory, Socket, Ok(())),
            (Requires::NotDirectory, CharDevice, Ok(())),
            (Requires::NotDirectory, BlockDevice, Ok(())),
            (Requires::NotSymbolicLink, Directory, Ok(())),
            (Requires::NotSymbolicLink, RegularFile, Ok(())),
            (Requires::NotSymbolicLink, SymbolicLink, Err(InvalidInput)),
            (Requires::NotSymbolicLink, NamedPipe, Ok(())),
            (Requires::NotSymbolicLink, Socket, Ok(())),
            (Requires::NotSymbolicLink, CharDevice, Ok(())),
            (Requires::NotSymbolicLink, BlockDevice, Ok(())),
            (Requires::Any, Directory, Ok(())),
            (Requires::Any, RegularFile, Ok(())),
            (Requires::Any, SymbolicLink, Ok(())),
            (Requires::Any, NamedPipe, Ok(())),
            (Requires::Any, Socket, Ok(())),
            (Requires::Any, CharDevice, Ok(())),
            (Requires::Any, BlockDevice, Ok(())),
        ];
        // Six kinds, seven types.
        assert_eq!(expected.len(), 42);
        for (requires, found, answer) in expected {
            assert_eq!(
                requires.check(found),
                answer,
                "{requires:?} given {found:?}"
            );
        }
    }

    /// A copy is told apart as the error is, by its number, through words
    /// of its own around it too; an error with no number keeps its kind
    /// and its words.
    #[test]
    fn a_copy_of_an_error_is_what_the_error_is() {
        use std::io;
        #[derive(Debug, thiserror::Error)]
        #[error("while it was held")]
        struct Held(#[source] io::Error);

        for (errno, is) in [
            (libc::EPERM, Some(Unkinded::NotPermitted)),
            (libc::ENOKEY, Some(Unkinded::NoKey)),
            (libc::ENOSYS, Some(Unkinded::NoSuchCall)),
            (libc::ENXIO, Some(Unkinded::NoSuchAddress)),
            (libc::ENODEV, Some(Unkinded::NoSuchDevice)),
            (libc::ENFILE, Some(Unkinded::FileTableFull)),
            (libc::EACCES, None),
            (libc::ENOENT, None),
        ] {
            let error = io::Error::from_raw_os_error(errno);
            let kind = error.kind();
            let copy = copy_of(&error);
            assert_eq!((copy.raw_os_error(), copy.kind()), (Some(errno), kind));
            let held = io::Error::new(kind, Held(error));
            assert_eq!(Unkinded::of(&held), is, "{errno}");
            let copy = copy_of(&held);
            assert_eq!((copy.raw_os_error(), copy.kind()), (Some(errno), kind));
        }

        let said = io::Error::new(io::ErrorKind::InvalidData, "no such record");
        let copy = copy_of(&said);
        assert_eq!(Unkinded::of(&said), None);
        assert_eq!(copy.kind(), io::ErrorKind::InvalidData);
        assert_eq!(copy.to_string(), "no such record");
    }
}
