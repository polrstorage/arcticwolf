// Every call on a descriptor
//
// The calls the backend makes on an object it holds, and on the entries
// of a directory it holds, are all here; with `proc_fd`, the three that go
// through /proc. The operations above (`crate::fsal::local`) compose these
// functions: they have the objects held, and no descriptor of them, so a
// call they could make on their own does not compile.
//
// An entry is named by an `EntryName`: one name, checked when the request
// was decoded (`crate::fsal::name`), never `.`, `..` or a path. Each call
// on an entry is made relative to the descriptor of the directory held
// (`openat(2)` and the other `*at` calls), and none follows a symbolic
// link in the last place. So an operation reaches the entries of the
// directory it holds and nothing else, whatever that directory's path
// leads to by then: that is where the backend's containment comes from.
// The one step up, to the parent of a directory, is the scheme's
// (`HandleScheme::parent`).

use std::ffi::{CStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::time::{Duration, SystemTime};

use rustix::fs::{AtFlags, Dev, Dir, Gid, Mode, OFlags, Timespec, Timestamps, Uid};
use tracing::warn;

use super::{HOLD, HandleScheme, Pinned, Reached, ftype_of, proc_fd};
use crate::fsal::durable::{self, Answered, Canary, Synced};
use crate::fsal::name::EntryName;
use crate::fsal::{DirEntry, FileType, FsStats, Owner, Requires, SetTime};

pub(in crate::fsal::local) use super::proc_fd::Access;

/// How a new regular file is made: `O_EXCL` turns a name that is taken,
/// by a dangling link too, into an error instead of opening what is there.
const CREATE_NEW: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC);

/// How a directory is opened to be listed: for reading, as the directory
/// it has to be, the entry itself and never what a link there points at.
const OPEN_DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// For tests: note that the object `held` holds was changed
/// (`crate::fsal::durable::record`), so that a test sees the syncs come
/// after the change. Not in a build that ships.
#[cfg(test)]
fn changed(held: &Pinned) {
    let id = held.id();
    crate::fsal::durable::record::changed((id.dev, id.ino));
}

/// For tests: note that the object `file` holds was changed.
#[cfg(test)]
fn changed_file(file: &fs::File) {
    crate::fsal::durable::record::changed_file(file);
}

/// For tests: what a test has done between the making of a new object and
/// its handing over to its owner, and between every change and its first
/// sync, for the test that has the filesystem write out its log, or fail,
/// just then (`crate::fsal::local::crash_tests`, in a process of its own).
/// Not in a build that ships.
#[cfg(test)]
pub(in crate::fsal::local) mod between {
    use std::sync::{Mutex, PoisonError};

    type Hook = Box<dyn FnMut() + Send>;

    static HOOK: Mutex<Option<Hook>> = Mutex::new(None);

    /// From now on, do `hook` between the making of each new object and its
    /// handing over; `None`, nothing.
    pub(in crate::fsal::local) fn set(hook: Option<Hook>) {
        *HOOK.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(super) fn now() {
        if let Some(hook) = HOOK.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            hook();
        }
    }
}

/// The entry `name` of `dir`, opened with `flags`.
fn open(dir: &Pinned, name: &EntryName, flags: OFlags) -> io::Result<fs::File> {
    let fd = rustix::fs::openat(dir.fd(), name.as_str(), flags, Mode::empty())?;
    Ok(fs::File::from(fd))
}

/// The entry `name` of `dir`, held itself: a link is held as the link it
/// is.
pub(in crate::fsal::local) fn hold(dir: &Pinned, name: &EntryName) -> io::Result<Reached> {
    Ok(Reached(open(dir, name, HOLD)?.into()))
}

/// The directory `dir` holds, held again.
pub(in crate::fsal::local) fn itself(dir: &Pinned) -> io::Result<Reached> {
    Ok(Reached(dir.fd().try_clone_to_owned()?))
}

/// What the entry `name` of `dir` is, itself, a link included.
pub(in crate::fsal::local) fn meta(dir: &Pinned, name: &EntryName) -> io::Result<fs::Metadata> {
    open(dir, name, HOLD)?.metadata()
}

// The mode of a new object
//
// Each object is made with the mode the client asked for, in the call
// that makes it (`openat`, `mkdirat`, `mknodat`), and the kernel decides
// the rest as it does for any process: what `mkdir(2)` drops, the set-gid
// a directory inherits, a default ACL. That is what nfsd does: the mode
// goes into `vfs_create` / `vfs_mkdir` / `vfs_mknod` (fs/nfsd/vfs.c,
// `nfsd_create_locked`; fs/nfsd/nfs3proc.c, `nfsd3_create_file`) and is
// never set again: "Mode has already been set by file creation"
// (`nfsd_create_setattr`). The daemon's umask is none
// (`startup::clear_umask`), as nfsd's threads' is, so nothing cuts it.
//
// Where we differ from nfsd: nfsd makes the object as the client (its
// fsuid and fsgid), we make it as the daemon and then give it to the
// client (`chown_new`). Two things follow, for what is not a directory:
//
// - giving it to another owner clears its set-uid bit, and its set-gid
//   bit when it is group-executable (fs/open.c, `chown_common`;
//   fs/attr.c, `setattr_should_drop_sgid`); made as the client it would
//   have kept them;
// - made with them, it would be, until the chown, set-id to the daemon's
//   user (root): a probe saw a new `CREATE 04755` as root's and set-uid
//   688 times in 2000.
//
// So a file or a special file is made with the mode asked for less its
// set-uid and set-gid bits, given to its owner, and only then given those
// bits ([`hand_over`]), on top of whatever mode the kernel gave it (a
// default ACL's mask included). A directory takes the whole mode: mkdir(2)
// drops set-id bits itself and a chown leaves a directory's mode alone.
// Not matched: a client that is not in the group of a set-gid directory,
// making a group-executable set-gid file in it, has the set-gid dropped by
// nfsd's kernel (fs/inode.c, `mode_strip_sgid`: nfsd drops CAP_FSETID for
// a client that is not root, fs/nfsd/auth.c); here it is kept.
//
// Until the chown the object is the daemon's user's, with the permission
// bits it ends with.
//
// When a step after the making fails, the object stays and the error is
// the reply, as nfsd leaves it: it does not undo the `vfs_create` when
// `nfsd_create_setattr` fails (fs/nfsd/vfs.c, `nfsd_create_locked`).
//
// NFSv4 (RFC 8881) sends `mode` in CREATE and OPEN as an attribute, which
// carries over unchanged. `mode_umask` (RFC 8275, section 5) also sends
// the client's umask, to be applied only where the parent directory has
// no inheritable ACEs: nfsd sets its thread's umask to the client's
// around the create and lets the kernel decide (fs/nfsd/nfs4proc.c,
// `do_open_lookup` and `nfsd4_create`). A process-global umask cannot be
// set per request, so an NFSv4 front end has to work that out itself and
// pass the mode it comes to.

/// The set-uid and set-gid bits.
const SET_ID: Mode = Mode::SUID.union(Mode::SGID);

/// The bits of a client's mode that a creating call takes: permissions,
/// sticky, set-uid and set-gid, never a file type.
fn asked(mode: u32) -> Mode {
    Mode::from_raw_mode(mode)
}

/// What a file or a special file is made with: the mode asked for less
/// its set-id bits, which [`hand_over`] gives it.
fn made_with(mode: u32) -> Mode {
    asked(mode).difference(SET_ID)
}

/// Give the object just made, `made`, to `owner`, then the set-id bits of
/// `mode`, through `set_mode`, when it asked for any.
///
/// Only an object that was handed over gets them. Without an owner, or
/// when the chown fails (a daemon without `CAP_CHOWN`, which `main` warns
/// of), the object stays the daemon's user's, and set-id bits on it would
/// make it set-id to that user, which no client asked for: it keeps the
/// mode it was made with, less those bits, and the call succeeds, its
/// reply showing the owner and mode the object has. nfsd has no such
/// case: it makes the object as the client, and cannot be run without the
/// capabilities.
fn hand_over(
    made: &fs::File,
    mode: u32,
    owner: Option<Owner>,
    set_mode: fn(&fs::File, u32) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(test)]
    between::now();
    let Some(owner) = owner else {
        return Ok(());
    };
    if !chown_new(made, owner) {
        return Ok(());
    }
    let now = Mode::from_raw_mode(made.metadata()?.mode());
    let wanted = now.union(asked(mode).intersection(SET_ID));
    if wanted != now {
        set_mode(made, wanted.bits())?;
    }
    Ok(())
}

/// Set the mode of a regular file through the descriptor that made it.
fn set_file_mode(file: &fs::File, mode: u32) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(mode))
}

/// A new regular file `name` in `dir`, made with `O_EXCL` and `mode`, and
/// handed over through the descriptor that made it: what was there is an
/// error (`AlreadyExists`) and is left as it is.
pub(in crate::fsal::local) fn create(
    dir: &Pinned,
    name: &EntryName,
    mode: u32,
    owner: Option<Owner>,
) -> io::Result<Reached> {
    let file = create_new(dir, name, mode)?;
    #[cfg(test)]
    changed(dir);
    hand_over(&file, mode, owner, set_file_mode)?;
    #[cfg(test)]
    changed_file(&file);
    Ok(Reached(file.into()))
}

/// The file `name` of `dir`, made with `O_EXCL` and `mode`.
fn create_new(dir: &Pinned, name: &EntryName, mode: u32) -> io::Result<fs::File> {
    let fd = rustix::fs::openat(dir.fd(), name.as_str(), CREATE_NEW, made_with(mode))?;
    Ok(fs::File::from(fd))
}

/// What CREATE EXCLUSIVE found.
pub(in crate::fsal::local) enum Exclusive {
    /// It made the file, which carries the verifier.
    Made(Reached),
    /// An earlier request with the same verifier made it: a retransmit.
    Found(Reached),
}

/// CREATE EXCLUSIVE of `name` in `dir`: a new empty file with mode 0 and
/// the verifier `(mtime, atime)` in its times; or, when the name is taken
/// by an empty regular file that carries the same verifier, that file, as
/// an earlier request whose reply was lost left it. Anything else at the
/// name, and any other failure, is the error it was.
///
/// Mode 0: EXCLUSIVE carries no attributes, the client sets them with a
/// SETATTR once it has the file (RFC 1813, 3.3.8); nfsd makes it with the
/// mode a request without one gets, 0 (fs/nfsd/nfs3xdr.c decodes no
/// `sattr3` for it, fs/nfsd/nfs3proc.c `nfsd3_create_file` then takes 0).
pub(in crate::fsal::local) fn create_exclusive(
    dir: &Pinned,
    name: &EntryName,
    owner: Option<Owner>,
    (mtime, atime): (u32, u32),
) -> io::Result<Exclusive> {
    let taken = match create_new(dir, name, 0) {
        Ok(file) => {
            let times = fs::FileTimes::new()
                .set_accessed(SystemTime::UNIX_EPOCH + Duration::from_secs(atime.into()))
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime.into()));
            #[cfg(test)]
            changed(dir);
            hand_over(&file, 0, owner, set_file_mode)?;
            file.set_times(times)?;
            #[cfg(test)]
            changed_file(&file);
            return Ok(Exclusive::Made(Reached(file.into())));
        }
        Err(error) => error,
    };
    let found = open(dir, name, HOLD).and_then(|file| file.metadata().map(|meta| (file, meta)));
    match found {
        Ok((file, meta))
            if meta.file_type().is_file()
                && meta.len() == 0
                && meta.mtime() == i64::from(mtime)
                && meta.atime() == i64::from(atime) =>
        {
            Ok(Exclusive::Found(Reached(file.into())))
        }
        _ => Err(taken),
    }
}

/// Hold the object just made as the entry `name` of `dir`, itself (an
/// `O_PATH` descriptor, following nothing), and make sure it is still the
/// one made: the daemon makes it as itself, so an entry of another type or
/// owner was swapped in by a concurrent rename and must not be touched.
fn hold_new(dir: &Pinned, name: &EntryName, want: FileType) -> io::Result<fs::File> {
    let file = open(dir, name, HOLD)?;
    let meta = file.metadata()?;
    if ftype_of(meta.file_type()) != want || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(io::Error::other(
            "the new entry was replaced before it could be handed over",
        ));
    }
    Ok(file)
}

/// A new directory `name` in `dir`, made with `mode`, held and given to
/// `owner`. A directory given to another owner keeps its mode: nothing to
/// put back.
pub(in crate::fsal::local) fn make_directory(
    dir: &Pinned,
    name: &EntryName,
    mode: u32,
    owner: Option<Owner>,
) -> io::Result<Reached> {
    rustix::fs::mkdirat(dir.fd(), name.as_str(), asked(mode))?;
    let made = hold_new(dir, name, FileType::Directory)?;
    #[cfg(test)]
    changed(dir);
    #[cfg(test)]
    between::now();
    if let Some(owner) = owner {
        chown_new(&made, owner);
    }
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// A new symbolic link `name` in `dir`, holding `text` as it is given, and
/// given to `owner`.
pub(in crate::fsal::local) fn make_symlink(
    dir: &Pinned,
    name: &EntryName,
    text: &str,
    owner: Option<Owner>,
) -> io::Result<Reached> {
    rustix::fs::symlinkat(text, dir.fd(), name.as_str())?;
    let made = hold_new(dir, name, FileType::SymbolicLink)?;
    #[cfg(test)]
    changed(dir);
    #[cfg(test)]
    between::now();
    if let Some(owner) = owner {
        chown_new(&made, owner);
    }
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// A new special file `name` in `dir` of the kind `kind`, made with
/// `mode` less its set-id bits, which [`hold_node`] gives it.
pub(in crate::fsal::local) fn make_node(
    dir: &Pinned,
    name: &EntryName,
    kind: rustix::fs::FileType,
    mode: u32,
    dev: Dev,
) -> io::Result<()> {
    rustix::fs::mknodat(dir.fd(), name.as_str(), kind, made_with(mode), dev)?;
    #[cfg(test)]
    changed(dir);
    Ok(())
}

/// The special file [`make_node`] just made as `name` in `dir`, of the
/// kind `want`, held and handed over to `owner` with the set-id bits of
/// `mode`. It is held by an `O_PATH` descriptor, which `fchmod(2)`
/// refuses, so those bits are set through `/proc/self/fd` (`proc_fd`).
pub(in crate::fsal::local) fn hold_node(
    dir: &Pinned,
    name: &EntryName,
    want: FileType,
    mode: u32,
    owner: Option<Owner>,
) -> io::Result<Reached> {
    let made = hold_new(dir, name, want)?;
    hand_over(&made, mode, owner, proc_fd::set_new_mode)?;
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// Take the entry `name` of `dir` away: `unlinkat(2)` with `flags`.
pub(in crate::fsal::local) fn unlink(
    dir: &Pinned,
    name: &EntryName,
    flags: AtFlags,
) -> io::Result<()> {
    rustix::fs::unlinkat(dir.fd(), name.as_str(), flags)?;
    #[cfg(test)]
    changed(dir);
    Ok(())
}

/// The entry `from` of `from_dir` becomes the entry `to` of `to_dir`.
pub(in crate::fsal::local) fn rename(
    from_dir: &Pinned,
    from: &EntryName,
    to_dir: &Pinned,
    to: &EntryName,
) -> io::Result<()> {
    rustix::fs::renameat(from_dir.fd(), from.as_str(), to_dir.fd(), to.as_str())?;
    #[cfg(test)]
    {
        changed(from_dir);
        changed(to_dir);
    }
    Ok(())
}

/// Give the object `held` holds the second name `name` in `dir`.
pub(in crate::fsal::local) fn link(
    held: &Pinned,
    dir: &Pinned,
    name: &EntryName,
) -> io::Result<()> {
    proc_fd::link(held, dir, name)?;
    #[cfg(test)]
    {
        changed(dir);
        changed(held);
    }
    Ok(())
}

/// Up to `count` entries of the directory `dir`, starting after the first
/// `cookie` of them, and whether that reaches the end of the directory.
///
/// The directory held is opened through its descriptor to be read: the
/// one descriptor a listing takes. Each entry is described as it is
/// itself, a link as a link, by `fstatat(2)` relative to the directory,
/// which takes no descriptor of its own.
pub(in crate::fsal::local) fn list(
    dir: &Pinned,
    cookie: u64,
    count: u32,
) -> io::Result<(Vec<DirEntry>, bool)> {
    let fd = std::os::fd::OwnedFd::from(open_itself(dir)?);
    let mut entries = Vec::new();
    let mut index: u64 = 0;
    for entry in Dir::new(fd)? {
        let entry = entry?;
        // The directory itself and its parent are no entries to list.
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }

        // Skip the entries already listed: the cookie of an entry is its
        // place in the listing, counted from one.
        index += 1;
        if index <= cookie {
            continue;
        }

        // An entry taken away since the directory was read is not listed.
        let Some(described) = describe(dir, name)? else {
            continue;
        };
        entries.push(described);

        // Check if we've reached the requested count
        if entries.len() >= count as usize {
            return Ok((entries, false)); // Not EOF, more entries available
        }
    }
    Ok((entries, true)) // EOF reached
}

/// The entry `name` of `dir` as a listing gives it, itself (a link as a
/// link), by `fstatat(2)` relative to the directory, which takes no
/// descriptor; `None` when there is no such entry by now. The name is as
/// the directory has it, which need not be UTF-8: it comes from the
/// directory, not from a client.
fn describe(dir: &Pinned, name: &CStr) -> io::Result<Option<DirEntry>> {
    match rustix::fs::statat(dir.fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(DirEntry {
            fileid: stat.st_ino,
            name: name.to_string_lossy().into_owned(),
            file_type: ftype_of_mode(stat.st_mode),
        })),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The FSAL's file type for the `st_mode` of a `stat(2)`, as [`ftype_of`]
/// maps the standard library's: what it does not know is a regular file.
fn ftype_of_mode(mode: u32) -> FileType {
    use rustix::fs::FileType as Raw;
    match Raw::from_raw_mode(mode) {
        Raw::Directory => FileType::Directory,
        Raw::RegularFile => FileType::RegularFile,
        Raw::Symlink => FileType::SymbolicLink,
        Raw::Fifo => FileType::NamedPipe,
        Raw::CharacterDevice => FileType::CharDevice,
        Raw::BlockDevice => FileType::BlockDevice,
        Raw::Socket => FileType::Socket,
        Raw::Unknown => FileType::RegularFile,
    }
}

/// The text stored in the symbolic link `link` holds: `readlinkat(2)`
/// with an empty path reads the link the descriptor holds.
pub(in crate::fsal::local) fn read_link(link: &Pinned) -> io::Result<OsString> {
    let text = rustix::fs::readlinkat(link.fd(), "", Vec::new())?;
    Ok(OsString::from_vec(text.into_bytes()))
}

/// Set the owner of the object `held` holds, a link itself and never what
/// it points at: `fchownat(2)` with `AT_EMPTY_PATH` on the descriptor.
///
/// An id of `u32::MAX` is `-1` to `chown(2)`, which leaves that id as it
/// is, as it did when this went through `std::os::unix::fs::chown`. rustix
/// asserts, in a debug build, that a checked id is never `-1`; the
/// unchecked constructors pass it on as it is.
pub(in crate::fsal::local) fn chown(
    held: &Pinned,
    uid: Option<u32>,
    gid: Option<u32>,
) -> io::Result<()> {
    rustix::fs::chownat(
        held.fd(),
        "",
        uid.map(Uid::from_raw_unchecked),
        gid.map(Gid::from_raw_unchecked),
        AtFlags::EMPTY_PATH,
    )?;
    #[cfg(test)]
    changed(held);
    Ok(())
}

/// Give the object behind `file`, just made, to `owner`.
///
/// `file` is the descriptor that made it, or one [`hold_new`] has
/// checked, so a concurrent rename in the parent cannot redirect the
/// chown to another user's object. It runs before any chmod, because
/// chown clears set-id bits. Whether it was given, `true` when it was.
/// Failure is logged, not returned: the object exists, and the usual
/// cause is a daemon without `CAP_CHOWN`, which main.rs warns about at
/// startup.
fn chown_new(file: &fs::File, owner: Owner) -> bool {
    let done = rustix::fs::chownat(
        file,
        "",
        Some(Uid::from_raw_unchecked(owner.uid)),
        Some(Gid::from_raw_unchecked(owner.gid)),
        AtFlags::EMPTY_PATH,
    );
    match done {
        Ok(()) => true,
        Err(error) => {
            warn!(
                "could not set owner {}:{} on a new object: {}",
                owner.uid,
                owner.gid,
                io::Error::from(error)
            );
            false
        }
    }
}

/// Set the mode of the object `held` holds, which is no symbolic link.
pub(in crate::fsal::local) fn set_mode(held: &Pinned, mode: u32) -> io::Result<()> {
    proc_fd::set_mode(held, mode)?;
    #[cfg(test)]
    changed(held);
    Ok(())
}

/// Set the last access and modification times of the object `held`
/// holds, whatever its type, a symbolic link itself included and never
/// what it points at: through `/proc/self/fd` (`proc_fd::set_times`).
/// [`SetTime::Keep`] is `UTIME_OMIT` and [`SetTime::ServerTime`]
/// `UTIME_NOW`, the kernel's clock at the change. The ctime becomes the
/// time of the change. The kernel checks nothing for the daemon, which is
/// root: who may set which time is the front end's to decide
/// (`crate::nfs::perm`).
pub(in crate::fsal::local) fn set_times(
    held: &Pinned,
    atime: SetTime,
    mtime: SetTime,
) -> io::Result<()> {
    let times = Timestamps {
        last_access: timespec(atime),
        last_modification: timespec(mtime),
    };
    proc_fd::set_times(held, &times)?;
    // Two times kept change nothing ("Nothing to do", fs/utimes.c).
    #[cfg(test)]
    if (atime, mtime) != (SetTime::Keep, SetTime::Keep) {
        changed(held);
    }
    Ok(())
}

/// What `utimensat(2)` is given for `time`.
fn timespec(time: SetTime) -> Timespec {
    let (tv_sec, tv_nsec) = match time {
        SetTime::Keep => (0, rustix::fs::UTIME_OMIT),
        SetTime::ServerTime => (0, rustix::fs::UTIME_NOW),
        SetTime::ClientTime(time) => (time.seconds, i64::from(time.nseconds)),
    };
    Timespec { tv_sec, tv_nsec }
}

/// A regular file held, opened to read or to write it: what READ, WRITE,
/// SETATTR of the size and COMMIT do their I/O through. It can do that and
/// nothing else. It hands out no descriptor, so no other call can be made
/// on the object through it; and it is only ever opened on a regular file,
/// which [`open_regular`] makes sure of before it opens anything.
pub(in crate::fsal::local) struct RegularFile(fs::File);

impl RegularFile {
    /// Up to `buffer.len()` bytes from `offset`: one `pread(2)`.
    pub(in crate::fsal::local) fn read_at(
        &self,
        buffer: &mut [u8],
        offset: u64,
    ) -> io::Result<usize> {
        self.0.read_at(buffer, offset)
    }

    /// `data` at `offset`, as much of it as one `pwrite(2)` takes.
    pub(in crate::fsal::local) fn write_at(&self, data: &[u8], offset: u64) -> io::Result<usize> {
        let written = self.0.write_at(data, offset)?;
        #[cfg(test)]
        changed_file(&self.0);
        Ok(written)
    }

    /// Cut or extend the file to `size` bytes.
    pub(in crate::fsal::local) fn set_len(&self, size: u64) -> io::Result<()> {
        self.0.set_len(size)?;
        #[cfg(test)]
        changed_file(&self.0);
        Ok(())
    }

    /// Its data and attributes to stable storage (`fsync(2)`): what WRITE,
    /// which answers FILE_SYNC, and COMMIT answer from.
    pub(in crate::fsal::local) fn sync_all(&self) -> io::Result<Answered> {
        durable::fsync(&self.0)
    }
}

// Syncs
//
// A change is answered once the objects it changed are on stable storage
// (`crate::fsal::durable`). An object held is synced by itself where it can
// be opened to be: a directory, opened to be read through `.` of its own
// descriptor (as a listing opens it), and a regular file, opened again for
// reading through /proc (`proc_fd::reopen`). Neither follows a link or
// leaves the export; an `O_PATH` descriptor, which is how objects are held,
// cannot be synced (`fsync(2)` refuses it, EBADF).
//
// What cannot be opened at all or without harm (a symbolic link; a FIFO,
// which waits for its other end; a device, whose driver an open acts on;
// a socket) is synced with the whole filesystem it is on (`syncfs(2)`),
// through a directory of that filesystem: nothing narrower reaches its
// change on every filesystem the backend is meant for. A change of owner
// of a link or of a FIFO, made after the object (as every new object is
// given to its client after it is made) or long after it (SETATTR), was
// lost in a power cut on XFS after an fsync of its directory or of the
// export root, once XFS had written out its log between the object and the
// change, and on btrfs after such an fsync of an existing object; and the
// ctime of a FIFO given a second name (LINK) was lost on btrfs after an
// fsync of the directory, which kept the link count. ext4, whose fsync of
// a directory commits its whole journal, kept all of it. A `syncfs(2)`
// kept it on all three. Measured with the power cut of
// `crate::fsal::local::crash_tests`, which holds the backend to it.
//
// Not done yet, and measured (in review, same power cut):
//
// - Making a new object as its client (the thread's fsuid and fsgid
//   around the call that makes it), as nfsd does, puts the owner in the
//   transaction that makes the object, with no chown after: then an fsync
//   of the directory alone would do for SYMLINK and MKNOD in place of the
//   `syncfs`. Neither nfsd nor NFS-Ganesha syncs a whole filesystem for a
//   request: nfsd makes the object as the caller and commits single
//   inodes in the kernel; Ganesha (V15.13) makes it as the caller and
//   fsyncs the directory. It is the change planned after this one.
// - For SETATTR and LINK of a link, a FIFO or a device, an fsync of an
//   `O_TMPFILE` made on the same filesystem in place of the `syncfs` kept
//   every change on ext4 and XFS (it forces their journal or log), and
//   lost everything on btrfs: not a way for all three.
// - One set of syncs per request: a CREATE sent a size or times syncs its
//   file twice (the create's, then the SETATTR's); a backend call that
//   took the attributes with the create would sync once.

/// One sync a change takes before it is answered ([`sync`]).
pub(in crate::fsal::local) enum Sync<'a> {
    /// The object held, a directory or a regular file, by itself
    /// (`fsync(2)`).
    Itself(&'a Pinned),
    /// The filesystem the directory held is on, everything on it
    /// (`syncfs(2)`): for an object that cannot be opened to be synced.
    Filesystem(&'a Pinned),
}

impl<'a> Sync<'a> {
    /// The sync that reaches the change of the object `held`: by itself
    /// when it is a directory or a regular file; with its filesystem,
    /// through the directory `dir` of that filesystem, when it is not.
    pub(in crate::fsal::local) fn of(held: &'a Pinned, dir: &'a Pinned) -> Self {
        match ftype_of(held.meta().file_type()) {
            FileType::Directory | FileType::RegularFile => Sync::Itself(held),
            FileType::SymbolicLink
            | FileType::NamedPipe
            | FileType::CharDevice
            | FileType::BlockDevice
            | FileType::Socket => Sync::Filesystem(dir),
        }
    }
}

/// Make each sync of `syncs`, in order, stopping at the first that fails,
/// then have `canary` confirm that the filesystem can still commit
/// (`crate::fsal::durable::Canary`): what the last answers. With none,
/// nothing is synced and nothing can be answered (`InvalidInput`).
///
/// For creating as the caller (planned): the confirm runs with the
/// daemon's own credentials, whatever the change was made with. Without
/// `CAP_FOWNER` the witness is refused on a sticky export root not owned
/// (EPERM: `durable::tests::the_witness_is_refused_on_a_sticky_root_to_one_without_cap_fowner`),
/// and every change on a full filesystem there would be answered an error.
pub(in crate::fsal::local) fn sync(canary: &Canary, syncs: &[Sync<'_>]) -> io::Result<Synced> {
    #[cfg(test)]
    between::now();
    let mut last = None;
    for each in syncs {
        last = Some(match each {
            Sync::Itself(held) => durable::fsync(&opened_to_sync(held)?)?,
            Sync::Filesystem(dir) => {
                Requires::Directory.check(ftype_of(dir.meta().file_type()))?;
                durable::syncfs(&open_itself(dir)?)?
            }
        });
    }
    let last =
        last.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nothing to sync"))?;
    canary.confirm(last)
}

/// The canary of the export whose root is `root`
/// (`crate::fsal::durable::Canary`), in the root as `handles` holds it, or,
/// where the scheme holds no descriptor to share, a duplicate of `root`'s.
/// Not made yet.
pub(in crate::fsal::local) fn canary(
    handles: &dyn HandleScheme,
    root: &Pinned,
) -> io::Result<Canary> {
    let dir = match handles.held_root() {
        Some(held) => held,
        None => std::sync::Arc::new(rustix::io::fcntl_dupfd_cloexec(root.fd(), 0)?),
    };
    Ok(Canary::in_dir(dir))
}

/// The object `held` holds, opened so that it can be synced: a directory
/// through `.` of its own descriptor, a regular file again, for reading,
/// through /proc. Anything else is refused (`InvalidInput`) unopened.
fn opened_to_sync(held: &Pinned) -> io::Result<fs::File> {
    match ftype_of(held.meta().file_type()) {
        FileType::Directory => open_itself(held),
        FileType::RegularFile => proc_fd::reopen(held, Access::Read),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a {other:?} cannot be opened to be synced by itself"),
        )),
    }
}

/// The directory `dir` holds, opened for reading through `.` of its own
/// descriptor: the entry itself, never what a link there points at.
fn open_itself(dir: &Pinned) -> io::Result<fs::File> {
    let fd = rustix::fs::openat(dir.fd(), ".", OPEN_DIRECTORY, Mode::empty())?;
    Ok(fs::File::from(fd))
}

/// Open the object `held` holds for reading or for writing, if it is a
/// regular file. Anything else is refused before anything is opened, with
/// the kind [`Requires::check`] gives (`IsADirectory`, `InvalidInput`): a
/// FIFO opened would wait for its other end, a device would be acted on,
/// and a directory or a link is no file to read or write.
pub(in crate::fsal::local) fn open_regular(
    held: &Pinned,
    access: Access,
) -> io::Result<RegularFile> {
    Requires::RegularFile.check(ftype_of(held.meta().file_type()))?;
    Ok(RegularFile(proc_fd::reopen(held, access)?))
}

/// Make sure the objects held can be opened, have their mode set and be
/// linked: that /proc leads to the object `held` holds.
pub(in crate::fsal::local) fn check_proc(held: &Pinned) -> io::Result<()> {
    proc_fd::check(held)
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
pub(in crate::fsal::local) fn fs_stats(object: &Pinned) -> anyhow::Result<FsStats> {
    let sv = rustix::fs::fstatvfs(object.fd()).map_err(|error| {
        anyhow::anyhow!(
            "statvfs({}) failed: {}",
            object.id(),
            io::Error::from(error)
        )
    })?;

    // rustix has no `fpathconf`.
    let fd = object.fd().as_raw_fd();
    // SAFETY: `fpathconf` takes a descriptor and a name, and writes
    // nothing; `object` keeps `fd` open for as long as this closure is
    // used.
    let pathconf = |name| unsafe { libc::fpathconf(fd, name) };
    Ok(assemble(
        &sv,
        pathconf(libc::_PC_NAME_MAX),
        pathconf(libc::_PC_LINK_MAX),
        pathconf(libc::_PC_NO_TRUNC),
    ))
}

/// [`FsStats`] from what `fstatvfs(3)` said and the three `fpathconf(3)`
/// answers.
fn assemble(
    sv: &rustix::fs::StatVfs,
    name_max: libc::c_long,
    link_max: libc::c_long,
    no_truncate: libc::c_long,
) -> FsStats {
    // statvfs reports block counts in units of f_frsize; multiply through so
    // FsStats fields are always raw bytes regardless of the underlying fs.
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

    // pathconf returns -1 for "unknown / no limit"; substitute a sensible
    // default so wire reply fields are never garbage.
    let max_name_len = if name_max > 0 { name_max as u32 } else { 255 };
    let link_max = if link_max > 0 { link_max as u32 } else { 32000 };

    // _PC_NO_TRUNC > 0 means the filesystem rejects oversize names. Treat
    // an "unknown" answer (-1) as "rejects" — matches Linux ext4 default
    // and is the safer fsstat advertisement.
    let no_truncate = no_truncate != 0;

    FsStats {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn root_held(tree: &TempDir) -> Pinned {
        Pinned::open_for_test(tree.path(), crate::fsal::Requires::Directory).unwrap()
    }

    fn name(text: &str) -> EntryName {
        EntryName::new(text).unwrap()
    }

    fn running_as_root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    /// A tree with a file, a directory, a link to each and a dangling
    /// link.
    fn tree() -> TempDir {
        let tree = TempDir::new().unwrap();
        let t = tree.path();
        std::fs::write(t.join("file"), b"content").unwrap();
        std::fs::create_dir(t.join("dir")).unwrap();
        std::os::unix::fs::symlink("file", t.join("to-file")).unwrap();
        std::os::unix::fs::symlink("dir", t.join("to-dir")).unwrap();
        std::os::unix::fs::symlink("nothing", t.join("dangling")).unwrap();
        tree
    }

    /// Holding an entry holds the entry itself: a link as a link, and
    /// what it points at is not opened. `HOLD` without `O_NOFOLLOW` would
    /// hold what the links point at; without `O_PATH`, a dangling link
    /// could not be held at all.
    #[test]
    fn an_entry_is_held_as_itself() {
        let tree = tree();
        let dir = root_held(&tree);
        for link in ["to-file", "to-dir", "dangling"] {
            let meta = meta(&dir, &name(link)).unwrap();
            assert!(meta.file_type().is_symlink(), "{link}");
            let held = hold(&dir, &name(link)).unwrap();
            let held = fs::File::from(held.0).metadata().unwrap();
            assert!(held.file_type().is_symlink(), "{link}");
        }
        assert!(meta(&dir, &name("file")).unwrap().is_file());
        assert_eq!(
            meta(&dir, &name("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// A new file is new: a name that is taken, by a file or by a link to
    /// a file or to nothing, is `AlreadyExists`, and nothing is created
    /// where a link points (`O_EXCL` dropped would truncate the file, or
    /// make the dangling link's target).
    #[test]
    fn a_new_file_is_never_made_over_a_name_that_is_taken() {
        let tree = tree();
        let dir = root_held(&tree);
        for taken in ["file", "to-file", "dangling", "dir"] {
            let error = create(&dir, &name(taken), 0o600, None)
                .err()
                .unwrap_or_else(|| panic!("{taken} was made again"));
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{taken}");
        }
        assert_eq!(std::fs::read(tree.path().join("file")).unwrap(), b"content");
        assert!(!tree.path().join("nothing").exists());
        let made = create(&dir, &name("new"), 0o640, None).unwrap();
        let made = fs::File::from(made.0).metadata().unwrap();
        assert!(made.is_file());
        assert_eq!(made.mode() & 0o777, 0o640);
    }

    /// A directory just made is held as the directory it is, never through
    /// a link put in its place (`OPEN_DIRECTORY` without `O_NOFOLLOW` would
    /// open what `to-dir` points at), and nothing but a directory is.
    #[test]
    fn a_new_object_is_held_only_as_what_was_made() {
        let tree = tree();
        let dir = root_held(&tree);
        assert!(hold_new(&dir, &name("dir"), FileType::Directory).is_ok());
        assert!(hold_new(&dir, &name("to-file"), FileType::SymbolicLink).is_ok());
        assert!(hold_new(&dir, &name("file"), FileType::RegularFile).is_ok());
        for (taken, want) in [
            ("to-dir", FileType::Directory),
            ("to-file", FileType::RegularFile),
            ("file", FileType::Directory),
            ("dir", FileType::RegularFile),
            ("missing", FileType::RegularFile),
        ] {
            assert!(hold_new(&dir, &name(taken), want).is_err(), "{taken}");
        }
        // Nor is an object of the right kind that is someone else's.
        if running_as_root() {
            std::os::unix::fs::lchown(tree.path().join("file"), Some(1234), None).unwrap();
            let error = hold_new(&dir, &name("file"), FileType::RegularFile).unwrap_err();
            assert!(error.to_string().contains("was replaced"), "{error}");
        }
    }

    /// A listing describes each entry as it is itself: a link as a link,
    /// with its own number.
    #[test]
    fn a_listing_describes_each_entry_itself() {
        let tree = tree();
        let dir = root_held(&tree);
        let (entries, end) = list(&dir, 0, 100).unwrap();
        assert!(end);
        let kind = |entry: &str| {
            entries
                .iter()
                .find(|listed| listed.name == entry)
                .map(|listed| (listed.file_type, listed.fileid))
        };
        for (entry, wanted) in [
            ("file", FileType::RegularFile),
            ("dir", FileType::Directory),
            ("to-file", FileType::SymbolicLink),
            ("to-dir", FileType::SymbolicLink),
            ("dangling", FileType::SymbolicLink),
        ] {
            let ino = std::fs::symlink_metadata(tree.path().join(entry))
                .unwrap()
                .ino();
            assert_eq!(kind(entry), Some((wanted, ino)), "{entry}");
        }
        assert_eq!(entries.len(), 5);
    }

    /// What `fstatvfs` gave, with `frsize`, `bsize` and the counts.
    fn statvfs(frsize: u64, bsize: u64) -> rustix::fs::StatVfs {
        rustix::fs::StatVfs {
            f_bsize: bsize,
            f_frsize: frsize,
            f_blocks: 10,
            f_bfree: 6,
            f_bavail: 4,
            f_files: 100,
            f_ffree: 60,
            f_favail: 50,
            f_fsid: 0,
            f_flag: rustix::fs::StatVfsMountFlags::empty(),
            f_namemax: 255,
        }
    }

    /// Sizes are counted in fragments, of `f_frsize` bytes, or of
    /// `f_bsize` when there is none, or of 4096; the pathconf answers that
    /// say nothing (0, -1) give the defaults; and a name is not cut short
    /// unless the filesystem says so.
    #[test]
    fn the_statistics_are_assembled_from_what_the_filesystem_says() {
        let stats = assemble(&statvfs(512, 1024), 100, 7, 1);
        let bytes = (stats.total_bytes, stats.free_bytes, stats.avail_bytes);
        assert_eq!(bytes, (5120, 3072, 2048));
        assert_eq!(
            (stats.total_files, stats.free_files, stats.avail_files),
            (100, 60, 50)
        );
        assert_eq!(
            (stats.block_size, stats.max_name_len, stats.link_max),
            (1024, 100, 7)
        );
        assert!(stats.no_truncate);

        let stats = assemble(&statvfs(0, 1024), 1, 1, 0);
        assert_eq!(stats.total_bytes, 10 * 1024);
        assert_eq!((stats.max_name_len, stats.link_max), (1, 1));
        assert!(!stats.no_truncate);

        for unknown in [0, -1] {
            let stats = assemble(&statvfs(0, 0), unknown, unknown, -1);
            let bytes = (stats.total_bytes, stats.free_bytes, stats.avail_bytes);
            assert_eq!(bytes, (10 * 4096, 6 * 4096, 4 * 4096), "{unknown}");
            assert_eq!(stats.block_size, 4096);
            assert_eq!((stats.max_name_len, stats.link_max), (255, 32000));
            assert!(stats.no_truncate);
        }
    }

    /// Only a regular file is opened for I/O: a FIFO, a directory, a link
    /// and a device are refused before anything is opened. A FIFO opened
    /// would wait for its other end; the check runs on a thread of its
    /// own, so that if it did, the test fails instead of hanging.
    #[test]
    fn only_a_regular_file_is_opened_for_io() {
        let tree = tree();
        let t = tree.path();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &t.join("fifo"),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let mut refused = vec![
            ("fifo", io::ErrorKind::InvalidInput),
            ("dir", io::ErrorKind::IsADirectory),
            ("to-file", io::ErrorKind::InvalidInput),
            ("to-dir", io::ErrorKind::InvalidInput),
            ("dangling", io::ErrorKind::InvalidInput),
        ];
        if running_as_root() {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &t.join("null"),
                rustix::fs::FileType::CharacterDevice,
                Mode::from_raw_mode(0o666),
                rustix::fs::makedev(1, 3),
            )
            .unwrap();
            refused.push(("null", io::ErrorKind::InvalidInput));
        }
        for (entry, kind) in refused {
            for access in [Access::Read, Access::Write] {
                let path = t.join(entry);
                let (sender, receiver) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let held = Pinned::open_for_test(&path, crate::fsal::Requires::Any).unwrap();
                    let _ = sender.send(open_regular(&held, access).map(|_| ()));
                });
                let answer = receiver.recv_timeout(std::time::Duration::from_secs(5));
                if answer.is_err() {
                    // Let go of whatever waits on the FIFO, then fail.
                    let _ = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(t.join("fifo"));
                }
                let error = answer
                    .unwrap_or_else(|_| panic!("{entry} was opened"))
                    .err()
                    .unwrap_or_else(|| panic!("{entry} was taken for a file"));
                assert_eq!(error.kind(), kind, "{entry}");
            }
        }
        let held = Pinned::open_for_test(&t.join("file"), crate::fsal::Requires::Any).unwrap();
        let file = open_regular(&held, Access::Read).unwrap();
        let mut read = [0u8; 16];
        let length = file.read_at(&mut read, 3).unwrap();
        assert_eq!(&read[..length], b"tent");
        let file = open_regular(&held, Access::Write).unwrap();
        assert_eq!(file.write_at(b"XY", 1).unwrap(), 2);
        file.set_len(5).unwrap();
        let _synced = file.sync_all().unwrap();
        assert_eq!(std::fs::read(t.join("file")).unwrap(), b"cXYte");
    }

    /// An entry is described as itself; one that is gone by now is no
    /// entry, and no failure of the listing it was in.
    #[test]
    fn an_entry_gone_since_the_listing_is_left_out() {
        let tree = tree();
        let dir = root_held(&tree);
        let link = describe(&dir, c"to-dir").unwrap().unwrap();
        assert_eq!(link.file_type, FileType::SymbolicLink);
        assert_eq!(link.name, "to-dir");
        assert!(describe(&dir, c"gone").unwrap().is_none());
        let error = describe(&dir, c"file/below").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
    }

    /// Every kind of `st_mode` maps as `ftype_of` maps the standard
    /// library's.
    #[test]
    fn a_raw_mode_maps_as_a_file_type_does() {
        let modes = [
            (0o040755, FileType::Directory),
            (0o100644, FileType::RegularFile),
            (0o120777, FileType::SymbolicLink),
            (0o010644, FileType::NamedPipe),
            (0o020644, FileType::CharDevice),
            (0o060644, FileType::BlockDevice),
            (0o140755, FileType::Socket),
            (0o000644, FileType::RegularFile),
        ];
        for (mode, wanted) in modes {
            assert_eq!(ftype_of_mode(mode), wanted, "{mode:o}");
        }
    }
}
