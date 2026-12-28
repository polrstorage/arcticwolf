// Every call on a descriptor
//
// The calls the backend makes on an object it holds, and on the entries
// of a directory it holds, are all here; with `proc_fd`, the three that go
// through /proc. The operations above (`crate::fsal::local`) compose these
// functions: they have the objects held, and no descriptor of them, so a
// call they could make on their own does not compile.
//
// Every call that changes an object, or an entry of a directory, takes
// the section of that object (`super::sections`) and acts on the object
// the section is of, which it has from the section: so a change made
// outside its section does not compile. The objects held for anything
// else (`&Pinned`) are only read.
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

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime};

use rustix::fs::{AtFlags, Dev, Gid, Mode, OFlags, RawDir, SeekFrom, Timespec, Timestamps, Uid};

use super::sections::{Pair, Section};
use super::{HOLD, HandleScheme, ObjectId, Pinned, Reached, as_caller, ftype_of, proc_fd};
use crate::fsal::durable::{Canary, Synced, WriteVerifier};
use crate::fsal::name::{EntryName, LinkText};
use crate::fsal::{Caller, FileType, FsStats, Requires, SetTime};

pub(in crate::fsal::local) use super::proc_fd::Access;
pub(in crate::fsal::local) use super::proc_fd::access_acl;
#[cfg(test)]
pub(in crate::fsal::local) use super::proc_fd::reads::of as acl_reads_of;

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

/// For tests: note that the object `held` holds, which the change is
/// made in the section of, was changed, and make sure its stripe is held
/// then (`super::sections`): every test of the suite that makes a change
/// holds the rule. Another test's section on the same stripe at that
/// moment (one in 1024 of the table for each section held then) would
/// let a change outside its section pass here unseen.
#[cfg(test)]
fn changed_in(held: &Pinned) {
    assert!(
        super::sections::is_held(super::sections::Key::of(held)),
        "a change of {} outside its section",
        held.id()
    );
    changed(held);
}

/// For tests: note that the object `file` holds was changed.
#[cfg(test)]
fn changed_file(file: &fs::File) {
    crate::fsal::durable::record::changed_file(file);
}

/// For tests: what a test has done the moment a new object exists, and
/// between every change and its first sync, for the test that looks at
/// the object just then, or has the filesystem write out its log, or
/// fail (`crate::fsal::local::crash_tests`, in a process of its own).
/// Not in a build that ships.
#[cfg(test)]
pub(in crate::fsal::local) mod between {
    use std::sync::{Mutex, PoisonError};

    type Hook = Box<dyn FnMut() + Send>;

    static HOOK: Mutex<Option<Hook>> = Mutex::new(None);

    /// From now on, do `hook` the moment each new object exists and before
    /// each change's first sync; `None`, nothing.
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
    let fd = rustix::fs::openat(dir.fd(), name.as_bytes(), flags, Mode::empty())?;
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

/// An object held, as it is now: which it is, how many names it has, and
/// whether it is a regular file ([`links_of`]).
pub(in crate::fsal::local) struct Links {
    pub(in crate::fsal::local) object: ObjectId,
    pub(in crate::fsal::local) count: u64,
    pub(in crate::fsal::local) regular: bool,
    /// Its owner: what the sticky rule judges an entry by
    /// (`crate::fsal::access::may_unname`).
    pub(in crate::fsal::local) owner: u32,
}

/// What the object `reached` holds is now: asked of the descriptor it is
/// held by, so that it is about the object itself whatever became of the
/// name it was reached by. After its name is taken away, its link count
/// says whether that was its last. One `statx(2)` of the descriptor, which
/// is one the kernel answers that for though nothing can be read through
/// it (`O_PATH`): no second descriptor is made to ask.
pub(in crate::fsal::local) fn links_of(reached: &Reached) -> io::Result<Links> {
    use rustix::fs::{FileType as Kind, StatxFlags, statx};
    let stat = statx(&reached.0, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
    let kind = Kind::from_raw_mode(u32::from(stat.stx_mode));
    Ok(Links {
        object: ObjectId::of_statx(&stat),
        count: u64::from(stat.stx_nlink),
        regular: kind == Kind::RegularFile,
        owner: stat.stx_uid,
    })
}

// The mode and the owner of a new object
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
// And each is made as the caller that asked for it, as nfsd makes it
// (`as_caller`: the caller's uid, gid and groups on this thread for the
// one call that makes the object). So it is the caller's from the moment
// it exists, with the group the directory or the caller gives it, and no
// owner is set after: set-id bits asked for are given in the creating
// call, on an object that is the caller's own (a chown would clear them;
// made as the daemon they would be set-id to root until it), less the
// set-gid bit the kernel drops for a caller outside the group of a
// set-gid directory (fs/inode.c, `mode_strip_sgid`).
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

/// What a call made as the caller came to, as the error of the calls
/// here: the kernel's refusal of the caller (`Denied` for EACCES,
/// `NotPermitted` for EPERM, told where the call is made:
/// `as_caller::acting`) an error that is the
/// [`Refused`](crate::fsal::Refused), which the front ends answer and
/// count as a refusal; a failure, the daemon's or the call's, the OS
/// error it is.
fn refused<T>(made: as_caller::AsCaller<T>) -> anyhow::Result<T> {
    made?.map_err(anyhow::Error::new)
}

/// The bits of a client's mode that a creating call takes: permissions,
/// sticky, set-uid and set-gid, never a file type.
fn asked(mode: u32) -> Mode {
    Mode::from_raw_mode(mode)
}

/// `name`, as the creating calls and the rename take it: a C string, made
/// before the identity of the caller is put on (`as_caller`). A checked name holds
/// no NUL; one that did is no name (`InvalidInput`).
fn c_name(name: &EntryName) -> io::Result<CString> {
    c_text(name.as_bytes())
}

/// `text` as a C string; with a NUL in it, `InvalidInput`, as the kernel
/// could not be given it.
fn c_text(text: &[u8]) -> io::Result<CString> {
    CString::new(text).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// A new regular file `name` in `dir`, made with `O_EXCL` and `mode` as
/// `made_as`: what was there is an error (`AlreadyExists`) and is left as
/// it is. The kernel's refusal of the caller is the error's
/// [`Refused`](crate::fsal::Refused) ([`refused`]).
pub(in crate::fsal::local) fn create(
    within: &Section<'_>,
    name: &EntryName,
    mode: u32,
    made_as: &Caller,
) -> anyhow::Result<Reached> {
    let file = create_new(within.object(), name, mode, made_as)?;
    #[cfg(test)]
    changed_file(&file);
    Ok(Reached(file.into()))
}

/// The file `name` of `dir`, made with `O_EXCL` and `mode` as `made_as`.
fn create_new(
    dir: &Pinned,
    name: &EntryName,
    mode: u32,
    made_as: &Caller,
) -> anyhow::Result<fs::File> {
    let name = c_name(name)?;
    let fd = refused(as_caller::create_new(made_as, dir.fd(), &name, asked(mode)))?;
    #[cfg(test)]
    {
        changed_in(dir);
        between::now();
    }
    Ok(fs::File::from(fd))
}

/// What CREATE EXCLUSIVE found.
pub(in crate::fsal::local) enum Exclusive {
    /// It made the file, which carries the verifier.
    Made(Reached),
    /// An earlier request with the same verifier made it: a retransmit.
    Found(Reached),
}

/// CREATE EXCLUSIVE of `name` in the directory `within` is of: a new empty file with mode 0 and
/// `verifier` in its times (`crate::fsal::verifier_times`); or, when the name is taken
/// by an empty regular file that carries the same verifier, that file, as
/// an earlier request whose reply was lost left it. Anything else at the
/// name, and any other failure, is the error it was: the kernel's refusal
/// of the caller too ([`refused`]), answered once the name was looked at
/// and found without such a file, as any failure of the making is.
///
/// Mode 0: EXCLUSIVE carries no attributes, the client sets them with a
/// SETATTR once it has the file (RFC 1813, 3.3.8); nfsd makes it with the
/// mode a request without one gets, 0 (fs/nfsd/nfs3xdr.c decodes no
/// `sattr3` for it, fs/nfsd/nfs3proc.c `nfsd3_create_file` then takes 0).
///
/// The times are set on the file just made, which is not in a section of
/// its own (`super::sections` says why).
pub(in crate::fsal::local) fn create_exclusive(
    within: &Section<'_>,
    name: &EntryName,
    made_as: &Caller,
    verifier: [u8; 8],
) -> anyhow::Result<Exclusive> {
    let dir = within.object();
    let (mtime, atime) = crate::fsal::verifier_times(verifier);
    let taken = match create_new(dir, name, 0, made_as) {
        Ok(file) => {
            let times = fs::FileTimes::new()
                .set_accessed(SystemTime::UNIX_EPOCH + Duration::from_secs(atime.into()))
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime.into()));
            // Through the descriptor that made it, as the daemon.
            file.set_times(times)?;
            #[cfg(test)]
            changed_file(&file);
            return Ok(Exclusive::Made(Reached(file.into())));
        }
        Err(error) => error,
    };
    let found = open(dir, name, HOLD).and_then(|file| file.metadata().map(|meta| (file, meta)));
    match found {
        Ok((file, meta)) if carries(verifier, &meta) => Ok(Exclusive::Found(Reached(file.into()))),
        _ => Err(taken),
    }
}

/// Whether the object `meta` describes is what CREATE EXCLUSIVE with
/// `verifier` made (`crate::fsal::carries_verifier`).
fn carries(verifier: [u8; 8], meta: &fs::Metadata) -> bool {
    let kind = ftype_of(meta.file_type());
    crate::fsal::carries_verifier(verifier, kind, meta.len(), (meta.mtime(), meta.atime()))
}

/// Whether the object `reached` holds is what CREATE EXCLUSIVE with
/// `verifier` made ([`carries`]), asked of the descriptor it is held by.
/// A failure to ask is the error, neither yes nor no.
pub(in crate::fsal::local) fn carries_verifier(
    reached: &Reached,
    verifier: [u8; 8],
) -> io::Result<bool> {
    let meta = fs::File::from(reached.0.try_clone()?).metadata()?;
    Ok(carries(verifier, &meta))
}

/// Hold the object just made as the entry `name` of `dir`, itself (an
/// `O_PATH` descriptor, following nothing), and make sure it is still the
/// one made: it was made as `made_as`, so an entry of another type or of
/// another owner was put in its place by another request since, and is not
/// what this one answers with. (One of the same type and owner, put there
/// by the same caller meanwhile, is answered as the one made: nothing is
/// done to it.)
fn hold_new(
    dir: &Pinned,
    name: &EntryName,
    want: FileType,
    made_as: &Caller,
) -> io::Result<fs::File> {
    let file = open(dir, name, HOLD)?;
    let meta = file.metadata()?;
    let maker = match made_as.ids() {
        Some((uid, _, _)) => uid,
        None => nix::unistd::geteuid().as_raw(),
    };
    if ftype_of(meta.file_type()) != want || meta.uid() != maker {
        return Err(io::Error::other(
            "the new entry was replaced before it could be held",
        ));
    }
    Ok(file)
}

/// A new directory `name` in the directory `within` is of, made with
/// `mode` as `made_as`, held. The kernel's refusal of the caller is the
/// error's [`Refused`](crate::fsal::Refused) ([`refused`]).
pub(in crate::fsal::local) fn make_directory(
    within: &Section<'_>,
    name: &EntryName,
    mode: u32,
    made_as: &Caller,
) -> anyhow::Result<Reached> {
    let dir = within.object();
    let c_named = c_name(name)?;
    refused(as_caller::mkdir(made_as, dir.fd(), &c_named, asked(mode)))?;
    #[cfg(test)]
    {
        changed_in(dir);
        between::now();
    }
    let made = hold_new(dir, name, FileType::Directory, made_as)?;
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// A new symbolic link `name` in the directory `within` is of, holding
/// `text` as it is given, made as `made_as`, held. The kernel's refusal
/// of the caller is the error's [`Refused`](crate::fsal::Refused)
/// ([`refused`]).
pub(in crate::fsal::local) fn make_symlink(
    within: &Section<'_>,
    name: &EntryName,
    text: &LinkText,
    made_as: &Caller,
) -> anyhow::Result<Reached> {
    let dir = within.object();
    let (c_held, c_named) = (c_text(text.as_bytes())?, c_name(name)?);
    refused(as_caller::symlink(made_as, &c_held, dir.fd(), &c_named))?;
    #[cfg(test)]
    {
        changed_in(dir);
        between::now();
    }
    let made = hold_new(dir, name, FileType::SymbolicLink, made_as)?;
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// A new special file `name` in the directory `within` is of, of the
/// kind `kind`, made with `mode` as `made_as`. The kernel's refusal of
/// the caller is the error's [`Refused`](crate::fsal::Refused)
/// ([`refused`]).
pub(in crate::fsal::local) fn make_node(
    within: &Section<'_>,
    name: &EntryName,
    kind: rustix::fs::FileType,
    mode: u32,
    dev: Dev,
    made_as: &Caller,
) -> anyhow::Result<()> {
    let dir = within.object();
    let made = as_caller::mknod(made_as, dir.fd(), &c_name(name)?, kind, asked(mode), dev);
    refused(made)?;
    #[cfg(test)]
    {
        changed_in(dir);
        between::now();
    }
    Ok(())
}

/// The special file [`make_node`] just made as `name` in `dir`, of the
/// kind `want`, as `made_as`: held.
pub(in crate::fsal::local) fn hold_node(
    dir: &Pinned,
    name: &EntryName,
    want: FileType,
    made_as: &Caller,
) -> io::Result<Reached> {
    let made = hold_new(dir, name, want, made_as)?;
    #[cfg(test)]
    changed_file(&made);
    Ok(Reached(made.into()))
}

/// Take the entry `name` of the directory `within` is of away:
/// `unlinkat(2)` with `flags`.
pub(in crate::fsal::local) fn unlink(
    within: &Section<'_>,
    name: &EntryName,
    flags: AtFlags,
) -> io::Result<()> {
    let dir = within.object();
    rustix::fs::unlinkat(dir.fd(), name.as_bytes(), flags)?;
    #[cfg(test)]
    changed_in(dir);
    Ok(())
}

/// The entry `from` of the first directory `within` is of becomes the
/// entry `to` of the second: `renameat(2)` as `made_as`, the caller of a
/// checked call, whom the kernel then judges as nfsd's `vfs_rename` judges
/// its caller ([`as_caller::rename`]); as the daemon for the unchecked
/// call (`None`), which no request makes. Only the one call runs as the
/// caller: its names are C strings before it, and the directories are
/// the daemon's descriptors. The kernel's refusal of the caller is the
/// error's [`Refused`](crate::fsal::Refused) ([`refused`]); every error
/// of the daemon's own rename, an OS error.
pub(in crate::fsal::local) fn rename(
    within: &Pair<'_>,
    from: &EntryName,
    to: &EntryName,
    made_as: Option<&Caller>,
) -> anyhow::Result<()> {
    let (from_dir, to_dir) = within.directories();
    match made_as {
        Some(who) => {
            let (from, to) = (c_name(from)?, c_name(to)?);
            let renamed = as_caller::rename(who, from_dir.fd(), &from, to_dir.fd(), &to);
            refused(renamed)?;
        }
        None => {
            rustix::fs::renameat(from_dir.fd(), from.as_bytes(), to_dir.fd(), to.as_bytes())
                .map_err(io::Error::from)?;
        }
    }
    #[cfg(test)]
    {
        changed_in(from_dir);
        changed_in(to_dir);
    }
    Ok(())
}

/// Give the object `held` holds the second name `name` in the directory
/// `within` is of. The object itself is in no section: it only gains a
/// name (`super::sections`).
pub(in crate::fsal::local) fn link(
    held: &Pinned,
    within: &Section<'_>,
    name: &EntryName,
) -> io::Result<()> {
    let dir = within.object();
    proc_fd::link(held, dir, name)?;
    #[cfg(test)]
    {
        changed_in(dir);
        // The object only gains a name: in no section of its own.
        changed(held);
    }
    Ok(())
}

// Reading a directory
//
// A directory is read with `getdents64(2)` from a position `lseek(2)` put
// it at, through a descriptor opened for the one listing: what Linux nfsd
// does (fs/nfsd/vfs.c, `nfsd_readdir`: `nfsd_open`, `vfs_llseek`,
// `iterate_dir`, close). The position after each entry is the `d_off` the
// kernel gives with it (fs/readdir.c, `filldir64`: each entry is given
// the position of the one after it, the last one the position the
// directory is left at), so a listing is taken up after any entry it gave,
// by that entry's own position, and nothing is counted. What a position
// is made of, and what it promises, is each filesystem's
// (`crate::fsal::listing` says it for the four the server exports).
//
// The descriptor is not kept between listings. Kept, it would save four
// of the seven or so calls a listing makes and none of those made for
// each entry; a position belongs to the open directory, so a kept one
// would serve one listing at a time; and every one kept would have to be
// reserved (`crate::startup`). nfsd keeps none either: its cache of open
// files takes regular files (fs/nfsd/filecache.c).

/// The fewest bytes one read of a directory asks the kernel for: room for
/// the longest entry there is (a name of 255 bytes; `getdents64` answers
/// `EINVAL` to a buffer the next entry does not fit) and a few more.
const READ_LEAST: usize = 1024;

/// The most bytes one read of a directory asks for, and so the most a
/// listing holds of the directory at once.
const READ_MOST: usize = 64 * 1024;

/// One entry of a directory, as the kernel read it out: its name, the
/// number the directory has for it (`d_ino`) and the position after it
/// (`d_off`). Only [`list`] makes one, from what the directory holds: so
/// its name is one name of that directory, whatever its bytes are.
pub(in crate::fsal::local) struct Listed<'a> {
    name: &'a CStr,
    pub(in crate::fsal::local) ino: u64,
    pub(in crate::fsal::local) next: u64,
}

impl Listed<'_> {
    /// The name, as the directory has it, which need not be UTF-8.
    pub(in crate::fsal::local) fn name(&self) -> &[u8] {
        self.name.to_bytes()
    }

    /// The entry of `dir` this is, held itself, a link as the link it is:
    /// as [`hold`] holds an entry by a name a client gave. `.` and `..`
    /// are no entries, and are refused (`InvalidInput`): the directory is
    /// held already, and the way to its parent is the scheme's.
    pub(in crate::fsal::local) fn hold(&self, dir: &Pinned) -> io::Result<Reached> {
        if matches!(self.name(), b"." | b"..") {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let fd = rustix::fs::openat(dir.fd(), self.name, HOLD, Mode::empty())?;
        Ok(Reached(fd))
    }
}

/// Who a listing is read out to.
pub(in crate::fsal::local) trait Reader {
    /// About how many bytes of entries it has room for: what the next
    /// read of the directory asks for, between [`READ_LEAST`] and
    /// [`READ_MOST`].
    fn room(&self) -> usize;

    /// The next entry; `false` when it is not taken, which ends the
    /// listing before it.
    fn entry(&mut self, entry: &Listed<'_>) -> bool;
}

/// How a listing ended, and what it asked of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::fsal::local) struct Listing {
    /// Whether the directory ended: every entry after the position was
    /// taken, and a read after the last one gave nothing.
    pub(in crate::fsal::local) ended: bool,
    /// How many times the directory was read (`getdents64`).
    pub(in crate::fsal::local) reads: usize,
    /// The bytes those reads asked for, all together: the most the
    /// listing can have read of the directory.
    pub(in crate::fsal::local) asked: usize,
}

/// Why a directory was not listed.
#[derive(Debug)]
pub(in crate::fsal::local) enum Unlisted {
    /// The kernel refuses to seek to the position (`EINVAL`: one past the
    /// largest `off_t`, or past what the filesystem takes).
    Position,
    /// Any other failure: `ENOENT` for a directory removed since it was
    /// held (fs/readdir.c, `iterate_dir`: `IS_DEADDIR`).
    Os(io::Error),
}

/// Read the directory `dir` out to `reader`, from the position `from` (0:
/// its start), until `reader` takes no more or the directory ends.
///
/// `dir` is opened through its own descriptor to be read: with the entry
/// a look holds, the three descriptors a listing has at most. `.` and
/// `..` are read out with the rest, where the directory has them.
pub(in crate::fsal::local) fn list(
    dir: &Pinned,
    from: u64,
    reader: &mut dyn Reader,
) -> Result<Listing, Unlisted> {
    let file = open_itself(dir).map_err(Unlisted::Os)?;
    if from != 0 {
        match rustix::fs::seek(&file, SeekFrom::Start(from)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INVAL) => return Err(Unlisted::Position),
            Err(error) => return Err(Unlisted::Os(error.into())),
        }
    }
    let most = reader.room().clamp(READ_LEAST, READ_MOST);
    let mut space: Vec<u8> = Vec::with_capacity(most);
    let mut listing = Listing {
        ended: false,
        reads: 0,
        asked: 0,
    };
    loop {
        let space = space.spare_capacity_mut();
        let ask = reader.room().clamp(READ_LEAST, most).min(space.len());
        let (space, _) = space.split_at_mut(ask);
        let mut entries = RawDir::new(&file, space);
        listing.reads += 1;
        listing.asked += ask;
        // The first entry asked for reads the directory (`getdents64`);
        // those after are what that read holds, and none is asked for
        // once it is spent: the next read is sized anew.
        loop {
            let entry = match entries.next() {
                None => {
                    listing.ended = true;
                    return Ok(listing);
                }
                Some(Err(error)) => return Err(Unlisted::Os(error.into())),
                Some(Ok(entry)) => entry,
            };
            let listed = Listed {
                name: entry.file_name(),
                ino: entry.ino(),
                next: entry.next_entry_cookie(),
            };
            if !reader.entry(&listed) {
                return Ok(listing);
            }
            if entries.is_buffer_empty() {
                break;
            }
        }
    }
}

/// For tests: the names of the entries of `dir`, `.` and `..` left out,
/// sorted.
#[cfg(test)]
pub(in crate::fsal::local) fn names(dir: &Pinned) -> Vec<String> {
    struct Names(Vec<String>);
    impl Reader for Names {
        fn room(&self) -> usize {
            READ_MOST
        }
        fn entry(&mut self, entry: &Listed<'_>) -> bool {
            if !matches!(entry.name(), b"." | b"..") {
                self.0
                    .push(String::from_utf8_lossy(entry.name()).into_owned());
            }
            true
        }
    }
    let mut names = Names(Vec::new());
    assert!(list(dir, 0, &mut names).unwrap().ended);
    names.0.sort();
    names.0
}

/// The text stored in the symbolic link `link` holds: `readlinkat(2)`
/// with an empty path reads the link the descriptor holds.
pub(in crate::fsal::local) fn read_link(link: &Pinned) -> io::Result<Vec<u8>> {
    let text = rustix::fs::readlinkat(link.fd(), "", Vec::new())?;
    Ok(text.into_bytes())
}

/// Set the owner of the object `within` is of, a link itself and never what
/// it points at: `fchownat(2)` with `AT_EMPTY_PATH` on the descriptor.
///
/// An id of `u32::MAX` is `-1` to `chown(2)`, which leaves that id as it
/// is, as it did when this went through `std::os::unix::fs::chown`. rustix
/// asserts, in a debug build, that a checked id is never `-1`; the
/// unchecked constructors pass it on as it is.
pub(in crate::fsal::local) fn chown(
    within: &Section<'_>,
    uid: Option<u32>,
    gid: Option<u32>,
) -> io::Result<()> {
    let held = within.object();
    rustix::fs::chownat(
        held.fd(),
        "",
        uid.map(Uid::from_raw_unchecked),
        gid.map(Gid::from_raw_unchecked),
        AtFlags::EMPTY_PATH,
    )?;
    #[cfg(test)]
    changed_in(held);
    Ok(())
}

/// Set the mode of the object `within` is of, which is no symbolic link.
pub(in crate::fsal::local) fn set_mode(within: &Section<'_>, mode: u32) -> io::Result<()> {
    let held = within.object();
    proc_fd::set_mode(held, mode)?;
    #[cfg(test)]
    changed_in(held);
    Ok(())
}

/// Set the last access and modification times of the object `within`
/// is of, whatever its type, a symbolic link itself included and never
/// what it points at: through `/proc/self/fd` (`proc_fd::set_times`).
/// [`SetTime::Keep`] is `UTIME_OMIT` and [`SetTime::ServerTime`]
/// `UTIME_NOW`, the kernel's clock at the change. The ctime becomes the
/// time of the change. The kernel checks nothing for the daemon, which is
/// root: who may set which time is the front end's to decide
/// (`crate::nfs::perm`).
pub(in crate::fsal::local) fn set_times(
    within: &Section<'_>,
    atime: SetTime,
    mtime: SetTime,
) -> io::Result<()> {
    let held = within.object();
    let times = Timestamps {
        last_access: timespec(atime),
        last_modification: timespec(mtime),
    };
    proc_fd::set_times(held, &times)?;
    // Two times kept change nothing ("Nothing to do", fs/utimes.c).
    #[cfg(test)]
    if (atime, mtime) != (SetTime::Keep, SetTime::Keep) {
        changed_in(held);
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

/// A regular file held, opened for a SETATTR of its size ([`set_size`]):
/// closed with the request. (READ, WRITE and COMMIT go through a
/// descriptor that is kept: `super::open_files`.) It hands out no
/// descriptor, so no other call can be made on the object through it; and
/// it is only ever opened on a regular file, which [`open_regular`] makes
/// sure of before it opens anything.
pub(in crate::fsal::local) struct RegularFile(fs::File);

/// The regular file `held` holds, opened for writing for a change of its
/// size ([`set_size_through`]), before the object's section is had.
///
/// An open for writing can wait: for a lease that another process on the
/// server holds on the file to be given up (`F_SETLEASE`, fcntl(2); up to
/// /proc/sys/fs/lease-break-time, 45 seconds by default: `break_lease`
/// in `do_dentry_open`, fs/open.c), and an NFSv4 delegation of nfsd is
/// such a lease. Made inside the section, that wait would keep every WRITE
/// and every change of the objects of the section's stripe out with it.
/// So the caller opens the file first and carries what the open came to,
/// failure included, into the section, where it is answered only once the
/// section's own judgment has let the change through.
///
/// Anything but a regular file is refused unopened, as [`open_regular`]
/// refuses it.
pub(in crate::fsal::local) fn open_for_size(held: &Pinned) -> io::Result<RegularFile> {
    open_regular(held, Access::Write)
}

/// Cut or extend the regular file `within` is of to `size` bytes
/// (`ftruncate(2)`), through the file opened for writing here. Anything but
/// a regular file is refused unopened, as [`open_regular`] refuses it.
pub(in crate::fsal::local) fn set_size(within: &Section<'_>, size: u64) -> io::Result<()> {
    set_size_through(within, open_regular(within.object(), Access::Write), size)
}

/// [`set_size`], through `opened`, what [`open_for_size`] came to on the
/// object `within` is of before its section was had: its failure is this
/// call's.
#[cfg_attr(
    not(test),
    expect(
        unused_variables,
        reason = "`within` is what makes the cut be made inside the object's section; only tests read it, to note the change"
    )
)]
pub(in crate::fsal::local) fn set_size_through(
    within: &Section<'_>,
    opened: io::Result<RegularFile>,
    size: u64,
) -> io::Result<()> {
    let RegularFile(file) = opened?;
    file.set_len(size)?;
    #[cfg(test)]
    {
        changed_in(within.object());
        changed_file(&file);
    }
    Ok(())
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
// of a link or of a FIFO, made after the object (as every new object was
// once given to its client after it was made) or long after it (SETATTR),
// was lost in a power cut on XFS after an fsync of its directory or of the
// export root, once XFS had written out its log between the object and the
// change, and on btrfs after such an fsync of an existing object; and the
// ctime of a FIFO given a second name (LINK) was lost on btrfs after an
// fsync of the directory, which kept the link count. ext4, whose fsync of
// a directory commits its whole journal, kept all of it. A `syncfs(2)`
// kept it on all three. Measured with the power cut of
// `crate::fsal::local::crash_tests`, which holds the backend to it.
//
// A new object needs none of that: it is made as its caller
// (`as_caller`), so its owner, its group and its mode are in the
// transaction that makes it and its entry (ext4: `__ext4_new_inode` and
// `ext4_add_nondir` under one handle; XFS: `xfs_inode_init` in the create
// transaction; btrfs: `btrfs_create_new_inode`), and nothing is changed
// after. nfsd commits the new object's inode and then its directory's,
// whatever the object is (`nfsd_create_setattr`: `commit_metadata(resfhp)`,
// then the parent's; fs/nfsd/vfs.c), in the kernel. Here a new file or
// directory is synced by itself and then its directory; a new link, FIFO
// or device cannot be, there being no way to fsync one from user space,
// and is synced through its directory alone. What makes that enough is
// not the directory's own blocks: on the journaling filesystems an export
// is served on (an ext4 without a journal is refused, `journal`: its fsync
// of a directory does not write a new entry's inode), the directory's
// fsync commits the transaction that holds the new inode. ext4 commits
// its journal (`ext4_fsync_journal`), XFS forces its log up to the
// directory's last change (`xfs_dir_fsync`), btrfs logs the directory's
// new entries with their inodes, a link whole (`log_new_dir_dentries`,
// `btrfs_log_inode`). That is read from their sources and shown by the
// power cut of `crate::fsal::local::crash_tests`, on the three
// filesystems, with another writer's sync between the making and the
// fsync, for a link whose text is in its inode and for one whose text
// takes a block of its own. Neither nfsd nor NFS-Ganesha syncs a whole
// filesystem for a request; Ganesha (V15.13) makes the object as the
// caller and fsyncs the directory.
//
// What it saves, measured through the handlers (Linux 7.0 and 6.8 VMs,
// loop devices): with 64 MiB that another process had written to a new
// file of the same filesystem and not synced, a SYMLINK that synced the
// filesystem took 16 to 35 ms and wrote that data out; synced through its
// directory it takes under a millisecond and leaves the data dirty, as a
// CREATE does. To repeat it, have the other writer make plain write(2)
// calls (`head -c`, a few lines of any language) and read `Dirty` in
// /proc/meminfo before and after the request: the `dd` of Ubuntu 26.04
// (uutils) has the kernel write behind it, so the 64 MiB are at the
// device before the request is made, and every request that ends in a
// flush then waits for them, a CREATE as long as a SYMLINK (12 to 23 ms
// each, measured).
//
// Not done yet, and measured (in review, same power cut):
//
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
    /// (`syncfs(2)`): for a change made to an object that was there
    /// before and cannot be opened to be synced.
    Filesystem(&'a Pinned),
}

impl<'a> Sync<'a> {
    /// The sync that reaches a change made to the object `held`, which
    /// was there before (SETATTR, LINK): by itself when it is a directory
    /// or a regular file; with its filesystem, through the directory
    /// `dir` of that filesystem, when it is not. Not for an object just
    /// made, which its directory's sync takes (see above).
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
/// The syncs and the confirm run with the daemon's own credentials,
/// whoever the change was made as: an object is made as its caller for
/// the one call that makes it (`as_caller`), and nothing else can be.
/// Without `CAP_FOWNER` the witness is refused on a sticky export root not
/// owned (EPERM: `durable::tests::the_witness_is_refused_on_a_sticky_root_to_one_without_cap_fowner`),
/// and every change on a full filesystem there would be answered an error;
/// and a caller may not be able to open the directory it changed.
pub(in crate::fsal::local) fn sync(canary: &Canary, syncs: &[Sync<'_>]) -> io::Result<Synced> {
    #[cfg(test)]
    between::now();
    let mut last = None;
    for each in syncs {
        last = Some(match each {
            Sync::Itself(held) => canary.fsync(&opened_to_sync(held)?)?,
            Sync::Filesystem(dir) => {
                Requires::Directory.check(ftype_of(dir.meta().file_type()))?;
                canary.syncfs(&open_itself(dir)?)?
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
/// Not made yet. `verifier` is the write verifier of the export's
/// filesystem, which a sync that fails changes.
pub(in crate::fsal::local) fn canary(
    handles: &dyn HandleScheme,
    root: &Pinned,
    verifier: std::sync::Arc<WriteVerifier>,
) -> io::Result<Canary> {
    let dir = match handles.held_root() {
        Some(held) => held,
        None => std::sync::Arc::new(rustix::io::fcntl_dupfd_cloexec(root.fd(), 0)?),
    };
    Ok(Canary::in_dir(dir, verifier))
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
fn open_regular(held: &Pinned, access: Access) -> io::Result<RegularFile> {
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
    let sv =
        rustix::fs::fstatvfs(object.fd()).map_err(|error| not_told(object.id(), error.into()))?;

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

/// The failure of `fstatvfs(3)` on the object `id`: in words alone, with
/// no OS error to answer by, so that FSSTAT is NFS3ERR_IO whatever it was,
/// as nfsd's `nfsd_statfs` (fs/nfsd/vfs.c) answers any `vfs_statfs` that
/// fails. A handle that could not be opened for it keeps its error.
fn not_told(id: ObjectId, error: io::Error) -> anyhow::Error {
    anyhow::anyhow!("statvfs({id}) failed: {error}")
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
        EntryName::new(text.as_bytes()).unwrap()
    }

    fn running_as_root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    /// A filesystem that does not say how full it is fails with no OS
    /// error to answer by, whatever it was: words for the log alone.
    #[test]
    fn a_statvfs_that_fails_has_no_os_error_to_answer_by() {
        let tree = TempDir::new().unwrap();
        let id = root_held(&tree).id();
        let error = not_told(id, io::Error::from_raw_os_error(libc::ENOMEM));
        assert!(error.chain().all(|cause| !cause.is::<io::Error>()));
        assert!(error.to_string().starts_with(&format!("statvfs({id})")));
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
        // What the entry is, by its held descriptor.
        let meta = |entry: &str| {
            hold(&dir, &name(entry)).map(|held| fs::File::from(held.0).metadata().unwrap())
        };
        for link in ["to-file", "to-dir", "dangling"] {
            let meta = meta(link).unwrap();
            assert!(meta.file_type().is_symlink(), "{link}");
            let looked = std::fs::symlink_metadata(tree.path().join(link)).unwrap();
            assert_eq!(meta.ino(), looked.ino(), "{link}");
        }
        assert!(meta("file").unwrap().is_file());
        assert_eq!(meta("missing").unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// An object held says what it is now by itself, whatever became of
    /// its name: the identity its metadata gives, how many names it has
    /// (none, once the last is taken away), and whether it is a regular
    /// file. With no descriptor made to ask.
    ///
    /// In a process of its own: the descriptors it counts are the whole
    /// process's, and in the test binary's the other tests open and close
    /// thousands a second (files, runtimes, sockets, the pipes of their
    /// children), one of which now and then falls between the two counts.
    fn an_object_held_says_which_it_is_and_how_many_names_it_has(_alone) {
        let tree = tree();
        let dir = root_held(&tree);
        let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let held = hold(&dir, &name("file")).unwrap();
        let expected = ObjectId::of(&std::fs::metadata(tree.path().join("file")).unwrap());
        std::fs::hard_link(tree.path().join("file"), tree.path().join("second")).unwrap();
        let now = links_of(&held).unwrap();
        assert!(now.object == expected && now.regular);
        assert_eq!(now.count, 2);
        std::fs::remove_file(tree.path().join("file")).unwrap();
        std::fs::remove_file(tree.path().join("second")).unwrap();
        let now = links_of(&held).unwrap();
        assert!(now.object == expected && now.regular);
        assert_eq!(now.count, 0);
        for other in ["dir", "to-file"] {
            assert!(
                !links_of(&hold(&dir, &name(other)).unwrap())
                    .unwrap()
                    .regular
            );
        }
        drop(held);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
    }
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
            let error = create(
                &Section::of(&dir).unwrap(),
                &name(taken),
                0o600,
                &Caller::DAEMON,
            )
            .err()
            .unwrap_or_else(|| panic!("{taken} was made again"));
            let kind = error.downcast_ref::<io::Error>().map(io::Error::kind);
            assert_eq!(kind, Some(io::ErrorKind::AlreadyExists), "{taken}");
        }
        assert_eq!(std::fs::read(tree.path().join("file")).unwrap(), b"content");
        assert!(!tree.path().join("nothing").exists());
        let made = create(
            &Section::of(&dir).unwrap(),
            &name("new"),
            0o640,
            &Caller::DAEMON,
        )
        .unwrap();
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
        let own = &Caller::DAEMON;
        assert!(hold_new(&dir, &name("dir"), FileType::Directory, own).is_ok());
        assert!(hold_new(&dir, &name("to-file"), FileType::SymbolicLink, own).is_ok());
        assert!(hold_new(&dir, &name("file"), FileType::RegularFile, own).is_ok());
        for (taken, want) in [
            ("to-dir", FileType::Directory),
            ("to-file", FileType::RegularFile),
            ("file", FileType::Directory),
            ("dir", FileType::RegularFile),
            ("missing", FileType::RegularFile),
        ] {
            assert!(hold_new(&dir, &name(taken), want, own).is_err(), "{taken}");
        }
        // Nor is an object of the right kind that is not its maker's: the
        // daemon's own is not a client's, and a client's is neither the
        // daemon's nor another client's.
        if running_as_root() {
            let file = FileType::RegularFile;
            let client = |uid| Caller::client(uid, 100, Vec::new());
            let replaced = |made_as: &Caller| {
                let error = hold_new(&dir, &name("file"), file, made_as).err()?;
                assert!(error.to_string().contains("was replaced"), "{error}");
                Some(())
            };
            assert!(replaced(&client(1234)).is_some());
            std::os::unix::fs::lchown(tree.path().join("file"), Some(1234), None).unwrap();
            assert!(replaced(own).is_some());
            assert!(replaced(&client(1235)).is_some());
            assert!(replaced(&client(1234)).is_none());
        }
    }

    /// A reader that takes up to `take` entries.
    struct Take {
        take: usize,
        /// Name, number and position after, of each entry taken.
        got: Vec<(Vec<u8>, u64, u64)>,
    }

    impl Take {
        fn of(take: usize) -> Self {
            Self {
                take,
                got: Vec::new(),
            }
        }
    }

    impl Reader for Take {
        fn room(&self) -> usize {
            READ_MOST
        }

        fn entry(&mut self, entry: &Listed<'_>) -> bool {
            if self.got.len() >= self.take {
                return false;
            }
            self.got
                .push((entry.name().to_vec(), entry.ino, entry.next));
            true
        }
    }

    /// A directory is read out whole: `.` and `..` with the rest, each
    /// entry with the number of the entry itself (a link's own, not what
    /// it points at) and a position after it that no other entry has.
    #[test]
    fn a_directory_is_read_out_with_its_numbers_and_positions() {
        let tree = tree();
        let dir = root_held(&tree);
        let mut all = Take::of(100);
        let listing = list(&dir, 0, &mut all).unwrap();
        // One read that gave the seven, and one that gave nothing.
        assert_eq!(
            listing,
            Listing {
                ended: true,
                reads: 2,
                asked: 2 * READ_MOST
            }
        );
        let name = |(name, _, _): &(Vec<u8>, u64, u64)| String::from_utf8(name.clone()).unwrap();
        let mut names: Vec<String> = all.got.iter().map(name).collect();
        names.sort();
        assert_eq!(
            names,
            [".", "..", "dangling", "dir", "file", "to-dir", "to-file"]
        );
        for entry in &all.got {
            let name = name(entry);
            let held = std::fs::symlink_metadata(tree.path().join(&name)).unwrap();
            assert_eq!(entry.1, held.ino(), "{name}");
            assert_ne!(entry.2, 0, "{name}");
        }
        let mut positions: Vec<u64> = all.got.iter().map(|(_, _, next)| *next).collect();
        positions.sort_unstable();
        positions.dedup();
        assert_eq!(positions.len(), 7);
    }

    /// A listing that ended after any entry is taken up at that entry's
    /// position with exactly the entries that followed it, and one that
    /// took the last entry is not at the end until a read gives nothing.
    #[test]
    fn a_listing_is_taken_up_after_any_entry() {
        let tree = tree();
        let dir = root_held(&tree);
        let mut all = Take::of(100);
        list(&dir, 0, &mut all).unwrap();
        for taken in 1..=all.got.len() {
            let mut first = Take::of(taken);
            let listing = list(&dir, 0, &mut first).unwrap();
            assert_eq!(first.got, all.got[..taken], "{taken}");
            // With an entry left the directory has not ended; with none
            // it has, once a second read gave nothing.
            let more = taken < all.got.len();
            assert_eq!(listing.ended, !more, "{taken}");
            assert_eq!(listing.reads, if more { 1 } else { 2 }, "{taken}");
            let mut rest = Take::of(100);
            let listing = list(&dir, first.got[taken - 1].2, &mut rest).unwrap();
            assert_eq!(rest.got, all.got[taken..], "{taken}");
            assert!(listing.ended, "{taken}");
        }
        // Nothing taken: nothing is at an end.
        let mut none = Take::of(0);
        let listing = list(&dir, 0, &mut none).unwrap();
        assert!(!listing.ended);
        assert!(none.got.is_empty());
    }

    /// A position the kernel will not seek to is told as that, and
    /// nothing is read; a directory removed since it was held is not
    /// found.
    #[test]
    fn a_position_the_kernel_refuses_is_refused() {
        let tree = tree();
        let dir = root_held(&tree);
        for position in [u64::MAX, 1 << 63] {
            let mut all = Take::of(100);
            let refused = list(&dir, position, &mut all);
            assert!(matches!(refused, Err(Unlisted::Position)), "{refused:?}");
            assert!(all.got.is_empty());
        }
        let gone = tree.path().join("gone");
        std::fs::create_dir(&gone).unwrap();
        let held = Pinned::open_for_test(&gone, crate::fsal::Requires::Directory).unwrap();
        std::fs::remove_dir(&gone).unwrap();
        let failed = list(&held, 0, &mut Take::of(100));
        assert!(
            matches!(&failed, Err(Unlisted::Os(error)) if error.kind() == io::ErrorKind::NotFound),
            "{failed:?}"
        );
    }

    /// The directory is read as far ahead as the reader says it has room
    /// for, never less than one entry needs nor more than a listing may
    /// hold, and each read is sized anew: a reader with little room is
    /// read little ahead, whatever the directory holds.
    #[test]
    fn a_directory_is_read_no_further_ahead_than_the_reader_has_room() {
        struct Sized {
            /// The room to say, by how many entries were taken so far.
            room: fn(usize) -> usize,
            take: usize,
            taken: usize,
        }
        impl Reader for Sized {
            fn room(&self) -> usize {
                (self.room)(self.taken)
            }
            fn entry(&mut self, _: &Listed<'_>) -> bool {
                if self.taken >= self.take {
                    return false;
                }
                self.taken += 1;
                true
            }
        }
        let tree = TempDir::new().unwrap();
        for at in 0..3000 {
            std::fs::write(tree.path().join(format!("entry-{at:04}")), b"").unwrap();
        }
        let dir = root_held(&tree);
        let read = |room: fn(usize) -> usize, take: usize| {
            let mut reader = Sized {
                room,
                take,
                taken: 0,
            };
            let listing = list(&dir, 0, &mut reader).unwrap();
            assert_eq!(reader.taken, take.min(3002));
            assert_eq!(listing.ended, take >= 3002);
            listing
        };
        // No room said: the least, which the longest name fits.
        let least = read(|_| 0, 1);
        assert_eq!((least.reads, least.asked), (1, READ_LEAST));
        // All the room there is: the most, and no more.
        let most = read(|_| usize::MAX, 1);
        assert_eq!((most.reads, most.asked), (1, READ_MOST));
        // Room for about a hundred entries.
        let some = read(|_| 3200, 1);
        assert_eq!((some.reads, some.asked), (1, 3200));
        // The least again for every read: a hundred entries, each some 32
        // bytes of what the kernel gives, take a few reads of it.
        let small = read(|_| 0, 100);
        assert!((3..=6).contains(&small.reads), "{small:?}");
        assert_eq!(small.asked, small.reads * READ_LEAST);
        // Room that shrinks is followed down ...
        let shrinking = read(|taken| if taken == 0 { 4096 } else { 0 }, 300);
        assert!((4..=12).contains(&shrinking.reads), "{shrinking:?}");
        assert_eq!(shrinking.asked, 4096 + (shrinking.reads - 1) * READ_LEAST);
        // ... and room that grows is not followed past the first read's:
        // that is all the listing has to read into.
        let growing = read(|taken| if taken == 0 { 2000 } else { usize::MAX }, 300);
        assert!(growing.reads >= 2, "{growing:?}");
        assert_eq!(growing.asked, growing.reads * 2000);
        // The whole directory: two reads of the most hold it, and a third
        // finds its end.
        let whole = read(|_| usize::MAX, 4000);
        assert_eq!((whole.reads, whole.asked), (3, 3 * READ_MOST));
    }

    /// An entry read out is held as itself, by its name as the directory
    /// has it, UTF-8 or not: a link as the link. `.` and `..` are no
    /// entries to hold.
    #[test]
    fn a_listed_entry_is_held_as_itself() {
        use std::os::unix::ffi::OsStrExt;
        struct Hold<'a> {
            dir: &'a Pinned,
            held: Vec<(Vec<u8>, io::Result<fs::Metadata>)>,
        }
        impl Reader for Hold<'_> {
            fn room(&self) -> usize {
                READ_MOST
            }
            fn entry(&mut self, entry: &Listed<'_>) -> bool {
                let held = entry
                    .hold(self.dir)
                    .and_then(|Reached(fd)| fs::File::from(fd).metadata());
                self.held.push((entry.name().to_vec(), held));
                true
            }
        }
        let tree = tree();
        let odd: &[u8] = b"not-\xff-utf8";
        std::fs::write(tree.path().join(std::ffi::OsStr::from_bytes(odd)), b"").unwrap();
        let dir = root_held(&tree);
        let mut hold = Hold {
            dir: &dir,
            held: Vec::new(),
        };
        list(&dir, 0, &mut hold).unwrap();
        assert_eq!(hold.held.len(), 8);
        assert!(hold.held.iter().any(|(name, _)| name == odd));
        for (name, held) in hold.held {
            let shown = String::from_utf8_lossy(&name).into_owned();
            if matches!(name.as_slice(), b"." | b"..") {
                assert_eq!(held.unwrap_err().kind(), io::ErrorKind::InvalidInput);
                continue;
            }
            let path = tree.path().join(std::ffi::OsStr::from_bytes(&name));
            let own = std::fs::symlink_metadata(path).unwrap();
            let held = held.unwrap();
            assert_eq!(held.ino(), own.ino(), "{shown}");
            assert_eq!(held.file_type(), own.file_type(), "{shown}");
        }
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
        assert!(open_regular(&held, Access::Read).is_ok());
        set_size(&Section::of(&held).unwrap(), 5).unwrap();
        assert_eq!(std::fs::read(t.join("file")).unwrap(), b"conte");
    }
}
