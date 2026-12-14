// The one system call that makes an object, or renames one, made as the
// caller
//
// A new object is the caller's from the moment it exists: the call that
// makes it (`openat(2)` with `O_CREAT | O_EXCL`, `mkdirat(2)`,
// `symlinkat(2)`, `mknodat(2)`) is made with the caller's uid, gid and
// supplementary groups on the thread that makes it, and no owner is set
// after. The kernel then applies to the caller what it applies to any
// process: who may add an entry to the directory (ACLs included), the
// group a set-gid directory or a `grpid` mount gives, the set-gid bit a
// caller outside that group may not give (fs/inode.c, `mode_strip_sgid`),
// quota and its hard limits, ext4's reserved blocks, a device node only
// from the superuser (but for the whiteout, a character device 0:0,
// which anyone may make: fs/namei.c, `vfs_mknod`). Linux nfsd does the
// same for every request
// (fs/nfsd/auth.c, `nfsd_setuser`, from `fh_verify`), and NFS-Ganesha's
// VFS backend around the same four calls (`fsal_set_credentials`,
// src/FSAL/access_check.c; FSAL_VFS/handle.c).
//
// What the kernel refuses the caller there (EACCES, EPERM) is a refusal,
// `Refused::Denied` or `Refused::NotPermitted`, kept apart from the
// call's failures and the daemon's own by where it comes from ([`acting`]):
// answered as nfsd answers it, logged as a refusal and counted as no
// error of the export.
//
// How. Credentials are per thread in the kernel; the C library's
// `setuid(3)` family changes every thread of the process, so the calls
// are made raw. Three before the one call, three after:
//
//     setgroups(groups); setresgid(-1, gid, -1); setresuid(-1, uid, -1)
//     <the one call: the creating call, or the rename>
//     setresuid(-1, own, -1); setresgid(-1, own, -1); setgroups(own)
//
// The effective ids change, and with them the ids file access goes by
// (fsuid and fsgid follow them: kernel/sys.c, `__sys_setresuid`); the
// real and saved ids stay the daemon's, which is what lets the thread
// take its own back with no privilege. When the effective uid leaves 0
// the kernel empties the effective capability set, and fills it again
// from the permitted one when it returns (security/commoncap.c,
// `cap_emulate_setxuid`): so the call has none of the
// capabilities that override file permissions, and the order above is the
// only one that works (groups and gid need `CAP_SETGID`, which goes with
// the uid and comes back with it).
//
// Why not `setfsuid(2)` and `setfsgid(2)`, which change only the ids file
// access goes by and are what nfsd's own credentials amount to: they
// return the previous id whether they worked or not (kernel/sys.c,
// `__sys_setfsuid`), so each takes a second call to check; and they drop
// only the capabilities of `CAP_FS_MASK`, leaving `CAP_SYS_RESOURCE`,
// with which quota hard limits and ext4's reserved blocks do not apply
// (fs/quota/dquot.c, `ignore_hardlimit`; fs/ext4/balloc.c,
// `ext4_has_free_clusters`). nfsd drops that one too (`cap_drop_nfsd_set`).
//
// What must not happen, and what keeps it from happening:
//
// - Anything but the one call made as the caller. Opening by handle
//   needs `CAP_DAC_READ_SEARCH`; a reopen through `/proc/self/fd` would be
//   judged as the caller; the syncs open the directory to read it; the
//   canary and the witness (`crate::fsal::durable`) are refused to a
//   caller (EACCES in a root-owned export root, EPERM on a sticky one).
//   So nothing outside this file can put an identity on a thread: the
//   guard ([`Acting`]) is private, and what is exported is the six
//   functions below, each of which makes exactly one system call under
//   it. Their names are C strings made before, so that not even an
//   allocation falls inside. A write's sync, which follows its `pwrite`,
//   runs as the daemon.
// - A thread left with a caller's identity. The guard takes the daemon's
//   back when it is dropped: on success, on failure, on an unwind. It is
//   made before the first id is changed, so a change that fails part of
//   the way is undone as well. The work runs on a blocking thread, start
//   to end, whether or not the request that asked for it is still waited
//   for.
// - A caller that is no caller: an id of `u32::MAX` is `-1`, "leave it as
//   it is" to `setresuid(2)`, which would make the object as the daemon
//   and answer a success. It is refused before any call ([`Ids::of`]).
// - The identity put on by another road: `clippy.toml` refuses the calls
//   that set an id, raw system calls and `abort` everywhere but here, and
//   `tests/test_architecture.rs` their names.
//
// When the daemon's identity cannot be taken back ([`taken_back`]). The
// calls that take it back need no privilege (the real and saved ids are
// the daemon's) but `setgroups`, which needs the `CAP_SETGID` that has
// just returned. What they can still answer (kernel/sys.c,
// kernel/groups.c, kernel/cred.c, v6.12): ENOMEM, where the kernel cannot
// allocate the new credentials (`prepare_creds`, `groups_alloc`), and
// whatever a security module's `task_fix_setuid`, `task_fix_setgid` or
// `task_fix_setgroups` refuses with. (Not EAGAIN: `set_cred_ucounts`
// answers it only when the real uid changes, and it does not. Not EPERM:
// an id that is the thread's real or saved one needs no capability, and
// `CAP_SETGID` is back.) The first passes, so each call is tried again,
// [`TRIES`] times over about a second. After that the
// process ends ([`left_as_a_caller`]): a thread that is a client must
// never run anything else, the pool it belongs to would hand it the next
// request, and nothing lets a thread of that pool end by itself. No
// request can cause it by what it carries; and every reply follows its
// sync, so nothing a client was told is lost with the process. That is
// the one place a request's path may end the daemon, on purpose.
// The alternative that needs no taking back: a thread of its own for
// each call as a caller, which ends instead of taking its identity back. It
// costs the thread: 50 to 150 microseconds to start one and wait for it
// (measured, Linux 7.0 and 6.8), against about 6 for the six calls. It
// would replace [`acting`] alone.
//
// What it does to the process: the first change of identity makes it
// non-dumpable, for good (kernel/cred.c, `commit_creds`: `suid_dumpable`),
// as every server that acts for its clients this way is: no core dump
// unless `fs.suid_dumpable` says otherwise. `/proc/self/fd` still leads
// to the objects held, which the startup check makes sure of after a
// change and back ([`check`], then `proc_fd::check`).
//
// RENAME's `renameat(2)` is the fifth: it makes no object, but it is
// judged as the caller's in the same way, and only it, of all RENAME
// does, runs as the caller ([`rename`]).
//
// WRITE's `pwrite(2)` of a regular file with the set-uid or set-gid bit
// is the sixth ([`pwrite`]): a write by a process without `CAP_FSETID`
// takes those bits away, owner or not, and the kernel decides it by the
// credentials of the thread that writes (fs/inode.c,
// `file_remove_privs`; fs/attr.c, `setattr_should_drop_suidgid`), which
// for the daemon, root, would be never. Made as the caller, it is the
// kernel's rule that applies, as for nfsd's `vfs_iter_write` under
// `nfsd_setuser`; nothing here copies it.
//
// NFSv4: OPEN with CREATE and CREATE make their objects through the same
// four calls, as the same caller, RENAME renames through the fifth, and
// WRITE writes through the sixth; the kernel's refusal carries over as
// NFS4ERR_ACCESS and NFS4ERR_PERM. The other procedures can follow (nfsd
// makes every call as the caller): each a function here that makes its
// one call.

use std::ffi::CStr;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use rustix::fs::{Dev, FileType, Mode, OFlags};

use crate::fsal::{Caller, Refused};

/// "Leave this id as it is", to `setresuid(2)` and `setresgid(2)`: `-1`.
const KEEP: libc::c_long = -1;

/// The id that is none: `-1` as a `uid_t` or a `gid_t`.
const NO_ID: u32 = u32::MAX;

/// How many times each call that takes the daemon's identity back is
/// made before the thread is given up, [`PAUSE`] apart: a second in all.
const TRIES: u32 = 11;

/// How long the thread waits before it tries such a call again.
const PAUSE: Duration = Duration::from_millis(100);

/// A uid, a gid and supplementary groups: a caller's, or the daemon's.
struct Ids<'a> {
    uid: u32,
    gid: u32,
    groups: &'a [u32],
}

impl<'a> Ids<'a> {
    /// The ids of `who`, a client: `None` for the daemon itself (tests),
    /// which needs none put on. Refused (`InvalidInput`) when one of them
    /// is none.
    fn of(who: &'a Caller) -> io::Result<Option<Self>> {
        let Some((uid, gid, groups)) = who.ids() else {
            return Ok(None);
        };
        if uid == NO_ID || gid == NO_ID || groups.contains(&NO_ID) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a caller with an id of 4294967295, which is no id, cannot be acted as",
            ));
        }
        Ok(Some(Self { uid, gid, groups }))
    }
}

/// The daemon's own identity, as the thread that first asks has it. Every
/// thread has it but while it makes one call as a caller, and none asks
/// then.
struct Own {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

fn own() -> io::Result<&'static Own> {
    static OWN: OnceLock<Own> = OnceLock::new();
    if let Some(own) = OWN.get() {
        return Ok(own);
    }
    let groups = nix::unistd::getgroups().map_err(io::Error::from)?;
    let read = Own {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
        groups: groups.into_iter().map(nix::unistd::Gid::as_raw).collect(),
    };
    Ok(OWN.get_or_init(|| read))
}

/// `setresuid(-1, uid, -1)` for this thread alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the raw call changes this thread alone; the C library's changes every thread"
)]
fn set_uid(uid: u32) -> io::Result<()> {
    // SAFETY: setresuid(2) takes three integers and no pointer; it
    // changes the credentials of the calling thread and nothing else.
    let rc = unsafe { libc::syscall(libc::SYS_setresuid, KEEP, libc::c_long::from(uid), KEEP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `setresgid(-1, gid, -1)` for this thread alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the raw call changes this thread alone; the C library's changes every thread"
)]
fn set_gid(gid: u32) -> io::Result<()> {
    // SAFETY: setresgid(2) takes three integers and no pointer; it
    // changes the credentials of the calling thread and nothing else.
    let rc = unsafe { libc::syscall(libc::SYS_setresgid, KEEP, libc::c_long::from(gid), KEEP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `setgroups(groups)` for this thread alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the raw call changes this thread alone; the C library's changes every thread"
)]
fn set_groups(groups: &[u32]) -> io::Result<()> {
    // SAFETY: setgroups(2) reads `groups.len()` ids of 32 bits from the
    // pointer, which is a slice of exactly that many, alive for the call;
    // it changes the credentials of the calling thread and nothing else.
    let rc = unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The thread is a caller while this lives, and the daemon again once it
/// is dropped. Private: nothing outside this file can make one, so
/// nothing but the functions below runs as a caller.
struct Acting {
    /// The daemon's own identity, to take back.
    own: &'static Own,
    /// Which of the caller's ids were put on, and so are to be taken off:
    /// a call that was refused changed nothing, and taking back what was
    /// never changed can itself be refused (`setgroups` without
    /// `CAP_SETGID`, whatever the list).
    groups: bool,
    gid: bool,
    uid: bool,
    /// Neither sent to another thread nor shared with one: the identity
    /// is this thread's.
    _this_thread: PhantomData<*const ()>,
}

impl Acting {
    /// Put the ids `who` on this thread. When one cannot be put on, those
    /// already on are taken off again (the guard is made first), and the
    /// error is why.
    fn begin(who: &Ids<'_>) -> io::Result<Self> {
        let mut acting = Self {
            // Read before anything changes.
            own: own()?,
            groups: false,
            gid: false,
            uid: false,
            _this_thread: PhantomData,
        };
        set_groups(who.groups)?;
        acting.groups = true;
        set_gid(who.gid)?;
        acting.gid = true;
        set_uid(who.uid)?;
        acting.uid = true;
        Ok(acting)
    }
}

impl Drop for Acting {
    /// Take the daemon's identity back, uid first (the capability the
    /// groups take comes back with it): each call tried until it works
    /// ([`taken_back`]).
    fn drop(&mut self) {
        let own = self.own;
        if self.uid {
            taken_back("setresuid", || set_uid(own.uid));
        }
        if self.gid {
            taken_back("setresgid", || set_gid(own.gid));
        }
        if self.groups {
            taken_back("setgroups", || set_groups(&own.groups));
        }
    }
}

/// `step`, one of the calls that take the daemon's identity back, made
/// until it works: [`TRIES`] times, [`PAUSE`] apart. When none works the thread is left a caller, and the
/// process ends ([`left_as_a_caller`]). The one place a failure to take
/// the identity back is handled: see the top of this file for what it can
/// be, and for what could replace it.
fn taken_back(name: &str, step: impl Fn() -> io::Result<()>) {
    let mut last = None;
    for _ in 0..TRIES {
        #[cfg(test)]
        let tried = tests::failing_first().map_or_else(&step, Err);
        #[cfg(not(test))]
        let tried = step();
        match tried {
            Ok(()) => return,
            Err(error) => last = Some(error),
        }
        std::thread::sleep(PAUSE);
    }
    left_as_a_caller(name, last);
}

/// The thread could not take the daemon's identity back: say so, and end
/// the process. See the top of this file for why nothing less will do.
#[expect(
    clippy::disallowed_methods,
    reason = "a thread left with a client's identity must not serve another request, and \
              nothing ends a thread of the blocking pool but the end of the process"
)]
fn left_as_a_caller(step: &str, error: Option<io::Error>) -> ! {
    let why = error.map_or_else(|| "no error".to_string(), |error| error.to_string());
    let said = format!(
        "a thread that acted as a client could not take the server's own identity \
         back ({step}: {why}, tried {TRIES} times). It must not serve anything else, so the \
         server ends here. Every change a client was told is made is on stable storage."
    );
    eprintln!("arcticwolf: {said}");
    std::process::abort();
}

/// What a call made as the caller answers: the outer `Err` a failure, the
/// inner `Err` the kernel's refusal of the caller ([`acting`]).
pub(super) type AsCaller<T> = io::Result<Result<T, Refused>>;

/// `call`, the one system call that makes an object or renames one, made
/// as `who`; what it came to kept apart from what the daemon met, and the
/// kernel's refusal of the caller apart from the call's failures. The one
/// way any of the five functions below makes its call, so that none can
/// lose the distinction.
///
/// - The outer `Err` is a failure: the daemon's own, met before the call
///   was made (an id that is none, an identity that could not be put on:
///   no `CAP_SETUID`, an EPERM from `setresuid(2)`, an id outside the user
///   namespace's map), or what the call gave other than a refusal
///   (EEXIST, ENOENT, ENOSPC, EDQUOT, EIO, ...).
/// - The inner `Err` is the kernel's refusal of the caller: EACCES
///   [`Refused::Denied`], EPERM [`Refused::NotPermitted`], as nfsd answers
///   both by `nfserrno` (fs/nfsd/vfs.c: `nfserr_acces`, `nfserr_perm`).
///   That is known by where the error comes from, not by its number: the
///   call is the one thing made with the caller's identity on, so its
///   EACCES and EPERM are what the kernel answers that caller, whatever
///   rule of the kernel gave them (each function says which there are).
///
/// What a thread of its own for each call would replace: it would put the
/// identity on, make the call and end, with nothing to take back.
fn acting<T>(who: &Caller, call: impl FnOnce() -> rustix::io::Result<T>) -> AsCaller<T> {
    use rustix::io::Errno;
    let ids = Ids::of(who)?;
    let acting = match &ids {
        Some(ids) => Some(Acting::begin(ids)?),
        None => None,
    };
    let made = call();
    drop(acting);
    match made {
        Ok(made) => Ok(Ok(made)),
        Err(refused) if refused == Errno::ACCESS => Ok(Err(Refused::Denied)),
        Err(refused) if refused == Errno::PERM => Ok(Err(Refused::NotPermitted)),
        Err(failed) => Err(failed.into()),
    }
}

// What the kernel refuses a caller that makes an object, read from
// fs/namei.c (v7.0; v6.8 the same but for the name `may_create`), and
// what nfsd answers each by (`nfserrno`, fs/nfsd/vfs.c: EACCES
// NFS3ERR_ACCES, EPERM NFS3ERR_PERM). All four calls are made by a
// descriptor of the directory and one name, so the walk asks one thing
// first: search permission on the directory (`may_lookup`, MAY_EXEC),
// EACCES. Then each asks `may_create_dentry` (`may_create` in v6.8), or
// for `openat(2)` `may_o_create`, the same question: `inode_permission(dir,
// MAY_WRITE | MAY_EXEC)`, after EEXIST. That gives:
//
// - EPERM: an immutable directory (`IS_IMMUTABLE`), whoever asks.
// - EACCES: the mode bits or an ACL that deny the caller write or search
//   (`generic_permission`); an inode whose owner or group the mount's
//   idmapping cannot map (`HAS_UNMAPPED_ID`).
// - EACCES or EPERM: a security module (`security_inode_permission`,
//   `security_path_mknod`, `security_inode_create` and the others; AppArmor
//   and SELinux answer EACCES), and a device cgroup (EPERM).
//
// And of each call by itself, none of which is about who the caller is:
// `openat(2)` EACCES where the filesystem has no `create`
// (`lookup_open`); `mkdirat(2)`, `symlinkat(2)`, `mknodat(2)` EPERM where
// it has no `mkdir`, `symlink`, `mknod`; `mknodat(2)` of a character or
// block device EPERM without `CAP_MKNOD` (`vfs_mknod`; a client never
// has it here, nor at nfsd's but an unsquashed root's), and EPERM from
// the device cgroup (`devcgroup_inode_mknod`). nfsd answers each the same
// way, by its number; so does this.

/// How a new regular file is made, and the only way a file is opened as
/// a caller: `O_EXCL` turns a name that is taken, by a dangling link too,
/// into an error instead of opening what is there, so nothing that
/// exists is ever opened under a caller's identity. Fixed here, not given
/// by who asks: every function of this file that opens makes an object.
const NEW: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC);

/// A new regular file `name` in the directory `dir`, made with `mode` as
/// `who` and opened to be written: `openat(2)` with `O_CREAT | O_EXCL`.
/// The kernel refuses the caller as nfsd's `vfs_create` is refused
/// (`lookup_open` asks `may_o_create`: write and search on the
/// directory, EACCES by the mode or an ACL, EPERM of an immutable one; a
/// new file is opened with no permission asked of it, `do_open`). What
/// it answers: [`acting`].
pub(super) fn create_new(
    who: &Caller,
    dir: BorrowedFd<'_>,
    name: &CStr,
    mode: Mode,
) -> AsCaller<OwnedFd> {
    acting(who, || rustix::fs::openat(dir, name, NEW, mode))
}

/// A new directory `name` in the directory `dir`, made with `mode`, as
/// `who`: `mkdirat(2)`. The kernel refuses the caller as nfsd's
/// `vfs_mkdir` is refused (`may_create_dentry`: write and search on the
/// directory, EACCES by the mode or an ACL, EPERM of an immutable one).
/// What it answers: [`acting`].
pub(super) fn mkdir(who: &Caller, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> AsCaller<()> {
    acting(who, || rustix::fs::mkdirat(dir, name, mode))
}

/// A new symbolic link `name` in the directory `dir`, holding `text`, as
/// `who`: `symlinkat(2)`. The kernel refuses the caller as nfsd's
/// `vfs_symlink` is refused (`may_create_dentry`, as for [`mkdir`]).
/// What it answers: [`acting`].
pub(super) fn symlink(who: &Caller, text: &CStr, dir: BorrowedFd<'_>, name: &CStr) -> AsCaller<()> {
    acting(who, || rustix::fs::symlinkat(text, dir, name))
}

/// A new special file `name` in the directory `dir`, of the kind `kind`,
/// made with `mode` for the device `dev`, as `who`: `mknodat(2)`. The
/// kernel refuses the caller as nfsd's `vfs_mknod` is refused
/// (`may_create_dentry`, as for [`mkdir`]; then a character or block
/// device but the whiteout without `CAP_MKNOD`, EPERM, which a client
/// never has here). What it answers: [`acting`].
pub(super) fn mknod(
    who: &Caller,
    dir: BorrowedFd<'_>,
    name: &CStr,
    kind: FileType,
    mode: Mode,
    dev: Dev,
) -> AsCaller<()> {
    acting(who, || rustix::fs::mknodat(dir, name, kind, mode, dev))
}

/// The entry `from` of the directory `from_dir` becomes the entry `to` of
/// `to_dir`, as `who`: `renameat(2)`. It makes no object; the kernel
/// judges it as it judges any process's rename, as nfsd's `vfs_rename`
/// under `nfsd_setuser` is judged (fs/namei.c, `vfs_rename`: the source
/// and what it replaces each by `may_delete`, which asks write and search
/// on the parent, an append-only parent, the sticky rule, an append-only
/// or immutable entry; a free name by `may_create`; write permission on a
/// directory moved to another parent, whose `..` changes; ACLs
/// throughout). The two directories are the daemon's own descriptors,
/// opened before; nothing else runs as the caller.
///
/// What it answers: [`acting`]; a failure is what the rename gave
/// otherwise (ENOENT, ENOTEMPTY, EXDEV, ...), or what the daemon met
/// before it.
pub(super) fn rename(
    who: &Caller,
    from_dir: BorrowedFd<'_>,
    from: &CStr,
    to_dir: BorrowedFd<'_>,
    to: &CStr,
) -> AsCaller<()> {
    acting(who, || rustix::fs::renameat(from_dir, from, to_dir, to))
}

/// `data` written at `offset` of the regular file `file`, a descriptor
/// the daemon opened, as `who`: one `pwrite(2)`. Made only for a file
/// that has the set-uid or set-gid bit (`write_held`, in the backend):
/// the kernel then takes away what its rule says a write by this caller
/// takes, in the same call (fs/inode.c, `file_remove_privs`, from the
/// filesystem's write; fs/attr.c, `setattr_should_drop_suidgid`): both
/// bits from anyone without `CAP_FSETID`, which a caller that is not
/// root never has here (`cap_emulate_setxuid`), the owner too; the
/// set-gid bit of a file without group execute only from one outside the
/// file's group; nothing from root, which keeps the capability as nfsd's
/// uid 0 does (`nfsd_setuser`); nothing for a write of no bytes, which
/// returns before the filesystem's write checks (measured, Linux 6.8 and
/// 7.0, ext4). The descriptor was opened before: the write asks no
/// permission of the caller's own (that was the gate's), only what the
/// kernel asks of any write, of the thread that makes it: a security
/// module's `file_permission` (EACCES or EPERM), a file made immutable
/// after it was opened (EPERM on ext4, as to the daemon; written on tmpfs:
/// measured, Linux 7.0), and the quota and reserved blocks of a
/// writer without `CAP_SYS_RESOURCE` (EDQUOT, ENOSPC: failures, as nfsd's
/// write meets them).
///
/// What it answers: [`acting`].
pub(super) fn pwrite(
    who: &Caller,
    file: BorrowedFd<'_>,
    data: &[u8],
    offset: u64,
) -> AsCaller<usize> {
    acting(who, || rustix::io::pwrite(file, data, offset))
}

/// The capabilities that override what the filesystem would hold a client
/// to, and that a thread acting as a client must not have in effect:
/// `CAP_CHOWN` (0), `CAP_DAC_OVERRIDE` (1), `CAP_DAC_READ_SEARCH` (2),
/// `CAP_FOWNER` (3), `CAP_FSETID` (4) and `CAP_MKNOD` (27), which override
/// what a file's owner, group and mode allow, and `CAP_SYS_RESOURCE` (24),
/// with which quota hard limits and ext4's reserved blocks do not apply:
/// the kernel's `CAP_NFSD_SET` (include/linux/capability.h), which nfsd
/// drops for a client. Bits 0 to 4, 24 and 27.
const OVERRIDES: u32 = 0x0900_001f;

/// The identity [`check`] puts on: nobody's.
const NOBODY: u32 = 65534;

/// The first 32 capabilities in effect for this thread: `capget(2)`.
#[expect(
    clippy::disallowed_methods,
    reason = "capget(2) has no wrapper in the crates the server uses"
)]
fn capabilities_in_effect() -> io::Result<u32> {
    /// `struct __user_cap_header_struct`.
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    /// `struct __user_cap_data_struct`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    /// `_LINUX_CAPABILITY_VERSION_3`, whose data is two structures.
    const VERSION_3: u32 = 0x2008_0522;
    let mut header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: capget(2) with version 3 reads the header and writes two
    // data structures through its pointers, which are to a header and to
    // an array of two, alive for the call; pid 0 is the calling thread.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let [low, _high] = data;
    Ok(low.effective)
}

/// Why the server cannot act as its clients here: in words an operator
/// can act on.
#[derive(Debug)]
pub(in crate::fsal::local) struct CannotAct(String);

impl std::fmt::Display for CannotAct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the server cannot act as its clients: {}. It makes each new object as the \
             caller that asked for it, with that caller's uid, gid and groups on the thread \
             that makes it, which takes a server that runs as root with CAP_SETUID and \
             CAP_SETGID (both are in Docker's and containerd's default set; where a \
             deployment drops all capabilities, add SETUID and SETGID)",
            self.0
        )
    }
}

impl std::error::Error for CannotAct {}

/// Make sure this process can act as a caller and be itself again: put
/// the identity of a client that is not the daemon on this thread, look
/// at the capabilities in effect, and take the daemon's back. Run when an
/// export is built, before anything is served, on the thread that builds
/// it. An export is refused where the identity cannot be put on (no
/// `CAP_SETUID` or `CAP_SETGID`), or where the capabilities that override
/// file permissions or a client's quota ([`OVERRIDES`]) stay in effect
/// under it: a server that is not root keeps them (the kernel empties the
/// set only when the effective uid leaves 0), as does one with
/// `SECBIT_NO_SETUID_FIXUP`, and the kernel would then not hold the caller
/// to them.
pub(in crate::fsal::local) fn check() -> Result<(), CannotAct> {
    // Nobody's: not root's. (For a server that is nobody itself the uid
    // does not change, nor do its capabilities, which is then why it is
    // refused: it needs one of them to open by handle.)
    let probe = Ids {
        uid: NOBODY,
        gid: NOBODY,
        groups: &[NOBODY],
    };
    let acting = Acting::begin(&probe).map_err(|error| {
        CannotAct(format!(
            "it could not put the uid, gid and groups of a client on a thread ({error})"
        ))
    })?;
    let in_effect = capabilities_in_effect();
    drop(acting);
    match in_effect {
        Ok(in_effect) if in_effect & OVERRIDES == 0 => Ok(()),
        Ok(in_effect) => Err(CannotAct(format!(
            "as a client it keeps capabilities that override file permissions or a \
             client's quota (in effect: {in_effect:#x}), so the kernel would not hold \
             the client to them"
        ))),
        Err(error) => Err(CannotAct(format!("capget failed: {error}"))),
    }
}

#[cfg(test)]
pub(in crate::fsal::local) mod tests {
    use std::cell::Cell;
    use std::ffi::CString;
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use super::*;
    use crate::test_children::{Setup, alone_test};

    thread_local! {
        /// How many of the next calls that take the daemon's identity
        /// back fail, on this thread, without being made.
        static FAILING: Cell<u32> = const { Cell::new(0) };
    }

    /// The error the next call that takes the identity back is to fail
    /// with, if one is to.
    pub(super) fn failing_first() -> Option<io::Error> {
        FAILING.with(|failing| {
            let left = failing.get();
            (left > 0).then(|| {
                failing.set(left - 1);
                io::Error::from_raw_os_error(libc::ENOMEM)
            })
        })
    }

    /// The identity of this thread as the kernel shows it: its four uids,
    /// its four gids, its groups and its capabilities.
    pub(in crate::fsal::local) fn identity_of_this_thread() -> String {
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let shown: Vec<&str> = status
            .lines()
            .filter(|line| {
                ["Uid:", "Gid:", "Groups:", "CapEff:", "CapPrm:"]
                    .iter()
                    .any(|field| line.starts_with(field))
            })
            .collect();
        assert_eq!(shown.len(), 5, "{status}");
        shown.join(" ")
    }

    fn c(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    /// A directory `name` in `base`, with `mode`, given to `uid:gid`.
    fn directory(base: &Path, name: &str, mode: u32, uid: u32, gid: u32) -> std::fs::File {
        let path = base.join(name);
        std::fs::create_dir(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(uid), Some(gid)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::File::open(&path).unwrap()
    }

    /// What a call made as the caller came to: done (`Ok(None)`), the
    /// kernel's refusal of the caller (`Ok(Some(_))`), or a failure (by
    /// its OS error).
    fn came_to<T>(made: AsCaller<T>) -> CameTo {
        made.map(Result::err).map_err(|error| error.raw_os_error())
    }

    /// What a call made as the caller can come to ([`came_to`]).
    type CameTo = Result<Option<Refused>, Option<i32>>;

    /// Each of the four creating calls of `name` in `dir` as `who`, a
    /// name of its own each: what each came to ([`came_to`]).
    fn each_making(who: &Caller, dir: &std::fs::File, name: &str) -> [CameTo; 4] {
        let (dir, mode) = (dir.as_fd(), Mode::from_raw_mode(0o640));
        let named = |what: &str| c(&format!("{name}-{what}"));
        [
            came_to(create_new(who, dir, &named("file"), mode)),
            came_to(mkdir(who, dir, &named("dir"), mode)),
            came_to(symlink(who, &c("to/somewhere"), dir, &named("link"))),
            came_to(mknod(who, dir, &named("fifo"), FileType::Fifo, mode, 0)),
        ]
    }

    /// Set the inode flags of `path` (`FS_IOC_SETFLAGS`); whether the
    /// filesystem took them.
    pub(in crate::fsal::local) fn set_flags(path: &Path, flags: libc::c_int) -> bool {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).unwrap();
        // SAFETY: the descriptor is open for the call, and the argument
        // points at an int, as FS_IOC_SETFLAGS reads.
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
    }

    /// `FS_IMMUTABLE_FL` (include/uapi/linux/fs.h).
    pub(in crate::fsal::local) const FS_IMMUTABLE_FL: libc::c_int = 0x10;

    /// Give the directory at `path` a POSIX ACL that denies the user `uid`
    /// everything, its other entries all `rwx` (so its mode reads 0o777,
    /// which is all a gate reads); whether the filesystem took it.
    pub(in crate::fsal::local) fn deny_by_acl(path: &Path, uid: u32) -> bool {
        // `system.posix_acl_access`: a version, then (tag, permission, id)
        // for the owner, the user, the group, the mask, the others
        // (include/uapi/linux/posix_acl_xattr.h, posix_acl.h).
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 7u16, NO_ID),
            (2, 0, uid),
            (4, 7, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 7, NO_ID),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let flags = rustix::fs::XattrFlags::empty();
        rustix::fs::setxattr(path, "system.posix_acl_access", &acl, flags).is_ok()
    }

    /// What is at `path`: its owner, its group and its mode.
    fn made(path: &Path) -> (u32, u32, u32) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode() & 0o7777)
    }

    alone_test! {
    Setup::Plain,
    /// Each of the four calls makes its object the caller's, with the
    /// caller's group, from the call itself; and whether it makes one or
    /// is refused, the thread is afterwards who it was: its uids, gids,
    /// groups and capabilities.
    fn each_call_is_made_as_the_caller_and_leaves_the_thread_as_it_was(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let open = directory(base.path(), "open", 0o777, 0, 0);
        let closed = directory(base.path(), "closed", 0o755, 0, 0);
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        let mode = Mode::from_raw_mode(0o640);

        assert_eq!(each_making(&who, &open, "new"), [Ok(None); 4]);
        assert_eq!(identity_of_this_thread(), before);
        // A directory the caller may not write: the kernel's refusal.
        let closed_answers = each_making(&who, &closed, "new");
        assert_eq!(closed_answers, [Ok(Some(Refused::Denied)); 4]);
        assert_eq!(identity_of_this_thread(), before);
        for (name, mode) in [("file", 0o640), ("dir", 0o640), ("link", 0o777), ("fifo", 0o640)] {
            let at = base.path().join("open").join(format!("new-{name}"));
            assert_eq!(made(&at), (4321, 8765, mode), "{name}");
            let not = base.path().join("closed").join(format!("new-{name}"));
            assert!(std::fs::symlink_metadata(not).is_err());
        }
        // A name that is taken: a failure, as it would be to anyone.
        let again = mkdir(&who, open.as_fd(), &c("new-dir"), mode);
        assert_eq!(came_to(again), Err(Some(libc::EEXIST)));
        // A device is the superuser's to make, and a client is not it:
        // the kernel's EPERM of the caller (`vfs_mknod`, `CAP_MKNOD`).
        let chr = FileType::CharacterDevice;
        let device = mknod(&who, open.as_fd(), &c("chr"), chr, mode, rustix::fs::makedev(1, 3));
        assert_eq!(came_to(device), Ok(Some(Refused::NotPermitted)));
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::Plain,
    /// A rename made as the caller is judged by the kernel as the
    /// caller's, and whether it is made or refused the thread is
    /// afterwards who it was. In a directory the caller may write it
    /// moves; in one it may not, EACCES; in a sticky directory of root's,
    /// another's entry EPERM and its own moves; a directory of another's
    /// moved to another parent, EACCES (its `..` is not the caller's to
    /// write). In a directory it may write and search but not read
    /// (0733) it moves: nothing but the rename runs as the caller. In one
    /// only its supplementary group may write it moves: its groups are on.
    fn a_rename_is_made_as_the_caller_and_leaves_the_thread_as_it_was(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let open = directory(base.path(), "open", 0o777, 0, 0);
        let closed = directory(base.path(), "closed", 0o755, 0, 0);
        let sticky = directory(base.path(), "sticky", 0o1777, 0, 0);
        let blind = directory(base.path(), "blind", 0o733, 0, 0);
        let group = directory(base.path(), "group", 0o770, 0, 1111);
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        let file = |at: &str, uid: u32| {
            let path = base.path().join(at);
            std::fs::write(&path, b"x").unwrap();
            std::os::unix::fs::chown(&path, Some(uid), Some(uid)).unwrap();
        };
        file("open/a", 5000);
        file("closed/a", 4321);
        file("sticky/theirs", 5000);
        file("sticky/mine", 4321);
        file("blind/a", 5000);
        file("group/a", 5000);
        drop(directory(base.path(), "open/dir", 0o755, 5000, 5000));
        // What a rename came to: done (`None`), the kernel's refusal of
        // the caller, or a failure (by its OS error).
        let rename = |from: &std::fs::File, f: &str, to: &std::fs::File, t: &str| {
            let made = super::rename(&who, from.as_fd(), &c(f), to.as_fd(), &c(t));
            assert_eq!(identity_of_this_thread(), before, "{f} to {t}");
            came_to(made)
        };
        let (denied, not_permitted) = (Ok(Some(Refused::Denied)), Ok(Some(Refused::NotPermitted)));
        assert_eq!(rename(&open, "a", &open, "b"), Ok(None));
        assert_eq!(rename(&closed, "a", &closed, "b"), denied);
        assert_eq!(rename(&sticky, "theirs", &sticky, "x"), not_permitted);
        assert_eq!(rename(&sticky, "mine", &sticky, "y"), Ok(None));
        assert_eq!(rename(&open, "dir", &sticky, "dir"), denied);
        assert_eq!(rename(&blind, "a", &blind, "b"), Ok(None));
        assert_eq!(rename(&group, "a", &group, "b"), Ok(None));
        // What the rename gives otherwise is a failure, not a refusal.
        assert_eq!(rename(&open, "none", &open, "c"), Err(Some(libc::ENOENT)));
        let at = |path: &str| base.path().join(path).exists();
        assert!(at("open/b") && at("sticky/y") && at("blind/b") && at("group/b"));
        assert!(at("closed/a") && at("sticky/theirs") && at("open/dir"));
        // A caller that cannot be acted as: the daemon's failure, before
        // any rename (`InvalidInput`), not a refusal.
        let none = Caller::client(NO_ID, 100, Vec::new());
        let refused = super::rename(&none, open.as_fd(), &c("b"), open.as_fd(), &c("d"));
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(at("open/b") && !at("open/d"));
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::WithoutSetuid,
    /// The daemon's own EPERM is a failure, not the caller's refusal: a
    /// server without `CAP_SETUID` cannot put the caller's uid on, and
    /// `setresuid(2)` answers EPERM before any rename or making is made.
    /// It is the outer error, nothing is renamed or made, and the thread
    /// is as it was: for the rename and for each of the four creating
    /// calls.
    fn the_daemons_own_eperm_is_no_refusal(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let open = directory(base.path(), "open", 0o777, 0, 0);
        std::fs::write(base.path().join("open/a"), b"x").unwrap();
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        let made = super::rename(&who, open.as_fd(), &c("a"), open.as_fd(), &c("b"));
        assert_eq!(came_to(made), Err(Some(libc::EPERM)));
        assert!(base.path().join("open/a").exists() && !base.path().join("open/b").exists());
        assert_eq!(each_making(&who, &open, "new"), [Err(Some(libc::EPERM)); 4]);
        let there: Vec<_> = std::fs::read_dir(base.path().join("open")).unwrap().collect();
        assert_eq!(there.len(), 1, "{there:?}");
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::Plain,
    /// The kernel's EACCES and EPERM of each creating call made as the
    /// caller are the inner refusal, whatever rule of the kernel gave
    /// them: an ACL that denies the caller where the mode bits let it in
    /// (`generic_permission`), EACCES, `Refused::Denied`; an immutable
    /// directory (`inode_permission`), EPERM, `Refused::NotPermitted`.
    /// Nothing is made, and the thread is as it was. A caller the ACL
    /// does not name makes its objects there.
    fn the_kernels_refusal_of_a_making_is_a_refusal(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let denying = directory(base.path(), "denying", 0o777, 0, 0);
        let fixed = directory(base.path(), "fixed", 0o777, 0, 0);
        let acl = deny_by_acl(&base.path().join("denying"), 4321);
        assert!(acl, "no POSIX ACLs here");
        let flags = set_flags(&base.path().join("fixed"), FS_IMMUTABLE_FL);
        assert!(flags, "no inode flags here");
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        let denied = each_making(&who, &denying, "new");
        let not_permitted = each_making(&who, &fixed, "new");
        let other = each_making(&Caller::client(4322, 8765, Vec::new()), &denying, "other");
        assert!(set_flags(&base.path().join("fixed"), 0));
        assert_eq!(identity_of_this_thread(), before);
        assert_eq!(denied, [Ok(Some(Refused::Denied)); 4]);
        assert_eq!(not_permitted, [Ok(Some(Refused::NotPermitted)); 4]);
        assert_eq!(other, [Ok(None); 4]);
        let names = |dir: &str| {
            let names = std::fs::read_dir(base.path().join(dir)).unwrap();
            let mut names: Vec<_> = names.map(|entry| entry.unwrap().file_name()).collect();
            names.sort();
            names
        };
        let wanted = ["other-dir", "other-fifo", "other-file", "other-link"];
        assert_eq!(names("denying"), wanted);
        assert!(names("fixed").is_empty());
    }
    }

    alone_test! {
    Setup::Plain,
    /// The kernel's own rules are applied to the caller. A set-gid
    /// directory gives its group, and its set-gid bit to a directory; a
    /// caller outside that group may not make a group-executable set-gid
    /// file there (the bit is dropped), one inside it (by a supplementary
    /// group) may; a directory only a supplementary group may write takes
    /// the caller's entry; and a set-uid file is the caller's own.
    fn the_kernel_judges_the_caller_by_its_groups(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let others = directory(base.path(), "others", 0o2777, 0, 2222);
        let ours = directory(base.path(), "ours", 0o2777, 0, 1111);
        let group = directory(base.path(), "group", 0o770, 0, 1111);
        let open = directory(base.path(), "open", 0o777, 0, 0);
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        let file = |dir: &std::fs::File, name: &str, mode: u32| {
            let mode = Mode::from_raw_mode(mode);
            create_new(&who, dir.as_fd(), &c(name), mode).unwrap().map(drop)
        };

        file(&others, "exec", 0o2755).unwrap();
        file(&others, "plain", 0o2745).unwrap();
        mkdir(&who, others.as_fd(), &c("dir"), Mode::from_raw_mode(0o755)).unwrap().unwrap();
        file(&ours, "exec", 0o2755).unwrap();
        file(&group, "file", 0o644).unwrap();
        file(&open, "suid", 0o4755).unwrap();
        assert_eq!(identity_of_this_thread(), before);

        let at = |path: &str| made(&base.path().join(path));
        assert_eq!(at("others/exec"), (4321, 2222, 0o755));
        assert_eq!(at("others/plain"), (4321, 2222, 0o2745));
        assert_eq!(at("others/dir"), (4321, 2222, 0o2755));
        assert_eq!(at("ours/exec"), (4321, 1111, 0o2755));
        assert_eq!(at("group/file"), (4321, 8765, 0o644));
        assert_eq!(at("open/suid"), (4321, 8765, 0o4755));

        // Without the supplementary group, the group's directory is shut.
        let alone = Caller::client(4321, 8765, Vec::new());
        let mode = Mode::from_raw_mode(0o644);
        let shut = create_new(&alone, group.as_fd(), &c("shut"), mode);
        assert_eq!(came_to(shut), Ok(Some(Refused::Denied)));
        // The superuser, with groups of a client's: root's, in that gid.
        let root = Caller::client(0, 8765, vec![1111]);
        let closed = directory(base.path(), "closed", 0o700, 5000, 5000);
        create_new(&root, closed.as_fd(), &c("roots"), mode).unwrap().unwrap();
        assert_eq!(at("closed/roots"), (0, 8765, 0o644));
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::Plain,
    /// A caller with an id that is none is refused before anything is
    /// changed or made: `setresuid(2)` would take it for "leave it", and
    /// the object would be the daemon's.
    fn a_caller_with_an_id_that_is_none_is_refused(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let open = directory(base.path(), "open", 0o777, 0, 0);
        let before = identity_of_this_thread();
        for who in [
            Caller::client(NO_ID, 100, Vec::new()),
            Caller::client(1000, NO_ID, Vec::new()),
            Caller::client(1000, 100, vec![24, NO_ID]),
        ] {
            let mode = Mode::from_raw_mode(0o644);
            let refused = create_new(&who, open.as_fd(), &c("file"), mode).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{who:?}");
            assert_eq!(identity_of_this_thread(), before);
        }
        assert!(std::fs::symlink_metadata(base.path().join("open/file")).is_err());
        // One below is an id like any other.
        let last = Caller::client(NO_ID - 1, NO_ID - 1, vec![NO_ID - 1]);
        mkdir(&last, open.as_fd(), &c("dir"), Mode::from_raw_mode(0o755)).unwrap().unwrap();
        assert_eq!(made(&base.path().join("open/dir")), (NO_ID - 1, NO_ID - 1, 0o755));
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::Plain,
    /// A call that takes the daemon's identity back and fails is made
    /// again: after ten failures of the first of them the thread is the
    /// daemon, and the object made.
    fn taking_the_identity_back_is_tried_again(_alone) {
        let base = tempfile::TempDir::new().unwrap();
        let open = directory(base.path(), "open", 0o777, 0, 0);
        let who = Caller::client(4321, 8765, vec![1111]);
        let before = identity_of_this_thread();
        FAILING.with(|failing| failing.set(TRIES - 1));
        mkdir(&who, open.as_fd(), &c("dir"), Mode::from_raw_mode(0o755)).unwrap().unwrap();
        assert_eq!(FAILING.with(Cell::get), 0);
        assert_eq!(identity_of_this_thread(), before);
        assert_eq!(made(&base.path().join("open/dir")), (4321, 8765, 0o755));
    }
    }

    /// The variable that tells
    /// `a_thread_left_as_a_caller_ends_the_process` it is the child.
    const LEFT: &str = "ARCTICWOLF_TEST_LEFT_AS_A_CALLER";

    /// A thread that cannot take the daemon's identity back, however
    /// often it tries, ends the process, saying why: here a child, whose
    /// every try is made to fail, dies of SIGABRT with the object made.
    #[test]
    fn a_thread_left_as_a_caller_ends_the_process() {
        if let Some(dir) = std::env::var_os(LEFT) {
            let open = std::fs::File::open(&dir).unwrap();
            let who = Caller::client(4321, 8765, vec![1111]);
            FAILING.with(|failing| failing.set(u32::MAX));
            let _ = mkdir(&who, open.as_fd(), &c("dir"), Mode::from_raw_mode(0o755));
            unreachable!("the thread went on as a caller");
        }
        let base = tempfile::TempDir::new().unwrap();
        drop(directory(base.path(), "open", 0o777, 0, 0));
        let open = base.path().join("open");
        let out = crate::test_children::run(Setup::Plain, &[(LEFT, open.as_os_str())]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&out.status),
            Some(libc::SIGABRT),
            "{:?}\n{said}",
            out.status
        );
        assert!(
            said.contains("could not take the server's own identity back (setresuid:")
                && said.contains("Cannot allocate memory")
                && said.contains("tried 11 times"),
            "{said}"
        );
        assert!(!said.contains("went on as a caller"), "{said}");
        assert_eq!(made(&open.join("dir")), (4321, 8765, 0o755));
    }

    alone_test! {
    Setup::Plain,
    /// The startup check passes for a server that is root with its
    /// capabilities, and leaves the thread as it was.
    fn a_root_server_can_act_as_its_clients(_alone) {
        let before = identity_of_this_thread();
        check().unwrap();
        assert_eq!(identity_of_this_thread(), before);
        assert_eq!(capabilities_in_effect().unwrap() & OVERRIDES, OVERRIDES);
        assert_eq!(OVERRIDES, 0b1_1111 | 1 << 24 | 1 << 27);
    }
    }

    alone_test! {
    Setup::KeepsSysResource,
    /// `CAP_SYS_RESOURCE` alone, kept while the server is a client, is
    /// enough to refuse it: a client's quota and ext4's reserve would not
    /// hold. Here the server has none of the capabilities that override a
    /// file's mode, and keeps the rest whatever uid it takes.
    fn a_server_that_keeps_cap_sys_resource_as_a_client_is_refused(_alone) {
        let before = identity_of_this_thread();
        let own = capabilities_in_effect().unwrap();
        assert_eq!(own & OVERRIDES, 1 << 24, "{own:#x}");
        let said = check().unwrap_err().to_string();
        assert!(
            said.contains("as a client it keeps capabilities")
                && said.contains(&format!("in effect: {own:#x}")),
            "{said}"
        );
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::WithoutSetuid,
    /// A server without `CAP_SETUID` cannot act as its clients: the check
    /// says so, with what to give it, and the thread is as it was (the
    /// groups and the gid it had put on, taken off).
    fn a_server_without_cap_setuid_is_told_it_cannot_act(_alone) {
        let before = identity_of_this_thread();
        let said = check().unwrap_err().to_string();
        assert!(
            said.contains("could not put the uid, gid and groups of a client on a thread")
                && said.contains("CAP_SETUID and CAP_SETGID"),
            "{said}"
        );
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::KeepsCapabilities,
    /// A server that keeps its capabilities while it is a client (here by
    /// `SECBIT_NO_SETUID_FIXUP`; a server that is not root and was given
    /// capabilities keeps them the same way) is refused: the kernel would
    /// let such a client into any directory. The thread is as it was.
    fn a_server_that_keeps_its_capabilities_as_a_client_is_refused(_alone) {
        let before = identity_of_this_thread();
        let said = check().unwrap_err().to_string();
        assert!(
            said.contains("as a client it keeps capabilities that override file permissions")
                && said.contains("in effect: 0x"),
            "{said}"
        );
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    alone_test! {
    Setup::Uid(1000),
    /// A server that is not root cannot either, and is told the same.
    fn a_server_that_is_not_root_is_told_it_cannot_act(_alone) {
        let before = identity_of_this_thread();
        let said = check().unwrap_err().to_string();
        assert!(said.contains("the server cannot act as its clients"), "{said}");
        assert_eq!(identity_of_this_thread(), before);
    }
    }

    /// Whether the kernel lets `who` have `want` (of `R_OK`, `W_OK`,
    /// `X_OK`) of the entry `name` of the directory `parent` holds:
    /// `faccessat2(2)` by the effective ids (`AT_EACCESS`), made as `who`.
    /// The directory is one anyone may search, with no ACL, so that only
    /// the entry's own mode and ACL decide. (rustix's `accessat` refuses
    /// `AT_EMPTY_PATH` itself, EINVAL, before the kernel is asked.)
    /// Test-only: it asks the kernel what the gate is held to.
    fn kernel_allows(who: &Caller, parent: BorrowedFd<'_>, name: &CStr, want: u32) -> bool {
        use rustix::fs::{Access, AtFlags};
        let access = Access::from_bits_retain(want);
        let asked = || rustix::fs::accessat(parent, name, access, AtFlags::EACCESS);
        match acting(who, asked) {
            Ok(Ok(())) => true,
            Ok(Err(Refused::Denied)) => false,
            other => panic!("faccessat2 as {who:?} for {want}: {other:?}"),
        }
    }

    /// A small generator of fixed seed: the same cases every run.
    struct Draw(u64);

    impl Draw {
        fn next(&mut self, below: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % u64::from(below)) as u32
        }

        fn some(&mut self, of: &[u32]) -> Vec<u32> {
            of.iter().copied().filter(|_| self.next(2) == 1).collect()
        }
    }

    alone_test! {
    Setup::Plain,
    /// The gate's rule (`access::allows`) against the kernel's own answer,
    /// on random valid ACLs of a file and of a directory owned by 1000,
    /// group 100, for random callers asking each sum of read, write and
    /// execute. Drawn so that every point where the rule's order matters
    /// comes up: ids from a small pool (the owner among the named users
    /// too), every permission 0 to 7 and masks of 0 (group bits all
    /// zero), named users that are also in a matching group, callers in
    /// several groups of different permissions, the owner, others, and
    /// the superuser (on files with and without an execute bit).
    fn the_gate_answers_as_the_kernel_on_random_acls(_alone) {
        use crate::fsal::access::{Acl, Gate, Identity, Object, Subject, Want, allows};
        let base = tempfile::TempDir::new().unwrap();
        let parent = directory(base.path(), "open", 0o777, 0, 0);
        let (users, groups) = ([1000, 2000, 2001], [100, 200, 201]);
        let mut draw = Draw(0x5eed_ac11_u64);
        let mut differ = Vec::new();
        for round in 0..48 {
            let mut entries: Vec<(u16, u32, u32)> = vec![(1, draw.next(8), NO_ID)];
            entries.extend(draw.some(&users).into_iter().map(|uid| (2, draw.next(8), uid)));
            entries.push((4, draw.next(8), NO_ID));
            entries.extend(draw.some(&groups[1..]).into_iter().map(|gid| (8, draw.next(8), gid)));
            if entries.len() > 2 || draw.next(2) == 1 {
                entries.push((0x10, draw.next(8), NO_ID));
            }
            entries.push((0x20, draw.next(8), NO_ID));
            let mut value = 2u32.to_le_bytes().to_vec();
            for (tag, perm, id) in &entries {
                value.extend_from_slice(&tag.to_le_bytes());
                value.extend_from_slice(&(*perm as u16).to_le_bytes());
                value.extend_from_slice(&id.to_le_bytes());
            }
            for kind in ["file", "dir"] {
                let name = format!("{kind}{round}");
                let path = base.path().join("open").join(&name);
                if kind == "file" {
                    std::fs::write(&path, b"").unwrap();
                } else {
                    std::fs::create_dir(&path).unwrap();
                }
                std::os::unix::fs::chown(&path, Some(1000), Some(100)).unwrap();
                let flags = rustix::fs::XattrFlags::empty();
                rustix::fs::setxattr(&path, "system.posix_acl_access", &value, flags).unwrap();
                // What the server reads: the mode the ACL left, the ACL
                // as the kernel gives it back (none where it equals the
                // mode).
                let meta = std::fs::metadata(&path).unwrap();
                let mut room = vec![0u8; 4096];
                let acl = match rustix::fs::getxattr(&path, "system.posix_acl_access", &mut room[..]) {
                    Ok(read) => Acl::from_xattr(&room[..read]).unwrap(),
                    Err(rustix::io::Errno::NODATA) => None,
                    Err(errno) => panic!("{errno}"),
                };
                let object = Object {
                    ftype: if kind == "file" {
                        crate::fsal::FileType::RegularFile
                    } else {
                        crate::fsal::FileType::Directory
                    },
                    mode: std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777,
                    uid: 1000,
                    gid: 100,
                };
                let name = c(&name);
                for _ in 0..8 {
                    let uid = match draw.next(5) {
                        0 => 0,
                        1 => 1000,
                        2 | 3 => users[draw.next(3) as usize],
                        _ => 3000,
                    };
                    let gid = [100, 200, 201, 300][draw.next(4) as usize];
                    let more = draw.some(&groups);
                    let who = Identity::new(uid, gid, more.iter().copied());
                    let caller = Caller::client(uid, gid, more.clone());
                    for want in 1..=7 {
                        let gate = Gate {
                            kind: crate::fsal::Requires::Any,
                            read_only: false,
                            who: who.clone(),
                            want: Want::Bits(want),
                        };
                        let on = Subject::of(object, &gate, &acl).unwrap();
                        let (ours, kernel) = (allows(&on, &who, want), kernel_allows(&caller, parent.as_fd(), &name, want));
                        if ours != kernel {
                            differ.push(format!("{kind} mode {:o} {entries:?}: {uid}/{gid}/{more:?} wants {want}: gate {ours}, kernel {kernel}", object.mode));
                        }
                    }
                }
            }
        }
        assert!(differ.is_empty(), "{} differ:\n{}", differ.len(), differ.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
    }
    }
}
