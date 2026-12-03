// Changes on stable storage
//
// RFC 1813 makes the modifying procedures synchronous: "when a data
// modifying procedure returns to the client, the client can assume that
// the operation has completed and any modified data associated with the
// request is now on stable storage" (1.6; and 4.7: "Data-modifying
// operations in the NFS version 3 protocol are synchronous"). A client
// keeps no copy of a change it was told is made: a CREATE, a REMOVE or a
// SETATTR undone by a crash after its reply is never retried. Linux nfsd
// commits the objects a procedure changed before it replies
// (`commit_metadata` in fs/nfsd/vfs.c), unless an export is `async`, which
// this server does not offer.
//
// So every modifying method of [`Filesystem`](super::Filesystem) answers
// with a [`Durable`]: its result, which a backend can only make from a
// [`Synced`], and a [`Synced`] only comes from a sync that worked, on a
// filesystem that still takes writes ([`fsync`], [`syncfs`]). A backend
// cannot answer a change without having synced something; which objects
// it has to sync, and in which order, is its own to know and its tests'
// to pin (the local backend: `local::sync_tests`, and `local::crash_tests`,
// which cuts the power under a real filesystem). The front end answers a
// modifying procedure's success only from the `Durable` of its last
// change (for NFSv3, `crate::nfs::durable_ok`); one it drops unread is a
// compile error in code that ships (`#[must_use]`, `unused_must_use`
// denied in Cargo.toml).
//
// When the sync fails, the change has been made and is not known to be on
// stable storage: the backend answers the error, which says so by its type
// ([`NotSynced`], the sync's own OS error underneath), and leaves the
// change as it is, as nfsd does. The front end answers by the kind of that
// OS error, as nfsd answers `nfserrno` of its commit's error: for NFSv3,
// NFS3ERR_NOSPC, NFS3ERR_ROFS, NFS3ERR_DQUOT, or NFS3ERR_IO for EIO and
// what has no status of its own ([`not_synced`];
// `crate::nfs::error::not_synced_status`, which every modifying handler
// asks first). What a client can assume then: nothing
// either way. The change is in place for as long as the server runs, and
// may or may not survive a crash; a retry may find it made (an EXIST, a
// NOENT). What it must not assume is that the change failed.
//
// NFSv4 carries this over: its COMPOUND makes several changes for one
// reply, and need not sync after each. A backend method would then answer
// a change made with the objects it leaves to sync (a "pending" value),
// and one call would sync the union of a COMPOUND's pending objects, once,
// and make the `Durable`s from the one `Synced`, before the reply. Nothing
// here stands in the way: a `Durable` is made from a `Synced`, wherever
// that came from.

use std::fs;
use std::io;
use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

/// A sync that worked: an `fsync(2)` or a `syncfs(2)` that returned 0, on
/// a filesystem that can still commit. Only [`Canary::confirm`] makes one.
#[derive(Debug)]
#[must_use = "a sync made is what a change is answered from"]
pub struct Synced(());

/// `T`, the answer of a change that is on stable storage: made from the
/// [`Synced`] of the sync that put it there ([`new`](Self::new)), and read
/// through (`Deref`). The one other way to one is
/// [`unchanged`](Self::unchanged), for an answer that changed nothing.
///
/// Code that ships cannot take the answer out by value (only tests can),
/// so a front end answers from the `Durable` itself (`durable_ok`), or
/// spends it into the next change's ([`after`](Self::after),
/// [`carrying`](Durable::carrying)): it cannot unwrap one and answer from
/// another. Nor drop one unread as a statement (`#[must_use]`,
/// `unused_must_use` denied in Cargo.toml). What is left: binding one to
/// `_` or `drop`ping it, by hand, which reads as what it is.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    must_use = "answer from the last change's Durable, or the change goes unanswered"
)]
pub struct Durable<T>(T);

impl<T> Durable<T> {
    /// `value`, the answer of a change that `synced` put on stable
    /// storage.
    pub fn new(value: T, synced: Synced) -> Self {
        let Synced(()) = synced;
        Self(value)
    }

    /// `value`, the answer of a request that changed nothing, so that
    /// there is nothing to put on stable storage: CREATE UNCHECKED of a
    /// name that is taken by what is not a regular file, which nfsd leaves
    /// as it is and does not commit (`nfsd3_create_file`, fs/nfsd/
    /// nfs3proc.c). Named in no other place (`tests/test_architecture.rs`).
    pub fn unchanged(value: T) -> Self {
        Self(value)
    }

    /// The answer itself, by value: for tests only. Code that ships reads
    /// an answer (`Deref`) and answers from the `Durable` itself, which it
    /// cannot unwrap and drop to answer from another.
    #[cfg(test)]
    pub fn into_inner(self) -> T {
        self.0
    }

    /// This answer, once `later`, a change made after it, is on stable
    /// storage too: what a procedure that makes several changes answers
    /// from (a CREATE sent attributes: the file, then a SETATTR). Both are
    /// spent. Which of the two was made first does not change what this
    /// says, so the order is not checked: each is a `Durable` already,
    /// from a sync made after its own change; what it takes is both, so
    /// that the answer cannot be made before the last change is synced.
    pub fn after<U>(self, later: Durable<U>) -> Durable<T> {
        let Durable(_) = later;
        self
    }
}

impl Durable<()> {
    /// `value`, the answer, from this change's sync: a change that answers
    /// nothing of its own (a SETATTR) answering what a procedure answers.
    pub fn carrying<T>(self, value: T) -> Durable<T> {
        Durable(value)
    }
}

impl<T> Deref for Durable<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// What the error of a change made and not synced says: the change, and
/// that its sync failed, the sync's own OS error underneath. The front end
/// answers by that error's kind ([`not_synced`]).
#[derive(Debug)]
pub struct NotSynced(pub String);

impl std::fmt::Display for NotSynced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is made, but could not be synced", self.0)
    }
}

/// When `error` is that of a change made and not synced ([`NotSynced`]),
/// the kind of the sync's OS error: what a front end answers, as nfsd
/// answers `nfserrno` of its commit's error (NFSv3: NFS3ERR_NOSPC,
/// NFS3ERR_ROFS, NFS3ERR_DQUOT, NFS3ERR_IO, as the kind says).
pub fn not_synced(error: &anyhow::Error) -> Option<io::ErrorKind> {
    error.downcast_ref::<NotSynced>()?;
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .map(io::Error::kind)
}

/// A sync that answered 0: not yet a [`Synced`]. A sync's 0 does not say
/// its filesystem could commit what it was for (see [`Canary`]): only
/// [`Canary::confirm`] makes a `Synced` of it.
#[derive(Debug)]
#[must_use = "a sync that answered is confirmed before a change is answered from it"]
pub struct Answered(());

/// `fsync(2)` of `file`: its data and its metadata, and for a directory
/// its entries, on stable storage. Never `fdatasync(2)`, which may leave
/// out what a metadata change changed (on ext4, the transaction of a mode,
/// an owner or a time: `i_datasync_tid` in fs/ext4/fsync.c).
pub(super) fn fsync(file: &fs::File) -> io::Result<Answered> {
    #[cfg(test)]
    record::refuse(file)?;
    file.sync_all()?;
    #[cfg(test)]
    record::synced(file, How::Fsync);
    Ok(Answered(()))
}

/// `syncfs(2)` of the filesystem `file` is on: everything it holds, on
/// stable storage. For an object that cannot be opened to be synced by
/// itself; see the local backend (`local::handles::calls::sync`).
pub(super) fn syncfs(file: &fs::File) -> io::Result<Answered> {
    #[cfg(test)]
    record::refuse(file)?;
    rustix::fs::syncfs(file)?;
    #[cfg(test)]
    record::synced(file, How::Syncfs);
    Ok(Answered(()))
}

/// What tells that a filesystem can still commit: an unnamed file of its
/// own (`O_TMPFILE`, in the export root), whose size is changed after the
/// syncs of a change, which takes a transaction of the filesystem's
/// journal or log and fails once that cannot commit, without forcing a
/// commit (no I/O).
///
/// Why a sync's 0 is not enough. Once the device fails, the first sync to
/// commit takes the failure, and the filesystem marks its journal or log
/// failed; a sync after that may answer 0 for what it had nothing left to
/// write, though the change it was for is gone with the failed commit:
/// - ext4: an fsync of a directory forces a commit of the journal
///   (`ext4_force_commit`, fs/ext4/fsync.c), and with no transaction
///   running or committing, its own having failed, there is nothing to
///   wait for and it answers 0 (`__jbd2_journal_force_commit`,
///   fs/jbd2/journal.c, v6.12); the mount stays writable.
/// - btrfs: `syncfs` answers 0 once it has gone read-only (`sync_filesystem`,
///   fs/sync.c: "if (sb_rdonly(sb)) return 0").
///
/// No window: a commit that fails marks the journal aborted
/// (`jbd2_journal_abort`) before it advances `j_commit_sequence` and wakes
/// its waiters (fs/jbd2/commit.c, v6.12), so a sync that answers 0 because
/// its transaction is no longer running or committing answers after the
/// abort, and the transaction this then takes is refused
/// (`ext4_journal_check_start`: EROFS once aborted). XFS shuts down its
/// log, btrfs aborts its transaction and turns read-only, before their
/// syncs return.
///
/// What each candidate answered there, on Linux 6.8 and 7.0, with
/// dm-flakey failing every write, after a directory's change and another
/// sync that took the failure (its fsync answered 0 on ext4 and XFS):
/// - this (the size of a file of its own changed): ext4 EROFS, XFS EIO,
///   btrfs EIO, on the first call;
/// - a mode or times changed on such a file: XFS and btrfs failed, ext4
///   answered 0 the first time (`ext4_dirty_inode` drops the error);
/// - a write and fsync of it: failed on all three, at a commit's cost;
/// - `syncfs`: ext4 and XFS EIO, btrfs 0;
/// - an fsync of the export root: 0 on all three.
///
/// Made when the export is, and kept. Where it cannot be made then for a
/// read-only mount, or for want of space or quota, the first change that
/// can makes it; for anything else (a filesystem without `O_TMPFILE`) the
/// export is refused ([`Canary::make_now`]). Where it cannot be made, or
/// its size cannot be changed, for want of space or quota (ENOSPC,
/// EDQUOT), that says nothing either way: a full filesystem can commit,
/// and a REMOVE on it, which is how room is made, has to be answered.
/// Then the witness decides ([`witness`]), which needs no room. Any other
/// error is the change's: it was made, and is not known to be on stable
/// storage.
///
/// Why not the witness alone: it was as strong in every dead-device case
/// on Linux 7.0 and 6.8 (the crash tests in `local::crash_tests`, run with
/// `confirm` answering from the witness only), but it takes the export
/// root's inode lock: with 4 threads creating and removing files in the
/// root, a confirm took a p99 of 5.0 ms on XFS and 0.53 ms on btrfs, where
/// the canary took 0.010 and 0.043 ms (7.0 VM, 2000 confirms). And it is
/// refused (EPERM) on a sticky export root the caller does not own, where
/// the canary is made.
///
/// What it costs: one inode in the export root, which no READDIR lists and
/// the daemon's quota counts; one descriptor (it is made in the export
/// root the handle scheme holds). A confirm took about 2 µs uncontended,
/// canary and witness alike, on ext4, XFS and btrfs (mean of 2000, loop
/// devices in the Linux 7.0 and 6.8 VMs). What one leaves behind: on ext4
/// a running transaction (the witness's empty handle leaves one too), so
/// the next fsync of an otherwise unchanged directory commits it and
/// flushes the device twice, where without it nothing is written; an
/// fsync of a file whose data is on stable storage costs no more (one
/// flush either way). On XFS the canary leaves a log write for the next
/// `syncfs` or the log's timer, the witness nothing; neither changes what
/// an fsync of an unchanged directory or a stable file does. btrfs: not
/// measured.
///
/// After a device failure, even a passing one, the filesystem stays failed
/// until it is mounted again: ext4 answers EROFS to every change, btrfs
/// EROFS or EIO, XFS EIO even to a GETATTR; nothing answered made is lost.
/// The server does not pick it up again: it holds the export root (and
/// this) open on the failed mount. Recovery is a restart around a remount.
///
/// Not covered: ext4 without a journal, where a transaction cannot fail to
/// start (fs/ext4/ext4_jbd2.c, `ext4_journal_check_start`), so the canary
/// says nothing there. The local backend serves no export on one
/// (`local::handles::journal`): its syncs do not keep there what is
/// answered either.
///
/// Run with the daemon's own credentials, as everything is but the one
/// call that makes a new object (`local::handles::as_caller`): a confirm
/// under a client's would be refused the witness on a sticky export root
/// the client does not own (EPERM, measured; the test
/// `the_witness_is_refused_on_a_sticky_root_to_one_without_cap_fowner`).
pub struct Canary {
    /// The export root, to make the canary in and to ask the witness of:
    /// the descriptor the handle scheme holds it by, shared.
    dir: Arc<OwnedFd>,
    /// The canary, once made.
    file: std::sync::Mutex<Option<fs::File>>,
}

/// The extended attribute the witness asks to remove, which nobody is
/// expected to set: if someone has, it is removed.
const WITNESS: &str = "user.arcticwolf.absent";

impl Canary {
    /// The canary of the filesystem `dir`, an export root, is on: not made
    /// yet ([`make_now`](Self::make_now)).
    pub(super) fn in_dir(dir: Arc<OwnedFd>) -> Self {
        Self {
            dir,
            file: std::sync::Mutex::new(None),
        }
    }

    /// Make the canary now, as an export is made: the error that kept it
    /// from being made, for the export to be refused, where nothing would
    /// make it later. A read-only mount (EROFS) or a filesystem without
    /// room (ENOSPC, EDQUOT) is no reason: the first change that can makes
    /// it, and until then a change is refused, or confirmed by the witness.
    pub(super) fn make_now(&self) -> io::Result<()> {
        let mut held = self.held();
        if held.is_none() {
            match self.make() {
                Ok(file) => *held = Some(file),
                Err(error) if later(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Whether the canary is made: its descriptor is open.
    pub(super) fn made(&self) -> bool {
        self.held().is_some()
    }

    /// `answered`, the syncs of a change, confirmed: the filesystem can
    /// still commit. The canary's size goes to 1 and back to 0, two
    /// transactions, each a change, so neither is skipped as nothing to
    /// do; it is made first if it is not yet.
    pub(super) fn confirm(&self, answered: Answered) -> io::Result<Synced> {
        let Answered(()) = answered;
        let mut held = self.held();
        let changed = match held.as_ref() {
            Some(file) => resize(file),
            None => self.make().and_then(|file| resize(held.insert(file))),
        };
        match changed {
            Ok(()) => Ok(Synced(())),
            Err(error) if wants_room(&error) => witness(self.dir.as_fd()).map(|()| Synced(())),
            Err(error) => Err(error),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<fs::File>> {
        self.file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A canary of `dir`, `file` made already (tests).
    #[cfg(test)]
    fn holding(dir: Arc<OwnedFd>, file: fs::File) -> Self {
        let canary = Self::in_dir(dir);
        *canary.held() = Some(file);
        canary
    }

    /// A new canary: an unnamed file in the export root.
    fn make(&self) -> io::Result<fs::File> {
        use rustix::fs::{Mode, OFlags};
        let made = rustix::fs::openat(
            &*self.dir,
            ".",
            OFlags::TMPFILE.union(OFlags::RDWR).union(OFlags::CLOEXEC),
            Mode::from_raw_mode(0o600),
        )?;
        Ok(fs::File::from(made))
    }
}

/// Whether a canary not made for `error` can be made later: on a read-only
/// mount once it is read-write, on a full filesystem once it has room.
fn later(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EROFS) || wants_room(error)
}

/// The canary's size to 1 and back.
fn resize(file: &fs::File) -> io::Result<()> {
    file.set_len(1)?;
    file.set_len(0)
}

/// An error for want of space or quota.
fn wants_room(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

/// The witness, for where the canary cannot be made or changed for want
/// of room: the removal of an extended attribute the export root does not
/// have ([`WITNESS`]), which changes nothing and needs no room, and which
/// each filesystem refuses once it cannot commit, before it looks for the
/// attribute or for room:
/// - ext4 starts a journal handle first (`ext4_xattr_set`, fs/ext4/
///   xattr.c, v6.12): EROFS once the journal is aborted;
/// - XFS asks whether it is shut down first (`xfs_attr_change`,
///   fs/xfs/xfs_xattr.c): EIO. It then reserves blocks, and on a full XFS
///   answers ENOSPC; that comes after the question, so it is taken as the
///   answer of a live filesystem, as ENODATA is;
/// - btrfs, read-only once it has failed, is refused by the VFS before it
///   is asked: EROFS.
///
/// Measured (Linux 7.0 and 6.8, dm-flakey, after another sync took the
/// failure): ext4 EROFS, XFS EIO, btrfs EROFS, full or not; live: ENODATA,
/// and ENOSPC on a full XFS.
fn witness(dir: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::fs::OFlags;
    let opened = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::CLOEXEC),
        rustix::fs::Mode::empty(),
    )?;
    match rustix::fs::fremovexattr(&opened, WITNESS) {
        Ok(()) | Err(rustix::io::Errno::NODATA) => Ok(()),
        Err(errno) if wants_room(&errno.into()) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// For tests: how an object was synced.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum How {
    /// By itself ([`fsync`]).
    Fsync,
    /// With the whole filesystem it is on ([`syncfs`]).
    Syncfs,
}

/// For tests: what was done to an object, in order.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// It was changed (the local backend's calls that change an object say
    /// so: `local::handles::calls`).
    Changed,
    /// It was synced, and the sync worked.
    Synced(How),
}

/// For tests: the changes and the syncs that worked, in the order they
/// were made, by the identity (`st_dev`, `st_ino`) of the object; and the
/// objects whose syncs are to fail. Kept by identity, so that tests running
/// side by side, each on objects of its own, see only their own. None of
/// this is in a build that ships.
#[cfg(test)]
pub(crate) mod record {
    use std::fs;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Mutex, PoisonError};

    use super::{Event, How};

    /// The identity of an object: `(st_dev, st_ino)`.
    pub(crate) type Identity = (u64, u64);

    static EVENTS: Mutex<Vec<(Identity, Event)>> = Mutex::new(Vec::new());
    static FAILING: Mutex<Vec<(Identity, i32)>> = Mutex::new(Vec::new());

    fn identity(file: &fs::File) -> Option<Identity> {
        file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
    }

    fn push(id: Identity, event: Event) {
        EVENTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((id, event));
    }

    /// Note a sync of `file` that worked.
    pub(super) fn synced(file: &fs::File, how: How) {
        if let Some(id) = identity(file) {
            push(id, Event::Synced(how));
        }
    }

    /// Note a change of the object `id`.
    pub(crate) fn changed(id: Identity) {
        push(id, Event::Changed);
    }

    /// Note a change of the object `file` holds.
    pub(crate) fn changed_file(file: &fs::File) {
        if let Some(id) = identity(file) {
            changed(id);
        }
    }

    /// The error a sync of `file` is to fail with, without syncing
    /// anything, when `file` is one whose syncs are to fail.
    pub(super) fn refuse(file: &fs::File) -> io::Result<()> {
        let failing = FAILING.lock().unwrap_or_else(PoisonError::into_inner);
        let errno = identity(file)
            .and_then(|id| failing.iter().find(|(each, _)| *each == id))
            .map(|(_, errno)| *errno);
        match errno {
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => Ok(()),
        }
    }

    /// Until it is dropped, every sync of the object `id` fails with
    /// `EIO`, as a sync fails when the device does, and syncs nothing.
    pub(crate) fn fail_syncs_of(id: Identity) -> Failing {
        fail_syncs_with(id, libc::EIO)
    }

    /// Until it is dropped, every sync of the object `id` fails with the
    /// OS error `errno` (ENOSPC, EROFS, EDQUOT: what a sync can answer
    /// besides EIO), and syncs nothing.
    pub(crate) fn fail_syncs_with(id: Identity, errno: i32) -> Failing {
        FAILING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((id, errno));
        Failing(id)
    }

    /// The syncs of an object made to fail ([`fail_syncs_of`]), while it
    /// lives: once the test is done, the object's number may be another's.
    pub(crate) struct Failing(Identity);

    impl Drop for Failing {
        fn drop(&mut self) {
            let mut failing = FAILING.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(at) = failing.iter().position(|(id, _)| *id == self.0) {
                failing.swap_remove(at);
            }
        }
    }

    /// Where the record is now: what [`since`] counts from.
    pub(crate) fn mark() -> usize {
        EVENTS.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// What was done to the objects `among` since `mark`, in order. From a
    /// mark, so that the number of an object an earlier test removed, given
    /// to one of this test's, brings none of the earlier object's events.
    pub(crate) fn since(mark: usize, among: &[Identity]) -> Vec<(Identity, Event)> {
        EVENTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .skip(mark)
            .filter(|(id, _)| among.contains(id))
            .copied()
            .collect()
    }

    /// The identity of what is at `path` itself, a link included.
    pub(crate) fn at(path: &std::path::Path) -> Identity {
        let meta = fs::symlink_metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::AsFd;
    use std::process::Command;

    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::sync::Arc;

    use super::{Canary, fsync, syncfs};
    use crate::test_volumes::volume_test;

    /// `dir`, held by a descriptor of its own, as a canary holds an export
    /// root.
    fn held(dir: BorrowedFd<'_>) -> Arc<OwnedFd> {
        Arc::new(rustix::io::fcntl_dupfd_cloexec(dir, 0).unwrap())
    }

    /// A canary whose size cannot be changed for anything but room (here:
    /// open for reading only) answers that error, though the witness, not
    /// asked, would answer that the filesystem commits.
    #[test]
    fn a_canary_that_fails_for_anything_but_room_answers_its_failure() {
        let dir = tempfile::TempDir::new().unwrap();
        fs::write(dir.path().join("canary"), b"").unwrap();
        let held = fs::File::open(dir.path()).unwrap();
        let read_only = fs::File::open(dir.path().join("canary")).unwrap();
        assert!(super::witness(held.as_fd()).is_ok());
        let canary = Canary::holding(self::held(held.as_fd()), read_only);
        let answered = canary.confirm(fsync(&held).unwrap());
        assert_eq!(
            answered.err().and_then(|e| e.raw_os_error()),
            Some(libc::EINVAL)
        );
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::WithoutFowner,
    /// Why a confirm runs with the daemon's own credentials: without
    /// `CAP_FOWNER` (as a daemon acting as a client would be), the witness
    /// is refused, EPERM, on a sticky export root it does not own, where
    /// the canary is made.
    fn the_witness_is_refused_on_a_sticky_root_to_one_without_cap_fowner(_alone) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let sticky = dir.path().join("sticky");
        fs::create_dir(&sticky).unwrap();
        fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777)).unwrap();
        std::os::unix::fs::chown(&sticky, Some(1000), Some(1000)).unwrap();
        let root = fs::File::open(&sticky).unwrap();
        let refused = super::witness(root.as_fd()).err();
        assert_eq!(refused.and_then(|e| e.raw_os_error()), Some(libc::EPERM));
        let canary = Canary::in_dir(held(root.as_fd()));
        assert!(canary.make_now().is_ok());
        assert!(canary.made());
    }
    }

    volume_test! {
    /// An export on a read-only mount (here a read-only bind mount of the
    /// tests' own filesystem, in this test's mount namespace) is served:
    /// its changes are refused, nothing made; and once it is mounted
    /// read-write again, a change is made and answered, the canary made
    /// then. The witness: ENODATA where writes are taken, which is no
    /// error, and the refusal where they are not.
    fn a_read_only_export_mounted_read_write_again_takes_changes() {
        use crate::fsal::Filesystem;
        use crate::fsal::name::checked_entry;

        let base = tempfile::TempDir::new().unwrap();
        let (inner, at) = (base.path().join("inner"), base.path().join("ro"));
        fs::create_dir(&inner).unwrap();
        fs::create_dir(&at).unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("mount").args(args).status().unwrap();
            assert!(status.success(), "mount {args:?}");
        };
        let (inner_s, at_s) = (inner.to_str().unwrap(), at.to_str().unwrap());
        run(&["--bind", inner_s, at_s]);
        run(&["-o", "remount,ro,bind", at_s]);

        let writable = fs::File::open(&inner).unwrap();
        let read_only = fs::File::open(&at).unwrap();
        assert!(super::witness(writable.as_fd()).is_ok());
        let refused = super::witness(read_only.as_fd()).err();
        assert_eq!(refused.and_then(|e| e.raw_os_error()), Some(libc::EROFS));
        let canary = Canary::in_dir(held(read_only.as_fd()));
        assert!(canary.make_now().is_ok(), "a read-only mount is no reason");
        assert!(!canary.made());
        let erofs = canary
            .confirm(syncfs(&read_only).unwrap())
            .err()
            .and_then(|error| error.raw_os_error());
        assert_eq!(erofs, Some(libc::EROFS));
        let alive = Canary::in_dir(held(writable.as_fd()));
        assert!(alive.make_now().is_ok());
        assert!(alive.made());
        assert!(alive.confirm(fsync(&writable).unwrap()).is_ok());
        assert!(alive.confirm(fsync(&writable).unwrap()).is_ok());
        drop((canary, alive));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let export = crate::fsal::local::LocalFilesystem::new(
                &at,
                1,
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap();
            let root = export.root_file_handle();
            let refused = export
                .create(&root, &checked_entry("before"), 0o644, &crate::fsal::Caller::DAEMON)
                .await
                .unwrap_err();
            assert!(super::not_synced(&refused).is_none(), "{refused:#}");
            assert!(!inner.join("before").exists());
            // Its canary is to come, which the connection budget counts:
            // one for this export, and one for each read-only export.
            assert_eq!(export.descriptors_to_come(), 1);
            let second = base.path().join("ro2");
            fs::create_dir(&second).unwrap();
            let second_s = second.to_str().unwrap();
            run(&["--bind", inner_s, second_s]);
            run(&["-o", "remount,ro,bind", second_s]);
            let both = [(2, &at), (3, &second)].map(|(uid, path)| crate::config::ExportConfig {
                name: format!("/ro{uid}"),
                uid,
                read_only: false,
                squash: Default::default(),
                anonuid: crate::config::DEFAULT_ANON_ID,
                anongid: crate::config::DEFAULT_ANON_ID,
                backend: crate::config::BackendConfig::Local {
                    path: path.clone(),
                    handles: crate::config::Handles::Kernel,
                },
            });
            let multi = crate::fsal::multi_export::MultiExportFilesystem::build_from_config(
                &both,
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap();
            assert_eq!(multi.descriptors_to_come(), 2);
            drop(multi);
            let _ = Command::new("umount").arg(&second).status();
            run(&["-o", "remount,rw,bind", at_s]);
            let made = export
                .create(&root, &checked_entry("after"), 0o644, &crate::fsal::Caller::DAEMON)
                .await;
            assert!(made.is_ok(), "{:#}", made.err().unwrap());
            assert!(inner.join("after").exists());
            assert_eq!(export.descriptors_to_come(), 0, "made by the change");
        });
        drop((writable, read_only));
        let _ = Command::new("umount").arg(&at).status();
    }
    }
}
