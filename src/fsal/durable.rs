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

/// A sync that worked: an `fsync(2)` or a `syncfs(2)` that returned 0.
/// Only [`fsync`] and [`syncfs`] make one.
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

/// `fsync(2)` of `file`: its data and its metadata, and for a directory
/// its entries, on stable storage. Never `fdatasync(2)`, which may leave
/// out what a metadata change changed (on ext4, the transaction of a mode,
/// an owner or a time: `i_datasync_tid` in fs/ext4/fsync.c).
pub(super) fn fsync(file: &fs::File) -> io::Result<Synced> {
    #[cfg(test)]
    record::refuse(file)?;
    file.sync_all()?;
    #[cfg(test)]
    record::synced(file, How::Fsync);
    Ok(Synced(()))
}

/// `syncfs(2)` of the filesystem `file` is on: everything it holds, on
/// stable storage. For an object that cannot be opened to be synced by
/// itself; see the local backend (`local::handles::calls::sync`).
pub(super) fn syncfs(file: &fs::File) -> io::Result<Synced> {
    #[cfg(test)]
    record::refuse(file)?;
    rustix::fs::syncfs(file)?;
    #[cfg(test)]
    record::synced(file, How::Syncfs);
    Ok(Synced(()))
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
