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
// One procedure may answer before its change is on stable storage, when
// the client asks for that: a WRITE sent `stable` UNSTABLE, which the
// client keeps a copy of until a COMMIT, or a WRITE asked to be stable,
// has put it there (RFC 1813 3.3.7, 3.3.21; "The write verifier" below).
// Its answer is a [`Written`], which says how far the data got and is made
// in two ways only: from a [`Synced`], like a `Durable`, or from the write
// verifier as it was before the data went in, by the one function that
// writes without syncing (`local::handles::open_files`). nfsd's `async`
// export option, which answers a change as stable when it is not, has no
// counterpart: a `Written` cannot say more than was done.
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
// change as it is, as nfsd does. The front end answers by that OS error
// through its one mapping (by the number where the kind does not tell,
// [`super::Unkinded`]), as nfsd answers `nfserrno` of its commit's error:
// for NFSv3, NFS3ERR_NOSPC, NFS3ERR_ROFS, NFS3ERR_DQUOT, or NFS3ERR_IO
// for EIO and what has no status of its own ([`not_synced`];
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
//
// The write verifier
//
// WRITE and COMMIT answer a cookie, `verf`, "that the client can use to
// determine whether the server has changed state between a call to WRITE
// and a subsequent call to either WRITE or COMMIT. This cookie must be
// consistent during a single instance of the NFS version 3 protocol
// service and must be unique between instances of the NFS version 3
// protocol server, where uncommitted data may be lost" (RFC 1813 3.3.7;
// 3.3.21). A client keeps what it wrote UNSTABLE until a COMMIT answers
// the verifier its WRITE answered, and writes it again when the two
// differ.
//
// Read to the letter, the verifier changes only when the server starts
// again. Here it also changes while the server runs, whenever uncommitted
// data may have been lost, which the RFC's "instance" does not provide
// for: a deliberate reading, and Linux nfsd's (`nfsd_reset_write_verifier`,
// fs/nfsd/nfssvc.c, which `commit_reset_write_verifier` calls for
// `nfsd_vfs_write` and `nfsd_commit` on an error other than EAGAIN or
// ESTALE, fs/nfsd/vfs.c v6.12). What a client does with a verifier is
// compare it, so a change costs it a rewrite and can hide nothing; a
// verifier left as it was after a loss tells the client its data is safe.
//
// There is one [`WriteVerifier`] for each filesystem the server exports
// (a superblock: [`WriteVerifiers`] keeps them by the identity the handle
// scheme binds its handles to, which every export, subvolume and bind
// mount of one filesystem shares), drawn from the kernel's random numbers
// when the first export on that filesystem is built, so that it differs
// from every earlier run's, and changed, by one, whenever a sync of
// anything on that filesystem fails: an fsync of a file or of a directory,
// a syncfs, the canary or the witness ([`Canary`], through which every
// sync is made, so that none can fail unseen). A sync that fails may have
// taken what another client wrote UNSTABLE with it (a syncfs writes out
// everybody's data; a journal that cannot commit loses whatever was in
// it), and after a failed writeback the pages are clean: a later sync of
// the same data answers 0. So one failure changes the verifier at once,
// and a later 0 proves nothing.
//
// This is the second line. The first is the descriptor: the kernel
// reports a failed writeback to every descriptor that was open when it
// happened (`errseq_check_and_advance`, lib/errseq.c), each at its own
// next `fsync` and once, so the COMMIT of a file whose data was lost
// fails by itself, as long as the descriptor the data went through is
// still the one synced (`local::handles::open_files` keeps it). A
// descriptor opened after the failure has been reported to someone is
// told nothing. All of it is held by a test on ext4, XFS and btrfs, the
// device failing a file's writeback and then working again
// (`local::crash_tests`,
// `a_failed_writeback_is_told_once_to_each_descriptor_open_at_it`): each
// of two descriptors open at the failure answered EIO and then 0, one
// opened after answered 0 twice, and the data was not on the device.
//
// A write answered as synced has a third line of its own, since no
// client compares its verifier: [`SyncsFailed`].
//
// Why one for a filesystem and not one for the server, as Linux nfsd has
// one for a network namespace (`nfsd_reset_write_verifier`,
// fs/nfsd/nfssvc.c): a filesystem that fails every sync (a dead device, a
// read-only mount) would change a server's one verifier with every request
// made of it, and no client of a healthy filesystem would ever see a
// COMMIT answer the verifier of its WRITE. A client reaches one filesystem
// through one mount (an export does not cross a mount point), so it sees
// one verifier there; and the Linux client compares a COMMIT's verifier
// with the one each WRITE of that file answered, request by request
// (`nfs_write_completion` stores it in the request,
// `nfs_commit_release_pages` compares, fs/nfs/write.c v6.12; fs/nfs/direct.c
// the same).
//
// Which verifier an answer carries, and why the order matters:
// - a write answered before it is synced carries the verifier as it was
//   before the data went in: if a failure came between, the answer has
//   the old verifier, and the client writes the data again, which is
//   safe. The new verifier on data written before the failure would hide
//   the loss. nfsd copies it before the write too (`nfsd_vfs_write`,
//   fs/nfsd/vfs.c);
// - a sync's answer (COMMIT, a write answered synced) carries the
//   verifier read after the sync and its confirmation ([`Synced`]): one
//   read before would answer the old verifier for a sync that came after
//   another's failure.
//
// NFSv4 carries all of it over: WRITE4 and COMMIT4 answer a `verifier4`
// with the same rule (RFC 8881 18.32.3, 18.3.3).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The write verifier of one filesystem: see the top of this file.
#[derive(Debug)]
pub struct WriteVerifier(AtomicU64);

impl WriteVerifier {
    /// A verifier drawn from the kernel's random numbers (`getrandom(2)`):
    /// 64 bits, so that it is another than any earlier run's but for a
    /// chance of 2^-64 for each one a client still holds. Not the time the
    /// server started, which RFC 1813 suggests and a clock set back
    /// repeats; nfsd hashes its start time with a random key.
    pub fn drawn() -> io::Result<Self> {
        let mut bytes = [0u8; 8];
        // All eight at once: a request of up to 256 bytes is filled whole
        // once the kernel's pool is ready, which this waits for
        // (getrandom(2)).
        let filled = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
        if filled != bytes.len() {
            return Err(io::Error::other(
                "getrandom gave fewer bytes than a write verifier takes",
            ));
        }
        Ok(Self(AtomicU64::new(u64::from_be_bytes(bytes))))
    }

    /// For tests: a verifier that starts at `value`.
    #[cfg(test)]
    pub(crate) fn starting_at(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }

    /// The verifier as it is now.
    pub(super) fn now(&self) -> Verifier {
        Verifier(self.0.load(Ordering::SeqCst))
    }

    /// A sync failed: another verifier from now on, never one this run
    /// has had (it counts up from where it was drawn).
    fn change(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The write verifier as it was before data went into a file unsynced:
/// what the answer of that write is made from ([`Written::unsynced`]). It
/// is asked for with the write, so the verifier is read before the data
/// goes in; one read long before is as good (an older verifier only makes
/// a client write again).
#[derive(Debug)]
#[must_use = "the verifier read before a write is what its answer carries"]
pub struct Before(Verifier);

/// How far a write is asked to get before it is answered, and how far one
/// got: NFSv3's `stable_how` (RFC 1813 3.3.7) and NFSv4's `stable_how4`
/// (RFC 8881 18.32), weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stability {
    /// In the server's cache: on stable storage once a COMMIT, or a
    /// stable write of the file, has answered the same write verifier.
    Unstable,
    /// The data on stable storage, and what of the file's metadata it
    /// takes to read the data back.
    DataSync,
    /// The data and all the file's metadata on stable storage.
    FileSync,
}

/// The write verifier as it was at one moment: what a WRITE or a COMMIT
/// answers. Had only from the answer of a write ([`Written`]) or of a
/// COMMIT ([`Durable::committed`]): a front end cannot make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verifier(u64);

impl Verifier {
    /// Its eight bytes, as NFSv3's `writeverf3` and NFSv4's `verifier4`
    /// carry them.
    pub fn bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

/// The write verifiers of the filesystems a server exports, one each, by
/// the identity of the filesystem (what the handle scheme binds its
/// handles to: the UUID of the superblock or its fold, the same through
/// every export, subvolume and bind mount of it). Two filesystems that
/// give one identity (a block-level copy mounted beside its original)
/// share a verifier, which costs changes one of them did not need and
/// loses none.
#[derive(Debug, Default)]
pub struct WriteVerifiers(Mutex<HashMap<Vec<u8>, Arc<WriteVerifier>>>);

impl WriteVerifiers {
    /// The verifier of the filesystem `filesystem` identifies: drawn when
    /// it is first asked for, and kept for as long as the server runs,
    /// whether or not an export of that filesystem is still served.
    pub(super) fn of(&self, filesystem: &[u8]) -> io::Result<Arc<WriteVerifier>> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = known.get(filesystem) {
            return Ok(Arc::clone(found));
        }
        let drawn = Arc::new(WriteVerifier::drawn()?);
        known.insert(filesystem.to_vec(), Arc::clone(&drawn));
        Ok(drawn)
    }
}

/// A sync that worked: an `fsync(2)` or a `syncfs(2)` that returned 0, on
/// a filesystem that can still commit, with the write verifier read once
/// it had. Only [`Canary::confirm`] makes one, and [`Covering::synced`]
/// one more of it for each request the same sync covers.
#[derive(Debug)]
#[must_use = "a sync made is what a change is answered from"]
pub struct Synced(Verifier);

/// How many syncs of one descriptor have failed: what a write that is to
/// be answered as on stable storage holds the sync that covers it against.
///
/// The kernel tells a descriptor of a failed writeback once
/// (`file_check_and_advance_wb_err`, mm/filemap.c), and a descriptor kept
/// open is synced by more than one request. So a write W whose data went
/// in through it can have that data written out and lost in a sync that
/// does not cover it, which is told of the failure in its place: one that
/// was being made as W's data went in, or one made between that and the
/// sync W waits for; another request's (a COMMIT, an earlier write asked
/// to be stable), or one the server makes of a descriptor it keeps
/// (`local::handles::open_files` says when). The sync that covers W then
/// answers 0, for pages that are clean and not on the device. The write
/// verifier has changed by then, which is what a client compares for what
/// it wrote UNSTABLE; a write answered FILE_SYNC is compared with nothing.
///
/// The rule: the count is read before the data goes in
/// ([`before_write`](Self::before_write)), and a sync that fails is
/// counted before the next sync of the descriptor can start
/// ([`counting`](Self::counting)), which keeps the count as it is then in
/// what the sync came to ([`Covering`]). A write is answered as synced
/// only from a sync that covers it, that worked, and that ended with the
/// count the write read ([`Covering::write_synced`]): if a sync of the
/// descriptor failed between the two, the covering one or one before it,
/// the write is not answered as synced. Only that comparison makes a
/// [`WriteSynced`], which is what [`Written::synced`] takes: a write
/// cannot be answered FILE_SYNC from a sync's 0 alone. It is nfsd's
/// `since` in user space (`nfsd_vfs_write` reads `f_wb_err` before the
/// write and asks `filemap_check_wb_err` after it, fs/nfsd/vfs.c v6.12
/// and v7.0; that compares and does not consume, `errseq_check`, so every
/// thread that wrote before a failure is told of it), which reads the
/// kernel's own cursor; a process has no way to that, so it counts what
/// its syncs were told.
///
/// What such a write is answered: its data went in and its sync could not
/// be trusted, which is a change made and not synced ([`NotSynced`]), an
/// I/O error to the client (NFS3ERR_IO), as nfsd answers what
/// `filemap_check_wb_err` gave it. The data is in the server's cache and
/// may or may not be on the device. The Linux client does not send such a
/// write again by itself: it notes the error on the file, which its
/// application is told at the next `fsync` or `close`, as it is of a
/// local disk that failed (`nfs_write_completion`,
/// `nfs_mapping_set_error`, fs/nfs/write.c v6.12).
///
/// One count for a descriptor, not one for a file: each descriptor has a
/// cursor of its own in the kernel, and is told by itself of every
/// failure since it was opened, or since it was last told. Two
/// descriptors of one file at once (the one kept for reading while its
/// replacement for writing takes its place; a request's own, when the
/// table has no place for it or keeps none for an export that is removed)
/// each fail their own sync for a failure both were
/// open at, and a write is only ever synced through the descriptor it
/// went in through. There is no third: a file is not taken out of the
/// table to be synced, so no descriptor is being synced for the last time
/// while another of the same file is opened.
///
/// COMMIT needs none of this: its answer is the write verifier read after
/// the sync that covers it, and whichever sync was told of the failure
/// changed the verifier before it let the next sync of the descriptor
/// start.
///
/// Not compared as well: the filesystem's write verifier before and after
/// the write. It changes for a failed sync of any file of the filesystem,
/// none of which says anything of this write's data that this
/// descriptor's own syncs do not; it would only answer an error for data
/// that is on the device.
#[derive(Debug, Default)]
pub struct SyncsFailed(AtomicU64);

impl SyncsFailed {
    /// The count as it is now, for a write about to go in through the
    /// descriptor.
    pub(super) fn before_write(&self) -> FailedBefore {
        FailedBefore(self.0.load(Ordering::SeqCst))
    }

    /// `synced`, what a sync of the descriptor came to, as what every
    /// request it covers is answered from: counted first, when it failed,
    /// and carrying the count as it is then. Called before the next sync
    /// of the descriptor can start: no sync is counted late, and the
    /// count kept is the one this sync ended with.
    pub(super) fn counting(&self, synced: io::Result<Synced>) -> Covering {
        if synced.is_err() {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        Covering {
            synced: synced.map(|Synced(verifier)| verifier),
            failed: self.0.load(Ordering::SeqCst),
        }
    }
}

/// How many syncs of a descriptor had failed before a write went in
/// through it ([`SyncsFailed::before_write`]).
#[derive(Debug)]
#[must_use = "read before a write, for its sync to be held against"]
pub struct FailedBefore(u64);

/// What one sync of a descriptor came to, kept for every request the sync
/// covers: those whose data was in the file before the sync started, which
/// is for whoever shares a sync out to make sure of: the files kept open
/// (`local::handles::open_files`), where [`SyncsFailed::counting`] is
/// called and nowhere else (`tests/test_architecture.rs` holds it there).
/// Each is answered as if the sync were its own: from a [`Synced`] with
/// the verifier read after this sync, or with this sync's error, the same
/// kind and OS error number for each, so that a front end answers them
/// alike. One `fsync(2)` and one confirmation ([`Canary::confirm`]) stand
/// behind all of them; the confirmation is made after the `fsync` that
/// wrote their data out, as it would be after each one's own.
///
/// NFSv4 carries it over: WRITE4 asks for the same three levels and
/// answers the same verifier, and so does COMMIT4 (RFC 8881 18.32, 18.3),
/// so each is covered by a sync as its NFSv3 counterpart is. What a
/// COMPOUND adds is several WRITEs of one file in one request, which one
/// sync after the last of them would cover.
#[derive(Debug)]
pub struct Covering {
    /// The verifier read once the sync had worked, or why it did not.
    synced: Result<Verifier, io::Error>,
    /// How many syncs of the descriptor had failed once this one ended,
    /// itself counted.
    failed: u64,
}

impl Covering {
    /// The sync, for a request it covers that wrote nothing of its own (a
    /// COMMIT, the server's own syncs of a file it keeps): one `Synced`
    /// for each, or a copy of the sync's error.
    ///
    /// This is the one place that says what the requests of a sync that
    /// failed are answered: its error, every one of them, as nfsd answers
    /// every thread that was there before a failure the mapping's error
    /// (`filemap_check_wb_err`, which `nfsd_vfs_write` asks after its
    /// write and `nfsd_commit` after an `fsync` that answered 0,
    /// fs/nfsd/vfs.c v6.12). What follows for COMMIT: every COMMIT a
    /// failed sync covers is answered the error. When each made an
    /// `fsync` of its own, only the one whose `fsync` was told of the
    /// failure was; one that came behind it was answered by its own
    /// `fsync`'s 0, with the verifier as the failure had changed it, and
    /// its client wrote again what it had not committed. To answer the
    /// others of a round as that one was (the write verifier now, and no
    /// error), it is this arm that would say so.
    pub(super) fn synced(&self) -> io::Result<Synced> {
        match &self.synced {
            Ok(verifier) => Ok(Synced(*verifier)),
            Err(failed) => Err(match failed.raw_os_error() {
                Some(errno) => io::Error::from_raw_os_error(errno),
                None => io::Error::new(failed.kind(), failed.to_string()),
            }),
        }
    }

    /// The sync, as what a write it covers is answered from: refused with
    /// the sync's own error when it failed, and refused when another sync
    /// of the descriptor failed between `before`, which was read before
    /// the write's data went in, and the end of this one.
    pub(super) fn write_synced(&self, before: FailedBefore) -> io::Result<WriteSynced> {
        let Synced(verifier) = self.synced()?;
        if self.failed != before.0 {
            return Err(io::Error::other(
                "another sync of the descriptor failed after the data went in, \
                 and may have been told of its loss",
            ));
        }
        Ok(WriteSynced(verifier))
    }
}

/// The sync of a write, which no failed sync of its descriptor came
/// before: what a write is answered as on stable storage from. Only
/// [`Covering::write_synced`] makes one.
#[derive(Debug)]
#[must_use = "what a write asked to be stable is answered from"]
pub struct WriteSynced(Verifier);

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
        let Synced(_) = synced;
        Self(value)
    }

    /// `value`, the answer of a request that changed nothing, so that
    /// there is nothing to put on stable storage: CREATE UNCHECKED of a
    /// name that is taken by what is not a regular file, which nfsd leaves
    /// as it is and does not commit (`nfsd3_create_file`, fs/nfsd/
    /// nfs3proc.c); and a client's SETATTR whose change comes to nothing
    /// (`Filesystem::setattr_checked`). Named in no other place
    /// (`tests/test_architecture.rs`).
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

    /// The answer made of this one by `into`, from the same sync: what a
    /// creating call answers of the handle its making answered (the
    /// handle, with the object's attributes: `crate::fsal::Made`). Spends
    /// this one, as [`after`](Self::after) does.
    pub(in crate::fsal) fn map<U>(self, into: impl FnOnce(T) -> U) -> Durable<U> {
        Durable(into(self.0))
    }
}

impl Durable<()> {
    /// `value`, the answer, from this change's sync: a change that answers
    /// nothing of its own (a SETATTR) answering what a procedure answers.
    pub fn carrying<T>(self, value: T) -> Durable<T> {
        Durable(value)
    }
}

impl Durable<Verifier> {
    /// What a COMMIT answers: the write verifier as it was once `synced`,
    /// the sync of the file, had worked.
    pub fn committed(synced: Synced) -> Self {
        Self(synced.0)
    }
}

/// What a WRITE answers: how many bytes went in, how far they got, and the
/// write verifier. Made from the sync that put them on stable storage
/// ([`synced`](Self::synced)), like a [`Durable`], or, for bytes that are
/// in the server's cache and no further, from the verifier as it was
/// before they went in ([`unsynced`](Self::unsynced)): it cannot say that
/// a sync was made which was not, nor answer unsynced data with a verifier
/// read after it was written.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    must_use = "a write is answered from its Written, or it goes unanswered"
)]
pub struct Written {
    count: u32,
    committed: Stability,
    verifier: Verifier,
    after: super::FileAttributes,
}

impl Written {
    /// `count` bytes written, which `synced` put on stable storage with
    /// the file's attributes ([`Stability::FileSync`]: every sync is an
    /// `fsync(2)` of the whole file): the verifier is the one read after
    /// that sync. Not from a sync alone: from one that no failed sync of
    /// the same descriptor came before, since the data went in
    /// ([`SyncsFailed`]). `after`: the file's attributes once written.
    pub(super) fn synced(count: u32, after: super::FileAttributes, synced: WriteSynced) -> Self {
        Self {
            count,
            committed: Stability::FileSync,
            verifier: synced.0,
            after,
        }
    }

    /// `count` bytes written into the server's cache and not synced
    /// ([`Stability::Unstable`]), answered with the verifier as it was
    /// `before` they went in. Named in one place, the function that writes
    /// them (`local::handles::open_files`; `tests/test_architecture.rs`
    /// holds it there). `after`: the file's attributes once written.
    pub(super) fn unsynced(count: u32, after: super::FileAttributes, before: Before) -> Self {
        Self {
            count,
            committed: Stability::Unstable,
            verifier: before.0,
            after,
        }
    }

    /// The file's attributes after the write, read from the descriptor
    /// the data went in through: what the reply's `wcc_data` carries. No
    /// other request's change of another object can be taken for them, and
    /// they cost no second look at the handle.
    pub fn after(&self) -> &super::FileAttributes {
        &self.after
    }

    /// How far the bytes got: never less than was done, and never more.
    pub fn committed(&self) -> Stability {
        self.committed
    }

    /// How many bytes were written.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// The write verifier this write is answered with.
    pub fn verifier(&self) -> Verifier {
        self.verifier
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
/// answers by that OS error through its one mapping (by the number where
/// the kind does not tell, [`super::Unkinded`]); [`not_synced`] says
/// whether there is one.
#[derive(Debug)]
pub struct NotSynced(pub String);

impl std::fmt::Display for NotSynced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is made, but could not be synced", self.0)
    }
}

/// When `error` is that of a change made and not synced ([`NotSynced`]),
/// the kind of the sync's OS error. A front end answers by that OS error
/// itself (the first in the chain), through its one mapping, by the
/// number where the kind does not tell ([`super::Unkinded`]), as nfsd
/// answers `nfserrno` of its commit's error (NFSv3: NFS3ERR_NOSPC,
/// NFS3ERR_ROFS, NFS3ERR_DQUOT, NFS3ERR_IO and the rest of that mapping).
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

thread_local! {
    /// Whether this thread is one that may wait for a disk ([`waiting`]).
    static MAY_WAIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `work`, done on this thread as one that may wait for a disk: a thread
/// of the blocking pool (the local backend runs every call there), or one
/// started to sync. A sync can take as long as the device does, and a
/// thread that runs the server's tasks must never make one: whoever has
/// something to sync and is not on such a thread ([`may_wait`]) hands it
/// to one.
pub(super) fn waiting<T>(work: impl FnOnce() -> T) -> T {
    let was = MAY_WAIT.replace(true);
    let done = work();
    MAY_WAIT.set(was);
    done
}

/// Whether this thread may wait for a disk: whether it is inside
/// [`waiting`].
pub(super) fn may_wait() -> bool {
    MAY_WAIT.get()
}

thread_local! {
    /// Whether this thread is a runtime worker making a backend call
    /// ([`on_a_worker`]).
    static ON_A_WORKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Puts back what [`ON_A_WORKER`] was, however the work ends (a panic
/// unwinds through it too).
struct Left(bool);

impl Drop for Left {
    fn drop(&mut self) {
        ON_A_WORKER.set(self.0);
    }
}

/// `work`, done on this thread as a runtime worker that makes a backend
/// call itself (`local::pool`, the door of the read-only calls): a thread
/// that must not wait for a sync, nor hold what others wait for across
/// one. Inside it, a sync, the confirmation of one, the wait for a kept
/// file's turn to sync, and a section are refused ([`refused_on_a_worker`]),
/// in every build: a worker that waits for a device keeps the requests of
/// every connection it would have run waiting with it.
pub(crate) fn on_a_worker<T>(work: impl FnOnce() -> T) -> T {
    let _left = Left(ON_A_WORKER.replace(true));
    work()
}

/// Whether this thread is inside [`on_a_worker`].
pub(crate) fn is_on_a_worker() -> bool {
    ON_A_WORKER.get()
}

/// Refused: `what` (a sync, its confirmation, a wait for one, a section)
/// on a runtime worker that makes a backend call ([`on_a_worker`]). No
/// read-only call asks for one; a call that came to is a fault of the
/// server, said at the error level, and answered as an error, not waited
/// for.
pub(crate) fn refused_on_a_worker(what: &str) -> io::Result<()> {
    if !ON_A_WORKER.get() {
        return Ok(());
    }
    tracing::error!("{what} was asked for on a runtime worker: refused");
    Err(io::Error::other(format!(
        "{what} on a runtime worker, which must not wait for a disk"
    )))
}

/// For tests: fail the test when a sync is made, or waited for, on a
/// thread that runs a runtime's tasks. Such a thread is in a runtime and
/// not inside [`waiting`]; a thread that is in no runtime (a test's own,
/// one started to sync) may wait as it likes.
#[cfg(test)]
pub(super) fn never_on_a_worker() {
    assert!(
        may_wait() || tokio::runtime::Handle::try_current().is_err(),
        "a sync on a thread that runs the runtime's tasks"
    );
}

thread_local! {
    /// How many sections this thread holds: 0 or 1
    /// (`local::handles::sections`, which takes no second one).
    static SECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many sections this thread holds (`local::handles::sections`).
pub(crate) fn sections_held() -> usize {
    SECTIONS.get()
}

/// This thread has taken a section.
pub(crate) fn section_taken() {
    SECTIONS.set(SECTIONS.get().saturating_add(1));
}

/// This thread has given a section up.
pub(crate) fn section_left() {
    SECTIONS.set(SECTIONS.get().saturating_sub(1));
}

/// Refused: a sync, a confirmation of one or a wait for one, by a thread
/// that holds a section (`local::handles::sections`). The section's
/// stripes would be held for as long as the device takes, and every
/// change of the object would wait for it; and the changes of one
/// directory would no longer share a journal commit. Asked beside
/// [`never_on_a_worker`], at every sync: [`fsync`], [`syncfs`],
/// [`Canary::confirm`], and the wait for a kept file's turn to sync
/// (`local::handles::open_files`).
pub(crate) fn outside_sections() -> io::Result<()> {
    if SECTIONS.get() == 0 {
        Ok(())
    } else {
        Err(io::Error::other("a sync was asked for inside a section"))
    }
}

/// For tests: what to do at the start of every sync, in [`fsync`] and
/// [`syncfs`], on the thread that makes it. For a test that runs alone in
/// its process (every sync of the process meets it).
#[cfg(test)]
pub(crate) mod at_each_sync {
    use std::sync::{Arc, Mutex, PoisonError};

    type Hook = Arc<dyn Fn() + Send + Sync>;

    static HOOK: Mutex<Option<Hook>> = Mutex::new(None);

    /// From now on, do `hook` at the start of every sync; `None`,
    /// nothing.
    pub(crate) fn set(hook: Option<Hook>) {
        *HOOK.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(super) fn now() {
        let hook = HOOK.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// `fsync(2)` of `file` ([`Canary::fsync`]).
fn fsync(file: &fs::File) -> io::Result<Answered> {
    #[cfg(test)]
    never_on_a_worker();
    outside_sections()?;
    #[cfg(test)]
    at_each_sync::now();
    #[cfg(test)]
    record::refuse(file)?;
    file.sync_all()?;
    #[cfg(test)]
    record::synced(file, How::Fsync);
    Ok(Answered(()))
}

/// `syncfs(2)` of the filesystem `file` is on ([`Canary::syncfs`]).
fn syncfs(file: &fs::File) -> io::Result<Answered> {
    #[cfg(test)]
    never_on_a_worker();
    outside_sections()?;
    #[cfg(test)]
    at_each_sync::now();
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
///
/// Every sync is made through it ([`fsync`](Self::fsync),
/// [`syncfs`](Self::syncfs)) and confirmed by it, and it holds the write
/// verifier of its filesystem: a sync, or its confirmation, that fails,
/// and a sync that does not end ([`unended`](Self::unended)), changes the
/// verifier before the failure is answered to anyone (see the top of this
/// file).
pub struct Canary {
    /// The export root, to make the canary in and to ask the witness of:
    /// the descriptor the handle scheme holds it by, shared.
    dir: Arc<OwnedFd>,
    /// The canary, once made.
    file: std::sync::Mutex<Option<fs::File>>,
    /// The write verifier of the filesystem the export is on.
    verifier: Arc<WriteVerifier>,
    /// For tests: what to do, once, between a failure and the change of
    /// the verifier it makes.
    #[cfg(test)]
    before_change: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// For tests: how many confirmations it has given ([`Canary::confirms`]).
    #[cfg(test)]
    confirmed: AtomicU64,
}

/// The extended attribute the witness asks to remove, which nobody is
/// expected to set: if someone has, it is removed.
const WITNESS: &str = "user.arcticwolf.absent";

impl Canary {
    /// The canary of the filesystem `dir`, an export root, is on: not made
    /// yet ([`make_now`](Self::make_now)).
    pub(super) fn in_dir(dir: Arc<OwnedFd>, verifier: Arc<WriteVerifier>) -> Self {
        Self {
            dir,
            file: std::sync::Mutex::new(None),
            verifier,
            #[cfg(test)]
            before_change: Mutex::new(None),
            #[cfg(test)]
            confirmed: AtomicU64::new(0),
        }
    }

    /// For tests: the next failure does `hook` before it changes the
    /// write verifier, on the thread that was told of it.
    #[cfg(test)]
    pub(crate) fn before_the_next_change(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_change.lock().unwrap() = Some(Box::new(hook));
    }

    /// `fsync(2)` of `file`: its data and its metadata, and for a
    /// directory its entries, on stable storage. Never `fdatasync(2)`,
    /// which may leave out what a metadata change changed (on ext4, the
    /// transaction of a mode, an owner or a time: `i_datasync_tid` in
    /// fs/ext4/fsync.c). One that fails changes the write verifier.
    ///
    /// Refused on a runtime worker that makes a backend call
    /// ([`refused_on_a_worker`]) before anything is asked of the kernel:
    /// nothing was synced, nor lost, so the write verifier stays as it is.
    pub(super) fn fsync(&self, file: &fs::File) -> io::Result<Answered> {
        refused_on_a_worker("a sync")?;
        self.seen(fsync(file))
    }

    /// `syncfs(2)` of the filesystem `file` is on: everything it holds, on
    /// stable storage. For an object that cannot be opened to be synced by
    /// itself; see the local backend (`local::handles::calls::sync`). One
    /// that fails changes the write verifier.
    /// Refused on a runtime worker as [`fsync`](Self::fsync) is.
    pub(super) fn syncfs(&self, file: &fs::File) -> io::Result<Answered> {
        refused_on_a_worker("a sync")?;
        self.seen(syncfs(file))
    }

    /// A sync that was begun and did not end (its thread went, between
    /// the call and the answer): what it came to, which is a failure like
    /// any other, and changes the write verifier. Nobody knows what such
    /// a sync wrote out, or was told.
    pub(super) fn unended(&self) -> io::Result<Synced> {
        self.seen(Err(io::Error::other("the sync did not end")))
    }

    /// The write verifier as it is now, for a write that is about to put
    /// data into a file without syncing it.
    pub(super) fn before_write(&self) -> Before {
        Before(self.verifier.now())
    }

    /// For tests: how many confirmations it has given, each a sync shown
    /// to be on a filesystem that can still commit.
    #[cfg(test)]
    pub(crate) fn confirms(&self) -> u64 {
        self.confirmed.load(Ordering::SeqCst)
    }

    /// For tests: the write verifier as it is now.
    #[cfg(test)]
    pub(crate) fn verifier_now(&self) -> Verifier {
        self.verifier.now()
    }

    /// `done`, what a sync or its confirmation came to: a failure changes
    /// the write verifier before anyone is told of it.
    fn seen<T>(&self, done: io::Result<T>) -> io::Result<T> {
        if done.is_err() {
            #[cfg(test)]
            {
                let hook = self.before_change.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            self.verifier.change();
        }
        done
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
    /// do; it is made first if it is not yet. A confirmation refused
    /// changes the write verifier; one given carries the verifier as it is
    /// after it.
    pub(super) fn confirm(&self, answered: Answered) -> io::Result<Synced> {
        let Answered(()) = answered;
        refused_on_a_worker("the confirmation of a sync")?;
        outside_sections()?;
        let mut held = self.held();
        let changed = match held.as_ref() {
            Some(file) => resize(file),
            None => self.make().and_then(|file| resize(held.insert(file))),
        };
        drop(held);
        let confirmed = match changed {
            Err(error) if wants_room(&error) => witness(self.dir.as_fd()),
            changed => changed,
        };
        self.seen(confirmed).map(|()| {
            #[cfg(test)]
            self.confirmed.fetch_add(1, Ordering::SeqCst);
            Synced(self.verifier.now())
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<fs::File>> {
        self.file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A canary of `dir`, `file` made already (tests).
    #[cfg(test)]
    fn holding(dir: Arc<OwnedFd>, file: fs::File) -> Self {
        let canary = Self::in_dir(dir, Arc::new(WriteVerifier::starting_at(7)));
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

    /// What was done, to what, and on which thread.
    type Done = (Identity, Event, std::thread::ThreadId);

    static EVENTS: Mutex<Vec<Done>> = Mutex::new(Vec::new());
    static FAILING: Mutex<Vec<(Identity, i32)>> = Mutex::new(Vec::new());

    /// Whether the record is switched off ([`quiet`]).
    static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// How many syncs have worked in this process ([`syncs_made`]).
    static SYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// How many syncs have worked in this process, of any object, counted
    /// whether or not the record is switched off: for what measures how
    /// many syncs its requests take (`crate::measure`), which runs in a
    /// process of its own. One atomic add a sync.
    pub(crate) fn syncs_made() -> u64 {
        SYNCS.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// From now on, in this process, nothing is recorded and no sync is
    /// made to fail: no object is asked for its identity, which is a
    /// `statx(2)` for each change and two for each sync. For what
    /// measures the cost of a request (`crate::measure`), which runs in a
    /// process of its own.
    pub(crate) fn quiet() {
        QUIET.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn identity(file: &fs::File) -> Option<Identity> {
        if QUIET.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
    }

    fn push(id: Identity, event: Event) {
        EVENTS.lock().unwrap_or_else(PoisonError::into_inner).push((
            id,
            event,
            std::thread::current().id(),
        ));
    }

    /// Note a sync of `file` that worked.
    pub(super) fn synced(file: &fs::File, how: How) {
        SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
            .filter(|(id, _, _)| among.contains(id))
            .map(|(id, event, _)| (*id, *event))
            .collect()
    }

    /// The threads that synced the objects `among` since `mark`, one for
    /// each sync that worked, in order.
    pub(crate) fn synced_on(mark: usize, among: &[Identity]) -> Vec<std::thread::ThreadId> {
        EVENTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .skip(mark)
            .filter(|(id, event, _)| among.contains(id) && matches!(event, Event::Synced(_)))
            .map(|(_, _, thread)| *thread)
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

    use super::{Canary, WriteVerifier, WriteVerifiers};
    use crate::test_volumes::volume_test;

    /// A verifier of a test's own.
    fn verifier() -> Arc<WriteVerifier> {
        Arc::new(WriteVerifier::starting_at(7))
    }

    /// No sync is made by a thread that holds a section
    /// (`local::handles::sections`): an fsync and a syncfs are refused,
    /// and made once it is given up.
    #[test]
    fn no_sync_is_made_inside_a_section() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = fs::File::create(dir.path().join("f")).unwrap();
        assert!(super::outside_sections().is_ok());
        super::section_taken();
        let inside = (super::fsync(&file).is_err(), super::syncfs(&file).is_err());
        let said = super::outside_sections().map_err(|error| error.to_string());
        super::section_left();
        assert_eq!(inside, (true, true));
        assert_eq!(
            said,
            Err("a sync was asked for inside a section".to_string())
        );
        assert!(super::fsync(&file).is_ok() && super::syncfs(&file).is_ok());

        // Nor confirmed: a sync that answered outside is refused its
        // confirmation inside.
        let root = fs::File::open(dir.path()).unwrap();
        let canary = Canary::in_dir(held(root.as_fd()), verifier());
        canary.make_now().unwrap();
        let answered = canary.fsync(&file).unwrap();
        super::section_taken();
        let confirmed = canary.confirm(answered).map(|_| ());
        super::section_left();
        assert!(confirmed.is_err());
        let answered = canary.fsync(&file).unwrap();
        assert!(canary.confirm(answered).is_ok());
    }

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
        let before = canary.verifier.now();
        let answered = canary.confirm(canary.fsync(&held).unwrap());
        assert_eq!(
            answered.err().and_then(|e| e.raw_os_error()),
            Some(libc::EINVAL)
        );
        assert_ne!(canary.verifier.now(), before, "the verifier changed");
    }

    /// Every sync that fails changes the verifier, each time, to a value
    /// it has not had; one that works leaves it, and its `Synced` carries
    /// it as it is then.
    #[test]
    fn a_sync_that_fails_changes_the_verifier_and_one_that_works_does_not() {
        use super::record;
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::File::open(dir.path()).unwrap();
        let canary = Canary::in_dir(held(root.as_fd()), verifier());
        let first = canary.verifier.now();
        assert_eq!(first.bytes(), 7u64.to_be_bytes());

        let synced = canary.confirm(canary.fsync(&root).unwrap()).unwrap();
        assert_eq!(synced.0, first, "a sync that works changes nothing");
        let synced = canary.confirm(canary.syncfs(&root).unwrap()).unwrap();
        assert_eq!(synced.0, first);

        let mut seen = vec![first];
        let failing = record::fail_syncs_of(record::at(dir.path()));
        assert!(canary.fsync(&root).is_err());
        seen.push(canary.verifier.now());
        assert!(canary.syncfs(&root).is_err());
        seen.push(canary.verifier.now());
        drop(failing);
        let after = canary.confirm(canary.fsync(&root).unwrap()).unwrap();
        assert_eq!(after.0, seen[2], "the next sync answers the new one");
        assert_eq!(
            seen.iter().map(|v| v.bytes()).collect::<Vec<_>>(),
            [7u64, 8, 9].map(u64::to_be_bytes)
        );
    }

    /// A sync made on a thread that runs a runtime's tasks fails the test
    /// that made it, whichever test that is: every sync goes through
    /// here. This is the check itself, seen to fire.
    #[tokio::test]
    #[should_panic(expected = "a sync on a thread that runs the runtime's tasks")]
    async fn a_sync_on_a_thread_that_runs_tasks_fails_the_test() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::File::open(dir.path()).unwrap();
        let canary = Canary::in_dir(held(root.as_fd()), verifier());
        let _ = canary.fsync(&root);
    }

    /// The same sync where it belongs: on a thread that may wait for a
    /// disk, as the blocking pool's are made (`waiting`), and on a thread
    /// that is in no runtime.
    #[tokio::test]
    async fn a_sync_may_be_made_where_a_thread_may_wait() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = Arc::new(fs::File::open(dir.path()).unwrap());
        let canary = Arc::new(Canary::in_dir(held(root.as_fd()), verifier()));
        assert!(!super::may_wait());
        let (file, on_pool) = (Arc::clone(&root), Arc::clone(&canary));
        let synced = tokio::task::spawn_blocking(move || {
            super::waiting(|| (super::may_wait(), on_pool.fsync(&file).is_ok()))
        });
        assert_eq!(synced.await.unwrap(), (true, true));
        let synced = std::thread::spawn(move || (super::may_wait(), canary.fsync(&root).is_ok()));
        assert_eq!(synced.join().unwrap(), (false, true));
        assert!(!super::may_wait());
    }

    /// On a runtime worker that makes a backend call (`on_a_worker`) a
    /// sync and the confirmation of one are refused, with an error and
    /// nothing done, in every build; outside it the same calls work, and
    /// the thread is a worker's again for nothing once the work is done,
    /// a panic in it included.
    #[test]
    fn a_sync_and_its_confirmation_are_refused_on_a_worker() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::File::open(dir.path()).unwrap();
        let canary = Canary::in_dir(held(root.as_fd()), verifier());
        let before = canary.verifier_now();
        let refused = super::on_a_worker(|| {
            assert!(super::is_on_a_worker());
            (canary.fsync(&root).err(), canary.syncfs(&root).err())
        });
        for refused in [refused.0, refused.1] {
            let refused = refused.expect("refused");
            assert!(refused.to_string().contains("runtime worker"), "{refused}");
        }
        // Nothing was synced, nor lost: the verifier is what it was.
        assert_eq!(canary.verifier_now(), before);
        let answered = canary.fsync(&root).unwrap();
        let unconfirmed = super::on_a_worker(|| canary.confirm(answered));
        assert!(unconfirmed.is_err());
        assert_eq!(canary.verifier_now(), before);
        let answered = canary.syncfs(&root).unwrap();
        assert!(canary.confirm(answered).is_ok());
        assert!(!super::is_on_a_worker());
        let unwound = std::panic::catch_unwind(|| super::on_a_worker(|| panic!("in the work")));
        assert!(unwound.is_err());
        assert!(!super::is_on_a_worker());
        assert!(super::refused_on_a_worker("a sync").is_ok());
    }

    /// A filesystem has one verifier, whoever asks, and two filesystems
    /// have two; another run draws another.
    #[test]
    fn a_filesystem_has_one_verifier_drawn_when_first_asked_for() {
        let verifiers = WriteVerifiers::default();
        let one = verifiers.of(b"filesystem one").unwrap();
        let again = verifiers.of(b"filesystem one").unwrap();
        let other = verifiers.of(b"filesystem two").unwrap();
        assert!(Arc::ptr_eq(&one, &again));
        assert!(!Arc::ptr_eq(&one, &other));
        assert_ne!(one.now(), other.now());
        let next_run = WriteVerifiers::default();
        assert_ne!(next_run.of(b"filesystem one").unwrap().now(), one.now());
        // A change is seen through every export of the filesystem, and
        // by none of another.
        let (was, others) = (one.now(), other.now());
        one.change();
        assert_ne!(again.now(), was);
        assert_eq!(again.now(), one.now());
        assert_eq!(other.now(), others);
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
        let canary = Canary::in_dir(held(root.as_fd()), verifier());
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
        let canary = Canary::in_dir(held(read_only.as_fd()), verifier());
        assert!(canary.make_now().is_ok(), "a read-only mount is no reason");
        assert!(!canary.made());
        let erofs = canary
            .confirm(canary.syncfs(&read_only).unwrap())
            .err()
            .and_then(|error| error.raw_os_error());
        assert_eq!(erofs, Some(libc::EROFS));
        let alive = Canary::in_dir(held(writable.as_fd()), verifier());
        assert!(alive.make_now().is_ok());
        assert!(alive.made());
        assert!(alive.confirm(alive.fsync(&writable).unwrap()).is_ok());
        assert!(alive.confirm(alive.fsync(&writable).unwrap()).is_ok());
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
            let both = [(2, &at), (3, &second)].map(|(uid, path)| crate::config::ExportConfig::local(format!("/ro{uid}"), uid, path.clone()));
            let multi = crate::fsal::multi_export::MultiExportFilesystem::build_from_config(
                &both,
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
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
