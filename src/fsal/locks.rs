//! Byte-range locks, as a backend holds them: the seam between the books
//! the server keeps and the one that decides.
//!
//! Who decides a lock is the backend's [`LockArbiter`]: whether a range is
//! free for an owner, and holding it once it is granted. Everything else
//! is the server's books (`crate::locks`): which client and owner
//! holds what, who waits and in which order, deadlock, bounds, release by
//! client, the grace period. Three things hold the split:
//!
//! 1. The books are not behind this trait. A backend that keeps locks
//!    itself (a distributed filesystem, where another server's clients
//!    lock the same files) replaces the arbiter, and nothing else.
//! 2. The arbiter is asked on every lock and every unlock. The books
//!    neither cache its answers nor answer for it: what another server
//!    took or gave up a moment ago is known only to it. (A lock they took
//!    for a waiter is not asked for a second time when its client comes
//!    for it: `crate::locks::offers`.)
//! 3. A lock the arbiter loses by itself (the backend's session timed out
//!    on its side) is a [`Revoked`] it reports; the books log and count
//!    it. What a front end does with it is NFSv4's to say (a lease, a
//!    revoked stateid); NLM has no way to tell a client.
//!
//! Nothing here names a protocol: NLM and NFSv4 both come to these types
//! (owners as opaque bytes, ranges as first and last byte), and a backend
//! may name them without naming a protocol layer
//! (`tests/test_architecture.rs`).
//!
//! # The calls
//!
//! - [`LockArbiter::acquire`] never waits: waiting, the order of waiters
//!   and deadlock are the books', so an arbiter needs no blocking form,
//!   which most distributed filesystems can give. Every call is async
//!   and can fail ([`ArbiterError`]).
//! - [`Holder::Foreign`] makes "in the way is somebody this server does
//!   not know" a case a front end has to answer.
//! - Which object a handle names for locking, and which arbiter decides
//!   it, is one answer ([`Locking::lock_object`]): the books keep the
//!   arbiter with the object, so that a release of a client, which has no
//!   handle in hand, reaches the arbiter of each object it held.
//!
//! # How the trait maps to CephFS, as NFS-Ganesha drives it
//!
//! Read from NFS-Ganesha V15.14 (`src/FSAL/FSAL_CEPH/handle.c`,
//! `ceph_fsal_lock_op2`; `src/FSAL/FSAL_CEPH/main.c`; `src/SAL/state_lock.c`)
//! and Ceph's client (`src/include/cephfs/libcephfs.h`,
//! `src/client/Client.cc`, main branch). Nothing of it is built here; it is
//! how a CephFS backend would sit under this trait, and where it would
//! not.
//!
//! | Here | CephFS | Fits |
//! |---|---|---|
//! | [`LockKey`] | The inode: Ganesha's handle key is the file system id, inode number and snapshot id (`ceph_handle_key`, as `ino_release_cb` in main.c builds it), with the export's id beside it, which the key leaves out | Yes, without the export's id |
//! | [`OwnerToken`] | An owner is a `uint64_t` the caller picks, within the client's MDS session (`ceph_ll_setlk`'s `owner`; `_do_filelock` in Client.cc sets its top bit). Ganesha passes the address of its owner record (`ceph_fsal_lock_op2`: `(uint64_t)owner`) | The backend keeps a map from token to a number of its own. Its session's locks do not outlive the server (below), so the number need not either |
//! | [`Range`] | `struct flock`: a signed `l_start` and `l_len`, `l_len == 0` to the end of the file. Ganesha refuses a length that turns negative (`ceph_fsal_lock_op2`) | An end at or past `i64::MAX` is sent as "to the end", as Linux's lockd takes an end that does not fit (fs/lockd/xdr4.c, `nlm4svc_set_file_lock_range`); a start past `i64::MAX` is refused. A limit, written down: NLM's ranges fit (its offsets are 63 bits, NLM4_FBIG past them) |
//! | [`LockArbiter::test`] | `ceph_ll_getlk(fh, fl, owner)`: the type, start, length and pid of a lock in the way, not its owner (`_do_filelock`, `CEPH_MDS_OP_GETFILELOCK`) | Always [`Holder::Foreign`]. Ganesha looks in its own table first and asks the FSAL only when that shows nothing (`state_lock`, `state_test`), so a conflict from CephFS is its `unknown_owner` (`do_lock_op`). The books can name one of their own owners where their records show it holding that range |
//! | [`LockArbiter::acquire`] | `ceph_ll_setlk(fh, fl, owner, sleep = 0)`, and after a conflict `ceph_ll_getlk` for the holder (`ceph_fsal_lock_op2`) | Yes: two round trips for a conflict, and the holder may be gone by the second (then the call is answered again). `reclaim` has nothing to go to |
//! | [`LockArbiter::release`] | `ceph_ll_setlk` with `F_UNLCK` | Yes. Locks are kept with the `Fh` they were taken through, and closing it releases them (`_release_fh` calls `_release_filelocks`), so the arbiter holds an `Fh` open for each object, or each owner and object, while a lock is held: a resource that cannot be given back early, as an OFD lock's descriptor |
//! | Release of an owner everywhere | No call; Ganesha unlocks each of its entries one by one (`state_nlm_notify`, `state_nfs4_owner_unlock_all`) | Not in the trait: the books release per object |
//! | [`LockArbiter::survives`] | A session's locks stay with the MDS after the server dies, until the session times out (Ganesha sets 300 s: `ceph_set_session_timeout` in `reclaim_reset`) or the next instance with the same uuid resets it (`ceph_start_reclaim(..., CEPH_RECLAIM_RESET)`, then the clients reclaim in the grace period) | [`Survival::Lost`]: they are gone by the time anything is granted. Meanwhile other CephFS clients are kept out, which is the backend's business. No call lists a session's locks, so a [`Survival::Kept`] could not be served |
//! | [`LockArbiter::wakeups`] | No notice when a lock comes free; Ganesha says it cannot block (`lock_support_async_block = false`, main.c) and retries blocked NLM locks itself (`blocked_lock_polling`) | [`Wakeups::Poll`] |
//! | [`LockArbiter::revoked`] | A session lost while it held locks marks each such inode (`I_ERROR_FILELOCK`, `remove_session_caps`): every lock call on it fails `EIO` until every `Fh` that held one is closed (`_do_filelock`, `_release_filelocks`). No callback says so; Ganesha registers none for it (`register_callbacks`) | [`Revoked::Object`], known at the next call on that object and so late; [`Revoked::All`] when the whole session is refused (inferred from the same code, not read in a run) |
//! | Who locks | Ganesha opens the file as the owner's client (`do_lock_op`: `set_op_context_client`), for writing for a write lock | The arbiter opens as the server. Whether a caller may lock is the front end's check, made before the arbiter is asked (Linux nfsd's rule: read permission, or ownership) |
//!
//! Where it does not fit, then: a CephFS arbiter answers every conflict
//! as foreign, cannot let its locks outlive a restart through this
//! trait, holds an open file for each locked object, and learns of a
//! lost session only by the next call that fails.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::FileHandle;

pub mod memory;

/// The object a lock is on, as the backend names it: equal for every
/// handle of one object, whatever export or name it was reached by, and
/// never equal for two objects of one server, whatever backends they are
/// of.
///
/// Made with the name of the backend in front of its bytes, so that the
/// keys of two backends of one server cannot be equal however each makes
/// its own.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockKey(Box<[u8]>);

impl LockKey {
    /// The key of `backend` for the object it names by `object`: the
    /// length of the backend's name (a byte), the name, and the bytes.
    /// A name longer than 255 bytes is cut there; the backends' names are
    /// a word.
    pub fn new(backend: &'static str, object: &[u8]) -> Self {
        let name = backend.as_bytes();
        let name = name.get(..usize::from(u8::MAX)).unwrap_or(name);
        let mut bytes = Vec::with_capacity(1 + name.len() + object.len());
        bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(object);
        Self(bytes.into_boxed_slice())
    }

    /// Its bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for LockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockKey(")?;
        for byte in self.0.iter() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Who holds a lock, as the arbiter is told: opaque bytes the books make
/// from the client and the owner the front end names. Two requests are of
/// one owner when their tokens are equal, and of two when not. A backend
/// that names owners its own way (CephFS: a number) maps tokens to its
/// own names, one to one.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OwnerToken(Arc<[u8]>);

impl OwnerToken {
    /// The token of these bytes.
    pub fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    /// Its bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for OwnerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerToken(")?;
        for byte in self.0.iter() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Bytes `start` to `end` of a file, both in: never empty. An `end` of
/// `u64::MAX` is "to the end of the file, however long it grows". NLM's
/// length 0 and NFSv4's length of all ones are both that, made so at the
/// front end ([`Range::from_offset`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Range {
    start: u64,
    end: u64,
}

impl Range {
    /// The whole file.
    pub const WHOLE: Range = Range {
        start: 0,
        end: u64::MAX,
    };

    /// Bytes `start` to `end`, both in; `None` when `end` is before
    /// `start`.
    pub fn new(start: u64, end: u64) -> Option<Self> {
        (start <= end).then_some(Self { start, end })
    }

    /// The `length` bytes from `offset`, a length of 0 being "to the end
    /// of the file" (NLM, XNFS chapter 9, `l_len`; POSIX `fcntl`). A range
    /// that would run past the last byte is taken to the end, as Linux's
    /// lockd takes one whose end does not fit (fs/lockd/xdr4.c,
    /// `nlm4svc_set_file_lock_range`: `fl_end = OFFSET_MAX`). Ganesha's
    /// `lock_end` (src/SAL/state_lock.c) wraps instead.
    pub fn from_offset(offset: u64, length: u64) -> Self {
        let end = match length {
            0 => u64::MAX,
            length => offset.saturating_add(length - 1),
        };
        Self { start: offset, end }
    }

    /// Its first byte.
    pub fn start(self) -> u64 {
        self.start
    }

    /// Its last byte; `u64::MAX` for "to the end of the file".
    pub fn end(self) -> u64 {
        self.end
    }

    /// Whether it runs to the end of the file.
    pub fn to_end(self) -> bool {
        self.end == u64::MAX
    }

    /// Whether it and `other` have a byte in common.
    pub fn overlaps(self, other: Range) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Whether it and `other` share no byte and none lies between them:
    /// two such ranges of one owner and mode are one lock (POSIX merges
    /// them).
    pub fn touches(self, other: Range) -> bool {
        self.end.checked_add(1) == Some(other.start) || other.end.checked_add(1) == Some(self.start)
    }

    /// Whether every byte of `other` is in it.
    pub fn contains(self, other: Range) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// The bytes of it and of `other`, when they overlap or touch.
    pub fn union(self, other: Range) -> Option<Range> {
        (self.overlaps(other) || self.touches(other)).then(|| Range {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        })
    }

    /// What is left of it once `other` is taken out: the part before
    /// `other`, and the part after, either of which may be none.
    pub fn minus(self, other: Range) -> (Option<Range>, Option<Range>) {
        if !self.overlaps(other) {
            return (Some(self), None);
        }
        let before = other
            .start
            .checked_sub(1)
            .filter(|_| self.start < other.start)
            .map(|end| Range {
                start: self.start,
                end,
            });
        let after = other
            .end
            .checked_add(1)
            .filter(|_| other.end < self.end)
            .map(|start| Range {
                start,
                end: self.end,
            });
        (before, after)
    }
}

/// What a lock lets others do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Others may hold it shared too: a read lock.
    Shared,
    /// Nobody else may hold any of it: a write lock.
    Exclusive,
}

impl Mode {
    /// Whether a lock of this mode and one of `other`'s, of two owners,
    /// cannot both be held on one byte.
    pub fn conflicts(self, other: Mode) -> bool {
        self == Mode::Exclusive || other == Mode::Exclusive
    }
}

/// What is in the way of a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holder {
    /// A lock of one of this server's owners, as the arbiter knows it.
    Ours {
        owner: OwnerToken,
        range: Range,
        mode: Mode,
    },
    /// A lock of somebody the arbiter cannot name: another server's
    /// client, a process on the backend's side, or an owner of this
    /// server that the backend does not tell apart (CephFS names no
    /// owner in a conflict). The books may still find it among their
    /// own records by its range; a front end answers it either way.
    Foreign { range: Range, mode: Mode },
}

impl Holder {
    /// The range in the way.
    pub fn range(&self) -> Range {
        match self {
            Self::Ours { range, .. } | Self::Foreign { range, .. } => *range,
        }
    }

    /// The mode of the lock in the way.
    pub fn mode(&self) -> Mode {
        match self {
            Self::Ours { mode, .. } | Self::Foreign { mode, .. } => *mode,
        }
    }
}

/// What [`LockArbiter::acquire`] comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Acquired {
    /// Held, from now until it is released.
    Granted,
    /// Not held: this is in the way. Nothing was changed.
    Conflict(Holder),
}

/// Whether an arbiter's locks are still held after this server starts
/// again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Survival {
    /// Gone with the process: the books start empty and the clients
    /// reclaim in the grace period. What it asks of a backend: by the
    /// time the arbiter is handed out, the locks of an earlier run of
    /// this server are gone from it, or a reclaiming client would meet
    /// its own old lock as a foreign holder. The arbiter in memory, by
    /// being new; CephFS as Ganesha drives it, by resetting the old
    /// session at start (`ceph_start_reclaim` with `CEPH_RECLAIM_RESET`,
    /// `reclaim_reset` in main.c).
    Lost,
    /// Still held after a restart. Declared, and not served: the books
    /// refuse to start on such an arbiter. What becomes of the locks
    /// nobody reclaims has to be designed against a backend that keeps
    /// them, and the one examined (CephFS) cannot even list its locks.
    Kept,
}

/// How the books learn that a lock may have come free, for a waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wakeups {
    /// Only by the books' own releases: nobody but this server holds
    /// locks there, so nothing comes free that the books did not free.
    OwnReleases,
    /// Not told: what others free shows only when the arbiter is asked
    /// again: at a waiter's next try, and by the books at this interval
    /// for each object with a waiter (`crate::locks::offers`).
    Poll(Duration),
}

/// Locks the arbiter no longer holds, though the books never released
/// them (point 3 of the module's doc). Logged and counted by the books;
/// the locks are taken off their records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// One owner's range of one object.
    Range {
        key: LockKey,
        owner: OwnerToken,
        range: Range,
    },
    /// Every lock of this server on one object (CephFS: the inode marked
    /// `I_ERROR_FILELOCK`).
    Object { key: LockKey },
    /// Every lock of this server (the backend's session is gone). The
    /// books forget, object by object after the report, every lock they
    /// have of this arbiter: one granted between the report and the
    /// visit is forgotten though held. A grant the arbiter made before
    /// its loss and the books wrote after the report is also left open.
    /// Both are to be settled with the first backend that loses locks.
    All,
}

/// Why an arbiter did not answer a call.
#[derive(Debug, thiserror::Error)]
pub enum ArbiterError {
    /// It has no room for what the call would leave it holding, as POSIX
    /// lets `fcntl` answer ENOLCK to a lock or to an unlock that splits one.
    /// Nothing was changed.
    #[error("the lock arbiter has no room for this")]
    NoResources,
    /// It failed, and nothing was changed (the trait's contract).
    #[error("the lock arbiter failed: {0:#}")]
    Failed(anyhow::Error),
}

/// What an arbiter call answers.
pub type Answer<T> = Result<T, ArbiterError>;

/// Decides byte-range locks and holds those it grants. POSIX's rules, by
/// [`OwnerToken`]: an owner's locks replace, merge with and split its
/// own; locks of two owners conflict where they overlap and either is
/// exclusive; releasing what is not held succeeds.
///
/// The books call it for one object at a time, never twice at once for
/// one object; an arbiter may still be called for two objects at once.
///
/// An `Err` means nothing changed at the arbiter. An arbiter that cannot
/// know whether a call took effect does not return: it tries again
/// (every call is idempotent for one owner), or, if its state is gone,
/// says so by [`Revoked::All`]. With an outcome unknown the books could
/// not be made safe: a downgrade from exclusive to shared that "failed"
/// but took effect would leave an owner believing it holds exclusive
/// beside another the arbiter then grants shared. CephFS fits: an answer
/// of `ceph_ll_setlk` comes from the MDS, or the session is lost.
#[async_trait]
pub trait LockArbiter: Send + Sync {
    /// What would be in the way of `who` locking `range` of `key` in
    /// `mode`, if anything; nothing is changed. Of several, any one.
    async fn test(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
    ) -> Answer<Option<Holder>>;

    /// Lock `range` of `key` for `who` in `mode`, now or not at all:
    /// never waits for a lock to come free. `reclaim` says the lock is
    /// one the owner held before this server restarted (asked only in
    /// the grace period, by the books' leave), for an arbiter that has
    /// a use for knowing it.
    async fn acquire(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
        reclaim: bool,
    ) -> Answer<Acquired>;

    /// Unlock `range` of `key` for `who`: what it held there and nothing
    /// else, splitting a lock that runs past the range. Succeeds when
    /// nothing was held.
    async fn release(&self, key: &LockKey, who: &OwnerToken, range: Range) -> Answer<()>;

    /// What it has lost since it was last asked ([`Revoked`]), taken out
    /// of its keeping. Called by the books after each call that may have
    /// changed something, with the object still held; never waits.
    fn revoked(&self) -> Vec<Revoked>;

    /// How the books learn of a lock that came free.
    fn wakeups(&self) -> Wakeups;

    /// Whether its locks are still held after the server restarts.
    fn survives(&self) -> Survival;
}

/// The object a handle names, for locking: its key, and the arbiter
/// that decides its locks.
#[derive(Clone)]
pub struct LockObject {
    pub key: LockKey,
    pub arbiter: Arc<dyn LockArbiter>,
}

impl fmt::Debug for LockObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockObject")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// What a backend answers a lock front end: the object a handle names.
///
/// Not a method of [`super::Filesystem`], each of which is an operation
/// on storage (`tests/test_architecture.rs`). No default: a backend that
/// has not said how its objects are locked serves no lock.
pub trait Locking: Send + Sync {
    /// The object `handle` names, and its arbiter, from the handle alone:
    /// no system call, nothing held open. A handle that names nothing of
    /// the backend's is refused as the other calls refuse it (a
    /// [`super::HandleError`] in the error). Whether the object is still
    /// there, of a kind that can be locked, and the caller may lock it is
    /// the front end's to check, before or after.
    fn lock_object(&self, handle: &FileHandle) -> anyhow::Result<LockObject>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(start: u64, end: u64) -> Range {
        Range::new(start, end).unwrap()
    }

    /// Two backends' keys of the same bytes differ, and a key is its
    /// backend's name, length first, then the bytes.
    #[test]
    fn keys_of_two_backends_never_meet() {
        let local = LockKey::new("local", b"\x01\x02");
        assert_eq!(local.as_bytes(), b"\x05local\x01\x02");
        assert_ne!(LockKey::new("ceph", b"x"), LockKey::new("cephx", b""));
        assert_ne!(local, LockKey::new("other", b"\x01\x02"));
        assert_eq!(format!("{local:?}"), "LockKey(056c6f63616c0102)");
        let token = OwnerToken::new(b"\x01\xab");
        assert_eq!(format!("{token:?}"), "OwnerToken(01ab)");
    }

    /// A length of 0 runs to the end; one that would pass the last byte
    /// does too; the others end at the byte before offset + length.
    #[test]
    fn an_offset_and_length_are_a_range() {
        assert_eq!(Range::from_offset(10, 0), range(10, u64::MAX));
        assert_eq!(Range::from_offset(10, 1), range(10, 10));
        assert_eq!(Range::from_offset(10, 5), range(10, 14));
        assert_eq!(Range::from_offset(u64::MAX, 1), range(u64::MAX, u64::MAX));
        assert_eq!(
            Range::from_offset(u64::MAX - 1, 5),
            range(u64::MAX - 1, u64::MAX)
        );
        assert_eq!(Range::from_offset(0, u64::MAX), range(0, u64::MAX - 1));
        assert!(Range::from_offset(0, 0).to_end());
        assert!(!Range::from_offset(0, 9).to_end());
        assert!(Range::new(2, 1).is_none());
        assert_eq!(Range::WHOLE, Range::from_offset(0, 0));
    }

    /// Overlap, touching, containing and union, at both ends of the
    /// offsets.
    #[test]
    fn ranges_meet_where_they_share_or_border_a_byte() {
        assert!(range(0, 4).overlaps(range(4, 9)));
        assert!(!range(0, 4).overlaps(range(5, 9)));
        assert!(range(0, 4).touches(range(5, 9)));
        assert!(range(5, 9).touches(range(0, 4)));
        assert!(!range(0, 4).touches(range(6, 9)));
        assert!(!range(0, 4).touches(range(4, 9)));
        assert!(!range(0, u64::MAX).touches(range(0, 0)));
        assert!(range(u64::MAX, u64::MAX).touches(range(0, u64::MAX - 1)));
        assert!(range(0, 9).contains(range(0, 9)));
        assert!(!range(0, 9).contains(range(0, 10)));
        assert_eq!(range(0, 4).union(range(5, 9)), Some(range(0, 9)));
        assert_eq!(range(0, 4).union(range(6, 9)), None);
        assert_eq!(
            range(3, 3).union(range(0, u64::MAX)),
            Some(range(0, u64::MAX))
        );
    }

    /// Taking a range out leaves what is before it and what is after it,
    /// with no byte lost or kept at either end.
    #[test]
    fn a_range_taken_out_leaves_both_sides_whole() {
        assert_eq!(
            range(0, 9).minus(range(3, 5)),
            (Some(range(0, 2)), Some(range(6, 9)))
        );
        assert_eq!(range(0, 9).minus(range(0, 5)), (None, Some(range(6, 9))));
        assert_eq!(range(0, 9).minus(range(5, 9)), (Some(range(0, 4)), None));
        assert_eq!(range(0, 9).minus(range(0, 9)), (None, None));
        assert_eq!(range(3, 5).minus(range(0, 9)), (None, None));
        assert_eq!(range(0, 2).minus(range(3, 5)), (Some(range(0, 2)), None));
        assert_eq!(
            Range::WHOLE.minus(range(1, u64::MAX - 1)),
            (Some(range(0, 0)), Some(range(u64::MAX, u64::MAX)))
        );
        assert_eq!(Range::WHOLE.minus(range(0, u64::MAX)), (None, None));
    }

    /// Only two shared locks live together.
    #[test]
    fn only_shared_locks_share_a_byte() {
        assert!(!Mode::Shared.conflicts(Mode::Shared));
        assert!(Mode::Shared.conflicts(Mode::Exclusive));
        assert!(Mode::Exclusive.conflicts(Mode::Shared));
        assert!(Mode::Exclusive.conflicts(Mode::Exclusive));
    }
}
