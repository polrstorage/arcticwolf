//! The server's lock books: who holds what and who waits, for every front
//! end (NLM now, NFSv4 later), with no protocol type and no system call
//! (`tests/test_architecture.rs`).
//!
//! Whether a lock is free, and holding it, is the object's
//! [`LockArbiter`]'s, asked on every lock and every unlock; the rest is
//! here (`crate::fsal::locks`, points 1 to 3).
//!
//! How it holds together:
//!
//! - A call that changes the arbiter runs in a task of the books' own,
//!   which the caller awaits: a request dropped while the arbiter is
//!   asked (its connection closed) does not cancel the task, so the
//!   arbiter's answer is always written in the books. A task that panics
//!   is [`Outcome::Failed`] to its caller. Tasks in flight are bounded
//!   ([`Bounds::in_flight`]): over it, a call is refused before one is
//!   spawned.
//! - Each object has a slot with an async mutex, held across one arbiter
//!   call and the write of its answer, which is one synchronous step after
//!   the answer: two calls on one object never interleave, a record is
//!   never half written, and a slow arbiter stalls its own objects only.
//!   The map of slots and the index of clients and owners are behind
//!   synchronous mutexes, never held across an `await`, and taken after
//!   an object's, never before; no task holds two objects at once. A slot
//!   is dropped once it holds nothing and nobody else has it.
//! - A blocking request in the way of a held lock or of an earlier waiter
//!   is queued, and granted in one of two ways. Where its front end can
//!   tell its client, the lock is given to it as soon as nothing is in
//!   its way, in the order asked, and held for it until the client takes
//!   it ([`offers`], which has the one timer there can be). Where it
//!   cannot, it is granted when its client asks again and nothing is in
//!   its way (design 4.2, D3), whoever asks first; and so is an asking
//!   waiter, sooner (5 s, and dropped after 15). A waiter whose client
//!   does not ask again within [`WAITER_EXPIRY`] is dropped when its
//!   object is next looked at. A request that does not block is judged by
//!   the locks held alone, as `F_SETLK` is on Linux: it takes bytes
//!   nobody holds though somebody waits for them too.
//! - An arbiter's `Err` means nothing changed there (the trait's
//!   contract); what the books do with a release that fails is
//!   [`Released`]'s.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use tracing::warn;

use self::offers::{ASKING_LAPSE, MOST_TICKET_BYTES, Offer, Offers, Ticket, Watched};

use crate::fsal::locks::{
    Acquired, ArbiterError, Holder, LockArbiter, LockKey, LockObject, Mode, OwnerToken, Range,
    Revoked, Survival,
};
use crate::fsal::state::NotRecorded;

#[cfg(test)]
mod double;
pub mod frozen;
pub mod grace;
pub mod offers;
pub mod operator;
pub mod records;
pub mod restart;
#[cfg(test)]
mod tests;

/// How long a waiter stays queued without its client asking again: two
/// and a half times the Linux client's poll of a blocked lock, 30 s
/// (`NLMCLNT_POLL_TIMEOUT`, fs/lockd/clntproc.c), so that one late poll
/// does not lose a place.
pub const WAITER_EXPIRY: Duration = Duration::from_secs(75);

/// The most steps the search for a deadlock takes, as Linux's
/// (`MAX_DEADLK_ITERATIONS`, fs/locks.c, `posix_locks_deadlock`): a
/// longer cycle is not found, and the request waits.
pub const DEADLOCK_STEPS: usize = 10;

/// The most bytes of a client's name, and of an owner's: NLM's strings
/// and opaque objects (`LM_MAXSTRLEN`, `MAXNETOBJ_SZ`, RFC 1813 6.1) and
/// NFSv4's opaque owners (`NFS4_OPAQUE_LIMIT`) are 1024 at most.
pub const MOST_NAME_BYTES: usize = 1024;

/// The front end a client is of, so that the names of two never meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Front {
    Nlm,
    Nfs4,
}

/// A client: who state belongs to and is released together, as its
/// front end names it, without its epoch, so the same after the client
/// or the server restarts. NLM: its address and `caller_name`; NFSv4: its
/// `co_ownerid`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientName {
    front: Front,
    name: Arc<[u8]>,
}

impl ClientName {
    /// The client `name` of `front`; `None` past [`MOST_NAME_BYTES`].
    pub fn new(front: Front, name: &[u8]) -> Option<Self> {
        (name.len() <= MOST_NAME_BYTES).then(|| Self {
            front,
            name: Arc::from(name),
        })
    }

    /// The front end it is a client of.
    pub fn front(&self) -> Front {
        self.front
    }

    /// The name, as its front end gave it.
    pub fn bytes(&self) -> &[u8] {
        &self.name
    }
}

/// A client's incarnation: NLM the NSM state number its LOCKs carry,
/// NFSv4 its boot verifier. Release "older than" compares them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(pub u64);

/// An owner: a client and the bytes its front end names it by (NLM
/// `svid` and `oh`, NFSv4 the lock owner).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Owner {
    client: ClientName,
    bytes: Arc<[u8]>,
    token: OwnerToken,
}

impl Owner {
    /// The owner `bytes` of `client`; `None` past [`MOST_NAME_BYTES`].
    ///
    /// Its token is made of these alone: a version byte, the front end,
    /// and the client's name and the owner's bytes, each after its
    /// length (two bytes). A reclaiming client sends the same name and
    /// owner after a restart, so the arbiter sees the same token.
    pub fn new(client: ClientName, bytes: &[u8]) -> Option<Self> {
        let length = |part: &[u8]| u16::try_from(part.len()).ok().map(u16::to_be_bytes);
        let (name_length, bytes_length) = (length(&client.name)?, length(bytes)?);
        if bytes.len() > MOST_NAME_BYTES {
            return None;
        }
        let mut token = vec![1, client.front as u8];
        token.extend_from_slice(&name_length);
        token.extend_from_slice(&client.name);
        token.extend_from_slice(&bytes_length);
        token.extend_from_slice(bytes);
        Some(Self {
            token: OwnerToken::new(&token),
            client,
            bytes: Arc::from(bytes),
        })
    }

    pub fn client(&self) -> &ClientName {
        &self.client
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn token(&self) -> &OwnerToken {
        &self.token
    }
}

/// The file a request names, for an operator to read ([`operator`]): the
/// export it came through and the file's inode number, as the front end
/// had them when it looked at the file. Nothing is decided by it: an
/// object is told from another by its [`LockKey`] alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct File {
    /// The export's uid.
    pub export: u32,
    pub fileid: u64,
}

/// A lock asked for.
#[derive(Clone, Debug)]
pub struct Request {
    pub object: LockObject,
    pub file: File,
    pub owner: Owner,
    pub epoch: Epoch,
    pub range: Range,
    pub mode: Mode,
    /// Queue on a conflict rather than be denied.
    pub blocking: bool,
    /// A lock the owner held before the server restarted.
    pub reclaim: bool,
    /// Where the client reached the server, for its record
    /// ([`ClientRecords::record`]).
    pub contact: Contact,
    /// What its front end tells the client of a later grant with.
    pub ticket: Ticket,
}

/// Where a client reached the server, as its front end names it: opaque
/// bytes here (NLM: the server address its call came to,
/// `crate::nlm::edge::contact`). Not part of who the client is (a
/// [`ClientName`]): kept in the client's record, at most
/// [`MOST_CONTACTS`] of them, so that a restart can tell the client at
/// each address it reached (design 4.1; `records`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Contact(Arc<[u8]>);

/// The most bytes of a [`Contact`]: an IPv6 address and a byte before it.
pub const MOST_CONTACT_BYTES: usize = 32;

/// The most server addresses one client's record keeps; a lock of that
/// client by a fifth is refused (`records`).
pub const MOST_CONTACTS: usize = 4;

impl Contact {
    /// The contact `bytes`; `None` past [`MOST_CONTACT_BYTES`].
    pub fn new(bytes: &[u8]) -> Option<Self> {
        (bytes.len() <= MOST_CONTACT_BYTES).then(|| Self(Arc::from(bytes)))
    }

    /// No contact: a front end that has none to give.
    pub fn empty() -> Self {
        Self(Arc::from(&[][..]))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What is in the way, as a front end answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// One of this server's owners.
    Ours(Owner, Range, Mode),
    /// Somebody the books do not know.
    Foreign(Range, Mode),
}

/// What a lock request or a TEST comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Granted,
    /// Not granted and not queued: a request that does not block, or TEST.
    Denied(Conflict),
    /// Queued behind a lock or an earlier waiter: granted at a later ask,
    /// or before it ([`offers`]).
    Queued,
    Deadlock,
    GracePeriod,
    /// Nothing may be granted now ([`frozen`]), or not to this client, whose
    /// record cannot be written yet: to be asked for again. A reclaim that
    /// comes to this must not be refused.
    Frozen,
    /// Over a bound of the books' or the arbiter's.
    NoResources,
    /// The arbiter failed, or the task did: nothing was changed.
    Failed,
}

/// What a CANCEL comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancelled {
    /// The waiter of that owner, range and mode was queued: it is gone.
    Waiter,
    /// No such waiter, and the owner holds no lock of that mode over the
    /// whole range: nothing was asked for, or it was given up.
    Nothing,
    /// No such waiter, and the owner holds a lock of that mode over the
    /// whole range: the request was granted, at an ask or by an offer
    /// ([`offers`]), and the client may not know. Nothing is released
    /// here. NLM answers NLM4_DENIED, which makes a
    /// Linux client send UNLOCK of it (fs/lockd/clntproc.c,
    /// `nlmclnt_cancel`: -ENOLCK, then `nlmclnt_lock`'s `out_unlock`), as
    /// nfsd answers a block that is no longer waiting (fs/lockd/svclock.c,
    /// `nlmsvc_cancel_blocked`: `nlmsvc_unlink_block` nonzero).
    Held,
}

/// What an unlock or a release comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    Done,
    /// The arbiter failed: still held, owed, and tried again by the books.
    Owed,
    /// The arbiter had no room for the split it would make: still held,
    /// not owed. NLM answers NLM4_DENIED_NOLOCKS.
    NoResources,
}

impl Released {
    /// Two results as one: the worse.
    fn and(self, other: Released) -> Released {
        match (self, other) {
            (Released::Owed, _) | (_, Released::Owed) => Released::Owed,
            (Released::NoResources, _) | (_, Released::NoResources) => Released::NoResources,
            _ => Released::Done,
        }
    }
}

/// What a release that never reached the arbiter comes to, over the
/// bound of tasks or in a task that panicked: the books still have it
/// held, as for an arbiter that had no room.
const NOT_RELEASED: (Released, Released) = (Released::NoResources, Released::NoResources);

/// The books' time, which the tests set: no test sleeps.
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}

/// The books' clock in a server: the runtime's monotonic time since it
/// was made, which the grace period, the records' idle time and the
/// probe's memory of a refusal are measured on. tokio's, so that a test
/// whose runtime's time is paused moves it as it moves the timers the
/// notices and the sweep wait on.
pub struct Uptime(tokio::time::Instant);

impl Uptime {
    /// A clock at 0 now.
    pub fn starting() -> Self {
        Self(tokio::time::Instant::now())
    }
}

impl Clock for Uptime {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Whether the grace period is on (the server's: [`grace::GraceClock`]).
/// Every `now` is [`frozen::Unfrozen`]'s.
pub trait Grace: Send + Sync {
    fn in_grace(&self, now: Duration) -> bool;

    /// A reclaim of `client`'s came to [`Outcome::Frozen`]: it is still to
    /// be decided.
    fn put_off(&self, _client: &ClientName, _now: Duration) {}

    /// A reclaim of `client`'s was decided, whichever way.
    fn decided(&self, _client: &ClientName, _now: Duration) {}
}

/// Where a client is recorded before its first lock is granted (the
/// server's: [`records::DurableRecords`]).
#[async_trait]
pub trait ClientRecords: Send + Sync {
    /// Returns once `client` is recorded with `contact` among its
    /// contacts and at `epoch` or a higher one. What it returns is held by
    /// the books until the request it was asked for is in their index (or
    /// refused): while it is held, the record is not forgotten.
    async fn record(
        &self,
        client: &ClientName,
        contact: &Contact,
        epoch: Epoch,
    ) -> Result<Recorded, NotRecorded>;

    /// Whether another server may take these records over by now, so that
    /// no lock may be granted on them ([`frozen`]). Asked before each
    /// grant: answered from what is known at that moment, waiting for
    /// nothing.
    fn frozen(&self) -> bool;

    /// For how long, in all, that was so, up to now.
    fn frozen_for(&self) -> Duration;
}

/// Whether a client can be told of a restart at a contact: asked before
/// a record names that contact for that client (design D1; the server's:
/// `crate::nlm::reach`). Given to [`records::DurableRecords`] when it is
/// built, so that no protocol is named here.
#[async_trait]
pub trait Probe: Send + Sync {
    /// `Ok` when `client` answered at `contact`; `Err`, in words, when it
    /// did not, and its lock is then refused. Returns within the
    /// implementation's own bound.
    async fn probe(&self, client: &ClientName, contact: &Contact) -> Result<(), String>;

    /// Which of `recorded` a record may leave out, as no longer the
    /// server's (`records`, "Each server address"); in their order.
    /// Asked before a new contact is recorded, and waits for nothing.
    /// None, unless the front end says otherwise.
    fn gone(&self, recorded: &[Contact]) -> Vec<bool> {
        vec![false; recorded.len()]
    }
}

/// A probe every client passes: for tests of what is not the probe.
#[cfg(test)]
pub struct Reachable;

#[cfg(test)]
#[async_trait]
impl Probe for Reachable {
    async fn probe(&self, _client: &ClientName, _contact: &Contact) -> Result<(), String> {
        Ok(())
    }
}

/// What [`ClientRecords::record`] answers: held by the books until the
/// lock asked for is in their index ([`Books::knows`]), so that a record
/// is never forgotten between its write and the lock that rests on it.
pub struct Recorded {
    /// Never read: held, and dropped with this.
    _held: Option<Box<dyn Send + Sync>>,
    /// The epoch the client's record has: the highest it locked in; 0 for
    /// none known.
    epoch: Epoch,
}

impl Recorded {
    /// Nothing to hold: records that are never forgotten.
    pub fn none() -> Self {
        Self {
            _held: None,
            epoch: Epoch(0),
        }
    }

    /// `guard`, held until this is dropped, for a client recorded at
    /// `epoch`.
    pub fn holding(guard: impl Send + Sync + 'static, epoch: Epoch) -> Self {
        Self {
            _held: Some(Box::new(guard)),
            epoch,
        }
    }
}

/// The bounds of the books: over one, the answer is "no resources".
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    pub locks: usize,
    pub per_client: usize,
    pub per_object: usize,
    pub waiters: usize,
    pub clients: usize,
    pub owed: usize,
    pub in_flight: usize,
}

/// What an owner costs at most, counted with each lock and waiter (each
/// may be of an owner of its own): the client's name and the owner's
/// bytes at their longest, its token (both, their lengths, a version and
/// a front end: 6 bytes more), and the three `Arc`s' counts (16 bytes
/// each).
pub const OWNER_BYTES: usize = 2 * MOST_NAME_BYTES + (2 * MOST_NAME_BYTES + 6) + 3 * 16;
/// What one lock costs at most, beside the arbiter's range.
pub const LOCK_BYTES: usize = std::mem::size_of::<Lock>() + OWNER_BYTES;
/// What a record made by a split costs beside its owner's bytes, which
/// it shares with the other part: one for each range the arbiter may
/// hold past the books' `locks` (`Bounds::bytes`).
pub const SPLIT_BYTES: usize = std::mem::size_of::<Lock>();
/// What one waiter costs at most: its ticket and that `Arc`'s counts too.
pub const WAITER_BYTES: usize =
    std::mem::size_of::<Waiter>() + OWNER_BYTES + MOST_TICKET_BYTES + 16;
/// What one client's entry costs, beside its owners.
pub const CLIENT_BYTES: usize = std::mem::size_of::<ClientEntry>();

impl Default for Bounds {
    fn default() -> Self {
        Self {
            locks: 4096,
            per_client: 512,
            per_object: 512,
            waiters: 1024,
            clients: 256,
            owed: 256,
            in_flight: 128,
        }
    }
}

impl Bounds {
    /// The most memory the books' entries take: each lock, waiter and
    /// client at its most (an owed release is a lock still held). An
    /// UNLOCK that splits a lock adds a record past `locks`; each such
    /// split is one at the arbiter too, whose bound stops them, and the
    /// two parts share their owner's bytes. So pull request 3's budget
    /// adds `size_of::<Lock>()` for each range the arbiter may hold. And
    /// each client recorded on stable storage, as many as there may be
    /// clients ([`records::RECORD_BYTES`]; records loaded at startup past
    /// that bound are not counted: they go once they hold nothing).
    pub fn bytes(&self) -> usize {
        self.locks * LOCK_BYTES
            + self.waiters * WAITER_BYTES
            + self.clients * (CLIENT_BYTES + records::RECORD_BYTES)
    }
}

/// A lock granted, as the books keep it.
#[derive(Clone, Debug)]
struct Lock {
    owner: Owner,
    file: File,
    range: Range,
    mode: Mode,
    epoch: Epoch,
    /// When it was granted, in the books' count of grants.
    granted: u64,
    /// Granted to a waiter that has not taken it yet.
    offer: Option<Offer>,
}

/// A request queued: one owner, range and mode.
#[derive(Clone, Debug)]
struct Waiter {
    owner: Owner,
    file: File,
    range: Range,
    mode: Mode,
    epoch: Epoch,
    asked: Duration,
    ticket: Ticket,
    /// Never told of a grant: it asks again soon ([`offers`], "Two kinds
    /// of waiter").
    asking: bool,
    /// Its last ask was answered [`Outcome::Frozen`]: a client that gives
    /// up after that may say so by an UNLOCK, as one that is asking.
    put_off: bool,
}

impl Waiter {
    /// Whether its client stopped asking, at `now`.
    fn lapsed(&self, now: Duration) -> bool {
        let within = if self.asking {
            ASKING_LAPSE
        } else {
            WAITER_EXPIRY
        };
        now.saturating_sub(self.asked) >= within
    }

    /// Whether it is `owner`'s for `range` in `mode`: one at most is.
    fn is(&self, owner: &Owner, range: Range, mode: Mode) -> bool {
        self.owner == *owner && self.range == range && self.mode == mode
    }
}

/// What the books know of one object.
#[derive(Default)]
struct Record {
    locks: Vec<Lock>,
    waiters: VecDeque<Waiter>,
    /// Ranges whose release failed at the arbiter: still in `locks`.
    owed: Vec<(Owner, Range)>,
    /// The last pass ended at a waiter it could not grant for the freeze
    /// ([`frozen`]): one is due at the thaw.
    pass_due: bool,
}

impl Record {
    fn is_empty(&self) -> bool {
        self.locks.is_empty() && self.waiters.is_empty() && self.owed.is_empty()
    }

    /// Take `range` out of `owner`'s locks: how many records that adds
    /// (a split) or removes.
    fn take_out(&mut self, owner: &OwnerToken, range: Range) -> isize {
        let before = self.locks.len();
        let mut kept = Vec::with_capacity(before + 1);
        for lock in self.locks.drain(..) {
            if lock.owner.token() != owner {
                kept.push(lock);
                continue;
            }
            let (left, right) = lock.range.minus(range);
            for part in [left, right].into_iter().flatten() {
                kept.push(Lock {
                    range: part,
                    ..lock.clone()
                });
            }
        }
        self.locks = kept;
        self.locks.len() as isize - before as isize
    }
}

/// Whether the ranges `held`, in the order of their first bytes, together
/// hold every byte of `range`: no byte of it before the first, between
/// two, or after the last.
fn covered(range: Range, held: &[Range]) -> bool {
    // The first byte of `range` not yet seen to be held.
    let mut next = range.start();
    for part in held {
        if part.start() > next {
            return false;
        }
        match part.end().checked_add(1) {
            // To the end of the file: nothing is after it.
            None => return true,
            Some(after) => next = next.max(after),
        }
        if next > range.end() {
            return true;
        }
    }
    false
}

struct Slot {
    arbiter: Arc<dyn LockArbiter>,
    record: tokio::sync::Mutex<Record>,
}

/// What the books know of one client, across its objects.
#[derive(Default)]
struct ClientEntry {
    locks: usize,
    /// The highest epoch other than 0 of what it was granted or queued
    /// while the books had it ([`Books::epoch`]).
    epoch: Option<Epoch>,
    /// Its owners, with the objects each holds or waits on.
    owners: HashMap<OwnerToken, (Owner, HashSet<LockKey>)>,
}

#[derive(Default)]
struct Index {
    clients: HashMap<ClientName, ClientEntry>,
    locks: usize,
    waiters: usize,
    owed: usize,
    /// For each waiting owner, the owners in its way.
    waits_for: HashMap<OwnerToken, HashSet<OwnerToken>>,
}

impl Index {
    fn owner(&self, token: &OwnerToken) -> Option<&Owner> {
        self.clients
            .values()
            .find_map(|client| client.owners.get(token).map(|(owner, _)| owner))
    }

    fn note(&mut self, owner: &Owner, key: &LockKey, epoch: Epoch) {
        let client = self.clients.entry(owner.client.clone()).or_default();
        if epoch != Epoch(0) {
            client.epoch = client.epoch.max(Some(epoch));
        }
        let entry = client
            .owners
            .entry(owner.token.clone())
            .or_insert_with(|| (owner.clone(), HashSet::new()));
        entry.1.insert(key.clone());
    }

    /// `owner` no longer of `key`'s object when it neither holds nor waits
    /// there; no longer an owner with no object; no longer a client with
    /// no owner.
    fn untrack(&mut self, record: &Record, key: &LockKey, owner: &Owner) {
        self.unblock(record, owner.token());
        let there = record.locks.iter().any(|l| l.owner == *owner)
            || record.waiters.iter().any(|w| w.owner == *owner);
        let Some(client) = self.clients.get_mut(&owner.client) else {
            return;
        };
        if let Some((_, keys)) = client.owners.get_mut(owner.token())
            && !there
        {
            keys.remove(key);
            if keys.is_empty() {
                client.owners.remove(owner.token());
            }
        }
        if client.owners.is_empty() {
            self.clients.remove(&owner.client);
        }
    }

    /// `gone` no longer in the way of `record`'s waiters: each edge is
    /// made again at the waiter's next ask, so a cycle is found at worst a
    /// poll late, and none is found that is no longer there (Linux takes
    /// a waiter off its blocker when the blocker goes: fs/locks.c,
    /// `__locks_wake_up_blocks`).
    fn unblock(&mut self, record: &Record, gone: &OwnerToken) {
        for waiter in &record.waiters {
            if let Some(edges) = self.waits_for.get_mut(waiter.owner.token()) {
                edges.remove(gone);
            }
        }
    }

    /// Whether `from`, waiting for one of `to`, closes a cycle within
    /// [`DEADLOCK_STEPS`].
    fn deadlocks(&self, from: &OwnerToken, to: &[OwnerToken]) -> bool {
        let mut frontier: HashSet<&OwnerToken> = to.iter().collect();
        for _ in 0..DEADLOCK_STEPS {
            if frontier.contains(from) {
                return true;
            }
            frontier = frontier
                .iter()
                .filter_map(|owner| self.waits_for.get(*owner))
                .flatten()
                .collect();
            if frontier.is_empty() {
                return false;
            }
        }
        false
    }
}

/// The lock books. See the module's doc.
pub struct Books {
    bounds: Bounds,
    clock: Arc<dyn Clock>,
    grace: Arc<dyn Grace>,
    records: Arc<dyn ClientRecords>,
    offers: Arc<dyn Offers>,
    /// Themselves, for the task that asks again.
    me: Weak<Books>,
    slots: Mutex<HashMap<LockKey, Arc<Slot>>>,
    index: Mutex<Index>,
    watched: Mutex<Watched>,
    in_flight: AtomicUsize,
    granted: AtomicU64,
    revoked: AtomicU64,
}

/// Counts, for the front end's metrics and the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub locks: usize,
    pub waiters: usize,
    pub clients: usize,
    pub owed: usize,
    pub objects: usize,
    pub revoked: u64,
}

fn unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A visit of one object's slot: see [`Books::visit`]. Its record's guard
/// is taken after it, and so let go before it.
struct Visit<'a> {
    books: &'a Books,
    key: LockKey,
    slot: Arc<Slot>,
}

impl Drop for Visit<'_> {
    fn drop(&mut self) {
        self.books.tidy(&self.key, &self.slot);
    }
}

/// Gives a slot in flight back when the task ends, however it ends.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Books {
    pub fn new(
        bounds: Bounds,
        clock: Arc<dyn Clock>,
        grace: Arc<dyn Grace>,
        records: Arc<dyn ClientRecords>,
        offers: Arc<dyn Offers>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            bounds,
            clock,
            grace,
            records,
            offers,
            me: me.clone(),
            slots: Mutex::default(),
            index: Mutex::default(),
            watched: Mutex::default(),
            in_flight: AtomicUsize::new(0),
            granted: AtomicU64::new(0),
            revoked: AtomicU64::new(0),
        })
    }

    /// Refuses an arbiter whose locks outlive a restart
    /// ([`Survival::Kept`]): not served (see its doc).
    pub fn admit(arbiter: &dyn LockArbiter) -> anyhow::Result<()> {
        match arbiter.survives() {
            Survival::Lost => Ok(()),
            Survival::Kept => Err(anyhow::anyhow!(
                "The lock arbiter keeps its locks across a restart of the server, which \
                 is not served: what becomes of the locks nobody reclaims is not designed"
            )),
        }
    }

    /// Whether the grace period is on, for a front end that refuses more
    /// in it than the books do (lockd refuses UNLOCK and CANCEL too).
    pub fn in_grace(&self) -> bool {
        self.grace.in_grace(self.unfrozen().now())
    }

    /// The highest epoch other than 0 that `client` was granted or queued
    /// a request in, while it has held or waited for anything without a
    /// break; `None` when it has nothing, or only requests of epoch 0. An
    /// NLM reclaim carries state 0 (`nlmclnt_reclaim`,
    /// fs/lockd/clntproc.c) and is of the epoch of the client's record; of
    /// 0 when that has none.
    /// A front end compares a new epoch with it before
    /// [`Books::release_client`].
    pub fn epoch(&self, client: &ClientName) -> Option<Epoch> {
        unpoisoned(&self.index)
            .clients
            .get(client)
            .and_then(|entry| entry.epoch)
    }

    /// Whether `client` holds or waits for anything.
    pub fn knows(&self, client: &ClientName) -> bool {
        unpoisoned(&self.index).clients.contains_key(client)
    }

    /// Whether some client that holds or waits for anything is one `which`
    /// says. Waits for nothing: [`offers::Offers::can_tell`] may ask it.
    pub fn any_client(&self, which: impl Fn(&ClientName) -> bool) -> bool {
        unpoisoned(&self.index).clients.keys().any(which)
    }

    pub fn counts(&self) -> Counts {
        let index = unpoisoned(&self.index);
        Counts {
            locks: index.locks,
            waiters: index.waiters,
            clients: index.clients.len(),
            owed: index.owed,
            objects: unpoisoned(&self.slots).len(),
            revoked: self.revoked.load(Ordering::SeqCst),
        }
    }

    /// `work` in a task of the books' own (the module's doc); `busy` over
    /// the bound, `failed` if it panicked.
    async fn in_task<T, F>(
        self: &Arc<Self>,
        (busy, failed): (T, T),
        work: impl FnOnce(Arc<Self>) -> F,
    ) -> T
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let before = self.in_flight.fetch_add(1, Ordering::SeqCst);
        if before >= self.bounds.in_flight {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return busy;
        }
        let books = Arc::clone(self);
        let task = work(Arc::clone(self));
        let done = tokio::spawn(async move {
            let _slot = InFlight(&books.in_flight);
            task.await
        });
        done.await.unwrap_or(failed)
    }

    fn slot(&self, object: &LockObject) -> Arc<Slot> {
        let mut slots = unpoisoned(&self.slots);
        Arc::clone(slots.entry(object.key.clone()).or_insert_with(|| {
            Arc::new(Slot {
                arbiter: Arc::clone(&object.arbiter),
                record: tokio::sync::Mutex::default(),
            })
        }))
    }

    /// `object`'s slot, for one visit: dropped from the map when the
    /// visit ends however it ends (an answer, an early return, a dropped
    /// future, a panic), if it then holds nothing and nobody else has it.
    fn visit(&self, object: &LockObject) -> Visit<'_> {
        Visit {
            books: self,
            key: object.key.clone(),
            slot: self.slot(object),
        }
    }

    /// Drop `key`'s slot if it holds nothing and nobody but `visit` has it.
    fn tidy(&self, key: &LockKey, visit: &Arc<Slot>) {
        let mut slots = unpoisoned(&self.slots);
        let idle = slots.get(key).is_some_and(|slot| {
            Arc::ptr_eq(slot, visit)
                && Arc::strong_count(slot) == 2
                && slot.record.try_lock().is_ok_and(|r| r.is_empty())
        });
        if idle {
            slots.remove(key);
        }
    }

    /// What is owed on the object, tried again; and its waiters whose
    /// clients stopped asking, dropped, and their offers, withdrawn. The
    /// first thing each call that may change something does; what it
    /// frees goes to a waiter at the pass that follows.
    async fn settle(&self, key: &LockKey, slot: &Slot, record: &mut Record) {
        let now = self.clock.now();
        let expired: Vec<Waiter> = {
            let (gone, kept): (Vec<Waiter>, Vec<Waiter>) =
                record.waiters.drain(..).partition(|w| w.lapsed(now));
            record.waiters = kept.into();
            gone
        };
        for waiter in &expired {
            if waiter.asking {
                self.offers.lapsed();
            }
            self.unwait(key, record, waiter);
        }
        let owed = std::mem::take(&mut record.owed);
        {
            let mut index = unpoisoned(&self.index);
            index.owed = index.owed.saturating_sub(owed.len());
        }
        for (owner, range) in owed {
            match slot.arbiter.release(key, owner.token(), range).await {
                Ok(()) => {
                    self.written_release(key, record, &owner, range, Ok(()));
                }
                Err(_) => {
                    record.owed.push((owner, range));
                    unpoisoned(&self.index).owed += 1;
                }
            }
        }
        let past = record.expired(now);
        self.withdraw(key, slot, record, past).await;
    }

    /// The end of a visit: what the arbiter lost by itself taken off the
    /// books, and, when that or the visit `freed` something, the queue
    /// gone through ([`offers`]). Returns the losses of other objects, for
    /// [`Books::lost_elsewhere`].
    async fn finish(
        &self,
        key: &LockKey,
        slot: &Slot,
        record: &mut Record,
        freed: bool,
    ) -> Vec<Revoked> {
        let events = slot.arbiter.revoked();
        let mut later = self.lost(key, record, &events);
        if freed || !events.is_empty() {
            self.pass(key, slot, record).await;
            later.extend(self.lost(key, record, &slot.arbiter.revoked()));
        }
        later
    }

    /// `lock`, which the arbiter granted, written: numbered, in place of
    /// what its owner held of the range, and of its waiter at `at`.
    /// Returns its number.
    fn written_grant(
        &self,
        key: &LockKey,
        record: &mut Record,
        mut lock: Lock,
        at: Option<usize>,
    ) -> u64 {
        let waited = at.and_then(|at| record.waiters.remove(at));
        // Numbered with the index held, as release reads its cutoff: a
        // number below a cutoff is in every later snapshot.
        let mut index = unpoisoned(&self.index);
        let granted = self.granted.fetch_add(1, Ordering::SeqCst);
        lock.granted = granted;
        let owner = lock.owner.clone();
        let added = 1 + record.take_out(owner.token(), lock.range);
        index.note(&owner, key, lock.epoch);
        record.locks.push(lock);
        index.locks = index.locks.saturating_add_signed(added);
        if let Some(client) = index.clients.get_mut(&owner.client) {
            client.locks = client.locks.saturating_add_signed(added);
        }
        if waited.is_some() {
            index.waiters = index.waiters.saturating_sub(1);
            index.waits_for.remove(owner.token());
        }
        granted
    }

    /// `waiter`, taken out of `record`, taken out of the index.
    fn unwait(&self, key: &LockKey, record: &Record, waiter: &Waiter) {
        let mut index = unpoisoned(&self.index);
        index.waiters = index.waiters.saturating_sub(1);
        index.waits_for.remove(waiter.owner.token());
        index.untrack(record, key, &waiter.owner);
    }

    /// The arbiter's answer to a release of `range` for `owner`, written.
    fn written_release(
        &self,
        key: &LockKey,
        record: &mut Record,
        owner: &Owner,
        range: Range,
        answer: Result<(), ArbiterError>,
    ) -> Released {
        let mut index = unpoisoned(&self.index);
        match answer {
            Ok(()) => {
                let change = record.take_out(owner.token(), range);
                index.locks = index.locks.saturating_add_signed(change);
                if let Some(client) = index.clients.get_mut(&owner.client) {
                    client.locks = client.locks.saturating_add_signed(change);
                }
                index.untrack(record, key, owner);
                Released::Done
            }
            Err(ArbiterError::NoResources) => Released::NoResources,
            Err(ArbiterError::Failed(error)) => {
                warn!("A lock could not be released, and is owed: {error:#}");
                record.owed.push((owner.clone(), range));
                index.owed += 1;
                Released::Owed
            }
        }
    }

    /// What the arbiter lost by itself (point 3): logged, counted, and
    /// taken off the books. The current object's at once; another's when
    /// the task has let the current one go.
    fn lost(&self, key: &LockKey, record: &mut Record, events: &[Revoked]) -> Vec<Revoked> {
        let mut later = Vec::new();
        for event in events {
            warn!("The lock arbiter lost locks by itself: {event:?}");
            self.revoked.fetch_add(1, Ordering::SeqCst);
            let (on, owner, range) = match event {
                Revoked::Range { key, owner, range } => (Some(key), Some(owner), *range),
                Revoked::Object { key } => (Some(key), None, Range::WHOLE),
                Revoked::All => (None, None, Range::WHOLE),
            };
            if on != Some(key) {
                later.push(event.clone());
            }
            if on.is_none_or(|on| on == key) {
                self.forget(key, record, owner, range);
            }
        }
        later
    }

    /// Take `range` of `owner`'s locks (every owner's, for `None`) off the
    /// books, with nothing asked of the arbiter.
    fn forget(&self, key: &LockKey, record: &mut Record, owner: Option<&OwnerToken>, range: Range) {
        let owners: Vec<Owner> = record
            .locks
            .iter()
            .filter(|l| owner.is_none_or(|o| l.owner.token() == o))
            .map(|l| l.owner.clone())
            .collect();
        let mut index = unpoisoned(&self.index);
        for owner in owners {
            let change = record.take_out(owner.token(), range);
            index.locks = index.locks.saturating_add_signed(change);
            if let Some(client) = index.clients.get_mut(&owner.client) {
                client.locks = client.locks.saturating_add_signed(change);
            }
            index.untrack(record, key, &owner);
        }
    }

    /// Lost events of other objects than the one just let go, and of
    /// every object for [`Revoked::All`], whose limits its doc gives.
    async fn lost_elsewhere(&self, events: Vec<Revoked>, arbiter: &Arc<dyn LockArbiter>) {
        for event in events {
            let keys: Vec<(LockKey, Arc<Slot>)> = unpoisoned(&self.slots)
                .iter()
                .filter(|(key, slot)| match &event {
                    Revoked::Range { key: on, .. } | Revoked::Object { key: on } => on == *key,
                    Revoked::All => Arc::ptr_eq(&slot.arbiter, arbiter),
                })
                .map(|(key, slot)| (key.clone(), Arc::clone(slot)))
                .collect();
            for (key, slot) in keys {
                let visit = Visit {
                    books: self,
                    key,
                    slot,
                };
                let mut record = visit.slot.record.lock().await;
                let (owner, range) = match &event {
                    Revoked::Range { owner, range, .. } => (Some(owner), *range),
                    _ => (None, Range::WHOLE),
                };
                self.forget(&visit.key, &mut record, owner, range);
                // What this pass loses is the next visit's to hear of.
                self.pass(&visit.key, &visit.slot, &mut record).await;
            }
        }
    }

    /// What the arbiter named in the way, as the front end answers it: a
    /// foreign holder is one of ours where the books have one of their
    /// owners holding that range in that mode.
    fn named(&self, record: &Record, holder: &Holder) -> Conflict {
        match holder {
            Holder::Ours { owner, range, mode } => match unpoisoned(&self.index).owner(owner) {
                Some(owner) => Conflict::Ours(owner.clone(), *range, *mode),
                None => Conflict::Foreign(*range, *mode),
            },
            Holder::Foreign { range, mode } => record
                .locks
                .iter()
                .find(|l| l.mode == *mode && l.range.overlaps(*range))
                .map_or(Conflict::Foreign(*range, *mode), |l| {
                    Conflict::Ours(l.owner.clone(), *range, *mode)
                }),
        }
    }

    /// TEST: granted when nothing is in the way, else what is. Answered
    /// "grace" in the grace period (lockd: `nlmsvc_testlock`,
    /// fs/lockd/svclock.c). An offer past its time is withdrawn first: a
    /// client that only tests would be told of it for ever.
    pub async fn test(
        self: &Arc<Self>,
        object: &LockObject,
        owner: &Owner,
        range: Range,
        mode: Mode,
    ) -> Outcome {
        if self.frozen() {
            return Outcome::Frozen;
        }
        if self.in_grace() {
            return Outcome::GracePeriod;
        }
        let visit = self.visit(object);
        if self.has_expired_offer(&visit.slot).await {
            let (key, slot) = (object.key.clone(), Arc::clone(&visit.slot));
            self.in_task(((), ()), |books| async move {
                books.tend(key, slot, None).await
            })
            .await;
        }
        let record = visit.slot.record.lock().await;
        let answer = visit
            .slot
            .arbiter
            .test(&object.key, owner.token(), range, mode)
            .await;
        match answer {
            Ok(None) if self.frozen() => Outcome::Frozen,
            Ok(None) => Outcome::Granted,
            Ok(Some(holder)) => Outcome::Denied(self.named(&record, &holder)),
            Err(ArbiterError::NoResources) => Outcome::NoResources,
            Err(ArbiterError::Failed(_)) => Outcome::Failed,
        }
    }

    /// LOCK: what the request comes to. The arbiter is asked unless the
    /// books refuse first: grace (only a reclaim is taken in it, and none
    /// after it but [`Books::late_reclaim`]'s), a bound, a waiter ahead in
    /// the way of a blocking request, or a deadlock. Nothing is granted, and
    /// no grant answered, while the books are [`frozen`].
    pub async fn lock(self: &Arc<Self>, request: Request) -> Outcome {
        let reclaims = request.reclaim.then(|| request.owner.client.clone());
        let outcome = if self.frozen() {
            self.put_off(&request).await
        } else {
            match self.asked_for(request).await {
                Outcome::Granted if self.frozen() => Outcome::Frozen,
                outcome => outcome,
            }
        };
        if let Some(client) = reclaims {
            let now = self.unfrozen().now();
            match outcome {
                Outcome::Frozen => self.grace.put_off(&client, now),
                _ => self.grace.decided(&client, now),
            }
        }
        outcome
    }

    /// A front end refused a reclaim of `client`'s itself, for what it
    /// names or who asks: decided too, as the grace period goes.
    pub fn reclaim_refused(&self, client: &ClientName) {
        self.grace.decided(client, self.unfrozen().now());
    }

    async fn asked_for(self: &Arc<Self>, request: Request) -> Outcome {
        let in_grace = self.in_grace();
        if request.reclaim && !in_grace {
            return self.late_reclaim(&request).await;
        }
        if in_grace && !request.reclaim {
            return Outcome::GracePeriod;
        }
        if Books::admit(request.object.arbiter.as_ref()).is_err() {
            return Outcome::Failed;
        }
        let answers = (Outcome::NoResources, Outcome::Failed);
        self.in_task(answers, |books| async move { books.locked(request).await })
            .await
    }

    /// A reclaim after the grace period: GRANTED, changing nothing, when
    /// its owner's locks of that mode together hold every byte of the
    /// range; refused as "grace period" otherwise, as every reclaim then
    /// is.
    ///
    /// A deviation from lockd, which refuses every reclaim outside the
    /// grace period (fs/lockd/svclock.c, `nlmsvc_lock`: `reclaim &&
    /// !locks_in_grace`, v7.0). Why: the notices go on after the grace
    /// period (`crate::nlm::notify`, 15 minutes), and a notice makes the
    /// Linux client reclaim every lock it holds of this server
    /// (fs/lockd/clntlock.c, `reclaimer`: `h_granted` spliced into
    /// `h_reclaim`), those it took after the restart too. A reclaim that
    /// fails is logged ("failed to reclaim lock", clntproc.c,
    /// `nlmclnt_reclaim`) and the lock is not put back on `h_granted`, so
    /// it would never be reclaimed at the next restart: lost then, without
    /// a word. Answered here, a lock the books hold for that owner stays on
    /// the client's list, and only what was lost in the restart is logged
    /// as such. A second LOCK of a held range by its owner changes nothing
    /// (design 3), so the answer grants nothing new.
    ///
    /// Together, not one by one: what the client reclaims is one of its
    /// own locks, and its locks are not the books'. Each lock on
    /// `h_granted` is a `file_lock` of the inode (clntproc.c,
    /// `nlmclnt_locks_copy_lock`, called when the VFS copies a granted
    /// request into the inode's list; `nlmclnt_locks_release_private`
    /// takes it off when the VFS frees one), and the VFS makes one lock of
    /// two of an owner and type that touch or overlap (fs/locks.c,
    /// `posix_lock_inode`: "Make one lock yielding from the lower start
    /// address of both locks to the higher end address"; v7.0). The books
    /// keep each grant as a record of its own (`ask`: `take_out`, then a
    /// push). So two adjacent ranges taken by two LOCKs are two records
    /// here and one reclaim there, of their union.
    ///
    /// The limit that stays: a lock of the client of which the books hold
    /// only a part (one range taken before the restart and lost, an
    /// adjacent one taken after it and merged with it there) is refused
    /// whole, since NLM grants no part of a range; the part still held
    /// here is then off the client's list, and lost at the next restart.
    async fn late_reclaim(&self, request: &Request) -> Outcome {
        let Request {
            object,
            owner,
            range,
            mode,
            ..
        } = request;
        let visit = self.visit(object);
        let mut record = visit.slot.record.lock().await;
        let mut held: Vec<Range> = record
            .locks
            .iter()
            .filter(|l| l.owner == *owner && l.mode == *mode)
            .map(|l| l.range)
            .collect();
        held.sort();
        if covered(*range, &held) {
            // An offer its client says it holds is no longer one: to
            // withdraw it would take a lock the client believes in.
            for lock in &mut record.locks {
                if lock.owner == *owner && lock.range.overlaps(*range) {
                    lock.offer = None;
                }
            }
            Outcome::Granted
        } else {
            Outcome::GracePeriod
        }
    }

    async fn locked(&self, mut request: Request) -> Outcome {
        let (client, contact) = (&request.owner.client, &request.contact);
        // Over a bound its own offer is still the client's to take: it is
        // counted already.
        let over = self.over_bounds(&request.owner, None);
        if over && !self.knows(client) {
            return Outcome::NoResources;
        }
        // Held to the end, past the books' note of the lock (`ask`).
        let recorded = match self.records.record(client, contact, request.epoch).await {
            Ok(recorded) => recorded,
            Err(NotRecorded::Later(_)) => return self.put_off(&request).await,
            Err(_) if self.frozen() => return self.put_off(&request).await,
            Err(_) => return Outcome::NoResources,
        };
        // A reclaim that says no epoch is of a lock taken in the one the
        // client is recorded at (`records`, "Each client's epoch").
        if request.reclaim && request.epoch == Epoch(0) {
            request.epoch = recorded.epoch;
        }
        let object = &request.object;
        let visit = self.visit(object);
        let slot = &visit.slot;
        let mut record = slot.record.lock().await;
        self.settle(&object.key, slot, &mut record).await;
        // Before the request is decided: what is free is a waiter's first.
        self.pass(&object.key, slot, &mut record).await;
        // Asked here, with nothing waited for until the arbiter is asked.
        let outcome = if self.frozen() {
            self.put_off_on(&request, &mut record)
        } else if self.take(&request, &mut record) {
            Outcome::Granted
        } else if over {
            Outcome::NoResources
        } else {
            self.ask(&request, slot, &mut record).await
        };
        if request.blocking && matches!(outcome, Outcome::Granted | Outcome::Deadlock) {
            (self.offers).waits_no_more(&object.key, request.range, &request.owner);
        }
        // A lock in place of an exclusive one may have made it shared, and
        // a waiter gone as a deadlock was in the way of those behind it.
        let freed = matches!(outcome, Outcome::Granted | Outcome::Deadlock);
        let later = self.finish(&object.key, slot, &mut record, freed).await;
        drop(record);
        self.lost_elsewhere(later, &slot.arbiter).await;
        outcome
    }

    /// Whether a new lock of `owner` on an object holding `on_object`
    /// locks would pass a bound.
    fn over_bounds(&self, owner: &Owner, on_object: Option<usize>) -> bool {
        let index = unpoisoned(&self.index);
        let client = index.clients.get(&owner.client);
        index.locks >= self.bounds.locks
            || index.owed >= self.bounds.owed
            || client.map_or(index.clients.len() >= self.bounds.clients, |c| {
                c.locks >= self.bounds.per_client
            })
            || on_object.is_some_and(|n| n >= self.bounds.per_object)
    }

    /// Whether `request` is for exactly an offer of its owner, which is
    /// then taken: an ordinary lock, granted now. Nothing is asked of the
    /// arbiter, which granted this very request, nor of the bounds.
    fn take(&self, request: &Request, record: &mut Record) -> bool {
        let Request { owner, range, .. } = request;
        if record.owes(owner, *range) {
            return false;
        }
        let offered = record.locks.iter_mut().find(|l| {
            l.offer.is_some() && l.owner == *owner && l.range == *range && l.mode == request.mode
        });
        let Some(lock) = offered else {
            return false;
        };
        let mut index = unpoisoned(&self.index);
        lock.offer = None;
        lock.epoch = request.epoch;
        lock.granted = self.granted.fetch_add(1, Ordering::SeqCst);
        index.note(owner, &request.object.key, request.epoch);
        true
    }

    async fn ask(&self, request: &Request, slot: &Slot, record: &mut Record) -> Outcome {
        let Request {
            object,
            file,
            owner,
            epoch,
            range,
            mode,
            blocking,
            reclaim,
            contact: _,
            ticket,
        } = request;
        let now = self.clock.now();
        let same = |w: &Waiter| w.is(owner, *range, *mode);
        let at = record.waiters.iter().position(same);
        let ahead = at.unwrap_or(record.waiters.len());
        let in_way: Vec<OwnerToken> = record
            .waiters
            .iter()
            .take(ahead)
            .filter(|w| w.owner != *owner && w.range.overlaps(*range) && w.mode.conflicts(*mode))
            .map(|w| w.owner.token.clone())
            .collect();
        if let Some(at) = at
            && let Some(waiter) = record.waiters.get_mut(at)
        {
            waiter.asked = now;
            waiter.ticket = ticket.clone();
            waiter.put_off = false;
        }
        if *blocking && !in_way.is_empty() {
            return self.wait(record, request, at, in_way);
        }
        if record.owes(owner, *range) {
            return Outcome::Failed;
        }
        if self.over_bounds(owner, Some(record.locks.len())) {
            return Outcome::NoResources;
        }
        let answer = slot
            .arbiter
            .acquire(&object.key, owner.token(), *range, *mode, *reclaim)
            .await;
        match answer {
            Ok(Acquired::Granted) => {
                let lock = Lock {
                    owner: owner.clone(),
                    file: *file,
                    range: *range,
                    mode: *mode,
                    epoch: *epoch,
                    granted: 0,
                    offer: None,
                };
                self.written_grant(&object.key, record, lock, at);
                Outcome::Granted
            }
            Ok(Acquired::Conflict(holder)) if *blocking => {
                let mut in_way = in_way;
                if let Conflict::Ours(holder, ..) = self.named(record, &holder) {
                    in_way.push(holder.token);
                }
                self.wait(record, request, at, in_way)
            }
            Ok(Acquired::Conflict(holder)) => Outcome::Denied(self.named(record, &holder)),
            Err(ArbiterError::NoResources) => Outcome::NoResources,
            Err(ArbiterError::Failed(_)) => Outcome::Failed,
        }
    }

    /// Queue `request` (or keep it queued, at `at`) behind `in_way`,
    /// unless that closes a cycle or passes the bound of waiters. An asking
    /// one is answered "grace period", at each ask.
    fn wait(
        &self,
        record: &mut Record,
        request: &Request,
        at: Option<usize>,
        in_way: Vec<OwnerToken>,
    ) -> Outcome {
        let (key, owner) = (&request.object.key, &request.owner);
        let was = at.and_then(|at| record.waiters.get(at)).map(|w| w.asking);
        // Asked at each ask of an asking one, which stays what it is.
        let asking = was != Some(false) && {
            let told = record.told(owner, request.range);
            match self.offers.waits(key, request.range, owner, &told) {
                offers::Wait::NoRoom if was.is_none() => return Outcome::NoResources,
                wait => was.is_some() || wait == offers::Wait::Asking,
            }
        };
        let mut index = unpoisoned(&self.index);
        let token = request.owner.token();
        if index.deadlocks(token, &in_way) {
            if let Some(at) = at {
                record.waiters.remove(at);
                index.waiters = index.waiters.saturating_sub(1);
                index.waits_for.remove(token);
                index.untrack(record, &request.object.key, &request.owner);
            }
            return Outcome::Deadlock;
        }
        if at.is_none() {
            if index.waiters >= self.bounds.waiters {
                return Outcome::NoResources;
            }
            index.waiters += 1;
            index.note(&request.owner, &request.object.key, request.epoch);
            record.waiters.push_back(Waiter {
                owner: request.owner.clone(),
                file: request.file,
                range: request.range,
                mode: request.mode,
                epoch: request.epoch,
                asked: self.clock.now(),
                ticket: request.ticket.clone(),
                asking,
                put_off: false,
            });
            self.watch(&request.object.key, request.object.arbiter.as_ref(), asking);
        }
        index
            .waits_for
            .insert(token.clone(), in_way.into_iter().collect());
        if asking {
            Outcome::GracePeriod
        } else {
            Outcome::Queued
        }
    }

    /// UNLOCK of `range` for `owner`; and of its waiters there that ask, or
    /// were put off by a freeze: a Linux client whose wait is interrupted
    /// after "grace period" sends this, and no CANCEL
    /// (fs/lockd/clntproc.c, `nlmclnt_lock`, v7.0).
    pub async fn unlock(
        self: &Arc<Self>,
        object: &LockObject,
        owner: &Owner,
        range: Range,
    ) -> Released {
        let (object, owner) = (object.clone(), owner.clone());
        self.in_task(NOT_RELEASED, |books| async move {
            let visit = books.visit(&object);
            let slot = &visit.slot;
            let mut record = slot.record.lock().await;
            books.settle(&object.key, slot, &mut record).await;
            let given_up =
                |w: &Waiter| (w.asking || w.put_off) && w.owner == owner && range.contains(w.range);
            while let Some(at) = record.waiters.iter().position(given_up) {
                if let Some(waiter) = record.waiters.remove(at) {
                    books.unwait(&object.key, &record, &waiter);
                }
            }
            let answer = slot
                .arbiter
                .release(&object.key, owner.token(), range)
                .await;
            let released = books.written_release(&object.key, &mut record, &owner, range, answer);
            let later = books.finish(&object.key, slot, &mut record, true).await;
            drop(record);
            books.lost_elsewhere(later, &slot.arbiter).await;
            released
        })
        .await
    }

    /// CANCEL: the waiter of exactly this owner, range and mode, taken
    /// out; or, with none, whether the owner holds that range in that
    /// mode ([`Cancelled`]). Never refused: over the bound of tasks the
    /// waiter goes all the same, and those behind it are looked at on the
    /// object's next visit.
    pub async fn cancel(
        self: &Arc<Self>,
        object: &LockObject,
        owner: &Owner,
        range: Range,
        mode: Mode,
    ) -> Cancelled {
        let (on, who) = (object.clone(), owner.clone());
        let done = self.in_task((None, None), |books| async move {
            Some(books.cancelled(&on, &who, range, mode, true).await)
        });
        match done.await {
            Some(cancelled) => cancelled,
            None => self.cancelled(object, owner, range, mode, false).await,
        }
    }

    /// [`Books::cancel`], the queue gone through after it if `pass`.
    async fn cancelled(
        &self,
        object: &LockObject,
        owner: &Owner,
        range: Range,
        mode: Mode,
        pass: bool,
    ) -> Cancelled {
        let visit = self.visit(object);
        let slot = &visit.slot;
        let mut record = slot.record.lock().await;
        self.offers.waits_no_more(&object.key, range, owner);
        let at = record.waiters.iter().position(|w| w.is(owner, range, mode));
        let waiter = at.and_then(|at| record.waiters.remove(at));
        if let Some(waiter) = &waiter {
            self.unwait(&object.key, &record, waiter);
            if pass {
                let later = self.finish(&object.key, slot, &mut record, true).await;
                drop(record);
                self.lost_elsewhere(later, &slot.arbiter).await;
            }
            return Cancelled::Waiter;
        }
        let held = |l: &Lock| l.owner == *owner && l.mode == mode && l.range.contains(range);
        if record.locks.iter().any(held) {
            Cancelled::Held
        } else {
            Cancelled::Nothing
        }
    }

    /// Everything of `owner`: its locks and its waiters.
    pub async fn release_owner(self: &Arc<Self>, owner: &Owner) -> Released {
        let owner = owner.clone();
        self.in_task(NOT_RELEASED, |books| async move {
            books.release_all(owner.client(), Some(&owner), None).await
        })
        .await
    }

    /// Everything of `client` granted before this call began, or with
    /// `older_than` only what it took in an older epoch (SM_NOTIFY, a LOCK
    /// with a newer NSM state, a lease that expired, the operator); and
    /// its waiters likewise. A lock of the client granted while the
    /// release runs (on an object it has not reached, or after) is kept:
    /// it was asked for after the release was. An offer not taken is the
    /// one exception: it goes whenever it was made, as the waiter it was
    /// would have gone, since it was asked for before.
    pub async fn release_client(
        self: &Arc<Self>,
        client: &ClientName,
        older_than: Option<Epoch>,
    ) -> Released {
        let client = client.clone();
        self.in_task(NOT_RELEASED, |books| async move {
            books.release_all(&client, None, older_than).await
        })
        .await
    }

    /// The locks of `client`'s owners (of `only`, when given) granted
    /// before now, of an epoch older than `older_than`, when given, and
    /// their waiters and offers: one object at a time, all the owners' at
    /// once there, and then its queue gone through, so that what one of
    /// them gives up is not offered to the next.
    async fn release_all(
        &self,
        client: &ClientName,
        only: Option<&Owner>,
        older_than: Option<Epoch>,
    ) -> Released {
        let (cutoff, owners, slots) = {
            let index = unpoisoned(&self.index);
            let cutoff = self.granted.load(Ordering::SeqCst);
            let (owners, keys): (Vec<Owner>, Vec<&HashSet<LockKey>>) = index
                .clients
                .get(client)
                .into_iter()
                .flat_map(|entry| entry.owners.values())
                .filter(|(owner, _)| only.is_none_or(|only| only == owner))
                .map(|(owner, keys)| (owner.clone(), keys))
                .unzip();
            let keys: HashSet<&LockKey> = keys.into_iter().flatten().collect();
            let slots = unpoisoned(&self.slots);
            let mut slots: Vec<(LockKey, Arc<Slot>)> = keys
                .into_iter()
                .filter_map(|key| slots.get(key).map(|slot| (key.clone(), Arc::clone(slot))))
                .collect();
            // In one order whenever asked, as the tests rely on.
            slots.sort_by(|(one, _), (other, _)| one.cmp(other));
            (cutoff, owners, slots)
        };
        let older = |epoch: Epoch| older_than.is_none_or(|than| epoch < than);
        let goes = |l: &Lock| older(l.epoch) && (l.granted < cutoff || l.offer.is_some());
        let mut released = Released::Done;
        for (key, slot) in slots {
            let visit = Visit {
                books: self,
                key,
                slot,
            };
            let (key, slot) = (&visit.key, &visit.slot);
            let mut record = slot.record.lock().await;
            self.settle(key, slot, &mut record).await;
            for owner in &owners {
                let gone: Vec<Waiter> = record
                    .waiters
                    .iter()
                    .filter(|w| w.owner == *owner && older(w.epoch))
                    .cloned()
                    .collect();
                record
                    .waiters
                    .retain(|w| !(w.owner == *owner && older(w.epoch)));
                for waiter in &gone {
                    self.unwait(key, &record, waiter);
                }
                let mine: Vec<&Lock> = record.locks.iter().filter(|l| l.owner == *owner).collect();
                let ranges: Vec<Range> = if mine.is_empty() {
                    Vec::new()
                } else if mine.iter().all(|l| goes(l)) {
                    vec![Range::WHOLE]
                } else {
                    let going = mine.iter().filter(|l| goes(l));
                    going.map(|l| l.range).collect()
                };
                for range in ranges {
                    let answer = slot.arbiter.release(key, owner.token(), range).await;
                    let one = self.written_release(key, &mut record, owner, range, answer);
                    released = released.and(one);
                }
            }
            let later = self.finish(key, slot, &mut record, true).await;
            drop(record);
            self.lost_elsewhere(later, &slot.arbiter).await;
        }
        released
    }
}
