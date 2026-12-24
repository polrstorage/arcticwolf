//! Offers: a lock that comes free is given to the first waiter it was in
//! the way of, before that waiter's client asks again, where its front
//! end can tell the client so.
//!
//! After every change that can free something on an object, the task that
//! made it goes through the object's queue in order, the object still
//! held ([`Books::pass`]): a waiter with nothing in its way is locked at
//! the arbiter and becomes a held lock, marked offered. It is a lock in
//! every respect (conflicts, what TEST names, the bounds, a release of its
//! owner or client, the search for a deadlock). The mark ends when:
//!
//! - it is **taken**: its owner asks again for that range and mode, or
//!   the front end says the client holds it ([`Holds::Yes`]). An owner's
//!   lock of a part of it, or of the other mode, makes that part an
//!   ordinary lock and leaves the rest offered;
//! - it is **given back**: its owner unlocks it (after a CANCEL answered
//!   [`Cancelled::Held`](super::Cancelled::Held), a Linux client does);
//! - it is **withdrawn**: the front end says that the client certainly
//!   does not hold it ([`Holds::No`]); or the client has not asked for
//!   [`WAITER_EXPIRY`] since its last ask, and the front end has not said
//!   that it may hold it ([`Holds::Maybe`]). It is released at the
//!   arbiter, and the queue gone through again.
//!
//! A withdrawal for its age waits for the object's next visit, with no timer of its
//! own: a waiter behind it asks again within 30 s, a request or a TEST
//! that meets it withdraws it first, and so nobody who asks here is told of
//! it past its time. Whoever asks at the arbiter from outside never comes
//! here: for those the object is watched (below).
//!
//! # Who is not offered
//!
//! Three waiters keep their place, and are granted at their own ask once
//! nothing is in their way; nobody behind them whom they are in the way
//! of is offered past them:
//!
//! - One whose client its front end cannot tell ([`Offers::can_tell`]). A
//!   Linux client asks again every 30 s (`NLMCLNT_POLL_TIMEOUT`,
//!   fs/lockd/clntproc.c): a lock held for one that is not told would lie
//!   idle until then at every change of hands, where the next to ask
//!   takes it now.
//! - One whose range meets a lock its owner already holds (an upgrade
//!   from shared to exclusive). The arbiter would make one lock of the
//!   two, so taking the offer back would take the lock the client had
//!   before, without a word: at a withdrawal, and at a CANCEL, whose
//!   answer makes a Linux client drop the range (clntproc.c,
//!   `nlmclnt_lock`: `out_unlock`).
//! - One whose call another client that waits for the same range could take
//!   for its own ([`Offers::mistakable`]): two would hold the lock.
//!
//! # Two kinds of waiter
//!
//! One queued is *told*, or *asking* ([`Wait`]), for as long as it waits.
//! An asking one is never offered, and its client never told: it is
//! answered "grace period" at each ask, on which a Linux client asks again
//! in 5 s (clntproc.c, `nlmclnt_call`), and has its place in the queue. So
//! a lock that comes free when its turn has come lies free until its next
//! ask, and a request that blocks does not pass it. One that has not asked
//! for [`ASKING_LAPSE`] is dropped, by a visit of the object of its own
//! ([`Books::watch`]) if nobody else makes one, and the next is offered
//! the lock.
//!
//! # That a pass ends
//!
//! It goes through the queue once and asks the arbiter at most once for
//! each waiter; what it grants frees nothing. An arbiter that fails, or
//! has no room, ends it with that waiter still queued: the object's next
//! visit begins with another. What the arbiter lost meanwhile is written
//! off after it, with no second pass.
//!
//! # Watched objects
//!
//! An arbiter that is not told what others free ([`Wakeups::Poll`]) is
//! asked again at its interval for each object with a waiter or an offer
//! not taken: by one task for the books, which begins with the first
//! such object and ends with the last. With [`Wakeups::OwnReleases`]
//! there is none.
//!
//! So is, whatever its arbiter, an object with a waiter that could not be
//! offered its lock because the books are frozen (`super::frozen`): every
//! [`LAPSE_LOOK`], until the pass that offers it.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::time::Instant;
use tracing::warn;

use super::{
    Books, ClientName, Lock, Owner, Record, Slot, Visit, WAITER_EXPIRY, Waiter, unpoisoned,
};
use crate::fsal::locks::{Acquired, ArbiterError, LockArbiter, LockKey, Mode, Range, Wakeups};

/// The most bytes of a [`Ticket`]: NLM's, a server address (17) and a file
/// handle (64, `NFS3_FHSIZE`), with room.
pub const MOST_TICKET_BYTES: usize = 128;

/// How long an asking waiter keeps its place without an ask: three of a
/// Linux client's (`NLMCLNT_GRACE_WAIT`, 5 s, clntproc.c).
pub const ASKING_LAPSE: Duration = Duration::from_secs(15);

/// How often an object is looked at from then on, while one waits there.
const LAPSE_LOOK: Duration = Duration::from_secs(1);

/// The shortest interval an object is asked for again at, whatever its
/// arbiter says.
pub const SHORTEST_POLL: Duration = Duration::from_millis(100);

/// What a front end needs of a waiter's request to tell its client of the
/// grant, beside its owner, range and mode: bytes opaque here, kept with
/// the waiter from its last ask and gone with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket(Arc<[u8]>);

impl Ticket {
    /// The ticket `bytes`; `None` past [`MOST_TICKET_BYTES`].
    pub fn new(bytes: &[u8]) -> Option<Self> {
        (bytes.len() <= MOST_TICKET_BYTES).then(|| Self(Arc::from(bytes)))
    }

    /// No ticket: a front end that has none to give.
    pub fn empty() -> Self {
        Self(Arc::from(&[][..]))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// One offer, never another's: what a front end names it by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferId(u64);

/// An offer, as its front end is told of it.
#[derive(Clone, Debug)]
pub struct Offered {
    pub id: OfferId,
    pub key: LockKey,
    pub owner: Owner,
    pub range: Range,
    pub mode: Mode,
    pub ticket: Ticket,
}

/// What becomes of a request about to be queued (the module's doc, "Two
/// kinds of waiter").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Told,
    Asking,
    /// Not queued, for want of room to remember that it asks.
    NoRoom,
}

/// The front end's side of an offer. All are called with the object held:
/// they wait for nothing, and call the books from a task of their own if
/// at all.
pub trait Offers: Send + Sync {
    /// Whether `client` can be told that a lock it waits for is its own.
    /// Asked when the lock comes free, not carried by the request: what
    /// the front end has learnt since the client's last ask counts.
    fn can_tell(&self, client: &ClientName) -> bool;

    /// Whether what tells `owner` of a grant of `range` on `key` could be
    /// taken for its own by another client that waits there: `waiting` are
    /// the owners that wait for exactly that range, those of its client
    /// left out.
    fn mistakable(&self, _: &LockKey, _owner: &Owner, _: Range, _waiting: &[&Owner]) -> bool {
        false
    }

    /// What `owner`'s request for `range` on `key`, about to be queued, is.
    /// `told`: the owners of other clients that are, or are being, told of
    /// exactly that range. Asked again at each ask of an asking one.
    fn waits(&self, _: &LockKey, _: Range, _owner: &Owner, _told: &[&Owner]) -> Wait {
        Wait::Told
    }

    /// That request was granted, cancelled or refused for good.
    fn waits_no_more(&self, _: &LockKey, _: Range, _owner: &Owner) {}

    /// An asking waiter was dropped, its client no longer asking.
    fn lapsed(&self) {}

    /// `offer` was made: the client is to be told.
    fn offered(&self, offer: &Offered);
}

/// A front end that can tell no client: NLM with `[locks]
/// tell_waiters = false`, and NFSv4.0, whose clients only ask again. Every waiter
/// is granted at its own ask.
pub struct CannotTell;

impl Offers for CannotTell {
    fn can_tell(&self, _client: &ClientName) -> bool {
        false
    }

    fn offered(&self, _offer: &Offered) {}
}

/// What a front end knows of whether the client of an offer holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    /// The client said it does: the offer is taken.
    Yes,
    /// It was told and has not answered: the offer is not withdrawn.
    Maybe,
    /// It certainly does not (it said so, or no call reached it): the offer
    /// is released now, and the queue gone through. Never once a call that
    /// may have reached it went unanswered, whatever a later one is told:
    /// the client may have taken the lock at that call. The client may still
    /// ask, and then waits like any other: a front end that would not have
    /// it offered to again at once says so first ([`Offers::can_tell`]).
    No,
}

/// The mark of a lock offered and not taken.
#[derive(Clone, Copy, Debug)]
pub(super) struct Offer {
    /// When its client last asked.
    pub(super) asked: Duration,
    may_be_held: bool,
}

/// The objects asked for again at an interval.
#[derive(Default)]
pub(super) struct Watched {
    /// Whether the task runs: set and cleared with this held.
    pub(super) running: bool,
    /// When each is next due, and its interval.
    due: HashMap<LockKey, (Instant, Duration)>,
}

impl Record {
    /// Whether a release of `owner`'s that meets `range` is still owed: at
    /// its next try it would take a lock granted there now.
    pub(super) fn owes(&self, owner: &Owner, range: Range) -> bool {
        self.owed
            .iter()
            .any(|(o, r)| o == owner && r.overlaps(range))
    }

    /// The locks still offered of which `which` holds, but those whose
    /// release is already owed.
    fn offers(&self, which: impl Fn(&Lock, Offer) -> bool) -> Vec<(Owner, Range)> {
        self.locks
            .iter()
            .filter(|l| l.offer.is_some_and(|offer| which(l, offer)))
            .filter(|l| !self.owes(&l.owner, l.range))
            .map(|l| (l.owner.clone(), l.range))
            .collect()
    }

    /// The offers to withdraw at `now` for their age.
    pub(super) fn expired(&self, now: Duration) -> Vec<(Owner, Range)> {
        self.offers(|_, offer| {
            !offer.may_be_held && now.saturating_sub(offer.asked) >= WAITER_EXPIRY
        })
    }

    /// What is left of offer `id`: a lock of a part of it splits it.
    fn offered(&self, id: OfferId) -> Vec<(Owner, Range)> {
        self.offers(|lock, _| lock.granted == id.0)
    }

    /// The owners of `owner`'s other clients that a call for exactly `range`
    /// may be meant for: the told waiters, and those offered it.
    pub(super) fn told(&self, owner: &Owner, range: Range) -> Vec<&Owner> {
        let waiting = self.waiters.iter().filter(|w| !w.asking);
        let offered = self.locks.iter().filter(|l| l.offer.is_some());
        (waiting.map(|w| (&w.owner, w.range)))
            .chain(offered.map(|l| (&l.owner, l.range)))
            .filter(|(other, r)| *r == range && other.client() != owner.client())
            .map(|(other, _)| other)
            .collect()
    }

    /// Whether nothing is in the way of `waiter`, one of its own, as far
    /// as the books know: no lock of another, none of its owner's (the
    /// module's doc, "Who is not offered"), no waiter ahead of it.
    fn clear_for(&self, waiter: &Waiter) -> bool {
        let meets =
            |range: Range, mode: Mode| range.overlaps(waiter.range) && mode.conflicts(waiter.mode);
        let own = |l: &Lock| l.owner == waiter.owner && l.range.overlaps(waiter.range);
        let held = self.locks.iter().any(|l| own(l) || meets(l.range, l.mode));
        let ahead = self
            .waiters
            .iter()
            .take_while(|w| !w.is(&waiter.owner, waiter.range, waiter.mode))
            .any(|w| w.owner != waiter.owner && meets(w.range, w.mode));
        !held && !ahead && !self.owes(&waiter.owner, waiter.range)
    }
}

impl Books {
    /// The queue of `record` gone through once (the module's doc).
    /// Nothing is offered in the grace period; nor while the books are
    /// frozen, when the object is looked at again until they are not.
    pub(super) async fn pass(&self, key: &LockKey, slot: &Slot, record: &mut Record) {
        record.pass_due = false;
        if self.in_grace() {
            return;
        }
        let queue: Vec<Waiter> = record.waiters.iter().cloned().collect();
        for waiter in queue {
            if waiter.asking
                || !self.offers.can_tell(waiter.owner.client())
                || !record.clear_for(&waiter)
                || self.mistaken(key, record, &waiter.owner, waiter.range)
                || self.over_bounds(&waiter.owner, Some(record.locks.len()))
            {
                continue;
            }
            if self.frozen() {
                record.pass_due = true;
                self.watch_for(key, [(LAPSE_LOOK, LAPSE_LOOK)]);
                return;
            }
            let token = waiter.owner.token();
            let answer = slot
                .arbiter
                .acquire(key, token, waiter.range, waiter.mode, false)
                .await;
            match answer {
                Ok(Acquired::Granted) => self.offer(key, record, waiter),
                Ok(Acquired::Conflict(_)) => {}
                Err(ArbiterError::NoResources) => return,
                Err(ArbiterError::Failed(error)) => {
                    warn!("A lock that came free could not be given to its waiter: {error:#}");
                    return;
                }
            }
        }
    }

    fn mistaken(&self, key: &LockKey, record: &Record, owner: &Owner, range: Range) -> bool {
        (self.offers).mistakable(key, owner, range, &record.told(owner, range))
    }

    /// Whether `offer` could be taken for its own by another client that
    /// waits now ([`Offers::mistakable`]): asked just before it is told.
    pub async fn mistakable(&self, offer: &Offered) -> bool {
        let slot = unpoisoned(&self.slots).get(&offer.key).cloned();
        let Some(slot) = slot else {
            return false;
        };
        let record = slot.record.lock().await;
        self.mistaken(&offer.key, &record, &offer.owner, offer.range)
    }

    /// `waiter` of `record`, whom the arbiter granted its lock, made its
    /// holder; and its front end told.
    fn offer(&self, key: &LockKey, record: &mut Record, waiter: Waiter) {
        let at = record
            .waiters
            .iter()
            .position(|w| w.is(&waiter.owner, waiter.range, waiter.mode));
        let lock = Lock {
            owner: waiter.owner.clone(),
            file: waiter.file,
            range: waiter.range,
            mode: waiter.mode,
            epoch: waiter.epoch,
            granted: 0,
            offer: Some(Offer {
                asked: waiter.asked,
                may_be_held: false,
            }),
        };
        let id = OfferId(self.written_grant(key, record, lock, at));
        self.offers.offered(&Offered {
            id,
            key: key.clone(),
            owner: waiter.owner,
            range: waiter.range,
            mode: waiter.mode,
            ticket: waiter.ticket,
        });
    }

    /// `offers` of `record`, withdrawn.
    pub(super) async fn withdraw(
        &self,
        key: &LockKey,
        slot: &Slot,
        record: &mut Record,
        offers: Vec<(Owner, Range)>,
    ) {
        for (owner, range) in offers {
            let answer = slot.arbiter.release(key, owner.token(), range).await;
            self.written_release(key, record, &owner, range, answer);
        }
    }

    /// Whether an offer of `slot`'s object is past its time.
    pub(super) async fn has_expired_offer(&self, slot: &Slot) -> bool {
        let record = slot.record.lock().await;
        !record.expired(self.clock.now()).is_empty()
    }

    /// What the front end knows of the client of offer `id` on `key`'s
    /// object. `false`: there is no such offer any more (taken, given back
    /// or withdrawn), and the client must not be told of it. So a front end
    /// says [`Holds::Maybe`] before it tells the client, not after.
    pub async fn client_holds(self: &Arc<Self>, key: &LockKey, id: OfferId, holds: Holds) -> bool {
        let Some(slot) = unpoisoned(&self.slots).get(key).cloned() else {
            return false;
        };
        let visit = Visit {
            books: self,
            key: key.clone(),
            slot,
        };
        let mut record = visit.slot.record.lock().await;
        let left = record.offered(id);
        for lock in &mut record.locks {
            if left.contains(&(lock.owner.clone(), lock.range)) {
                lock.offer = lock.offer.filter(|_| holds != Holds::Yes);
                if let Some(offer) = &mut lock.offer {
                    offer.may_be_held = holds == Holds::Maybe;
                }
            }
        }
        drop(record);
        // Over the bound of tasks it stays, to be withdrawn for its age.
        if holds == Holds::No {
            let (key, slot) = (key.clone(), Arc::clone(&visit.slot));
            self.in_task(((), ()), |books| async move {
                books.tend(key, slot, Some(id)).await;
            })
            .await;
        }
        !left.is_empty()
    }

    /// A visit of `key`'s object with nothing asked: what is due there
    /// done, the queue gone through, and the object no longer watched
    /// once nobody waits there.
    /// First, what is left of offer `refused` is withdrawn.
    pub(super) async fn tend(&self, key: LockKey, slot: Arc<Slot>, refused: Option<OfferId>) {
        let visit = Visit {
            books: self,
            key,
            slot,
        };
        let (key, slot) = (&visit.key, &visit.slot);
        let mut record = slot.record.lock().await;
        self.settle(key, slot, &mut record).await;
        if let Some(id) = refused {
            let left = record.offered(id);
            self.withdraw(key, slot, &mut record, left).await;
        }
        let later = self.finish(key, slot, &mut record, true).await;
        // With the object held, as `watch` is called: no waiter comes
        // between the look and the removal.
        let nobody = record.waiters.is_empty() && record.locks.iter().all(|l| l.offer.is_none());
        let polled = matches!(slot.arbiter.wakeups(), Wakeups::Poll(_));
        let asking = record.waiters.iter().any(|w| w.asking);
        if nobody || !(polled || asking || record.pass_due) {
            unpoisoned(&self.watched).due.remove(key);
        }
        drop(record);
        self.lost_elsewhere(later, &slot.arbiter).await;
    }

    /// `key`'s object, on which somebody now waits, watched if its
    /// arbiter is one to ask again, or if that waiter is `asking`, for its
    /// lapse. Called with the object held.
    pub(super) fn watch(&self, key: &LockKey, arbiter: &dyn LockArbiter, asking: bool) {
        let poll = match arbiter.wakeups() {
            Wakeups::Poll(every) => Some(every.max(SHORTEST_POLL)).map(|every| (every, every)),
            Wakeups::OwnReleases => None,
        };
        let lapse = asking.then_some((ASKING_LAPSE, LAPSE_LOOK));
        self.watch_for(key, poll.into_iter().chain(lapse));
    }

    /// `key`'s object watched for each of `reasons`: how long until it is
    /// first due, and its interval. Called with the object held.
    fn watch_for(&self, key: &LockKey, reasons: impl IntoIterator<Item = (Duration, Duration)>) {
        let now = Instant::now();
        let mut watched = unpoisoned(&self.watched);
        for (first, every) in reasons {
            let due = (watched.due.entry(key.clone())).or_insert((now + first, every));
            *due = (due.0.min(now + first), due.1.min(every));
        }
        if watched.due.is_empty() {
            return;
        }
        if !std::mem::replace(&mut watched.running, true) {
            tokio::spawn(ask_again(self.me.clone()));
        }
    }

    /// When the next watched object is due; with none, the task is over.
    fn next_due(&self) -> Option<Instant> {
        let mut watched = unpoisoned(&self.watched);
        let next = watched.due.values().map(|(due, _)| *due).min();
        watched.running = next.is_some();
        next
    }

    /// The watched objects now due, each due again an interval from now.
    fn due_now(&self) -> Vec<LockKey> {
        let now = Instant::now();
        let mut due = Vec::new();
        for (key, (at, every)) in &mut unpoisoned(&self.watched).due {
            if *at <= now {
                *at = now + *every;
                due.push(key.clone());
            }
        }
        due
    }

    /// `key`'s slot; with none, nobody waits there and it is no longer
    /// watched (decided with the map of slots held: a waiter needs one).
    fn watched_slot(&self, key: &LockKey) -> Option<Arc<Slot>> {
        let slots = unpoisoned(&self.slots);
        let slot = slots.get(key).cloned();
        if slot.is_none() {
            unpoisoned(&self.watched).due.remove(key);
        }
        slot
    }
}

/// Asks again for each watched object as it is due, one after another,
/// until none is watched or the books are gone. Each in a task of the
/// books' own, so that a panic there does not end this one; over the bound
/// of tasks, an object waits for its next interval.
async fn ask_again(books: Weak<Books>) {
    while let Some(due) = books.upgrade().and_then(|books| books.next_due()) {
        tokio::time::sleep_until(due).await;
        let Some(books) = books.upgrade() else {
            return;
        };
        for key in books.due_now() {
            if let Some(slot) = books.watched_slot(&key) {
                books
                    .in_task(((), ()), |books| async move {
                        books.tend(key, slot, None).await
                    })
                    .await;
            }
        }
    }
}
