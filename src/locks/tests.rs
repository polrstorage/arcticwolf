//! The books' tests, each named for what it holds. Time is the books'
//! clock, which the tests move: no test sleeps. A test that waits for a
//! task has a deadline.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::double::{Call, Foreign};
use super::offers::{Offered, Wait};
use super::*;
use crate::fsal::locks::{LockObject, Wakeups};
use Mode::{Exclusive as X, Shared as S};

mod frozen;
mod offers;

#[derive(Default)]
struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// A probe that says nothing of addresses leaves out none of a record's.
#[test]
fn a_probe_leaves_out_nothing_unless_it_says_so() {
    let two = [Contact::new(b"s1").unwrap(), Contact::new(b"s2").unwrap()];
    assert_eq!(Reachable.gone(&two), [false, false]);
}

/// In grace until this second.
#[derive(Default)]
struct GraceUntil(AtomicU64);

impl Grace for GraceUntil {
    fn in_grace(&self, now: Duration) -> bool {
        now < Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// The clients recorded; and whether the books are frozen, which the test
/// says, or has the next record's write do, as it ends well or not; and
/// why nobody is recorded, `true` for not yet.
#[derive(Default)]
struct Remembered {
    clients: Mutex<Vec<ClientName>>,
    frozen: AtomicBool,
    freezes: Mutex<Option<bool>>,
    refuses: Mutex<Option<bool>>,
}

#[async_trait]
impl ClientRecords for Remembered {
    async fn record(
        &self,
        client: &ClientName,
        _contact: &Contact,
        _epoch: Epoch,
    ) -> Result<Recorded, NotRecorded> {
        if let Some(well) = self.freezes.lock().unwrap().take() {
            self.frozen.store(true, Ordering::SeqCst);
            if !well {
                return Err(anyhow::anyhow!("not written").into());
            }
        }
        match *self.refuses.lock().unwrap() {
            Some(true) => return Err(NotRecorded::Later(std::io::Error::other("away"))),
            Some(false) => return Err(anyhow::anyhow!("full").into()),
            None => {}
        }
        self.clients.lock().unwrap().push(client.clone());
        Ok(Recorded::none())
    }

    fn frozen(&self) -> bool {
        self.frozen.load(Ordering::SeqCst)
    }

    /// Not counted: [`GraceUntil`] is asked with nothing taken off.
    fn frozen_for(&self) -> Duration {
        Duration::ZERO
    }
}

/// A front end that can tell its clients, but those it is told it cannot,
/// and remembers what it was told; or none at all.
#[derive(Default)]
struct Told {
    can: bool,
    cannot: Mutex<HashSet<ClientName>>,
    heard: Mutex<Vec<Offered>>,
    /// The clients whose waiters ask, and how many of those were dropped.
    asks: Mutex<HashSet<ClientName>>,
    lapsed: Mutex<usize>,
    /// Whether a call to one could be taken by another that waits alike.
    mistaken: Mutex<bool>,
    /// No more waiters that ask are remembered.
    full: Mutex<bool>,
}

impl Offers for Told {
    fn can_tell(&self, client: &ClientName) -> bool {
        self.can && !self.cannot.lock().unwrap().contains(client)
    }

    fn offered(&self, offer: &Offered) {
        self.heard.lock().unwrap().push(offer.clone());
    }

    fn waits(&self, _: &LockKey, _: Range, owner: &Owner, _: &[&Owner]) -> Wait {
        match self.asks.lock().unwrap().contains(owner.client()) {
            true if *self.full.lock().unwrap() => Wait::NoRoom,
            true => Wait::Asking,
            false => Wait::Told,
        }
    }

    fn mistakable(&self, _: &LockKey, _: &Owner, _: Range, waiting: &[&Owner]) -> bool {
        *self.mistaken.lock().unwrap() && !waiting.is_empty()
    }

    fn lapsed(&self) {
        *self.lapsed.lock().unwrap() += 1;
    }
}

struct World {
    books: Arc<Books>,
    told: Arc<Told>,
    clock: Arc<TestClock>,
    grace: Arc<GraceUntil>,
    records: Arc<Remembered>,
    arbiter: Arc<Foreign>,
}

/// Books whose front end can tell no client, as NLM's.
fn world(bounds: Bounds) -> World {
    world_of(bounds, false)
}

/// Books whose front end can tell its clients.
fn telling(bounds: Bounds) -> World {
    world_of(bounds, true)
}

fn world_of(bounds: Bounds, can: bool) -> World {
    let told = Arc::new(Told {
        can,
        ..Told::default()
    });
    let (clock, grace) = (
        Arc::new(TestClock::default()),
        Arc::new(GraceUntil::default()),
    );
    let records = Arc::new(Remembered::default());
    let books = Books::new(
        bounds,
        clock.clone(),
        grace.clone(),
        records.clone(),
        told.clone(),
    );
    World {
        books,
        told,
        clock,
        grace,
        records,
        arbiter: Arc::new(Foreign::new()),
    }
}

impl World {
    fn object(&self, n: u8) -> LockObject {
        LockObject {
            key: LockKey::new("test", &[n]),
            arbiter: self.arbiter.clone(),
        }
    }

    fn at(&self, seconds: u64) {
        self.clock.0.store(seconds, Ordering::SeqCst);
    }

    async fn lock(
        &self,
        object: u8,
        who: &Owner,
        range: (u64, u64),
        mode: Mode,
        blocking: bool,
    ) -> Outcome {
        let request = self.request(object, who, range, mode, blocking);
        within(self.books.lock(request)).await
    }

    /// A reclaim of `range` of object 0 by `who`, in `mode`.
    async fn reclaim(&self, who: &Owner, range: (u64, u64), mode: Mode) -> Outcome {
        let mut request = self.request(0, who, range, mode, false);
        request.reclaim = true;
        within(self.books.lock(request)).await
    }

    fn request(
        &self,
        object: u8,
        who: &Owner,
        (first, last): (u64, u64),
        mode: Mode,
        blocking: bool,
    ) -> Request {
        Request {
            object: self.object(object),
            file: File {
                export: 1,
                fileid: u64::from(object),
            },
            owner: who.clone(),
            epoch: Epoch(1),
            range: Range::new(first, last).unwrap(),
            mode,
            blocking,
            reclaim: false,
            contact: Contact::empty(),
            ticket: Ticket::empty(),
        }
    }

    async fn unlock(&self, object: u8, who: &Owner, (first, last): (u64, u64)) -> Released {
        let range = Range::new(first, last).unwrap();
        within(self.books.unlock(&self.object(object), who, range)).await
    }

    async fn holds(&self, object: u8, who: &Owner, (first, last): (u64, u64), mode: Mode) -> bool {
        let range = Range::new(first, last).unwrap();
        let key = self.object(object).key;
        within(self.arbiter.holds(&key, who.token(), range, mode)).await
    }
}

fn client(name: &str) -> ClientName {
    ClientName::new(Front::Nlm, name.as_bytes()).unwrap()
}

fn owner(client_name: &str, n: u8) -> Owner {
    Owner::new(client(client_name), &[n]).unwrap()
}

const ALL: (u64, u64) = (0, u64::MAX);
const DEADLINE: Duration = Duration::from_secs(10);

/// `call`, or a failure of the test at [`DEADLINE`]: no test hangs, under
/// `make mutants` either, where a hang is a timeout.
async fn within<T>(call: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, call)
        .await
        .expect("past the test's deadline")
}

/// Blocking requests are granted in the order they came, each at its
/// client's next ask, and not ahead of a waiter before it.
#[tokio::test]
async fn waiters_are_granted_in_the_order_they_came() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    assert_eq!(w.lock(0, &a, ALL, X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &b, (0, 9), X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &c, (5, 5), X, true).await, Outcome::Queued);
    assert_eq!(w.unlock(0, &a, ALL).await, Released::Done);
    assert_eq!(
        w.lock(0, &c, (5, 5), X, true).await,
        Outcome::Queued,
        "behind b"
    );
    assert_eq!(w.lock(0, &b, (0, 9), X, true).await, Outcome::Granted);
    assert_eq!(
        w.lock(0, &c, (5, 5), X, true).await,
        Outcome::Queued,
        "b holds it"
    );
    assert_eq!(w.unlock(0, &b, ALL).await, Released::Done);
    assert_eq!(w.lock(0, &c, (5, 5), X, true).await, Outcome::Granted);
    assert_eq!(w.books.counts().waiters, 0);
}

/// A waiter ahead is in the way of a blocking request only where their
/// ranges meet.
#[tokio::test]
async fn a_waiter_ahead_is_in_the_way_only_where_it_meets_the_request() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &a, (0, 0), X, false).await;
    assert_eq!(w.lock(0, &b, (0, 0), X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &c, (5, 5), X, true).await, Outcome::Granted);
}

/// A cancelled waiter is no longer in the way of the one behind it, and
/// CANCEL names exactly one owner, range and mode.
#[tokio::test]
async fn a_cancelled_waiter_is_no_longer_in_the_way() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &a, ALL, X, false).await;
    assert_eq!(w.lock(0, &b, (0, 9), X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &c, (0, 9), S, true).await, Outcome::Queued);
    let (o, r) = (w.object(0), Range::new(0, 9).unwrap());
    let cancel = |mode| within(w.books.cancel(&o, &b, r, mode));
    assert_eq!(cancel(S).await, Cancelled::Nothing, "another mode");
    assert_eq!(cancel(X).await, Cancelled::Waiter);
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &c, (0, 9), S, true).await, Outcome::Granted);
    assert_eq!(w.books.counts().waiters, 0);
}

/// A request dropped while the arbiter is asked leaves no waiter, and
/// the lock the arbiter granted is in the books: a release of its owner
/// frees it at the arbiter.
#[tokio::test]
async fn a_request_dropped_mid_call_leaves_the_books_and_the_arbiter_agreeing() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.arbiter.gated.store(true, Ordering::SeqCst);
    let asking = w.books.lock(w.request(0, &a, ALL, X, true));
    tokio::select! {
        _ = asking => panic!("answered while held"),
        () = w.arbiter.entered.notified() => {}
        () = tokio::time::sleep(DEADLINE) => panic!("the arbiter was never asked"),
    }
    w.arbiter.gated.store(false, Ordering::SeqCst);
    w.arbiter.gate.add_permits(1);
    let settled = async {
        while w.books.counts().locks == 0 || w.books.in_flight.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(DEADLINE, settled).await.unwrap();
    assert!(w.holds(0, &a, ALL, X).await);
    assert_eq!(w.books.counts().waiters, 0);
    assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
    assert!(!w.holds(0, &a, ALL, X).await);
    assert_eq!(w.books.counts(), Counts::default());
}

/// A waiter whose client never asks again expires, and the one behind it
/// is granted at its own ask, by the clock and with no task waiting.
#[tokio::test]
async fn a_waiter_never_asked_for_again_expires_and_lets_the_next_through() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &a, ALL, X, false).await;
    w.lock(0, &b, (0, 9), X, true).await;
    w.lock(0, &c, (0, 9), X, true).await;
    w.unlock(0, &a, ALL).await;
    w.at(WAITER_EXPIRY.as_secs() - 1);
    assert_eq!(w.lock(0, &c, (0, 9), X, true).await, Outcome::Queued);
    w.at(WAITER_EXPIRY.as_secs());
    assert_eq!(w.lock(0, &c, (0, 9), X, true).await, Outcome::Granted);
    assert_eq!(w.books.counts().waiters, 0);
}

/// Two owners each waiting for what the other holds is a deadlock; a
/// cycle longer than the search's steps is not found, and waits.
#[tokio::test]
async fn a_deadlock_is_found_within_its_bound_of_steps_and_not_past_it() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    w.lock(0, &a, ALL, X, false).await;
    w.lock(1, &b, ALL, X, false).await;
    assert_eq!(w.lock(1, &a, ALL, X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Deadlock);
    assert_eq!(w.books.counts().waiters, 1);

    let w = world(Bounds::default());
    let n = DEADLOCK_STEPS as u8 + 2;
    let owners: Vec<Owner> = (0..n).map(|i| owner("ring", i)).collect();
    for (i, o) in owners.iter().enumerate() {
        w.lock(i as u8, o, ALL, X, false).await;
    }
    for (i, o) in owners.iter().enumerate().take(n as usize - 1) {
        assert_eq!(w.lock(i as u8 + 1, o, ALL, X, true).await, Outcome::Queued);
    }
    let last = owners.last().unwrap();
    // A lock given up takes its owner out of the waiters' way: no cycle
    // is found through it.
    let w2 = world(Bounds::default());
    w2.lock(0, &b, ALL, X, false).await;
    w2.lock(1, &a, ALL, X, false).await;
    assert_eq!(w2.lock(0, &a, ALL, X, true).await, Outcome::Queued);
    w2.unlock(0, &b, ALL).await;
    assert_eq!(w2.lock(1, &b, ALL, X, true).await, Outcome::Queued);
    // So does a waiter cancelled: b no longer waits for a through it.
    let (w3, h) = (world(Bounds::default()), owner("h", 1));
    w3.lock(1, &b, ALL, X, false).await;
    w3.lock(0, &h, ALL, X, false).await;
    assert_eq!(w3.lock(0, &a, ALL, X, true).await, Outcome::Queued);
    assert_eq!(w3.lock(0, &b, ALL, X, true).await, Outcome::Queued);
    let cancelled = within(w3.books.cancel(&w3.object(0), &a, Range::WHOLE, X)).await;
    assert_eq!(cancelled, Cancelled::Waiter);
    assert_eq!(w3.lock(1, &a, ALL, X, true).await, Outcome::Queued);
    // A waiter granted holds what those behind it wait for: still an edge.
    let w4 = world(Bounds::default());
    w4.lock(0, &h, ALL, X, false).await;
    w4.lock(1, &a, ALL, X, false).await;
    assert_eq!(w4.lock(0, &b, ALL, X, true).await, Outcome::Queued);
    assert_eq!(w4.lock(0, &a, ALL, X, true).await, Outcome::Queued);
    w4.unlock(0, &h, ALL).await;
    assert_eq!(w4.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    assert_eq!(w4.lock(1, &b, ALL, X, true).await, Outcome::Deadlock);
    assert_eq!(
        w.lock(0, last, ALL, X, true).await,
        Outcome::Queued,
        "past the bound"
    );
}

/// Each bound answers "no resources", and nothing is changed by it.
#[tokio::test]
async fn every_bound_answers_no_resources() {
    let one = Bounds {
        locks: 1,
        per_client: 1,
        per_object: 1,
        waiters: 1,
        clients: 1,
        owed: 1,
        in_flight: 1,
    };
    let (a, a2, b) = (owner("a", 1), owner("a", 2), owner("b", 1));
    let w = world(Bounds { locks: 9, ..one });
    w.lock(0, &a, (0, 0), X, false).await;
    assert_eq!(
        w.lock(1, &a2, (0, 0), X, false).await,
        Outcome::NoResources,
        "per client"
    );
    assert_eq!(
        w.lock(1, &b, (0, 0), X, false).await,
        Outcome::NoResources,
        "clients"
    );
    let w = world(Bounds {
        locks: 9,
        clients: 9,
        per_client: 9,
        ..one
    });
    w.lock(0, &a, (0, 0), X, false).await;
    assert_eq!(
        w.lock(0, &b, (1, 1), X, false).await,
        Outcome::NoResources,
        "per object"
    );
    let w = world(Bounds {
        locks: 9,
        clients: 9,
        per_client: 9,
        per_object: 9,
        ..one
    });
    w.lock(0, &a, (0, 0), X, false).await;
    assert_eq!(w.lock(0, &b, (0, 0), X, true).await, Outcome::Queued);
    let c = owner("c", 1);
    assert_eq!(
        w.lock(0, &c, (0, 0), X, true).await,
        Outcome::NoResources,
        "waiters"
    );
    let w = world(Bounds {
        clients: 9,
        per_client: 9,
        per_object: 9,
        ..one
    });
    w.lock(0, &a, (0, 0), X, false).await;
    assert_eq!(
        w.lock(1, &b, (0, 0), X, false).await,
        Outcome::NoResources,
        "locks"
    );
    let w = world(Bounds {
        locks: 9,
        clients: 9,
        per_client: 9,
        per_object: 9,
        ..one
    });
    w.lock(0, &a, (0, 9), X, false).await;
    w.arbiter.fail.lock().unwrap().push(Call::Release);
    assert_eq!(w.unlock(0, &a, (0, 9)).await, Released::Owed);
    assert_eq!(
        w.lock(1, &b, (0, 0), X, false).await,
        Outcome::NoResources,
        "owed"
    );
    let w = world(Bounds {
        in_flight: 0,
        ..Bounds::default()
    });
    assert_eq!(
        w.lock(0, &a, (0, 0), X, false).await,
        Outcome::NoResources,
        "in flight"
    );
    assert_eq!(
        w.unlock(0, &a, (0, 0)).await,
        Released::NoResources,
        "in flight"
    );
    assert_eq!(
        w.arbiter.calls.load(Ordering::SeqCst),
        0,
        "refused before asking"
    );
    let long = vec![0; MOST_NAME_BYTES + 1];
    assert!(ClientName::new(Front::Nlm, &long).is_none());
    assert!(Owner::new(client("a"), &long).is_none());
    assert!(Owner::new(client("a"), &long[1..]).is_some());
}

/// What the bounds cost is the sum of their entries, each at its most,
/// with an owner of the longest name and bytes for each lock and waiter,
/// and for each client its entry and its record (a name at its longest
/// and 128 bytes).
#[test]
fn the_bounds_cost_what_their_entries_do() {
    let bounds = Bounds::default();
    let owner = 1024 + 1024 + (1024 + 1024 + 6) + 48;
    let ticket = 128 + 16;
    assert_eq!(OWNER_BYTES, owner);
    assert_eq!(LOCK_BYTES, std::mem::size_of::<Lock>() + owner);
    assert_eq!(WAITER_BYTES, std::mem::size_of::<Waiter>() + owner + ticket);
    assert_eq!(records::RECORD_BYTES, 1024 + 128);
    assert_eq!(
        bounds.bytes(),
        4096 * LOCK_BYTES
            + 1024 * WAITER_BYTES
            + 256 * (std::mem::size_of::<ClientEntry>() + 1024 + 128)
    );
    let token = Owner::new(client("ab"), b"xyz").unwrap();
    assert_eq!(token.token().as_bytes(), b"\x01\x00\x00\x02ab\x00\x03xyz");
}

/// An owner that neither holds nor waits for anything is gone from the
/// books, and its client with it, whoever else holds or waits there.
#[tokio::test]
async fn a_client_holding_and_awaiting_nothing_is_gone_from_the_books() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &a, (0, 0), S, false).await;
    w.lock(0, &b, (0, 0), S, false).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.books.counts().clients, 1);
    assert_eq!(w.lock(0, &a, (0, 0), X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &c, (0, 0), X, true).await, Outcome::Queued);
    let (o, r) = (w.object(0), Range::new(0, 0).unwrap());
    assert_eq!(
        within(w.books.cancel(&o, &a, r, X)).await,
        Cancelled::Waiter
    );
    assert_eq!(w.books.counts().clients, 2);
}

/// The results of several releases are the worst of them.
#[test]
fn released_results_combine_to_the_worse() {
    use Released::{Done, NoResources, Owed};
    for (one, other, both) in [
        (Done, Done, Done),
        (Done, Owed, Owed),
        (Owed, Done, Owed),
        (Done, NoResources, NoResources),
        (NoResources, Done, NoResources),
        (NoResources, Owed, Owed),
    ] {
        assert_eq!(one.and(other), both, "{one:?} and {other:?}");
    }
}

/// A lock over one's own is counted once; an unlock of part of a lock
/// keeps the rest, which a release of the owner then frees.
#[tokio::test]
async fn a_lock_over_ones_own_counts_once_and_its_rest_is_released() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.lock(0, &a, (0, 9), S, false).await;
    w.lock(0, &a, (0, 9), X, false).await;
    assert_eq!(w.books.counts().locks, 1);
    w.unlock(0, &a, (0, 4)).await;
    assert!(w.holds(0, &a, (5, 9), X).await);
    assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
    assert!(!w.holds(0, &a, (5, 9), X).await);
}

/// Everything of an owner on an object is released by one unlock of the
/// whole file: never split at the arbiter (where the three are one
/// range), so never refused for room.
#[tokio::test]
async fn a_release_of_all_of_an_owner_is_one_unlock_of_the_whole_file() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    let small = Arc::new(crate::fsal::locks::memory::MemoryArbiter::bounded(1));
    let object = LockObject {
        key: LockKey::new("test", b"small"),
        arbiter: small.clone(),
    };
    for range in [(3, 5), (0, 2), (6, 9)] {
        let mut request = w.request(0, &a, range, X, false);
        request.object = object.clone();
        assert_eq!(within(w.books.lock(request)).await, Outcome::Granted);
    }
    assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
    assert_eq!(small.ranges(), 0);
}

/// Release of an owner that only waits takes its waiter out of the books,
/// and its client with it; another's waiter stays.
#[tokio::test]
async fn release_of_a_waiting_owner_takes_it_and_only_it_off_the_books() {
    let w = world(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &b, (0, 0), X, false).await;
    w.lock(0, &a, (0, 0), X, true).await;
    w.lock(0, &c, (0, 0), X, true).await;
    assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
    assert_eq!((w.books.counts().clients, w.books.counts().waiters), (2, 1));
}

/// Release of a waiting owner ends its wait in the search for a deadlock
/// too, with another waiter behind it or none: the count of waiters
/// alone cannot tell whose wait was taken out.
#[tokio::test]
async fn release_of_a_waiting_owner_ends_its_wait_and_no_others() {
    for behind in [false, true] {
        let w = world(Bounds::default());
        let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
        w.lock(0, &b, ALL, X, false).await;
        assert_eq!(w.lock(0, &a, ALL, X, true).await, Outcome::Queued);
        if behind {
            assert_eq!(w.lock(0, &c, ALL, X, true).await, Outcome::Queued);
        }
        assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
        assert_eq!(w.books.counts().waiters, usize::from(behind));
        // a waits for b no more: b waiting for what a holds closes no
        // cycle.
        assert_eq!(w.lock(1, &a, ALL, X, false).await, Outcome::Granted);
        let waits = w.lock(1, &b, ALL, X, true).await;
        assert_eq!(waits, Outcome::Queued, "another behind: {behind}");
    }
}

/// Release of an owner frees its locks everywhere and its waiters; the
/// arbiter holds none of them after.
#[tokio::test]
async fn release_of_an_owner_frees_every_lock_and_waiter_of_it() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("a", 2));
    w.lock(0, &a, (0, 9), X, false).await;
    w.lock(1, &a, (5, 5), S, false).await;
    w.lock(2, &b, ALL, X, false).await;
    w.lock(2, &a, ALL, X, true).await;
    let c = owner("c", 1);
    w.lock(2, &c, ALL, X, true).await;
    assert_eq!(within(w.books.release_owner(&a)).await, Released::Done);
    assert!(!w.holds(0, &a, (0, 9), X).await && !w.holds(1, &a, (5, 5), S).await);
    assert!(w.holds(2, &b, ALL, X).await);
    assert_eq!(w.lock(2, &c, ALL, X, true).await, Outcome::Queued);
    assert_eq!(
        w.books.counts().waiters,
        1,
        "c's waiter stays, and is found"
    );
    assert_eq!(w.books.counts().locks, 1);
}

/// Release of a client frees every lock of its owners at the arbiter,
/// and the client is gone from the books; another client's stay.
#[tokio::test]
async fn release_of_a_client_frees_every_owner_of_it_and_no_other() {
    let w = world(Bounds::default());
    let (a1, a2, b) = (owner("a", 1), owner("a", 2), owner("b", 1));
    w.lock(0, &a1, (0, 0), X, false).await;
    w.lock(1, &a2, (0, 0), X, false).await;
    w.lock(2, &b, (0, 0), X, false).await;
    assert_eq!(
        within(w.books.release_client(&client("a"), None)).await,
        Released::Done
    );
    assert!(!w.holds(0, &a1, (0, 0), X).await && !w.holds(1, &a2, (0, 0), X).await);
    assert!(w.holds(2, &b, (0, 0), X).await);
    assert_eq!((w.books.counts().clients, w.books.counts().locks), (1, 1));
}

/// Release of a client older than an epoch frees what it took in older
/// epochs only, its newer locks staying, at the arbiter too.
#[tokio::test]
async fn release_of_a_client_older_than_an_epoch_keeps_its_newer_locks() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.lock(0, &a, (0, 4), X, false).await;
    let mut newer = w.request(0, &a, (10, 14), X, false);
    newer.epoch = Epoch(2);
    assert_eq!(within(w.books.lock(newer)).await, Outcome::Granted);
    let a_client = client("a");
    let release = w.books.release_client(&a_client, Some(Epoch(2)));
    let released = within(release).await;
    assert_eq!(released, Released::Done);
    assert!(!w.holds(0, &a, (0, 4), X).await);
    assert!(w.holds(0, &a, (10, 14), X).await);
    assert_eq!(w.books.counts().locks, 1);
}

/// A lock of the client granted while its release runs is kept, on an
/// object the release has not reached and on one it is at: the release
/// ends with nothing of the client granted before it began.
#[tokio::test]
async fn a_lock_granted_while_its_clients_release_runs_is_kept() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.lock(0, &a, (0, 0), X, false).await;
    w.lock(1, &a, (0, 0), X, false).await;
    w.arbiter.gated.store(true, Ordering::SeqCst);
    let books = w.books.clone();
    let releasing = tokio::spawn(async move { books.release_client(&client("a"), None).await });
    let entered = tokio::time::timeout(DEADLINE, w.arbiter.entered.notified()).await;
    entered.expect("the release never asked the arbiter");
    w.arbiter.gated.store(false, Ordering::SeqCst);
    let during: Vec<_> = (0..2)
        .map(|object| {
            let (books, request) = (w.books.clone(), w.request(object, &a, (5, 5), X, false));
            tokio::spawn(async move { books.lock(request).await })
        })
        .collect();
    let one_granted = async {
        while w.books.counts().locks < 3 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(DEADLINE, one_granted).await.unwrap();
    w.arbiter.gate.add_permits(1);
    let released = tokio::time::timeout(DEADLINE, releasing).await.unwrap();
    assert_eq!(released.unwrap(), Released::Done);
    for lock in during {
        let granted = tokio::time::timeout(DEADLINE, lock).await.unwrap();
        assert_eq!(granted.unwrap(), Outcome::Granted);
    }
    for object in 0..2 {
        assert!(!w.holds(object, &a, (0, 0), X).await, "{object}");
        assert!(w.holds(object, &a, (5, 5), X).await, "{object}");
    }
}

/// In the grace period only a reclaim is granted, and TEST is answered
/// grace; after it a reclaim is refused.
#[tokio::test]
async fn in_grace_only_a_reclaim_is_granted_and_after_it_none() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.grace.0.store(45, Ordering::SeqCst);
    assert!(w.books.in_grace());
    assert_eq!(w.lock(0, &a, (0, 0), X, false).await, Outcome::GracePeriod);
    let range = Range::new(0, 0).unwrap();
    assert_eq!(
        within(w.books.test(&w.object(0), &a, range, X)).await,
        Outcome::GracePeriod
    );
    let mut reclaim = w.request(0, &a, (0, 0), X, false);
    reclaim.reclaim = true;
    assert_eq!(
        within(w.books.lock(reclaim.clone())).await,
        Outcome::Granted
    );
    w.at(45);
    assert!(!w.books.in_grace());
    reclaim.object = w.object(1);
    assert_eq!(within(w.books.lock(reclaim)).await, Outcome::GracePeriod);
    assert_eq!(w.lock(1, &a, (0, 0), X, false).await, Outcome::Granted);
}

/// Change A: after the grace period a reclaim of a range its owner holds
/// in that mode is granted and changes nothing; one of a range it holds
/// only in part, in the other mode, or another owner's, is refused.
#[tokio::test]
async fn a_late_reclaim_of_what_its_owner_holds_is_granted() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    assert_eq!(w.lock(0, &a, (0, 9), X, false).await, Outcome::Granted);
    let reclaim = |who: &Owner, range: (u64, u64), mode: Mode| {
        let mut request = w.request(0, who, range, mode, false);
        request.reclaim = true;
        request
    };
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    assert_eq!(
        within(w.books.lock(reclaim(&a, (0, 9), X))).await,
        Outcome::Granted
    );
    assert_eq!(
        within(w.books.lock(reclaim(&a, (2, 3), X))).await,
        Outcome::Granted
    );
    assert_eq!(
        w.arbiter.calls.load(Ordering::SeqCst),
        calls,
        "nothing asked of the arbiter"
    );
    for (who, range, mode) in [(&a, (0, 10), X), (&a, (0, 9), S), (&b, (0, 9), X)] {
        assert_eq!(
            within(w.books.lock(reclaim(who, range, mode))).await,
            Outcome::GracePeriod,
            "{range:?} {mode:?}"
        );
    }
    assert_eq!(w.books.counts().locks, 1);
}

/// Change A: two adjacent ranges taken by two LOCKs are two records in
/// the books and one lock in a Linux client, which reclaims their union
/// (fs/locks.c, `posix_lock_inode`): granted, and any part of it, with
/// nothing asked of the arbiter and nothing changed.
#[tokio::test]
async fn a_late_reclaim_of_two_adjacent_locks_is_granted() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    assert_eq!(w.lock(0, &a, (0, 99), X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &a, (100, 199), X, false).await, Outcome::Granted);
    assert_eq!(w.books.counts().locks, 2, "two records, not merged");
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    for range in [(0, 199), (50, 149), (99, 100), (0, 99), (100, 199)] {
        assert_eq!(w.reclaim(&a, range, X).await, Outcome::Granted, "{range:?}");
    }
    assert_eq!(w.arbiter.calls.load(Ordering::SeqCst), calls);
    assert_eq!(w.books.counts().locks, 2);
    // Up to the end of the file, in two records and in one.
    assert_eq!(
        w.lock(0, &a, (200, u64::MAX), X, false).await,
        Outcome::Granted
    );
    assert_eq!(w.reclaim(&a, ALL, X).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (150, u64::MAX), X).await, Outcome::Granted);
    assert_eq!(
        w.reclaim(&owner("b", 1), ALL, X).await,
        Outcome::GracePeriod
    );
}

/// Change A: three ranges with a byte between the first two that the
/// owner does not hold: a reclaim across the gap is refused, one of the
/// two that touch is granted.
#[tokio::test]
async fn a_late_reclaim_over_a_gap_is_refused() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    for range in [(0, 99), (101, 199), (200, 299)] {
        assert_eq!(w.lock(0, &a, range, X, false).await, Outcome::Granted);
    }
    for range in [(0, 299), (0, 199), (99, 101), (100, 100)] {
        let refused = w.reclaim(&a, range, X).await;
        assert_eq!(refused, Outcome::GracePeriod, "{range:?}");
    }
    assert_eq!(w.reclaim(&a, (101, 299), X).await, Outcome::Granted);
    // The byte between them held by another owner does not close the gap.
    let b = owner("b", 1);
    assert_eq!(w.lock(0, &b, (100, 100), X, false).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (0, 299), X).await, Outcome::GracePeriod);
}

/// Change A: a union the owner holds partly in the other mode is refused
/// in either mode; each part is granted in its own.
#[tokio::test]
async fn a_late_reclaim_held_partly_in_the_other_mode_is_refused() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    assert_eq!(w.lock(0, &a, (0, 99), X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &a, (100, 199), S, false).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (0, 199), X).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, (0, 199), S).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, (0, 99), X).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (100, 199), S).await, Outcome::Granted);
}

/// Change A: a range one byte past what the owner holds, at either end,
/// is refused; with no lock at all, every reclaim is.
#[tokio::test]
async fn a_late_reclaim_one_byte_past_what_is_held_is_refused() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    assert_eq!(w.reclaim(&a, (10, 199), X).await, Outcome::GracePeriod);
    assert_eq!(w.lock(0, &a, (10, 99), X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &a, (100, 199), X, false).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (10, 199), X).await, Outcome::Granted);
    assert_eq!(w.reclaim(&a, (10, 200), X).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, (9, 199), X).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, (200, 200), X).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, (10, u64::MAX), X).await, Outcome::GracePeriod);
}

/// A lock the arbiter loses by itself is logged, counted and taken off
/// the books, on the object asked and on another.
#[tokio::test]
async fn a_lock_the_arbiter_loses_is_counted_and_off_the_books() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    w.lock(0, &a, (0, 9), X, false).await;
    w.lock(1, &a, (0, 9), X, false).await;
    w.lock(1, &b, (20, 20), X, false).await;
    let key = w.object(1).key;
    w.arbiter
        .lose(&key, a.token(), Range::new(0, 9).unwrap(), true)
        .await;
    assert_eq!(w.lock(0, &b, (20, 20), X, false).await, Outcome::Granted);
    let counts = w.books.counts();
    assert_eq!(
        (counts.revoked, counts.locks),
        (1, 3),
        "b's lock of 1 stays"
    );
    // Object 0's lock of a is still in the books: named when in the way.
    w.arbiter.anonymous.store(true, Ordering::SeqCst);
    let r = Range::new(0, 9).unwrap();
    let ours = Outcome::Denied(Conflict::Ours(a.clone(), r, X));
    assert_eq!(w.lock(0, &b, (5, 5), X, false).await, ours);
}

/// A release that fails at the arbiter is still held, owed, and tried
/// again before the object's next call; one refused for room is still
/// held and not owed.
#[tokio::test]
async fn a_failed_release_is_owed_and_tried_again_and_one_refused_is_held() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    w.lock(0, &a, (0, 9), X, false).await;
    w.arbiter.fail.lock().unwrap().push(Call::Release);
    assert_eq!(w.unlock(0, &a, (0, 9)).await, Released::Owed);
    assert!(w.holds(0, &a, (0, 9), X).await);
    assert_eq!(w.books.counts().owed, 1);
    assert_eq!(w.lock(0, &b, (0, 9), X, false).await, Outcome::Granted);
    assert_eq!(w.books.counts().owed, 0);

    let w = world(Bounds::default());
    let small = Arc::new(crate::fsal::locks::memory::MemoryArbiter::bounded(1));
    let object = LockObject {
        key: LockKey::new("test", b"small"),
        arbiter: small,
    };
    let mut request = w.request(0, &a, (0, 9), X, false);
    request.object = object.clone();
    within(w.books.lock(request)).await;
    let middle = Range::new(4, 4).unwrap();
    assert_eq!(
        within(w.books.unlock(&object, &a, middle)).await,
        Released::NoResources
    );
    assert_eq!((w.books.counts().owed, w.books.counts().locks), (0, 1));
}

/// An owed release stays owed until the arbiter answers it done: a retry
/// refused for room leaves it owed, and the next one frees it.
#[tokio::test]
async fn an_owed_release_stays_owed_until_the_arbiter_takes_it() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    w.lock(0, &a, (0, 9), X, false).await;
    w.arbiter.fail.lock().unwrap().push(Call::Release);
    assert_eq!(w.unlock(0, &a, (0, 9)).await, Released::Owed);
    w.arbiter.refuse.lock().unwrap().push(Call::Release);
    w.lock(0, &b, (20, 20), X, false).await;
    assert_eq!(w.books.counts().owed, 1, "refused for room: still owed");
    w.lock(0, &b, (30, 30), X, false).await;
    assert_eq!(w.books.counts().owed, 0);
    assert!(!w.holds(0, &a, (0, 9), X).await);
}

/// Nothing is granted to an owner over its own release still owed there:
/// the release's next try would take the new lock with it.
#[tokio::test]
async fn nothing_is_granted_over_ones_own_owed_release() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.lock(0, &a, (0, 9), X, false).await;
    *w.arbiter.fail.lock().unwrap() = vec![Call::Release; 3];
    assert_eq!(w.unlock(0, &a, (0, 9)).await, Released::Owed);
    let b = owner("b", 1);
    let other = w.lock(0, &b, (5, 5), X, false).await;
    assert!(matches!(other, Outcome::Denied(_)), "another's: asked");
    assert_eq!(w.lock(0, &a, (5, 5), X, false).await, Outcome::Failed);
    assert_eq!(w.lock(0, &a, (5, 5), X, false).await, Outcome::Granted);
    assert!(w.holds(0, &a, (5, 5), X).await);
    assert!(!w.holds(0, &a, (0, 4), X).await);
}

/// A TEST dropped while the arbiter is asked leaves no slot behind.
#[tokio::test]
async fn a_test_dropped_mid_call_leaves_no_slot() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.arbiter.gated.store(true, Ordering::SeqCst);
    let range = Range::new(0, 0).unwrap();
    let object = w.object(0);
    tokio::select! {
        _ = w.books.test(&object, &a, range, X) => panic!("answered while held"),
        () = w.arbiter.entered.notified() => {}
        () = tokio::time::sleep(DEADLINE) => panic!("the arbiter was never asked"),
    }
    assert_eq!(w.books.counts().objects, 0);
}

/// An acquire that fails changes nothing, and a panic in the task is
/// answered failed; the books are as they were.
#[tokio::test]
async fn a_failed_or_panicking_call_changes_nothing() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.arbiter.fail.lock().unwrap().push(Call::Acquire);
    assert_eq!(w.lock(0, &a, (0, 0), X, false).await, Outcome::Failed);
    *w.arbiter.panic_on.lock().unwrap() = Some(Call::Acquire);
    assert_eq!(w.lock(0, &a, (0, 0), X, false).await, Outcome::Failed);
    assert!(!w.holds(0, &a, (0, 0), X).await);
    assert_eq!(w.books.counts().locks, 0);
    assert_eq!(w.books.in_flight.load(Ordering::SeqCst), 0);
}

/// A holder from outside is foreign; one the arbiter does not name is
/// named as ours where the books have that range held.
#[tokio::test]
async fn a_foreign_holder_is_named_ours_only_where_the_books_have_it() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    let r = Range::new(0, 9).unwrap();
    w.arbiter
        .outside
        .lock()
        .unwrap()
        .push((w.object(0).key, r, X));
    let denied = Outcome::Denied(Conflict::Foreign(r, X));
    assert_eq!(w.lock(0, &a, (5, 5), S, false).await, denied);
    w.arbiter.anonymous.store(true, Ordering::SeqCst);
    w.lock(1, &a, (0, 9), X, false).await;
    let ours = Outcome::Denied(Conflict::Ours(a.clone(), r, X));
    assert_eq!(w.lock(1, &b, (3, 3), X, false).await, ours);
    assert_eq!(within(w.books.test(&w.object(1), &b, r, S)).await, ours);
    let far = Range::new(50, 50).unwrap();
    w.arbiter
        .outside
        .lock()
        .unwrap()
        .push((w.object(1).key, far, X));
    let foreign = Outcome::Denied(Conflict::Foreign(far, X));
    assert_eq!(w.lock(1, &b, (50, 50), X, false).await, foreign);
    w.unlock(1, &a, (0, 4)).await;
    let left = Range::new(0, 4).unwrap();
    w.arbiter
        .outside
        .lock()
        .unwrap()
        .push((w.object(1).key, left, X));
    let foreign = Outcome::Denied(Conflict::Foreign(left, X));
    assert_eq!(w.lock(1, &b, (2, 2), X, false).await, foreign);
}

/// An arbiter whose locks outlive a restart is refused, with words that
/// say why, and its locks are never asked for.
#[tokio::test]
async fn an_arbiter_that_keeps_its_locks_across_a_restart_is_refused() {
    let w = world(Bounds::default());
    *w.arbiter.survival.lock().unwrap() = Survival::Kept;
    let refused = Books::admit(w.arbiter.as_ref()).unwrap_err().to_string();
    assert!(refused.contains("not served"), "{refused}");
    assert_eq!(
        w.lock(0, &owner("a", 1), (0, 0), X, false).await,
        Outcome::Failed
    );
    assert_eq!(w.arbiter.calls.load(Ordering::SeqCst), 0);
}

/// One client and owner make one token whenever made; another front end,
/// client or owner makes another.
#[test]
fn an_owners_token_is_its_names_alone() {
    let token = |front, name: &str, bytes: &[u8]| {
        Owner::new(ClientName::new(front, name.as_bytes()).unwrap(), bytes)
            .unwrap()
            .token()
            .clone()
    };
    assert_eq!(token(Front::Nlm, "a", b"1"), token(Front::Nlm, "a", b"1"));
    assert_ne!(token(Front::Nlm, "a", b"1"), token(Front::Nfs4, "a", b"1"));
    assert_ne!(token(Front::Nlm, "a1", b""), token(Front::Nlm, "a", b"1"));
    let owner = Owner::new(client("a"), b"7@host").unwrap();
    assert_eq!(
        (owner.client(), owner.bytes()),
        (&client("a"), &b"7@host"[..])
    );
}

/// CANCEL with no waiter left says whether the owner holds what it asked
/// for: `Held` for a request granted at its last ask (the client may not
/// have seen that answer), `Nothing` for another mode, a range it does
/// not hold whole, or another owner.
#[tokio::test]
async fn a_cancel_after_the_grant_says_the_lock_is_held() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    w.lock(0, &a, ALL, X, false).await;
    assert_eq!(w.lock(0, &b, (0, 9), X, true).await, Outcome::Queued);
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &b, (0, 9), X, true).await, Outcome::Granted);
    async fn cancelled(w: &World, who: &Owner, (first, last): (u64, u64), mode: Mode) -> Cancelled {
        let range = Range::new(first, last).unwrap();
        within(w.books.cancel(&w.object(0), who, range, mode)).await
    }
    assert_eq!(cancelled(&w, &b, (0, 9), X).await, Cancelled::Held);
    assert_eq!(
        cancelled(&w, &b, (2, 3), X).await,
        Cancelled::Held,
        "inside it"
    );
    assert_eq!(cancelled(&w, &b, (0, 9), S).await, Cancelled::Nothing);
    assert_eq!(cancelled(&w, &b, (0, 10), X).await, Cancelled::Nothing);
    assert_eq!(cancelled(&w, &a, (0, 9), X).await, Cancelled::Nothing);
    assert_eq!(w.books.counts().locks, 1, "a cancel releases nothing");
}

/// A client's epoch is the highest other than 0 it was granted or queued
/// in, and is forgotten with the last of what it held: epoch 0 (a
/// reclaim) is never one, and a lower one after a higher does not lower
/// it.
#[tokio::test]
async fn a_clients_epoch_is_its_highest_but_zero() {
    let w = world(Bounds::default());
    let (a, b) = (owner("a", 1), owner("b", 1));
    let at = |object, who: &Owner, range, epoch, blocking| {
        let mut request = w.request(object, who, range, X, blocking);
        request.epoch = Epoch(epoch);
        within(w.books.lock(request))
    };
    let client = a.client().clone();
    assert_eq!(w.books.epoch(&client), None);
    assert_eq!(at(0, &a, (0, 0), 0, false).await, Outcome::Granted);
    assert_eq!(w.books.epoch(&client), None, "a reclaim's 0");
    assert_eq!(at(0, &a, (5, 5), 3, false).await, Outcome::Granted);
    assert_eq!(w.books.epoch(&client), Some(Epoch(3)));
    assert_eq!(at(1, &a, (5, 5), 2, false).await, Outcome::Granted);
    assert_eq!(w.books.epoch(&client), Some(Epoch(3)), "not lowered");
    assert_eq!(at(1, &b, (5, 5), 7, true).await, Outcome::Queued);
    assert_eq!(w.books.epoch(b.client()), Some(Epoch(7)), "queued");
    w.unlock(0, &a, ALL).await;
    w.unlock(1, &a, ALL).await;
    assert_eq!(w.books.epoch(&client), None);
}

/// A server's clock reads 0 when made and then the runtime's time since:
/// a test that pauses that time moves it.
#[tokio::test(start_paused = true)]
async fn the_servers_clock_is_the_runtimes_time_since_it_was_made() {
    tokio::time::advance(Duration::from_secs(5)).await;
    let clock = Uptime::starting();
    assert_eq!(clock.now(), Duration::ZERO);
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(clock.now(), Duration::from_secs(61));
}
