//! Frozen books (`crate::locks::frozen`): what each call comes to, and
//! that a thaw has lost nothing.

use super::*;
use crate::fsal::state::kubernetes::SecretStore;
use crate::fsal::state::kubernetes::tests::FakeApi;
use crate::locks::frozen::double::Freezes;
use crate::locks::grace::{GraceClock, Kind};
use crate::locks::offers::{Holds, OfferId};
use crate::locks::restart::restart;

impl World {
    fn freeze(&self, frozen: bool) {
        self.records.frozen.store(frozen, Ordering::SeqCst);
    }

    /// How often the arbiter was asked, and how many clients recorded.
    fn asked(&self) -> (usize, usize) {
        (
            self.arbiter.calls.load(Ordering::SeqCst),
            self.records.clients.lock().unwrap().len(),
        )
    }

    /// Those offered a lock so far, in turn.
    fn offered(&self) -> Vec<Owner> {
        let heard = self.told.heard.lock().unwrap();
        heard.iter().map(|offer| offer.owner.clone()).collect()
    }

    fn offer(&self) -> (LockKey, OfferId) {
        let offer = self.told.heard.lock().unwrap().last().unwrap().clone();
        (offer.key, offer.id)
    }

    fn held_and_queued(&self) -> (usize, usize) {
        let counts = self.books.counts();
        (counts.locks, counts.waiters)
    }

    async fn tested(&self, who: &Owner) -> Outcome {
        let object = self.object(0);
        within(self.books.test(&object, who, Range::WHOLE, X)).await
    }

    fn watching(&self) -> bool {
        unpoisoned(&self.books.watched).running
    }
}

/// A holds object 0, and B waits for it, told of a grant or not.
async fn one_waiting(told: bool) -> (World, Owner, Owner) {
    let w = world_of(Bounds::default(), told);
    let (a, b) = (owner("a", 1), owner("b", 1));
    assert_eq!(w.lock(0, &a, ALL, X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Queued);
    (w, a, b)
}

/// On a state Secret nobody reads again (no task runs): a lock is granted
/// until 15 s after the last request that showed this server its holder,
/// and from that second on neither it nor a TEST is answered, by the clock
/// alone. The locks held stay.
#[tokio::test]
async fn a_grant_at_15_s_is_refused_with_no_task_run() {
    let clock = Arc::new(TestClock::default());
    let now = {
        let clock = Arc::clone(&clock);
        Arc::new(move || clock.now())
    };
    let opened = within(SecretStore::open(FakeApi::new(), now)).await;
    let restarted = restart(
        opened.unwrap(),
        Bounds::default(),
        clock.clone(),
        |client| format!("{client:?}"),
        Arc::new(Reachable),
        Arc::new(super::super::offers::CannotTell),
    );
    let books = restarted.books;
    let w = world(Bounds::default());
    let a = owner("a", 1);
    let lock = |n| books.lock(w.request(n, &a, ALL, X, false));
    assert_eq!(within(lock(0)).await, Outcome::Granted);
    clock.0.store(14, Ordering::SeqCst);
    assert_eq!(within(lock(1)).await, Outcome::Granted);
    assert!(!books.frozen());
    clock.0.store(15, Ordering::SeqCst);
    assert!(books.frozen());
    assert_eq!(within(lock(2)).await, Outcome::Frozen);
    let object = w.object(2);
    let test = books.test(&object, &a, Range::WHOLE, X);
    assert_eq!(within(test).await, Outcome::Frozen);
    assert_eq!(books.counts().locks, 2);
    let still = books.unfrozen();
    assert_eq!(still.now().as_secs(), 15);
    clock.0.store(20, Ordering::SeqCst);
    assert_eq!(still.now().as_secs(), 15);
}

/// The grace period stands still in a freeze, and waits for a reclaim it
/// left without an answer: its client told at 2 s, a freeze from there to
/// 100 s, the reclaim sent again 30 s after the thaw is granted, though a
/// client that sent none is waited for 25 s; and it lasts 5 s more. Without
/// such a reclaim those 25 s are all, none of them spent in the freeze.
#[tokio::test]
async fn the_grace_period_waits_for_a_reclaim_left_unanswered() {
    let (a, b) = (owner("a", 1), owner("b", 1));
    for reclaims in [true, false] {
        let clock = Arc::new(TestClock::default());
        let at = |seconds| clock.0.store(seconds, Ordering::SeqCst);
        let records = Freezes::on(clock.clone());
        let recorded = [a.client().clone()];
        let grace = GraceClock::started(Kind::Notifiable, clock.now(), recorded);
        let grace = Arc::new(grace);
        let books = Books::new(
            Bounds::default(),
            clock.clone(),
            grace.clone(),
            records.clone(),
            Arc::new(super::super::offers::CannotTell),
        );
        let w = world(Bounds::default());
        let asked = async |who: &Owner, reclaim| {
            let mut request = w.request(0, who, ALL, X, false);
            request.reclaim = reclaim;
            within(books.lock(request)).await
        };
        at(2);
        grace.told(a.client(), books.unfrozen().now());
        records.freeze(true);
        if reclaims {
            assert_eq!(asked(&a, true).await, Outcome::Frozen);
        }
        at(100);
        assert!(books.in_grace());
        records.freeze(false);
        at(124);
        assert_eq!(asked(&b, false).await, Outcome::GracePeriod);
        if !reclaims {
            at(125);
            assert_eq!(asked(&b, false).await, Outcome::Granted);
            continue;
        }
        at(130);
        assert_eq!(asked(&b, false).await, Outcome::GracePeriod);
        assert_eq!(asked(&a, true).await, Outcome::Granted);
        at(134);
        assert_eq!(asked(&b, false).await, Outcome::GracePeriod);
        at(135);
        assert!(matches!(asked(&b, false).await, Outcome::Denied(_)));
    }
}

/// Frozen, no lock is granted, whoever asks and however, and no TEST
/// answered; the arbiter is not asked, nobody recorded and nothing
/// queued. What gives up a lock or a wait is as ever, and what it frees
/// is given to nobody.
#[tokio::test(start_paused = true)]
async fn each_call_to_frozen_books() {
    let (w, a, b) = one_waiting(true).await;
    let c = owner("c", 1);
    let before = w.asked();
    w.freeze(true);
    for (who, n, blocking) in [(&c, 1, false), (&c, 1, true), (&a, 0, false), (&b, 0, true)] {
        assert_eq!(w.lock(n, who, ALL, X, blocking).await, Outcome::Frozen);
    }
    assert_eq!(w.reclaim(&a, ALL, X).await, Outcome::Frozen);
    assert_eq!(w.tested(&c).await, Outcome::Frozen);
    assert_eq!((w.asked(), w.held_and_queued()), (before, (1, 1)));
    assert_eq!(w.books.counts().objects, 1);

    assert_eq!(w.unlock(0, &a, (0, 4)).await, Released::Done);
    assert_eq!(w.held_and_queued(), (1, 1));
    let released = within(w.books.release_client(a.client(), None)).await;
    assert_eq!((released, w.held_and_queued()), (Released::Done, (0, 1)));
    let object = w.object(0);
    let cancel = w.books.cancel(&object, &b, Range::WHOLE, X);
    assert_eq!(within(cancel).await, Cancelled::Waiter);
    assert_eq!((w.offered(), w.asked().1), (vec![], before.1));
    assert_eq!(w.books.counts(), Counts::default());
}

/// In the grace period too it is the freeze that answers, so that a
/// reclaim is not refused.
#[tokio::test]
async fn a_reclaim_in_the_grace_period_is_put_off_too() {
    let w = world(Bounds::default());
    let a = owner("a", 1);
    w.grace.0.store(45, Ordering::SeqCst);
    w.freeze(true);
    assert_eq!(w.reclaim(&a, ALL, X).await, Outcome::Frozen);
    assert_eq!(w.tested(&a).await, Outcome::Frozen);
    w.freeze(false);
    assert_eq!(w.tested(&a).await, Outcome::GracePeriod);
    assert_eq!(w.reclaim(&a, ALL, X).await, Outcome::Granted);
}

/// The stranded waiter: a lock that came free in a freeze of ten minutes
/// goes to who waited for it, who kept its place by asking, within a
/// second of the thaw and with nobody asking then; the object is looked at
/// no more after that.
#[tokio::test(start_paused = true)]
async fn a_lock_freed_while_frozen_goes_to_its_waiter_at_the_thaw() {
    let (w, a, b) = one_waiting(true).await;
    let c = owner("c", 1);
    assert_eq!(w.lock(0, &c, ALL, X, true).await, Outcome::Queued);
    w.freeze(true);
    assert_eq!(w.unlock(0, &a, ALL).await, Released::Done);
    for at in 1..=20 {
        tokio::time::sleep(Duration::from_secs(30)).await;
        w.at(at * 30);
        for who in [&b, &c] {
            assert_eq!(w.lock(0, who, ALL, X, true).await, Outcome::Frozen);
        }
    }
    assert_eq!((w.offered(), w.held_and_queued()), (vec![], (0, 2)));
    assert!(w.watching());
    w.freeze(false);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(w.offered(), std::slice::from_ref(&b));
    assert!(w.holds(0, &b, ALL, X).await);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(!w.watching());
    assert_eq!(w.unlock(0, &b, ALL).await, Released::Done);
    assert_eq!(w.offered(), [b, c]);
}

/// One whose client cannot be told has it at its own next ask, before
/// whoever comes to wait after it.
#[tokio::test]
async fn a_waiter_that_cannot_be_told_has_it_at_its_next_ask() {
    let (w, a, b) = one_waiting(false).await;
    let c = owner("c", 1);
    w.freeze(true);
    assert_eq!(w.unlock(0, &a, ALL).await, Released::Done);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Frozen);
    assert!(!w.watching(), "nobody to be offered it");
    w.freeze(false);
    assert_eq!(w.lock(0, &c, ALL, X, true).await, Outcome::Queued);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
}

/// A freeze between two grants of one pass: the second waiter gets
/// nothing until the thaw.
#[tokio::test(start_paused = true)]
async fn a_pass_stops_where_the_freeze_begins() {
    let w = telling(Bounds::default());
    let (a, b, c) = (owner("a", 1), owner("b", 1), owner("c", 1));
    w.lock(0, &a, ALL, X, false).await;
    w.lock(0, &b, (0, 4), X, true).await;
    w.lock(0, &c, (5, 9), X, true).await;
    w.arbiter.gated.store(true, Ordering::SeqCst);
    let freeze = async {
        w.arbiter.entered.notified().await;
        w.arbiter.gate.add_permits(1);
        w.arbiter.entered.notified().await;
        w.freeze(true);
        w.arbiter.gated.store(false, Ordering::SeqCst);
        w.arbiter.gate.add_permits(1);
    };
    let (released, ()) = tokio::join!(w.unlock(0, &a, ALL), freeze);
    assert_eq!(released, Released::Done);
    assert_eq!(w.offered(), std::slice::from_ref(&b));
    w.freeze(false);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(w.offered(), [b, c]);
}

/// A freeze while a lock is being granted: its client's record written or
/// not, the arbiter is not asked; the arbiter asked already, the grant is
/// in the books and not answered. The next ask after the thaw is.
/// Nor does a TEST the freeze overtook say that the range is free.
#[tokio::test]
async fn a_lock_overtaken_by_the_freeze_is_not_granted() {
    let a = owner("a", 1);
    for well in [false, true] {
        let w = world(Bounds::default());
        *w.records.freezes.lock().unwrap() = Some(well);
        assert_eq!(w.lock(0, &a, ALL, X, true).await, Outcome::Frozen);
        assert_eq!(w.asked().0, 0, "{well}");
        assert_eq!(w.books.counts(), Counts::default());
        w.freeze(false);
        assert_eq!(w.lock(0, &a, ALL, X, true).await, Outcome::Granted);
    }
    let w = world(Bounds::default());
    let freeze = async || {
        w.arbiter.gated.store(true, Ordering::SeqCst);
        w.arbiter.entered.notified().await;
        w.freeze(true);
        w.arbiter.gated.store(false, Ordering::SeqCst);
        w.arbiter.gate.add_permits(1);
    };
    let (_, tested) = tokio::join!(freeze(), w.tested(&a));
    assert_eq!(tested, Outcome::Frozen);
    w.freeze(false);
    let (_, asked) = tokio::join!(freeze(), w.lock(0, &a, ALL, X, false));
    assert_eq!((asked, w.held_and_queued()), (Outcome::Frozen, (1, 0)));
    w.freeze(false);
    assert_eq!(w.lock(0, &a, ALL, X, false).await, Outcome::Granted);
    assert_eq!(w.held_and_queued(), (1, 0));
}

/// A client that cannot be recorded because the store does not answer waits
/// as in a freeze, whatever it asks for, and has its lock once it can be;
/// one the store refuses is told so.
#[tokio::test]
async fn a_first_lock_waits_while_its_client_cannot_be_recorded() {
    let a = owner("a", 1);
    let w = world(Bounds::default());
    let refuses = |why| *w.records.refuses.lock().unwrap() = why;
    refuses(Some(true));
    for blocking in [false, true] {
        assert_eq!(w.lock(0, &a, ALL, X, blocking).await, Outcome::Frozen);
    }
    assert_eq!((w.asked().0, w.books.counts()), (0, Counts::default()));
    refuses(Some(false));
    assert_eq!(w.lock(0, &a, ALL, X, true).await, Outcome::NoResources);
    refuses(None);
    assert_eq!(w.lock(0, &a, ALL, X, false).await, Outcome::Granted);
    // A reclaim too, which must not be refused.
    w.grace.0.store(1, Ordering::SeqCst);
    refuses(Some(true));
    assert_eq!(w.reclaim(&a, ALL, X).await, Outcome::Frozen);
}

/// An UNLOCK from a waiter whose last ask was put off takes its place in
/// the queue, for it is how its client gives up; not from one answered
/// "queued" since, which gives up by a CANCEL.
#[tokio::test]
async fn a_wait_put_off_is_given_up_by_unlock() {
    for asks_again in [false, true] {
        let (w, _, b) = one_waiting(true).await;
        w.freeze(true);
        assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Frozen);
        if asks_again {
            w.freeze(false);
            assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Queued);
        }
        assert_eq!(w.unlock(0, &b, ALL).await, Released::Done);
        let left = (1, usize::from(asks_again));
        assert_eq!(w.held_and_queued(), left);
    }
}

/// An offer not taken when the books freeze is not taken in the freeze and
/// kept while its client asks; another's ask of the same is not its. The
/// front end's word that the client holds it, or does not, counts.
#[tokio::test(start_paused = true)]
async fn an_offer_in_flight_is_kept_through_the_freeze() {
    let (w, a, b) = one_waiting(true).await;
    w.unlock(0, &a, ALL).await;
    w.freeze(true);
    w.at(60);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Frozen);
    w.freeze(false);
    w.at(60 + WAITER_EXPIRY.as_secs() - 1);
    assert!(matches!(w.tested(&a).await, Outcome::Denied(_)));
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);

    for (holds, held) in [(Holds::Yes, 1), (Holds::No, 0)] {
        let (w, a, b) = one_waiting(true).await;
        w.unlock(0, &a, ALL).await;
        assert_eq!(w.offered(), [b]);
        w.freeze(true);
        let (key, id) = w.offer();
        assert!(within(w.books.client_holds(&key, id, holds)).await);
        assert_eq!(w.held_and_queued(), (held, 0), "{holds:?}");
    }
}

/// One that asks and has no room to be remembered is refused, unless it
/// has its place.
#[tokio::test]
async fn no_room_to_remember_one_put_off_refuses_only_a_new_one() {
    let (w, a, b) = one_waiting(true).await;
    let c = owner("c", 1);
    w.told.asks.lock().unwrap().insert(client("c"));
    let asking = w.lock(0, &c, ALL, X, true).await;
    assert_eq!(asking, Outcome::GracePeriod);
    w.freeze(true);
    *w.told.full.lock().unwrap() = true;
    w.told.asks.lock().unwrap().insert(client("d"));
    let d = owner("d", 1);
    assert_eq!(w.lock(0, &d, ALL, X, true).await, Outcome::NoResources);
    assert_eq!(w.lock(0, &d, ALL, X, false).await, Outcome::Frozen);
    for who in [&a, &b, &c] {
        assert_eq!(w.lock(0, who, ALL, X, true).await, Outcome::Frozen);
    }
}
