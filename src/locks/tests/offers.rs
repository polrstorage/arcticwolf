//! Offers (`crate::locks::offers`): what comes free goes to who waited, in
//! the order asked, where a front end can tell the client.

use super::*;
use crate::locks::offers::{ASKING_LAPSE, Holds, OfferId};

impl World {
    /// `who` waits for `range` of object `n`.
    async fn waits(&self, n: u8, who: &Owner, range: (u64, u64), mode: Mode) {
        let asked = self.lock(n, who, range, mode, true).await;
        assert_eq!(asked, Outcome::Queued, "{who:?}");
    }

    /// Who TEST names in the way of a stranger's exclusive lock.
    async fn holder(&self, n: u8) -> Option<Owner> {
        let stranger = owner("stranger", 9);
        let asked = self
            .books
            .test(&self.object(n), &stranger, Range::WHOLE, X)
            .await;
        match asked {
            Outcome::Granted => None,
            Outcome::Denied(Conflict::Ours(owner, ..)) => Some(owner),
            other => panic!("{other:?}"),
        }
    }

    /// The owners offered a lock so far, in turn.
    fn heard(&self) -> Vec<Owner> {
        let heard = self.told.heard.lock().unwrap();
        heard.iter().map(|offer| offer.owner.clone()).collect()
    }

    fn last_offer(&self) -> (LockKey, OfferId) {
        let heard = self.told.heard.lock().unwrap();
        let offer = heard.last().unwrap();
        (offer.key.clone(), offer.id)
    }

    async fn cancel(&self, n: u8, who: &Owner, mode: Mode) -> Cancelled {
        within(self.books.cancel(&self.object(n), who, Range::WHOLE, mode)).await
    }

    /// Locks and waiters in the books.
    fn held_and_waiting(&self) -> (usize, usize) {
        let counts = self.books.counts();
        (counts.locks, counts.waiters)
    }
}

fn three() -> (Owner, Owner, Owner) {
    (owner("a", 1), owner("b", 1), owner("c", 1))
}

/// Three wait in turn for one lock: each release gives it to the next at
/// once, before anybody asks, and whoever asks first.
#[tokio::test]
async fn a_release_grants_the_first_waiter_at_once_and_each_next_moves_one_on() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    let d = owner("d", 1);
    w.lock(0, &a, ALL, X, false).await;
    for who in [&b, &c, &d] {
        w.waits(0, who, ALL, X).await;
    }
    let mut holding = a;
    for next in [&b, &c, &d] {
        assert_eq!(w.unlock(0, &holding, ALL).await, Released::Done);
        assert_eq!(w.holder(0).await.as_ref(), Some(next));
        assert!(w.holds(0, next, ALL, X).await);
        if *next != d {
            w.waits(0, &d, ALL, X).await;
        }
        holding = next.clone();
    }
    assert_eq!(w.heard(), [b, c, d]);
    assert_eq!(w.held_and_waiting(), (1, 0));
}

/// A blocking request that never waited does not pass a waiter; one that
/// does not block is denied once the lock is the waiter's, who is named.
#[tokio::test]
async fn a_request_that_never_waited_does_not_pass_a_waiter() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, (0, 4), X, false).await;
    w.waits(0, &b, (0, 9), X).await;
    w.waits(0, &c, (5, 9), X).await;
    w.unlock(0, &a, ALL).await;
    let r = Range::new(0, 9).unwrap();
    let denied = Outcome::Denied(Conflict::Ours(b, r, X));
    let d = owner("d", 1);
    assert_eq!(w.lock(0, &d, (5, 9), X, false).await, denied);
}

/// A shared waiter and an exclusive one behind it are given the lock one
/// after the other; two shared ones together, and not a third that is
/// behind the exclusive one.
#[tokio::test]
async fn shared_waiters_are_granted_together_and_an_exclusive_one_waits_its_turn() {
    let w = telling(Bounds::default());
    let (a, s1, s2) = three();
    let (x, s3) = (owner("x", 1), owner("s3", 1));
    w.lock(0, &a, ALL, X, false).await;
    for (who, mode) in [(&s1, S), (&s2, S), (&x, X), (&s3, S)] {
        w.waits(0, who, ALL, mode).await;
    }
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.heard(), [s1.clone(), s2.clone()]);
    w.unlock(0, &s1, ALL).await;
    assert_eq!(w.held_and_waiting(), (1, 2), "s2 holds it still");
    w.unlock(0, &s2, ALL).await;
    assert_eq!(w.holder(0).await, Some(x.clone()));
    w.unlock(0, &x, ALL).await;
    assert_eq!(w.heard(), [s1, s2, x, s3]);
}

/// The front end is asked of every waiter to be told, and again just
/// before the call, whether another that waits for that very range could
/// take the call: such a waiter is not offered the lock.
#[tokio::test]
async fn one_whose_call_another_could_take_is_not_offered() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    let offer = w.told.heard.lock().unwrap()[0].clone();
    *w.told.mistaken.lock().unwrap() = true;
    w.waits(0, &c, (0, 5), X).await;
    assert!(!w.books.mistakable(&offer).await, "for another range");
    w.waits(0, &c, ALL, X).await;
    assert!(w.books.mistakable(&offer).await);
    w.waits(0, &a, ALL, X).await;
    w.cancel(0, &c, X).await;
    let range = Range::new(0, 5).unwrap();
    within(w.books.cancel(&w.object(0), &c, range, X)).await;
    w.waits(0, &c, ALL, X).await;
    w.unlock(0, &b, ALL).await;
    assert_eq!((w.heard(), w.held_and_waiting()), (vec![b], (0, 2)));
}

/// A, who holds object 0; B, who asks for it, and C behind it, told.
async fn with_one_asking() -> (World, Owner, Owner, Owner) {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.told.asks.lock().unwrap().insert(client("b"));
    w.lock(0, &a, ALL, X, false).await;
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::GracePeriod);
    w.waits(0, &c, ALL, X).await;
    (w, a, b, c)
}

/// An asking waiter has its place: nobody behind it is offered the lock,
/// nor passes it with a request that blocks, before its own next ask; and
/// it is not offered it itself.
#[tokio::test]
async fn an_asking_waiter_keeps_its_place_and_is_never_offered() {
    let (w, a, b, c) = with_one_asking().await;
    w.unlock(0, &a, ALL).await;
    w.waits(0, &a, ALL, X).await;
    w.waits(0, &c, ALL, X).await;
    assert_eq!((w.heard(), w.held_and_waiting()), (vec![], (0, 3)));
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    w.unlock(0, &b, ALL).await;
    assert_eq!(w.heard(), [c]);
}

/// An operator is shown each as it stands, by client: who holds, who is
/// told, who asks, and once it is free who was given it.
#[tokio::test]
async fn an_operator_sees_how_each_stands() {
    use crate::locks::operator::Standing;
    let (w, a, b, c) = with_one_asking().await;
    let seen = async || -> Vec<(Owner, Standing)> {
        let entries = within(w.books.entries()).await;
        entries.into_iter().map(|e| (e.owner, e.standing)).collect()
    };
    let (held, asking, waits) = (Standing::Held, Standing::Asking, Standing::Waiting);
    let expected = [(a.clone(), held), (b.clone(), asking), (c.clone(), waits)];
    assert_eq!(seen().await, expected);
    w.cancel(0, &b, X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(seen().await, [(c, Standing::Offered)]);
}

/// One whose client asks no more loses its place after 15 s, with nobody
/// else visiting the object, and the next is offered the lock; then the
/// object is looked at no more.
#[tokio::test(start_paused = true)]
async fn an_asking_waiter_that_asks_no_more_lapses_by_itself() {
    let (w, a, _, c) = with_one_asking().await;
    w.unlock(0, &a, ALL).await;
    w.at(ASKING_LAPSE.as_secs() - 1);
    tokio::time::sleep(ASKING_LAPSE * 2).await;
    assert_eq!((w.heard(), *w.told.lapsed.lock().unwrap()), (vec![], 0));
    w.at(ASKING_LAPSE.as_secs());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!((w.heard(), *w.told.lapsed.lock().unwrap()), (vec![c], 1));
    assert_eq!(w.held_and_waiting(), (1, 0));
    assert!(!w.books.watched.lock().unwrap().running);
}

/// Its owner's UNLOCK of its range takes it out, not one of a part; so do
/// a CANCEL and the release of its client. The next has the lock at once.
#[tokio::test]
async fn an_asking_waiter_is_given_up_by_unlock_cancel_and_release() {
    for how in 0..3 {
        let (w, a, b, c) = with_one_asking().await;
        w.unlock(0, &a, ALL).await;
        w.unlock(0, &b, (0, 4)).await;
        assert_eq!(w.held_and_waiting(), (0, 2));
        match how {
            0 => drop(w.unlock(0, &b, ALL).await),
            1 => assert_eq!(w.cancel(0, &b, X).await, Cancelled::Waiter),
            _ => drop(w.books.release_client(&client("b"), None).await),
        }
        assert_eq!((w.heard(), w.held_and_waiting()), (vec![c], (1, 0)));
    }
}

/// With no room to remember one more that asks, one is refused; one that
/// has its place keeps it.
#[tokio::test]
async fn no_room_for_one_that_asks_refuses_only_a_new_one() {
    let (w, a, b, _) = with_one_asking().await;
    w.told.asks.lock().unwrap().insert(client("d"));
    *w.told.full.lock().unwrap() = true;
    let refused = w.lock(0, &owner("d", 1), ALL, X, true).await;
    assert_eq!(refused, Outcome::NoResources);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::GracePeriod);
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
}

/// A deadlock through an asking waiter is found, whoever closes it.
#[tokio::test]
async fn an_asking_waiter_is_seen_in_a_deadlock() {
    for asking_closes in [false, true] {
        let w = telling(Bounds::default());
        let (a, b, _) = three();
        w.told.asks.lock().unwrap().insert(client("b"));
        w.lock(0, &a, ALL, X, false).await;
        w.lock(1, &b, ALL, X, false).await;
        if asking_closes {
            w.waits(1, &a, ALL, X).await;
        } else {
            assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::GracePeriod);
        }
        let (n, who) = if asking_closes { (0, &b) } else { (1, &a) };
        assert_eq!(w.lock(n, who, ALL, X, true).await, Outcome::Deadlock);
    }
}

/// A waiter whose client cannot be told is given nothing: it keeps its
/// place, nobody it is in the way of is offered past it, one that does
/// not block takes the lock, and it is granted at its own ask.
#[tokio::test]
async fn a_waiter_that_cannot_be_told_is_granted_at_its_own_ask() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.told.cannot.lock().unwrap().insert(client("b"));
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, (0, 4), X).await;
    w.waits(0, &c, (0, 9), X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.held_and_waiting(), (0, 2));
    assert_eq!(w.lock(0, &a, ALL, X, false).await, Outcome::Granted);
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &b, (0, 4), X, true).await, Outcome::Granted);
    assert_eq!(w.heard(), []);
    w.unlock(0, &b, ALL).await;
    assert_eq!(w.heard(), [c]);
}

/// A waiter for more than a lock its owner holds is not offered: when its
/// client gives up, the lock it had is still its own.
#[tokio::test]
async fn an_upgrade_is_not_offered_and_the_lock_under_it_is_never_lost() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, S, false).await;
    w.lock(0, &b, ALL, S, false).await;
    w.waits(0, &b, ALL, X).await;
    w.waits(0, &c, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.heard(), []);
    w.at(WAITER_EXPIRY.as_secs() - 1);
    w.waits(0, &c, ALL, X).await;
    w.at(WAITER_EXPIRY.as_secs());
    w.waits(0, &c, ALL, X).await;
    assert!(w.holds(0, &b, ALL, S).await, "its wait expired, no more");
    assert_eq!(w.held_and_waiting(), (1, 1));
    // Asking for itself, it is granted, once c no longer waits.
    w.cancel(0, &c, X).await;
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
}

/// Nor is a waiter for more bytes in the mode its owner holds some in.
#[tokio::test]
async fn a_waiter_for_more_of_its_owners_lock_is_not_offered() {
    let w = telling(Bounds::default());
    let (a, b, _) = three();
    w.lock(0, &a, (0, 4), S, false).await;
    w.lock(0, &b, (5, 9), X, false).await;
    w.waits(0, &a, (0, 9), S).await;
    w.unlock(0, &b, (5, 9)).await;
    assert_eq!(w.heard(), []);
    assert_eq!(w.lock(0, &a, (0, 9), S, true).await, Outcome::Granted);
}

/// The owner's ask for exactly what it is offered takes it: from then on
/// it is a lock like any other, never withdrawn, and no longer an offer
/// to the front end. Taking it asks the arbiter nothing.
#[tokio::test]
async fn an_offer_is_taken_by_its_owners_ask() {
    let w = telling(Bounds::default());
    let (a, b, _) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    assert_eq!(w.arbiter.calls.load(Ordering::SeqCst), calls);
    let (key, id) = w.last_offer();
    assert!(!within(w.books.client_holds(&key, id, Holds::Maybe)).await);
    w.at(1000);
    assert_eq!(w.holder(0).await, Some(b));
    assert_eq!(w.held_and_waiting(), (1, 0));
}

/// It takes exactly what was granted: for fewer or more bytes, or the
/// other mode, the arbiter is asked, as it was never asked for those.
#[tokio::test]
async fn an_ask_for_anything_but_the_offer_is_put_to_the_arbiter() {
    let offered = (10, 19);
    for (held, asked, mode, calls) in [
        (X, offered, X, 0),
        (X, (10, 18), X, 1),
        (X, (11, 19), X, 1),
        (X, (10, 20), X, 1),
        (X, offered, S, 1),
        (S, offered, X, 1),
    ] {
        let w = telling(Bounds::default());
        let (a, b, _) = three();
        w.lock(0, &a, ALL, X, false).await;
        w.waits(0, &b, offered, held).await;
        w.unlock(0, &a, ALL).await;
        let before = w.arbiter.calls.load(Ordering::SeqCst);
        let outcome = w.lock(0, &b, asked, mode, false).await;
        assert_eq!(outcome, Outcome::Granted, "{asked:?} {mode:?}");
        let made = w.arbiter.calls.load(Ordering::SeqCst) - before;
        assert_eq!(made, calls, "{asked:?} {mode:?} of {held:?}");
    }
}

/// An owner's lock of a part of its offer is an ordinary one; what is
/// left of the offer is withdrawn at its time, and the part stays.
#[tokio::test]
async fn a_lock_of_a_part_of_an_offer_leaves_the_rest_offered() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, (0, 9), X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &b, (4, 5), X, false).await, Outcome::Granted);
    w.at(WAITER_EXPIRY.as_secs());
    assert_eq!(w.lock(0, &c, (0, 3), X, false).await, Outcome::Granted);
    assert_eq!(w.lock(0, &c, (6, 9), X, false).await, Outcome::Granted);
    assert!(w.holds(0, &b, (4, 5), X).await);
}

/// CANCEL of an offer says the lock is held, and leaves it held; the
/// UNLOCK that follows gives it to the next.
#[tokio::test]
async fn an_offer_is_given_back_by_cancel_and_by_unlock() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.waits(0, &c, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.cancel(0, &b, X).await, Cancelled::Held);
    assert_eq!(w.holder(0).await.as_ref(), Some(&b));
    w.unlock(0, &b, ALL).await;
    assert_eq!(w.holder(0).await, Some(c));
}

/// A waiter cancelled lets the one behind it through at once; over the
/// bound of tasks it goes all the same.
#[tokio::test]
async fn a_cancel_grants_the_waiter_behind_and_is_never_refused() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, S, false).await;
    w.waits(0, &b, ALL, X).await;
    w.waits(0, &c, ALL, S).await;
    assert_eq!(w.cancel(0, &b, X).await, Cancelled::Waiter);
    assert_eq!(w.heard(), std::slice::from_ref(&c));
    w.waits(0, &b, ALL, X).await;
    w.books.in_flight.store(1000, Ordering::SeqCst);
    assert_eq!(w.cancel(0, &b, X).await, Cancelled::Waiter);
    assert_eq!(w.held_and_waiting(), (2, 0));
}

/// An offer its client does not ask for in 75 s since its last ask is
/// withdrawn, and the next waiter holds the lock; a TEST does not name it
/// past that time.
#[tokio::test]
async fn an_offer_not_asked_for_is_withdrawn_and_the_next_waiter_holds_it() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.at(30);
    w.waits(0, &c, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    w.at(WAITER_EXPIRY.as_secs() - 1);
    assert_eq!(w.holder(0).await, Some(b.clone()));
    w.at(WAITER_EXPIRY.as_secs());
    assert_eq!(w.holder(0).await, Some(c.clone()), "asked by a TEST alone");
    assert!(!w.holds(0, &b, ALL, X).await && w.holds(0, &c, ALL, X).await);
    assert_eq!(w.heard(), [b, c]);
    w.at(200);
    assert_eq!(w.holder(0).await, None);
    assert_eq!(w.held_and_waiting(), (0, 0));
}

/// A TEST that meets no offer past its time asks its own question and
/// gives nobody a lock.
#[tokio::test]
async fn a_test_with_nothing_to_withdraw_goes_through_no_queue() {
    let w = telling(Bounds::default());
    let (_, b, _) = three();
    let outside = (w.object(0).key, Range::WHOLE, X);
    w.arbiter.outside.lock().unwrap().push(outside);
    w.waits(0, &b, ALL, X).await;
    w.arbiter.outside.lock().unwrap().clear();
    assert_eq!(w.holder(0).await, None);
    assert_eq!(w.held_and_waiting(), (0, 1));
}

/// An offer the client may hold is never withdrawn; once it certainly
/// does not, it is, at once; one the client
/// says it holds is its own.
#[tokio::test]
async fn an_offer_that_may_be_held_is_never_withdrawn() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    let (key, id) = w.last_offer();
    let says = |id, holds| within(w.books.client_holds(&key, id, holds));
    assert!(says(id, Holds::Maybe).await);
    w.at(10_000);
    assert_eq!(w.holder(0).await, Some(b.clone()));
    assert!(says(id, Holds::No).await);
    assert!(!w.holds(0, &b, ALL, X).await, "released with nobody asking");
    assert!(!says(id, Holds::Maybe).await, "withdrawn");

    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &c, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    assert!(!says(id, Holds::Yes).await, "another's offer");
    assert!(says(w.last_offer().1, Holds::Yes).await);
    w.at(20_000);
    assert_eq!(w.holder(0).await, Some(c));
}

/// An offer its client certainly does not hold goes to the next waiter
/// at once, but for the part its owner locked meanwhile; the client waits
/// again like any other. Over the bound of tasks it goes at its time.
#[tokio::test]
async fn an_offer_its_client_does_not_hold_goes_to_the_next_waiter() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, (0, 9), X).await;
    w.waits(0, &c, (0, 3), X).await;
    w.unlock(0, &a, ALL).await;
    let (key, id) = w.last_offer();
    let says = |id, holds| within(w.books.client_holds(&key, id, holds));
    assert!(says(id, Holds::Maybe).await);
    assert_eq!(w.lock(0, &b, (5, 9), X, false).await, Outcome::Granted);
    assert!(says(id, Holds::No).await);
    assert_eq!(w.heard(), [b.clone(), c.clone()]);
    assert!(w.holds(0, &c, (0, 3), X).await && w.holds(0, &b, (5, 9), X).await);
    assert!(!w.holds(0, &b, (4, 4), X).await);
    assert!(!says(id, Holds::No).await, "gone");
    w.waits(0, &b, (0, 9), X).await;

    let (_, id) = w.last_offer();
    assert!(says(id, Holds::Maybe).await);
    let running = w.books.in_flight.swap(1000, Ordering::SeqCst);
    assert!(says(id, Holds::No).await);
    w.books.in_flight.store(running, Ordering::SeqCst);
    assert!(w.holds(0, &c, (0, 3), X).await);
    w.at(WAITER_EXPIRY.as_secs());
    assert_eq!(w.lock(0, &a, (0, 3), X, false).await, Outcome::Granted);
}

/// A withdrawal the arbiter fails is owed once, and the next visit frees
/// it; meanwhile the front end is told there is no offer, and its owner's
/// ask is not granted over it.
#[tokio::test]
async fn a_withdrawal_the_arbiter_fails_is_owed() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    w.at(WAITER_EXPIRY.as_secs());
    *w.arbiter.fail.lock().unwrap() = vec![Call::Release; 2];
    assert_eq!(w.holder(0).await, Some(b.clone()));
    let (key, id) = w.last_offer();
    assert!(!within(w.books.client_holds(&key, id, Holds::Maybe)).await);
    assert_eq!(w.lock(0, &b, ALL, X, false).await, Outcome::Failed);
    assert_eq!(w.books.counts().owed, 1);
    assert_eq!(w.lock(0, &c, ALL, X, false).await, Outcome::Granted);
}

/// An arbiter that fails, or has no room, in the middle of a pass leaves
/// the waiter queued and nothing half written; the next visit gives it
/// the lock.
#[tokio::test]
async fn a_pass_the_arbiter_fails_leaves_the_waiter_queued() {
    for refused in [false, true] {
        let w = telling(Bounds::default());
        let (a, b, c) = three();
        w.lock(0, &a, ALL, X, false).await;
        w.waits(0, &b, (0, 9), X).await;
        w.waits(0, &c, (20, 29), X).await;
        let wrong = if refused {
            &w.arbiter.refuse
        } else {
            &w.arbiter.fail
        };
        wrong.lock().unwrap().push(Call::Acquire);
        assert_eq!(w.unlock(0, &a, ALL).await, Released::Done);
        assert_eq!(w.held_and_waiting(), (0, 2), "the pass ended there");
        assert!(!w.holds(0, &b, (0, 9), X).await);
        assert_eq!(w.lock(0, &c, (20, 29), X, true).await, Outcome::Granted);
        assert_eq!(w.heard(), [b, c]);
    }
}

/// A pass asks the arbiter once for each waiter with nothing in its way
/// in the books, and not at all for the others.
#[tokio::test]
async fn a_pass_asks_the_arbiter_once_for_a_waiter() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    let d = owner("d", 1);
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, (0, 0), X).await;
    w.waits(0, &c, (5, 5), X).await;
    w.waits(0, &d, (0, 5), X).await;
    let outside = (w.object(0).key, Range::new(0, 0).unwrap(), X);
    w.arbiter.outside.lock().unwrap().push(outside);
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    w.unlock(0, &a, ALL).await;
    let asked = w.arbiter.calls.load(Ordering::SeqCst) - calls;
    assert_eq!(asked, 3, "the release, b (refused) and c");
    assert_eq!(w.heard(), [c]);
}

/// Release of a client takes the offers of its older epochs, as it takes
/// locks, and the queue is gone through after it; an offer of its new
/// epoch stays.
#[tokio::test]
async fn release_of_a_client_takes_its_offers_of_older_epochs() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    for n in 0..2 {
        w.lock(n, &a, ALL, X, false).await;
        let mut waits = w.request(n, &b, ALL, X, true);
        waits.epoch = Epoch(u64::from(n) + 1);
        assert_eq!(within(w.books.lock(waits)).await, Outcome::Queued);
        w.waits(n, &c, ALL, X).await;
        w.unlock(n, &a, ALL).await;
    }
    let release = w.books.release_client(b.client(), Some(Epoch(2)));
    assert_eq!(within(release).await, Released::Done);
    assert_eq!(w.holder(0).await.as_ref(), Some(&c));
    assert_eq!(w.holder(1).await.as_ref(), Some(&b));
    assert_eq!(w.heard(), [b.clone(), b, c]);
}

/// What one owner of a client gives up in its release is not offered to
/// another owner of that client that waits there; and an offer made to
/// one while the release runs elsewhere goes too.
#[tokio::test]
async fn a_waiter_offered_while_its_clients_release_runs_goes_too() {
    let w = telling(Bounds::default());
    let (a1, a2, b) = (owner("a", 1), owner("a", 2), owner("b", 1));
    w.lock(0, &a1, ALL, X, false).await;
    w.waits(0, &a2, (0, 4), X).await;
    w.lock(1, &b, ALL, X, false).await;
    w.waits(1, &a2, ALL, X).await;
    w.arbiter.gated.store(true, Ordering::SeqCst);
    let books = w.books.clone();
    let releasing = tokio::spawn(async move { books.release_client(&client("a"), None).await });
    within(w.arbiter.entered.notified()).await;
    w.arbiter.gated.store(false, Ordering::SeqCst);
    w.unlock(1, &b, ALL).await;
    assert_eq!(w.heard(), std::slice::from_ref(&a2), "object 1's");
    w.arbiter.gate.add_permits(1);
    assert_eq!(within(releasing).await.unwrap(), Released::Done);
    assert_eq!(w.heard(), [a2], "and not object 0's");
    assert_eq!(w.books.counts(), Counts::default());
}

/// Once a waiter holds what it waited for, a cycle through its lock is
/// found, and one through its old wait is not. Its old blocker still
/// holds the lock here, shared.
#[tokio::test]
async fn a_waiter_made_holder_is_in_the_deadlock_search() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.lock(1, &b, ALL, X, false).await;
    w.lock(2, &c, ALL, X, false).await;
    w.waits(0, &b, ALL, S).await;
    assert_eq!(w.lock(0, &a, ALL, S, false).await, Outcome::Granted);
    assert_eq!(w.heard(), std::slice::from_ref(&b), "a downgrade frees it");
    w.waits(1, &a, ALL, X).await;
    w.cancel(1, &a, X).await;
    w.unlock(0, &a, ALL).await;
    w.waits(0, &c, ALL, X).await;
    let closes = w.lock(2, &b, ALL, X, true).await;
    assert_eq!(closes, Outcome::Deadlock, "c waits for b's new lock");
}

/// A waiter refused as a deadlock was in the way of those behind it.
#[tokio::test]
async fn a_waiter_gone_as_a_deadlock_lets_the_next_through() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, S, false).await;
    w.lock(1, &b, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.waits(0, &c, ALL, S).await;
    let index = |w: &World| unpoisoned(&w.books.index).waits_for.len();
    assert_eq!(index(&w), 2);
    // a comes to wait for b behind the search's back, as two requests at
    // once can: b's next ask finds the cycle.
    let edge = (a.token().clone(), HashSet::from([b.token().clone()]));
    unpoisoned(&w.books.index).waits_for.extend([edge]);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Deadlock);
    assert_eq!(w.heard(), [c]);
}

/// An offer counts against the bounds, is made over none of them, and is
/// its client's to take when they are reached.
#[tokio::test]
async fn an_offer_counts_in_the_bounds_and_is_taken_at_them() {
    let w = telling(Bounds {
        per_client: 1,
        ..Bounds::default()
    });
    let (a, a2, b) = (owner("a", 1), owner("c", 1), owner("b", 1));
    let b2 = owner("b", 2);
    w.lock(0, &a, ALL, X, false).await;
    w.lock(1, &a2, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.waits(1, &b2, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    w.unlock(1, &a2, ALL).await;
    assert_eq!(w.held_and_waiting(), (1, 1), "b2 is over the bound");
    let over = w.lock(1, &b2, ALL, X, true).await;
    assert_eq!(over, Outcome::NoResources);
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    assert_eq!(w.books.counts().locks, 1);
}

/// A reclaim after the grace period of what is offered takes the offer:
/// the client says it holds it, so it is not withdrawn. Another's beside
/// it is.
#[tokio::test]
async fn a_late_reclaim_takes_the_offer() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, S).await;
    w.waits(0, &c, ALL, S).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.reclaim(&b, ALL, S).await, Outcome::Granted);
    w.at(1000);
    assert_eq!(w.holder(0).await, Some(b));
    assert_eq!(w.held_and_waiting(), (1, 0), "c's withdrawn");
}

/// Nothing is offered in the grace period, which only reclaims are
/// granted in.
#[tokio::test]
async fn nothing_is_offered_in_the_grace_period() {
    let w = telling(Bounds::default());
    let (a, b, _) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.grace.0.store(45, Ordering::SeqCst);
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.held_and_waiting(), (0, 1));
}

/// What the arbiter loses by itself goes to who waited for it, on the
/// object asked and on another, though the call that hears of it frees
/// nothing.
#[tokio::test]
async fn a_lock_the_arbiter_loses_goes_to_its_waiter() {
    let w = telling(Bounds::default());
    let (a, b, c) = three();
    for n in 0..2 {
        w.lock(n, &a, (0, 9), X, false).await;
        w.waits(n, &b, (0, 9), X).await;
    }
    for n in 0..2 {
        let key = w.object(n).key;
        let range = Range::new(0, 9).unwrap();
        w.arbiter.lose(&key, a.token(), range, true).await;
    }
    let outside = (w.object(0).key, Range::new(20, 20).unwrap(), X);
    w.arbiter.outside.lock().unwrap().push(outside);
    let denied = w.lock(0, &c, (20, 20), X, false).await;
    assert!(matches!(denied, Outcome::Denied(_)));
    for n in 0..2 {
        assert!(w.holds(n, &b, (0, 9), X).await, "{n}");
    }
}

/// An arbiter not told of others' releases is asked again at its
/// interval: a lock somebody outside frees goes to the first waiter
/// within it, with no call of its client, though a call to the arbiter
/// panicked before. The task ends once nobody waits; an offer not taken
/// is withdrawn with nobody asking.
#[tokio::test(start_paused = true)]
async fn a_foreign_release_is_granted_within_the_poll_interval() {
    let every = Duration::from_secs(5);
    let interval = || tokio::time::sleep(every + Duration::from_millis(1));
    let w = telling(Bounds::default());
    let running = || unpoisoned(&w.books.watched).running;
    *w.arbiter.wakeups.lock().unwrap() = Wakeups::Poll(every);
    let (_, b, c) = three();
    let outside = (w.object(0).key, Range::WHOLE, X);
    w.arbiter.outside.lock().unwrap().push(outside);
    assert!(!running());
    w.waits(0, &b, ALL, X).await;
    assert!(running());
    tokio::time::sleep(every / 2).await;
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    assert_eq!(calls, 1, "b's own ask: nothing is due yet");
    *w.arbiter.panic_on.lock().unwrap() = Some(Call::Acquire);
    interval().await;
    *w.arbiter.panic_on.lock().unwrap() = None;
    interval().await;
    assert_eq!(w.held_and_waiting(), (0, 1), "still held outside");
    w.arbiter.outside.lock().unwrap().clear();
    interval().await;
    assert_eq!(w.heard(), std::slice::from_ref(&b));
    w.waits(0, &c, ALL, X).await;
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    w.unlock(0, &b, ALL).await;
    assert_eq!(w.heard(), [b.clone(), c.clone()]);
    interval().await;
    assert!(running(), "for c's offer");
    w.at(WAITER_EXPIRY.as_secs());
    interval().await;
    assert!(!w.holds(0, &c, ALL, X).await, "withdrawn");
    assert_eq!(w.books.counts().objects, 0);
    interval().await;
    assert!(!running());
    // And begins again with the next waiter; it ends with the books.
    w.lock(0, &b, ALL, X, false).await;
    w.waits(0, &c, ALL, X).await;
    assert!(running());
    let books = Arc::downgrade(&w.books);
    drop(w);
    interval().await;
    assert!(books.upgrade().is_none());
}

/// Once a waiter took its offer and nobody else waits, the object is
/// watched no more, though the lock is still held.
#[tokio::test(start_paused = true)]
async fn a_lock_taken_and_held_is_watched_no_more() {
    let every = Duration::from_secs(5);
    let w = telling(Bounds::default());
    *w.arbiter.wakeups.lock().unwrap() = Wakeups::Poll(every);
    let (a, b, _) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.lock(0, &b, ALL, X, true).await, Outcome::Granted);
    assert!(unpoisoned(&w.books.watched).running);
    let calls = w.arbiter.calls.load(Ordering::SeqCst);
    tokio::time::sleep(every + Duration::from_millis(1)).await;
    assert!(!unpoisoned(&w.books.watched).running);
    assert_eq!(w.arbiter.calls.load(Ordering::SeqCst), calls);
    assert_eq!(w.held_and_waiting(), (1, 0));
}

/// With an arbiter only the books free locks of, no task runs.
#[tokio::test]
async fn no_task_asks_again_where_the_books_free_every_lock() {
    let w = telling(Bounds::default());
    let (a, b, _) = three();
    w.lock(0, &a, ALL, X, false).await;
    w.waits(0, &b, ALL, X).await;
    assert!(!unpoisoned(&w.books.watched).running);
}

/// A ticket is kept from its waiter's last ask, and bounded.
#[tokio::test]
async fn a_ticket_is_the_last_asks_and_bounded() {
    let w = telling(Bounds::default());
    let (a, b, _) = three();
    w.lock(0, &a, ALL, X, false).await;
    for ticket in [&b"first"[..], b"last"] {
        let mut asks = w.request(0, &b, ALL, X, true);
        asks.ticket = Ticket::new(ticket).unwrap();
        assert_eq!(within(w.books.lock(asks)).await, Outcome::Queued);
    }
    w.unlock(0, &a, ALL).await;
    assert_eq!(w.told.heard.lock().unwrap()[0].ticket.bytes(), b"last");
    assert!(Ticket::new(&[0; MOST_TICKET_BYTES]).is_some());
    assert!(Ticket::new(&[0; MOST_TICKET_BYTES + 1]).is_none());
}

/// A random number generator from a seed (splitmix64).
struct Seeded(u64);

impl Seeded {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

/// Object `n`'s locks and waiters now, and whether a release is owed.
fn seen(w: &World, n: u8) -> (Vec<Lock>, Vec<Waiter>, bool) {
    let slot = unpoisoned(&w.books.slots).get(&w.object(n).key).cloned();
    let Some(slot) = slot else {
        return (Vec::new(), Vec::new(), false);
    };
    let record = slot.record.try_lock().unwrap();
    let waiters = record.waiters.iter().cloned().collect();
    (record.locks.clone(), waiters, !record.owed.is_empty())
}

fn in_way(a: (&Owner, Range, Mode), b: (&Owner, Range, Mode)) -> bool {
    a.0 != b.0 && a.1.overlaps(b.1) && a.2.conflicts(b.2)
}

/// Random calls from fixed seeds, an arbiter that now and then fails, a
/// client that cannot be told and time that passes. After each: no two
/// owners hold conflicting locks, offers among them, and the arbiter holds
/// each lock of the books; nobody who waited holds a lock past an earlier
/// waiter in its way; no waiter that could be offered its lock is left
/// without it; and the index counts what the objects hold.
#[tokio::test]
async fn random_calls_keep_the_order_and_never_grant_two_in_conflict() {
    const LAST: u64 = 7;
    for seed in 0..48 {
        let mut rng = Seeded(seed);
        let w = telling(Bounds::default());
        w.told.cannot.lock().unwrap().insert(client("2"));
        let owners: Vec<Owner> = (0..6).map(|n| owner(&(n / 2).to_string(), n)).collect();
        let mut now = 0;
        for step in 0..250 {
            let n = rng.below(2) as u8;
            let who = &owners[rng.below(6) as usize];
            let first = rng.below(LAST + 1);
            let range = (first, first + rng.below(LAST + 1 - first));
            let mode = if rng.below(2) == 0 { S } else { X };
            let before: Vec<_> = (0..2).map(|n| seen(&w, n)).collect();
            let fails = [None, Some(Call::Acquire), Some(Call::Release)];
            let fail = *fails.get(rng.below(40) as usize).unwrap_or(&None);
            w.arbiter.fail.lock().unwrap().extend(fail);
            let call = rng.below(20);
            let shown =
                format!("seed {seed} step {step} call {call} {who:?} {n} {range:?} {mode:?}");
            match call {
                0..=9 => {
                    w.lock(n, who, range, mode, call < 8).await;
                }
                10..=14 => {
                    let range = if call == 14 { ALL } else { range };
                    w.unlock(n, who, range).await;
                }
                15 => {
                    if let Some(waiter) = before[usize::from(n)].1.first() {
                        let (o, r, m) = (&waiter.owner, waiter.range, waiter.mode);
                        within(w.books.cancel(&w.object(n), o, r, m)).await;
                    }
                }
                16 => {
                    within(w.books.release_owner(who)).await;
                }
                17 => {
                    within(w.books.release_client(who.client(), None)).await;
                }
                18 => {
                    now += rng.below(40);
                    w.at(now);
                }
                _ => {
                    let holds = [Holds::Yes, Holds::Maybe, Holds::No][rng.below(3) as usize];
                    let last = w.told.heard.lock().unwrap().last().cloned();
                    if let Some(offer) = last {
                        within(w.books.client_holds(&offer.key, offer.id, holds)).await;
                    }
                }
            }
            let failed = fail.is_some();
            w.arbiter.fail.lock().unwrap().clear();
            let (mut locks_seen, mut waiters_seen) = (0, 0);
            for on in 0..2 {
                let (locks, waiters, owed) = seen(&w, on);
                (locks_seen, waiters_seen) =
                    (locks_seen + locks.len(), waiters_seen + waiters.len());
                let key = w.object(on).key;
                for (i, l) in locks.iter().enumerate() {
                    let mine = (&l.owner, l.range, l.mode);
                    let clash = locks[i + 1..]
                        .iter()
                        .any(|m| in_way(mine, (&m.owner, m.range, m.mode)));
                    assert!(!clash, "{shown}: {l:?} beside another");
                    // Asked as each other owner would ask: in its way.
                    let other = owners.iter().find(|o| **o != l.owner).unwrap();
                    let free = w.arbiter.test(&key, other.token(), l.range, X).await;
                    assert!(free.unwrap().is_some(), "{shown}: {l:?} not held");
                }
                let queued = &before[usize::from(on)].1;
                for (at, waited) in queued.iter().enumerate() {
                    let it = (&waited.owner, waited.range, waited.mode);
                    let is = |w: &&Waiter| w.is(it.0, it.1, it.2);
                    let got = |l: &Lock| (&l.owner, l.range, l.mode) == it && l.offer.is_some();
                    if waiters.iter().any(|w| is(&w)) || !locks.iter().any(got) {
                        continue;
                    }
                    for ahead in &queued[..at] {
                        // One dropped for its age may be back, at the end.
                        let dropped = now - ahead.asked.as_secs() >= WAITER_EXPIRY.as_secs();
                        let is = |w: &Waiter| w.is(&ahead.owner, ahead.range, ahead.mode);
                        let still = !dropped && waiters.iter().any(is);
                        let past = still && in_way((&ahead.owner, ahead.range, ahead.mode), it);
                        assert!(!past, "{shown}: {waited:?} past {ahead:?}");
                    }
                }
                // The object the call visited, for certain.
                if failed || owed || on != n || call > 14 {
                    continue;
                }
                for (at, waiter) in waiters.iter().enumerate() {
                    let it = (&waiter.owner, waiter.range, waiter.mode);
                    let own = |l: &Lock| l.owner == waiter.owner && l.range.overlaps(waiter.range);
                    let kept = waiter.owner.client() == &client("2")
                        || locks
                            .iter()
                            .any(|l| own(l) || in_way((&l.owner, l.range, l.mode), it))
                        || waiters[..at]
                            .iter()
                            .any(|w| in_way((&w.owner, w.range, w.mode), it));
                    assert!(kept, "{shown}: {waiter:?} left waiting");
                }
            }
            let counts = w.books.counts();
            assert_eq!(
                (counts.locks, counts.waiters),
                (locks_seen, waiters_seen),
                "{shown}"
            );
            let index = unpoisoned(&w.books.index);
            let by_client: usize = index.clients.values().map(|c| c.locks).sum();
            assert_eq!(by_client, locks_seen, "{shown}");
            assert!(index.waits_for.len() <= waiters_seen, "{shown}");
        }
        assert!(!w.heard().is_empty(), "seed {seed}: nothing was offered");
    }
}
