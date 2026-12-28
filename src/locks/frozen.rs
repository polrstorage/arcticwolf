//! Frozen books: this server cannot show that the clients' records are
//! its own still ([`ClientRecords::frozen`]), so another server may be
//! about to take its place and grant the same locks. Until it can, it
//! grants nothing; and it keeps what it granted, for as long as nobody
//! else has claimed the records those locks are still its own to keep.
//!
//! [`Books::frozen`] is asked before each grant, not told by a task: a
//! server whose tasks did not run for a while grants nothing after it
//! either. Books on a state directory are never frozen.
//!
//! | Frozen | |
//! |---|---|
//! | A lock, blocking or not | [`Outcome::Frozen`]: to be asked for again. Not queued |
//! | A request that waits already | the same, and its place kept |
//! | A reclaim | [`Outcome::Frozen`]: the front end must not refuse it (below) |
//! | TEST | [`Outcome::Frozen`]: another server's locks are not known here |
//! | A lock that comes free | to no waiter, until the thaw |
//! | An offer not taken | kept; it cannot be taken, and the front end does not tell its client |
//! | Unlock, cancel, a release of an owner or a client | as ever: they only give up |
//! | A client's record | neither written nor forgotten |
//!
//! A lock is put off the same way, reclaims too, while its client cannot be
//! recorded because the store does not answer
//! ([`NotRecorded::Later`](crate::fsal::state::NotRecorded)), the books not
//! frozen yet: that is how a freeze begins, and a client that comes just
//! before it waits as one that comes after. What the store refuses is
//! [`Outcome::NoResources`].
//!
//! A lock granted just before the freeze and answered after it is
//! [`Outcome::Frozen`] too, and stays in the books: its owner asks again,
//! or unlocks it.
//!
//! # The thaw
//!
//! Nothing is lost by a freeze. A lock that came free in it is offered to
//! its waiter within [`LAPSE_LOOK`](super::offers) of the thaw: the object
//! is watched from the pass that could not be made
//! ([`Record::pass_due`](super::Record)). A waiter who cannot be told has
//! it at its own next ask, as ever.
//!
//! # The grace period
//!
//! Stands still while the books are frozen: its time is [`Unfrozen`], the
//! books' own less what they were frozen for, by the clock too. No client
//! is told of the restart meanwhile (`crate::nlm::notify`): it would
//! reclaim at once, and could not be answered. One told just before is not
//! answered either, and asks again 10 to 30 s later: the grace period
//! waits for it ([`GraceClock`](super::grace::GraceClock)).
//!
//! # A reclaim is not refused
//!
//! A Linux client gives a lock up for good, with a line in its log, when
//! its reclaim is refused, "grace period" included (fs/lockd/clntproc.c,
//! `nlmclnt_reclaim`, v7.0). Granted, two servers may give one lock to
//! two. So NLM sends no reply (`crate::nlm`, "The one call not
//! answered"): the client sends it again, to this server once it thawed,
//! or to the one that took its place.
//!
//! # NFSv4
//!
//! Asks [`Books::frozen`] as NLM does. What makes state waits, OPEN and
//! LOCK, reclaims among them, and LOCKT; so does what writes a record,
//! SETCLIENTID_CONFIRM, EXCHANGE_ID's confirmation and RECLAIM_COMPLETE.
//! Each is answered NFS4ERR_DELAY ("wait and then try the request" again,
//! RFC 7530 13.1.1.3, RFC 8881 15.1.1.3), a reclaim too, which such a client sends
//! again: no call goes unanswered there. CLOSE, LOCKU, READ and WRITE under
//! the state a client has go on, and RENEW and SEQUENCE renew its lease,
//! which is in memory alone. A lease that ends meanwhile is released as
//! ever.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, sleep};

use super::offers::Wait;
use super::{Books, ClientRecords, Clock, Outcome, Record, Request};

/// How soon after a thaw what waited for it goes on.
pub const LOOK: Duration = Duration::from_secs(1);

/// The books' time less what of it they were frozen: the grace period's.
#[derive(Clone)]
pub struct Unfrozen {
    clock: Arc<dyn Clock>,
    records: Arc<dyn ClientRecords>,
}

impl Unfrozen {
    pub fn new(clock: Arc<dyn Clock>, records: Arc<dyn ClientRecords>) -> Self {
        Self { clock, records }
    }

    /// Whether it stands still now.
    pub fn frozen(&self) -> bool {
        self.records.frozen()
    }

    /// Returns once it does not, within [`LOOK`]: how long that took.
    pub async fn thawed(&self) -> Duration {
        let since = Instant::now();
        while self.frozen() {
            sleep(LOOK).await;
        }
        since.elapsed()
    }
}

impl Clock for Unfrozen {
    fn now(&self) -> Duration {
        let now = self.clock.now();
        now.saturating_sub(self.records.frozen_for())
    }
}

impl Books {
    /// The grace period's time.
    pub fn unfrozen(&self) -> Unfrozen {
        Unfrozen::new(Arc::clone(&self.clock), Arc::clone(&self.records))
    }

    /// Whether nothing may be granted now (the module's doc). For a front
    /// end that gives out something of its own on the strength of the
    /// books: asked just before it does.
    pub fn frozen(&self) -> bool {
        self.records.frozen()
    }

    /// `request`, not granted for the freeze.
    pub(super) async fn put_off(&self, request: &Request) -> Outcome {
        let visit = self.visit(&request.object);
        let mut record = visit.slot.record.lock().await;
        self.put_off_on(request, &mut record)
    }

    /// [`Books::put_off`], with the object held as `record`: the ask of
    /// one that waits, or of one offered its lock, keeps its place.
    pub(super) fn put_off_on(&self, request: &Request, record: &mut Record) -> Outcome {
        if request.reclaim {
            return Outcome::Frozen;
        }
        let (owner, range, now) = (&request.owner, request.range, self.clock.now());
        let mut offers = record
            .locks
            .iter_mut()
            .filter(|l| l.owner == *owner && l.range == range && l.mode == request.mode)
            .filter_map(|l| l.offer.as_mut());
        if let Some(offer) = offers.next() {
            offer.asked = now;
            return Outcome::Frozen;
        }
        let mut waiting = record.waiters.iter_mut();
        let waiter = waiting.find(|w| w.is(owner, range, request.mode));
        let queued = waiter.map(|waiter| {
            waiter.asked = now;
            waiter.ticket = request.ticket.clone();
            waiter.put_off = true;
            waiter.asking
        });
        // Not queued, it waits at its client all the same, and a call made
        // to another just before the freeze may have woken it: noted now,
        // for the ask that comes after the thaw. An asking one is noted
        // anew at each ask, as ever.
        if request.blocking && queued != Some(false) {
            let told = record.told(owner, range);
            let wait = self.offers.waits(&request.object.key, range, owner, &told);
            if wait == Wait::NoRoom && queued.is_none() {
                return Outcome::NoResources;
            }
        }
        Outcome::Frozen
    }
}

#[cfg(test)]
pub(crate) mod double {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::fsal::state::NotRecorded;
    use crate::locks::{ClientName, Contact, Epoch, Recorded};
    use crate::test_waits::Watch;

    /// Records that are frozen while the test says so, by `clock`.
    pub(crate) struct Freezes {
        clock: Arc<dyn Clock>,
        /// Since when, and for how long before that.
        frozen: Mutex<(Option<Duration>, Duration)>,
        /// Looked at by whoever asks: a wait for a thaw that never comes ends.
        watch: Watch,
    }

    impl Freezes {
        pub(crate) fn on(clock: Arc<dyn Clock>) -> Arc<Self> {
            Arc::new(Self {
                clock,
                frozen: Mutex::default(),
                watch: Watch::new(),
            })
        }

        pub(crate) fn freeze(&self, freeze: bool) {
            let before = self.frozen_for();
            let since = freeze.then(|| self.clock.now());
            *self.frozen.lock().unwrap() = (since, before);
        }
    }

    #[async_trait]
    impl ClientRecords for Freezes {
        async fn record(
            &self,
            _: &ClientName,
            _: &Contact,
            _: Epoch,
        ) -> Result<Recorded, NotRecorded> {
            Ok(Recorded::none())
        }

        fn frozen(&self) -> bool {
            self.watch.look();
            self.frozen.lock().unwrap().0.is_some()
        }

        fn frozen_for(&self) -> Duration {
            self.watch.look();
            let (since, before) = *self.frozen.lock().unwrap();
            before + since.map_or(Duration::ZERO, |since| self.clock.now() - since)
        }
    }
}
