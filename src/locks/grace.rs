//! The grace period's clock (design D8): none when no client was
//! recorded at startup; otherwise until every recorded client has been
//! notified and [`AFTER_NOTIFIED`] more, and [`LONGEST`] at most. What is
//! decided in it is the books' (`Books::lock`: only a reclaim is granted
//! in it, and none after it, as lockd's `nlmsvc_lock`, fs/lockd/
//! svclock.c v6.12 and v7.0).
//!
//! The notices of a restart (`crate::nlm::notify`) call
//! [`GraceClock::all_notified`] when the last recorded client has been
//! told; until then, or if one never is, the grace period ends at
//! [`LONGEST`].
//!
//! Its time stands still while the books are frozen
//! ([`Unfrozen`](super::frozen::Unfrozen)). A reclaim they left without an
//! answer for that ([`Grace::put_off`]) keeps it on until one of that
//! client's is decided, for [`SENT_AGAIN_WITHIN`] at most and never past
//! [`LONGEST`]; then for [`AFTER_NOTIFIED`] more, since a Linux client
//! reclaims its other locks one after another, once that one is answered
//! (fs/lockd/clntlock.c, `reclaimer`). Once over, it does not begin again.
//!
//! A start whose records could not all be read back ([`Kind::Full`]) has
//! clients nobody can tell: [`GraceClock::all_notified`] does not shorten
//! it.
//!
//! NFSv4 uses it as it stands: one grace period for both front ends (an
//! NFSv4 lock and an NLM lock on one file are in one table), with
//! RECLAIM_COMPLETE of every recorded NFSv4 client as its own way to end
//! early, which is NFSv4's to add. A client told to ask again for a
//! reclaim (NFS4ERR_DELAY) keeps it on as NLM's does.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::{ClientName, Grace};

/// The longest grace period: lockd's is 50 s (`get_lockd_grace_period`,
/// fs/lockd/svc.c), Ganesha's and nfsd's NFSv4 90 s (design D8).
pub const LONGEST: Duration = Duration::from_secs(45);

/// How long after the last recorded client was notified the grace period
/// still lasts: the Linux client reclaims within milliseconds of a
/// notice (design 1.3, measured), and asks again every 5 s while it is
/// told "grace" (1.3).
pub const AFTER_NOTIFIED: Duration = Duration::from_secs(5);

/// By when a Linux client has sent a reclaim again that was not answered:
/// after 10, 20 and 30 s, and from 10 s anew (the timeouts of its lockd,
/// fs/lockd/host.c, `nlm_bind_host`: 10 s, 10 more each time, 60 in all;
/// net/sunrpc/xprt.c, `xprt_adjust_timeout`; v6.8 and v7.0; the first
/// measured at 10.0 to 10.5 s), and 5 s more.
pub const SENT_AGAIN_WITHIN: Duration = Duration::from_secs(35);

/// The most clients a reclaim is awaited of at once: as many as the books
/// hold (`super::Bounds`).
const MOST_AWAITED: usize = 256;

/// What a start found, as the grace period goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// No client was recorded: no grace period.
    None,
    /// Clients were recorded, every one read back: until they are all
    /// notified and [`AFTER_NOTIFIED`] more, [`LONGEST`] at most.
    Notifiable,
    /// Something could not be read back: [`LONGEST`], whatever is
    /// notified.
    Full,
}

/// The grace period of one start. See the module's doc.
#[derive(Debug)]
pub struct GraceClock {
    kind: Kind,
    /// The last moment it may end at.
    longest: Duration,
    ends: Mutex<Ends>,
}

/// When a grace period ends.
#[derive(Debug)]
struct Ends {
    at: Duration,
    /// The clients with a reclaim put off, each awaited until then.
    awaited: HashMap<ClientName, Duration>,
    /// It was seen to be over: a lock may be granted since.
    over: bool,
}

impl Ends {
    fn last(&self) -> Duration {
        self.awaited.values().copied().fold(self.at, Duration::max)
    }

    fn over(&mut self, now: Duration) -> bool {
        self.over |= now >= self.last();
        self.over
    }
}

impl GraceClock {
    /// The grace period of a start of `kind` at `now`.
    pub fn started(kind: Kind, now: Duration) -> Self {
        let longest = match kind {
            Kind::None => Duration::ZERO,
            Kind::Notifiable | Kind::Full => now.saturating_add(LONGEST),
        };
        Self {
            kind,
            longest,
            ends: Mutex::new(Ends {
                at: longest,
                awaited: HashMap::new(),
                over: false,
            }),
        }
    }

    fn ends(&self) -> MutexGuard<'_, Ends> {
        self.ends.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Every recorded client has been notified, at `now`: the grace period
    /// ends [`AFTER_NOTIFIED`] later, if that is sooner, unless it is
    /// [`Kind::Full`].
    pub fn all_notified(&self, now: Duration) {
        if self.kind != Kind::Notifiable {
            return;
        }
        let mut ends = self.ends();
        ends.at = ends.at.min(now.saturating_add(AFTER_NOTIFIED));
    }

    /// When it ends, as things are now.
    pub fn end(&self) -> Duration {
        self.ends().last()
    }
}

impl Grace for GraceClock {
    fn in_grace(&self, now: Duration) -> bool {
        !self.ends().over(now)
    }

    fn put_off(&self, client: &ClientName, now: Duration) {
        let mut ends = self.ends();
        let known = ends.awaited.contains_key(client);
        if ends.over(now) || (!known && ends.awaited.len() >= MOST_AWAITED) {
            return;
        }
        let until = now.saturating_add(SENT_AGAIN_WITHIN).min(self.longest);
        ends.awaited.insert(client.clone(), until);
    }

    fn decided(&self, client: &ClientName, now: Duration) {
        let mut ends = self.ends();
        if ends.awaited.remove(client).is_some() {
            let more = now.saturating_add(AFTER_NOTIFIED).min(self.longest);
            ends.at = ends.at.max(more);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn s(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// No client recorded: never in grace, from its first moment.
    #[test]
    fn no_record_no_grace() {
        let grace = GraceClock::started(Kind::None, s(100));
        assert!(!grace.in_grace(s(100)));
        grace.all_notified(s(100));
        assert!(!grace.in_grace(s(99)), "not even before it started");
    }

    /// Nobody notified: on to the 45th second after the start, off at it.
    #[test]
    fn grace_ends_at_45_s_unnotified() {
        let grace = GraceClock::started(Kind::Notifiable, s(10));
        assert!(grace.in_grace(s(10)));
        assert!(grace.in_grace(s(54)));
        assert!(!grace.in_grace(s(55)));
        assert!(!grace.in_grace(s(1000)));
    }

    /// All notified at 20 s: off 5 s later. Notified late, at 50 s: still
    /// off at 45 s, never later.
    #[test]
    fn all_notified_ends_it_5_s_later_never_past_45() {
        let grace = GraceClock::started(Kind::Notifiable, s(0));
        grace.all_notified(s(20));
        assert!(grace.in_grace(s(24)));
        assert!(!grace.in_grace(s(25)));
        let late = GraceClock::started(Kind::Notifiable, s(0));
        late.all_notified(s(50));
        assert!(late.in_grace(s(44)));
        assert!(!late.in_grace(s(45)));
        assert_eq!(late.end(), LONGEST);
    }

    fn client(name: &str) -> ClientName {
        ClientName::new(crate::locks::Front::Nlm, name.as_bytes()).unwrap()
    }

    /// Every client told at 1 s, and a reclaim of two of them put off at
    /// 2 s: on until both are decided and 5 s more; until 35 s after the
    /// last was put off when one does not come again; and never past 45 s.
    #[test]
    fn a_reclaim_put_off_is_waited_for() {
        let (a, b) = (client("a"), client("b"));
        let put_off = |at| {
            let grace = GraceClock::started(Kind::Notifiable, s(0));
            grace.all_notified(s(1));
            grace.put_off(&a, s(2));
            grace.put_off(&b, s(at));
            grace
        };
        let grace = put_off(2);
        assert_eq!(grace.end(), s(37));
        grace.decided(&a, s(12));
        assert!(grace.in_grace(s(36)));
        grace.decided(&b, s(20));
        assert_eq!(grace.end(), s(25));
        grace.decided(&b, s(24));
        assert!(!grace.in_grace(s(25)), "only what was awaited lengthens it");

        assert_eq!(put_off(4).end(), s(39));
        let late = GraceClock::started(Kind::Notifiable, s(0));
        late.put_off(&a, s(30));
        late.all_notified(s(30));
        assert_eq!(late.end(), LONGEST);
        late.decided(&a, s(43));
        assert_eq!(late.end(), LONGEST);
    }

    /// Over, it stays so: a reclaim put off, or decided, after its end does
    /// not begin it again. A start without one has none.
    #[test]
    fn a_grace_period_over_does_not_begin_again() {
        let a = client("a");
        let grace = GraceClock::started(Kind::Notifiable, s(0));
        grace.all_notified(s(1));
        assert!(!grace.in_grace(s(6)));
        grace.put_off(&a, s(6));
        assert!(!grace.in_grace(s(6)));
        let waited = GraceClock::started(Kind::Notifiable, s(0));
        waited.all_notified(s(1));
        waited.put_off(&a, s(1));
        assert!(!waited.in_grace(s(36)));
        waited.decided(&a, s(36));
        assert!(!waited.in_grace(s(36)));
        let none = GraceClock::started(Kind::None, s(0));
        none.put_off(&a, s(0));
        assert!(!none.in_grace(s(0)));
    }

    /// No more than 256 clients are awaited, and one that is goes on.
    #[test]
    fn a_bound_of_clients_is_awaited() {
        let grace = GraceClock::started(Kind::Notifiable, s(0));
        grace.all_notified(s(0));
        for n in 0..256 {
            grace.put_off(&client(&n.to_string()), s(1));
        }
        grace.put_off(&client("one more"), s(4));
        assert_eq!(grace.end(), s(36));
        grace.put_off(&client("0"), s(4));
        assert_eq!(grace.end(), s(39));
    }

    /// Something not read back: the full 45 s, whatever is notified.
    #[test]
    fn a_damaged_record_holds_the_full_grace() {
        let grace = GraceClock::started(Kind::Full, s(0));
        grace.all_notified(s(1));
        assert!(grace.in_grace(s(44)));
        assert!(!grace.in_grace(s(45)));
    }
}
