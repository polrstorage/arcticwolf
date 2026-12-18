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
//! A start whose records could not all be read back ([`Kind::Full`]) has
//! clients nobody can tell: [`GraceClock::all_notified`] does not shorten
//! it.
//!
//! NFSv4 uses it as it stands: one grace period for both front ends (an
//! NFSv4 lock and an NLM lock on one file are in one table), with
//! RECLAIM_COMPLETE of every recorded NFSv4 client as its own way to end
//! early, which is NFSv4's to add.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use super::Grace;

/// The longest grace period: lockd's is 50 s (`get_lockd_grace_period`,
/// fs/lockd/svc.c), Ganesha's and nfsd's NFSv4 90 s (design D8).
pub const LONGEST: Duration = Duration::from_secs(45);

/// How long after the last recorded client was notified the grace period
/// still lasts: the Linux client reclaims within milliseconds of a
/// notice (design 1.3, measured), and asks again every 5 s while it is
/// told "grace" (1.3).
pub const AFTER_NOTIFIED: Duration = Duration::from_secs(5);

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
    /// When it ends, on the books' clock.
    end: Mutex<Duration>,
}

impl GraceClock {
    /// The grace period of a start of `kind` at `now`, on the books'
    /// clock.
    pub fn started(kind: Kind, now: Duration) -> Self {
        let end = match kind {
            Kind::None => Duration::ZERO,
            Kind::Notifiable | Kind::Full => now.saturating_add(LONGEST),
        };
        Self {
            kind,
            end: Mutex::new(end),
        }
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
        let mut end = self.end.lock().unwrap_or_else(PoisonError::into_inner);
        *end = (*end).min(now.saturating_add(AFTER_NOTIFIED));
    }

    /// When it ends, on the books' clock.
    pub fn end(&self) -> Duration {
        *self.end.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Grace for GraceClock {
    fn in_grace(&self, now: Duration) -> bool {
        now < self.end()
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

    /// Something not read back: the full 45 s, whatever is notified.
    #[test]
    fn a_damaged_record_holds_the_full_grace() {
        let grace = GraceClock::started(Kind::Full, s(0));
        grace.all_notified(s(1));
        assert!(grace.in_grace(s(44)));
        assert!(!grace.in_grace(s(45)));
    }
}
