//! The grace period's clock (design D8): none when no client was
//! recorded at startup; otherwise until every recorded client is done
//! with it, [`LONGEST`] at most. What is decided in it is the books'
//! (`Books::lock`: only a reclaim is granted in it, and none after it, as
//! lockd's `nlmsvc_lock`, fs/lockd/svclock.c v6.12 and v7.0).
//!
//! # When a client is done
//!
//! One rule: a client is waited for until a moment of its own, which each
//! thing that is seen of it sets anew ([`Seen::until`]).
//!
//! | Seen of a client | It is waited for |
//! |---|---|
//! | nothing: it was not told of the restart | [`LONGEST`] |
//! | told ([`GraceClock::told`]) | [`RECLAIMS_WITHIN`], 20 s, and [`AFTER_DONE`], 5 s |
//! | told, and a reclaim decided ([`Grace::decided`]) | 5 s from the later of the two |
//! | a reclaim put off ([`Grace::put_off`]) | [`SENT_AGAIN_WITHIN`], 35 s, and no less than if it had sent none |
//!
//! - **Told and silent.** That a client was told does not say its reclaim
//!   arrives soon. On the server's own network it does, 10 ms after the
//!   notice (measured). Where a Kubernetes Service stands between them and
//!   the server was started again at a new address, the client's first
//!   tries go nowhere: with the lock manager's connections ended by a reset
//!   (`crate::rpc::closing`, which says why), they do for 10 s, and the
//!   reclaim arrives 11 s after the notice (measured).
//! - **Many locks.** NLM has no "that was the last" (NFSv4.1 has:
//!   RECLAIM_COMPLETE). A Linux client reclaims its locks one after
//!   another, each once the one before is answered (fs/lockd/clntlock.c,
//!   `reclaimer`), so each reclaim gives the next its 5 s.
//! - **Whatever the reclaim is answered.** One that is refused (its file is
//!   gone) says as much of its client as one that is granted; a front end
//!   that refuses one itself says so too (`Books::reclaim_refused`).
//! - **Put off.** Frozen books leave a reclaim without an answer
//!   (`super::frozen`), and its client sends it again.
//! - **Several addresses.** Told is told at every address the client
//!   reached (`crate::nlm::notify`): a reclaim that arrives before that
//!   ends nothing yet.
//! - **Nothing to reclaim.** A client stays recorded for 5 to 6 minutes
//!   after it last used a lock (`super::records`), and nothing says it
//!   holds none: it is waited for as any other, so every client's new
//!   locks wait 25 s from its notice, once a restart.
//! - **Not recorded.** Waited for only once a reclaim of it was put off,
//!   as if it had been told then.
//!
//! All of it is in the time of [`Unfrozen`](super::frozen::Unfrozen),
//! which stands still while the books are frozen. Once over, the grace
//! period does not begin again: a lock may have been granted to another.
//!
//! A start whose records could not all be read back ([`Kind::Full`]) has
//! clients nobody can tell: nothing shortens it.
//!
//! NFSv4 uses it as it stands: one grace period for both front ends (an
//! NFSv4 lock and an NLM lock on one file are in one table), where a
//! recorded NFSv4 client is done at its RECLAIM_COMPLETE, one more thing
//! that is seen of it. A client told to ask again for a reclaim
//! (NFS4ERR_DELAY) is waited for as NLM's is.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::{ClientName, Grace};

/// The longest grace period: lockd's is 50 s (`get_lockd_grace_period`,
/// fs/lockd/svc.c), Ganesha's and nfsd's NFSv4 90 s (design D8).
pub const LONGEST: Duration = Duration::from_secs(45);

/// How long after a notice a client's first reclaim is waited for. Behind
/// a Service it arrives after 11 s (the module's doc): the 10 s for which
/// the node keeps the entry of a connection that was reset
/// (`nf_conntrack_tcp_timeout_close`), and the next SYN after it.
pub const RECLAIMS_WITHIN: Duration = Duration::from_secs(20);

/// How long a client is still waited for after that, or after its latest
/// reclaim, for the next one; and one that was told "grace" asks again
/// every 5 s (design 1.3).
pub const AFTER_DONE: Duration = Duration::from_secs(5);

/// By when a Linux client has sent a reclaim again that was not answered:
/// after 10, 20 and 30 s, and from 10 s anew (the timeouts of its lockd,
/// fs/lockd/host.c, `nlm_bind_host`: 10 s, 10 more each time, 60 in all;
/// net/sunrpc/xprt.c, `xprt_adjust_timeout`; v6.8 and v7.0; the first
/// measured at 10.0 to 10.5 s), and 5 s more.
pub const SENT_AGAIN_WITHIN: Duration = Duration::from_secs(35);

/// The most clients that are waited for at once: as many as the books
/// record (`super::Bounds`).
const MOST_AWAITED: usize = 256;

/// What a start found, as the grace period goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// No client was recorded: no grace period.
    None,
    /// Clients were recorded, every one read back: until each is done,
    /// [`LONGEST`] at most.
    Notifiable,
    /// Something could not be read back: [`LONGEST`], whoever is done.
    Full,
}

/// A client's latest reclaim.
#[derive(Clone, Copy, Debug)]
enum Reclaim {
    /// Granted or refused, then.
    Decided(Duration),
    /// Left without an answer, then.
    PutOff(Duration),
}

/// What was seen of a client since the start.
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    told: Option<Duration>,
    reclaim: Option<Reclaim>,
}

impl Seen {
    /// Until when it is waited for, as things stand; `None` while it is
    /// not told. The module's table.
    fn until(&self) -> Option<Duration> {
        let told = self.told?;
        let silent = told
            .saturating_add(RECLAIMS_WITHIN)
            .saturating_add(AFTER_DONE);
        Some(match self.reclaim {
            None => silent,
            Some(Reclaim::Decided(at)) => told.max(at).saturating_add(AFTER_DONE),
            Some(Reclaim::PutOff(at)) => silent.max(at.saturating_add(SENT_AGAIN_WITHIN)),
        })
    }
}

/// The grace period of one start. See the module's doc.
#[derive(Debug)]
pub struct GraceClock {
    kind: Kind,
    /// The last moment it may end at.
    longest: Duration,
    waited: Mutex<Waited>,
}

/// Whom the grace period waits for.
#[derive(Debug)]
struct Waited {
    /// The clients recorded before the start, and those with a reclaim put
    /// off.
    clients: HashMap<ClientName, Seen>,
    /// It was seen to be over: a lock may be granted since.
    over: bool,
}

impl GraceClock {
    /// The grace period of a start of `kind` at `now`, with `recorded` the
    /// clients recorded before it.
    pub fn started(
        kind: Kind,
        now: Duration,
        recorded: impl IntoIterator<Item = ClientName>,
    ) -> Self {
        let longest = match kind {
            Kind::None => Duration::ZERO,
            Kind::Notifiable | Kind::Full => now.saturating_add(LONGEST),
        };
        let clients = recorded.into_iter().map(|name| (name, Seen::default()));
        Self {
            kind,
            longest,
            waited: Mutex::new(Waited {
                clients: clients.collect(),
                over: false,
            }),
        }
    }

    fn waited(&self) -> MutexGuard<'_, Waited> {
        self.waited.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// `client` was told of the restart, at every address it reached.
    pub fn told(&self, client: &ClientName, now: Duration) {
        self.see(now, |clients| {
            if let Some(seen) = clients.get_mut(client) {
                seen.told = Some(now);
            }
        });
    }

    /// When it ends, as things are now.
    pub fn end(&self) -> Duration {
        self.end_of(&self.waited())
    }

    fn end_of(&self, waited: &Waited) -> Duration {
        if self.kind != Kind::Notifiable {
            return self.longest;
        }
        let each = waited.clients.values().map(Seen::until);
        let all: Option<Vec<Duration>> = each.collect();
        let last = all.and_then(|all| all.into_iter().max());
        last.map_or(self.longest, |last| last.min(self.longest))
    }

    /// Whether it is over at `now`: then for good.
    fn over(&self, waited: &mut Waited, now: Duration) -> bool {
        waited.over = waited.over || now >= self.end_of(waited);
        waited.over
    }

    /// `what` was seen at `now`: nothing any more, once it is over.
    fn see(&self, now: Duration, what: impl FnOnce(&mut HashMap<ClientName, Seen>)) {
        let mut waited = self.waited();
        if !self.over(&mut waited, now) {
            what(&mut waited.clients);
        }
    }
}

impl Grace for GraceClock {
    fn in_grace(&self, now: Duration) -> bool {
        !self.over(&mut self.waited(), now)
    }

    fn put_off(&self, client: &ClientName, now: Duration) {
        self.see(now, |clients| {
            if !clients.contains_key(client) {
                if clients.len() >= MOST_AWAITED {
                    return;
                }
                let told = Some(now);
                let seen = Seen {
                    told,
                    reclaim: None,
                };
                clients.insert(client.clone(), seen);
            }
            if let Some(seen) = clients.get_mut(client) {
                seen.reclaim = Some(Reclaim::PutOff(now));
            }
        });
    }

    fn decided(&self, client: &ClientName, now: Duration) {
        self.see(now, |clients| {
            if let Some(seen) = clients.get_mut(client) {
                seen.reclaim = Some(Reclaim::Decided(now));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::Front;

    const fn s(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn client(name: &str) -> ClientName {
        ClientName::new(Front::Nlm, name.as_bytes()).unwrap()
    }

    /// A start at 0 with clients "a" and "b" recorded.
    fn of_two(kind: Kind) -> GraceClock {
        GraceClock::started(kind, s(0), [client("a"), client("b")])
    }

    /// No client recorded: never in grace, from its first moment.
    #[test]
    fn no_record_no_grace() {
        let grace = GraceClock::started(Kind::None, s(100), []);
        assert!(!grace.in_grace(s(100)));
        grace.told(&client("a"), s(100));
        grace.put_off(&client("a"), s(100));
        assert!(!grace.in_grace(s(99)), "not even before it started");
    }

    /// Nobody told: on to the 45th second after the start, off at it.
    #[test]
    fn grace_ends_at_45_s_unnotified() {
        let grace = GraceClock::started(Kind::Notifiable, s(10), [client("a")]);
        assert!(grace.in_grace(s(10)));
        assert!(grace.in_grace(s(54)));
        assert!(!grace.in_grace(s(55)));
        assert!(!grace.in_grace(s(1000)));
    }

    /// On the server's own network, each client reclaiming as it is told:
    /// off 5 s after the last of it.
    #[test]
    fn clients_that_reclaim_at_once_end_it_5_s_later() {
        let (grace, a, b) = (of_two(Kind::Notifiable), client("a"), client("b"));
        grace.told(&a, s(1));
        grace.decided(&a, s(1));
        grace.told(&b, s(2));
        assert_eq!(grace.end(), s(27), "b is waited for");
        grace.decided(&b, s(2));
        assert_eq!(grace.end(), s(7));
        assert!(grace.in_grace(s(6)));
        assert!(!grace.in_grace(s(7)));
    }

    /// Behind a Service: the reclaim 12 s after the notice is in time, and
    /// ends it 5 s later.
    #[test]
    fn a_reclaim_that_comes_late_is_waited_for() {
        let (grace, a, b) = (of_two(Kind::Notifiable), client("a"), client("b"));
        grace.told(&a, s(1));
        grace.told(&b, s(1));
        grace.decided(&a, s(13));
        assert_eq!(grace.end(), s(26), "b is waited for");
        grace.decided(&b, s(13));
        assert_eq!(grace.end(), s(18));
    }

    /// A client that reclaims nothing is waited for 20 s and 5 s more, one
    /// told late from its own notice, 45 s after the start at most.
    #[test]
    fn a_silent_client_holds_it_25_s_from_its_own_notice() {
        for (told, end) in [(0, 25), (6, 31), (14, 39), (30, 45)] {
            let (grace, a, b) = (of_two(Kind::Notifiable), client("a"), client("b"));
            grace.told(&a, s(0));
            grace.decided(&a, s(0));
            assert_eq!(grace.end(), LONGEST, "b is not told");
            grace.told(&b, s(told));
            assert_eq!(grace.end(), s(end), "b told at {told}");
        }
    }

    /// Each reclaim of a client moves the end: one with many locks is given
    /// 5 s after each.
    #[test]
    fn each_reclaim_gives_5_s_for_the_next() {
        let grace = GraceClock::started(Kind::Notifiable, s(0), [client("b")]);
        let b = client("b");
        grace.told(&b, s(0));
        for at in [1, 5, 9, 13] {
            grace.decided(&b, s(at));
            assert_eq!(grace.end(), s(at + 5));
        }
        grace.decided(&b, s(18));
        assert_eq!(grace.end(), s(18), "it had ended");
    }

    /// A reclaim before its client is told at every address counts, from
    /// the last notice; one of a client that was not recorded changes
    /// nothing.
    #[test]
    fn a_reclaim_before_the_last_notice_counts_once_told() {
        let (grace, a, b) = (of_two(Kind::Notifiable), client("a"), client("b"));
        grace.told(&a, s(0));
        grace.decided(&a, s(0));
        grace.decided(&b, s(1));
        grace.told(&client("stranger"), s(1));
        grace.decided(&client("stranger"), s(1));
        assert_eq!(grace.end(), LONGEST, "b is not told");
        grace.told(&b, s(6));
        assert_eq!(grace.end(), s(11));
    }

    /// Every client told at 1 s, and a reclaim of two of them put off at
    /// 2 s: on until both are decided and 5 s more; until 35 s after the
    /// last was put off when one does not come again; and never past 45 s.
    #[test]
    fn a_reclaim_put_off_is_waited_for() {
        let (a, b) = (client("a"), client("b"));
        let put_off = |at| {
            let grace = of_two(Kind::Notifiable);
            grace.told(&a, s(1));
            grace.told(&b, s(1));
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

        assert_eq!(put_off(4).end(), s(39));
        let late = of_two(Kind::Notifiable);
        late.put_off(&a, s(30));
        late.told(&a, s(30));
        late.told(&b, s(30));
        assert_eq!(late.end(), LONGEST);
        late.decided(&a, s(43));
        assert_eq!(late.end(), LONGEST);
    }

    /// Both reasons at once: a reclaim put off, and the client told at its
    /// last address only after it, is waited for until the later of the
    /// two; and one put off after another was decided anew.
    #[test]
    fn put_off_and_told_wait_for_the_later() {
        let a = client("a");
        let start = || GraceClock::started(Kind::Notifiable, s(0), [a.clone()]);
        for (told, end) in [(2, 37), (11, 37), (12, 37), (13, 38)] {
            let grace = start();
            grace.put_off(&a, s(2));
            assert_eq!(grace.end(), LONGEST, "not told everywhere");
            grace.told(&a, s(told));
            assert_eq!(grace.end(), s(end), "told at {told}");
        }
        let grace = start();
        grace.told(&a, s(1));
        grace.decided(&a, s(2));
        grace.put_off(&a, s(3));
        assert_eq!(grace.end(), s(38));
    }

    /// Over, it stays so: whatever is seen of a client after its end does
    /// not begin it again, nor what was seen before the end and is told of
    /// after a lock was decided past it.
    #[test]
    fn a_grace_period_over_does_not_begin_again() {
        let a = client("a");
        let ends_at_6 = || {
            let grace = GraceClock::started(Kind::Notifiable, s(0), [a.clone()]);
            grace.told(&a, s(1));
            grace.decided(&a, s(1));
            grace
        };
        type Sees = fn(&GraceClock, &ClientName, Duration);
        let all: [Sees; 3] = [GraceClock::told, Grace::put_off, Grace::decided];
        for sees in all {
            let late = ends_at_6();
            sees(&late, &a, s(6));
            assert!(!late.in_grace(s(6)));
            let overtaken = ends_at_6();
            assert!(!overtaken.in_grace(s(6)));
            sees(&overtaken, &a, s(5));
            assert_eq!(overtaken.end(), s(6));
            assert!(!overtaken.in_grace(s(6)));
            let in_time = ends_at_6();
            sees(&in_time, &a, s(5));
            assert!(in_time.in_grace(s(9)));
        }
    }

    /// One not recorded is waited for once a reclaim of it was put off, as
    /// one told then; 256 clients in all, and one that is goes on.
    #[test]
    fn a_bound_of_clients_is_awaited() {
        let grace = GraceClock::started(Kind::Notifiable, s(0), [client("0")]);
        grace.told(&client("0"), s(0));
        grace.decided(&client("0"), s(0));
        for n in 1..256 {
            grace.put_off(&client(&n.to_string()), s(1));
        }
        grace.put_off(&client("one more"), s(4));
        assert_eq!(grace.end(), s(36));
        grace.put_off(&client("0"), s(4));
        assert_eq!(grace.end(), s(39));
        for n in 0..256 {
            grace.decided(&client(&n.to_string()), s(5));
        }
        assert_eq!(grace.end(), s(10));
    }

    /// Something not read back: the full 45 s, whoever is done.
    #[test]
    fn a_damaged_record_holds_the_full_grace() {
        let grace = of_two(Kind::Full);
        for name in ["a", "b"] {
            grace.told(&client(name), s(1));
            grace.decided(&client(name), s(1));
        }
        assert!(grace.in_grace(s(44)));
        assert!(!grace.in_grace(s(45)));
    }
}
