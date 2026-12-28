//! Tests that wait for what never comes, ended
//!
//! A test that waits for something the code under test no longer brings
//! about should fail and say so. A deadline on the runtime's clock does
//! that while the runtime can move its clock. A paused one
//! (`start_paused`) moves only when every task waits: a loop that no
//! longer sleeps, or sleeps for no time, keeps it still, and no
//! `tokio::time::timeout` ever ends; and a loop that sleeps again and
//! again, with no deadline around it, moves it on for ever. Both were seen
//! under `make mutants`, on edits of the loops of the grace period and of
//! the restart's notices (issue #94).
//!
//! So [`within`], and [`within_an_hour`] for what may take minutes of a
//! paused clock, go by real time too ([`AT_MOST`]).
//!
//! A test may also sleep itself, or call what loops with no wait between
//! that lets it look. Those loops read the clock, or whether the books are
//! frozen, at each turn: the stand-ins they read hold a [`Watch`], which
//! fails whoever still asks after [`AT_MOST`]: [`WatchedUptime`], and
//! `crate::locks::frozen::double::Freezes`. What neither sees: a loop that
//! asks no stand-in, in a test that sleeps with no deadline around it.

use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use crate::locks::{Clock, Uptime};

/// How long [`within`] waits, on the runtime's clock.
const DEADLINE: Duration = Duration::from_secs(10);

/// How long [`within_an_hour`] does, on a paused one.
const AN_HOUR: Duration = Duration::from_secs(3600);

/// How long either waits in real time, and how long a test may go on
/// asking a [`Watch`]: half of the 60 s after which libtest calls a test
/// slow and `ci/mutants-run.sh` a hang, and far more than a test takes that
/// never sleeps for real.
const AT_MOST: Duration = Duration::from_secs(30);

/// What `wait` comes to, or a failure of the test that names `what` did
/// not happen.
pub(crate) async fn within<T>(what: &str, wait: impl Future<Output = T>) -> T {
    within_time(DEADLINE, AT_MOST, what, wait).await
}

/// As [`within`], for a paused clock: a schedule of minutes ends in time,
/// and one that never does costs no hour.
pub(crate) async fn within_an_hour<T>(what: &str, wait: impl Future<Output = T>) -> T {
    within_time(AN_HOUR, AT_MOST, what, wait).await
}

/// `limit` is the runtime's time, `really` the real one.
async fn within_time<T>(
    limit: Duration,
    really: Duration,
    what: &str,
    wait: impl Future<Output = T>,
) -> T {
    tokio::select! {
        biased;
        came = tokio::time::timeout(limit, wait) => match came {
            Ok(came) => came,
            Err(_) => panic!("not within {} s: {what}", limit.as_secs()),
        },
        () = passed(really) => panic!("not within {really:?} of real time: {what}"),
    }
}

/// Returns after `time`, real time: a thread says so, which wakes the test
/// though its clock stands still. The thread ends with the wait.
async fn passed(time: Duration) {
    let (say, said) = tokio::sync::oneshot::channel();
    let (_waiting, waited_for) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if waited_for.recv_timeout(time) == Err(RecvTimeoutError::Timeout) {
            let _ = say.send(());
        }
    });
    let _ = said.await;
}

/// Since when, in real time, a test runs.
pub(crate) struct Watch(Instant);

impl Watch {
    pub(crate) fn new() -> Self {
        Self(Instant::now())
    }

    /// Fails the test, or the task of it, that still asks after
    /// [`AT_MOST`].
    pub(crate) fn look(&self) {
        assert!(
            self.0.elapsed() < AT_MOST,
            "still asked after {} s of real time: a loop waits for what never comes",
            AT_MOST.as_secs()
        );
    }
}

/// The server's own clock, [`Uptime`], watched: for a test that pauses the
/// runtime's time.
pub(crate) struct WatchedUptime {
    uptime: Uptime,
    watch: Watch,
}

impl WatchedUptime {
    pub(crate) fn starting() -> Self {
        Self {
            uptime: Uptime::starting(),
            watch: Watch::new(),
        }
    }
}

impl Clock for WatchedUptime {
    fn now(&self) -> Duration {
        self.watch.look();
        self.uptime.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "not within 10 s: a thing")]
    async fn what_does_not_come_is_named() {
        within("a thing", std::future::pending::<()>()).await;
    }

    /// A loop that sleeps for ever is ended by the paused clock's hour.
    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "not within 3600 s: a thaw")]
    async fn a_loop_that_sleeps_for_ever_is_ended() {
        let sleeps = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        within_an_hour::<()>("a thaw", sleeps).await;
    }

    /// A task that never sleeps keeps the paused clock still: real time ends
    /// the wait.
    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "not within 50ms of real time: a turn")]
    async fn a_loop_that_never_sleeps_is_ended() {
        tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let sleep = tokio::time::sleep(Duration::from_secs(1));
        within_time(AN_HOUR, Duration::from_millis(50), "a turn", sleep).await;
    }

    /// A clock whose test began 30 s ago fails who asks it; one of 29 s
    /// ago does not.
    #[tokio::test(start_paused = true)]
    async fn a_clock_asked_for_too_long_fails_who_asks() {
        let asked = |seconds| {
            let mut clock = WatchedUptime::starting();
            clock.watch.0 -= Duration::from_secs(seconds);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| clock.now()))
        };
        assert_eq!(asked(29).unwrap(), Duration::ZERO);
        let said = asked(30).unwrap_err();
        let said = said.downcast_ref::<String>().unwrap();
        assert!(said.contains("after 30 s of real time"), "{said}");
    }
}
