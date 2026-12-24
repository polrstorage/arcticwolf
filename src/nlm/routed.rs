//! Before a restart's notices: the wait until the name they give clients
//! (`[locks] notify_name`) leads to this server.
//!
//! # Why
//!
//! A notice makes a client connect at once, to the name it mounted. Where
//! that is a Kubernetes Service and the server was started again as a new
//! pod, the Service leads to it only once the pod is Ready and the node's
//! kube-proxy has the rule: 1 to 2 s after the start (measured), and the
//! notices are ready to go in the first. A client whose connection was
//! reset gets over it (`crate::rpc::closing`). One that had none, as it had
//! made no lock call for 5 minutes and its kernel had closed it, does not:
//! its node makes a wrong entry for the new connection, and the reclaim
//! arrives 10 to 75 s after the notice (measured), too late in half of the
//! restarts.
//!
//! # How it is known
//!
//! The server asks for its own lock manager the way a client does: the
//! portmapper at the name, then NLM's NULL at the port that answers, each
//! a new connection from another port, so that no try is sent where the
//! one before was. A try has [`TRY_WITHIN`]; the next is [`BETWEEN`] later.
//! An answer shows that some lock manager is there. It is taken for this
//! one: its state is held by one server at a time (`crate::fsal::state`),
//! so none that ran before it still serves.
//!
//! - **No `notify_name`, or nobody recorded**: nothing is waited for.
//! - **A name that leads here from the start** (the server's own address):
//!   the first try answers.
//! - **It never does**: after [`WITHIN`], 15 s, the notices go all the same,
//!   and the log says why. So for a name that does not resolve here, one
//!   the server cannot reach itself by (a NAT or a network that does not
//!   lead back to the sender), or a pod that is not Ready by then. The
//!   clients are then told as they were before there was this wait.
//!
//! Nothing waits for the notices: the listeners serve, and the pod is
//! Ready, whatever they do. The grace period began before (`crate::startup
//! ::locks`), so no new lock is granted meanwhile. 15 s leave room in its
//! 45 s for a client told at the end of them: its 20 s, and 5 s more
//! (`crate::locks::grace`).
//!
//! # While the locks are frozen
//!
//! Nothing is asked and the 15 s stand still (`crate::locks::frozen`), as
//! the notices themselves do and the grace period does: what is away then
//! is the Kubernetes API, and without it the Service is not led here
//! either. After the thaw the name is asked for again.
//!
//! # A limit
//!
//! It is this node's rule that is seen. Another node's kube-proxy sets its
//! own, at its own time, and a client there may still be told too soon.
//!
//! # NFSv4
//!
//! NLM's alone: an NFSv4 client is not told, it connects again by itself.

use std::time::Duration;

use tokio::time::Instant;
use tracing::{info, warn};

use super::reach::Statd;
use crate::locks::Clock;
use crate::locks::frozen::Unfrozen;

/// How long the name is waited for. A readiness probe that fails once is
/// asked again after 10 s (`deploy/k8s/deployment.yaml`).
pub const WITHIN: Duration = Duration::from_secs(15);

/// How long one try may take: a connection sent to the wrong place gets no
/// answer, and only a new one gets another way.
pub const TRY_WITHIN: Duration = Duration::from_millis(500);

/// Between two tries.
pub const BETWEEN: Duration = Duration::from_millis(50);

/// Waits until `name` leads to this server's lock manager, [`WITHIN`] of
/// the time `unfrozen` at most: whether it does. See the module's doc.
pub async fn leads_here(statd: &dyn Statd, name: &[u8], unfrozen: &Unfrozen) -> bool {
    let shown = String::from_utf8_lossy(name);
    let (started, since) = (Instant::now(), unfrozen.now());
    let left = || WITHIN.saturating_sub(unfrozen.now().saturating_sub(since));
    let mut why = "no answer in time".to_string();
    let leads = loop {
        unfrozen.thawed().await;
        if left().is_zero() {
            break false;
        }
        match tokio::time::timeout(left(), tried(statd, name)).await {
            Ok(Ok(())) => break true,
            Ok(Err(error)) => why = error,
            Err(_) => {}
        }
        tokio::time::sleep(BETWEEN.min(left())).await;
    };
    if leads {
        info!(
            "Locks: {shown} leads to this server, {} ms after it was first asked: the \
             recorded clients are told of the restart now",
            started.elapsed().as_millis()
        );
    } else {
        warn!(
            "Locks: {shown} (locks.notify_name) did not lead to this server in {} s \
             ({why}): the recorded clients are told of the restart all the same, and one \
             that finds no server there may lose its locks",
            WITHIN.as_secs()
        );
    }
    leads
}

/// One try: an answer at any address of `name`.
async fn tried(statd: &dyn Statd, name: &[u8]) -> Result<(), String> {
    let mut why = "the name has no address".to_string();
    for address in statd.addresses(name).await? {
        match (statd.lock_manager_at(address, Instant::now() + TRY_WITHIN)).await {
            Ok(()) => return Ok(()),
            Err(error) => why = format!("{address}: {error}"),
        }
    }
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::Uptime;
    use crate::locks::frozen::double::Freezes;
    use crate::nlm::reach::tests::{Monitor, Says};
    use std::sync::Arc;

    const NAME: &[u8] = b"nfs.example";

    /// Locks that freeze when the test says so, and the time they do not.
    fn freezing() -> (Arc<Freezes>, Unfrozen) {
        let clock = Arc::new(Uptime::starting());
        let freezes = Freezes::on(clock.clone());
        (freezes.clone(), Unfrozen::new(clock, freezes))
    }

    /// A name that leads here is asked once, and nothing is waited for.
    #[tokio::test(start_paused = true)]
    async fn a_name_that_leads_here_is_not_waited_for() {
        let monitor = Monitor::new(Says::Answers);
        assert!(leads_here(&*monitor, NAME, &freezing().1).await);
        assert_eq!(monitor.epoch.elapsed(), Duration::ZERO);
        assert_eq!(monitor.itself_asked(), [Duration::ZERO]);
    }

    /// While nothing is there it is asked again, each try a new one: 50 ms
    /// after one that is refused, and after 500 ms where nobody answers. It
    /// goes on the moment one is answered.
    #[tokio::test(start_paused = true)]
    async fn it_is_asked_until_it_leads_here() {
        for (says, every) in [(Says::Refuses, 50), (Says::Silent, 550)] {
            let monitor = Monitor::new(Says::Answers);
            monitor.itself(says);
            let asking = Arc::clone(&monitor);
            let waits =
                tokio::spawn(async move { leads_here(&*asking, NAME, &freezing().1).await });
            tokio::time::sleep(Duration::from_millis(1625)).await;
            monitor.itself(Says::Answers);
            assert!(waits.await.unwrap());
            let asked = monitor.itself_asked();
            assert_eq!(asked[1] - asked[0], Duration::from_millis(every));
            assert_eq!(monitor.epoch.elapsed(), Duration::from_millis(1650));
        }
    }

    /// 15 s at most, whether nobody answers, somebody refuses, or the name
    /// is not one: not resolved, or without an address.
    #[tokio::test(start_paused = true)]
    async fn it_is_waited_for_15_s_at_most() {
        for (says, addresses) in [
            (Says::Silent, None),
            (Says::Refuses, None),
            (Says::Answers, Some(Err("no such host".to_string()))),
            (Says::Answers, Some(Ok(Vec::new()))),
        ] {
            let monitor = Monitor::new(Says::Answers);
            monitor.itself(says);
            if let Some(addresses) = addresses {
                *monitor.addresses.lock().unwrap() = addresses;
            }
            let leads = leads_here(&*monitor, NAME, &freezing().1).await;
            assert!(!leads, "{says:?}");
            assert_eq!(monitor.epoch.elapsed(), Duration::from_secs(15));
        }
    }

    /// Frozen from 10 s to 100 s: nothing is asked in it, and 5 of the 15 s
    /// are left after it, in which the name leads here or does not.
    #[tokio::test(start_paused = true)]
    async fn a_freeze_is_not_counted_and_the_name_is_asked_for_after_it() {
        for (leads_at, ends_at) in [(Some(103), 103), (None, 105)] {
            let monitor = Monitor::new(Says::Answers);
            monitor.itself(Says::Refuses);
            let (freezes, unfrozen) = freezing();
            let asking = Arc::clone(&monitor);
            let waits = tokio::spawn(async move { leads_here(&*asking, NAME, &unfrozen).await });
            tokio::time::sleep(Duration::from_millis(9_990)).await;
            freezes.freeze(true);
            tokio::time::sleep(Duration::from_millis(1_010)).await;
            let asked = monitor.itself_asked().len();
            tokio::time::sleep(Duration::from_millis(88_990)).await;
            assert_eq!(monitor.itself_asked().len(), asked);
            freezes.freeze(false);
            if let Some(at) = leads_at {
                tokio::time::sleep(Duration::from_secs(at - 100)).await;
                monitor.itself(Says::Answers);
            }
            assert_eq!(waits.await.unwrap(), leads_at.is_some());
            assert_eq!(monitor.epoch.elapsed().as_secs(), ends_at);
        }
    }
}
