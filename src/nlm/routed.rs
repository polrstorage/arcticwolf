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
//! one before was. The name leads here once [`IN_A_ROW`] tries, 16, were
//! answered one after the other at one address of the name. A try that is
//! refused, or not answered in [`TRY_WITHIN`], ends the row, and the next
//! row begins [`BETWEEN`] later, at the name's next address if it has
//! several.
//!
//! One answer is not enough: it shows where that one connection went. For
//! about a second after a pod is deleted a Service with
//! `publishNotReadyAddresses` can name the old pod and the new one, and
//! the node sends each new connection to either (measured: at 20 of 20
//! deletions, and at 8 of them one answer had let the notices go; a client
//! was sent to the old pod, and lost its lock). The old pod answers none:
//! while it has its address the connection is refused, and after that it
//! is lost. Where the node draws lots for each connection, as kube-proxy
//! does with iptables and nftables (its `pkg/proxy`, "--mode random",
//! "numgen random"; v1.37), 16 in a row are answered with a chance of 2^-16
//! at most. Where it takes turns (IPVS, whose scheduler is `rr` unless set:
//! net/netfilter/ipvs/ip_vs_rr.c), a row ends at its second try, unless
//! somebody else's connection takes the old pod's turn each time.
//!
//! - **No `notify_name`, or nobody recorded**: nothing is waited for.
//! - **A name that leads here from the start** (the server's own address):
//!   16 tries with no pause between them, some milliseconds.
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
//! # Limits
//!
//! It is this node's rule that is seen. Another node's kube-proxy sets its
//! own, at its own time, and a client there may still be told too soon.
//! And with `sessionAffinity: ClientIP` all of this server's tries go where
//! the first one went: 16 say no more than one.
//!
//! What is counted is that a lock manager answers, not that it is this
//! one. The server before this one does not, once it was told to stop: it
//! takes no new connection while it drains (`crate::rpc::connections`,
//! `accept_until_shutdown`), and this one is not started on its state
//! before that drain is over (`crate::fsal::state`). One case is left, with
//! the state in a Secret: a server cut off from the Kubernetes API is
//! frozen, not stopped, when this one takes its place
//! (`crate::fsal::state::kubernetes`), and answers NULL for as long as it
//! is cut off. If the Service still names it, the row can be its answers
//! too.
//!
//! # NFSv4
//!
//! NLM's alone: an NFSv4 client is not told, it connects again by itself.

use std::net::IpAddr;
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

/// How many tries in a row have to be answered (the module's doc).
pub const IN_A_ROW: u32 = 16;

/// Between a try that was not answered and the next.
pub const BETWEEN: Duration = Duration::from_millis(50);

/// Waits until `name` leads to this server's lock manager, [`WITHIN`] of
/// the time `unfrozen` at most: whether it does. See the module's doc.
pub async fn leads_here(statd: &dyn Statd, name: &[u8], unfrozen: &Unfrozen) -> bool {
    let shown = String::from_utf8_lossy(name);
    let (started, since) = (Instant::now(), unfrozen.now());
    let left = || WITHIN.saturating_sub(unfrozen.now().saturating_sub(since));
    let mut why = "no answer in time".to_string();
    // The row: how many were answered, and at which address.
    let (mut answered, mut at) = (0, None);
    let mut rows_ended = 0;
    let leads = loop {
        unfrozen.thawed().await;
        if left().is_zero() {
            break false;
        }
        match tokio::time::timeout(left(), tried(statd, name, at, rows_ended)).await {
            Ok(Ok(address)) => {
                (answered, at) = (answered + 1, Some(address));
                if answered == IN_A_ROW {
                    break true;
                }
                continue;
            }
            Ok(Err(error)) => why = error,
            Err(_) => {}
        }
        (answered, at) = (0, None);
        rows_ended += 1;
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

/// One try, at the address `at` of the row it belongs to, or, the first of
/// one, at the address of `name` whose turn it is after `rows_ended` rows:
/// the address that answered.
async fn tried(
    statd: &dyn Statd,
    name: &[u8],
    at: Option<IpAddr>,
    rows_ended: usize,
) -> Result<IpAddr, String> {
    let address = match at {
        Some(address) => address,
        None => {
            let addresses = statd.addresses(name).await?;
            let turn = rows_ended.checked_rem(addresses.len());
            *turn
                .and_then(|turn| addresses.get(turn))
                .ok_or("the name has no address")?
        }
    };
    (statd.lock_manager_at(address, Instant::now() + TRY_WITHIN))
        .await
        .map_err(|error| format!("{address}: {error}"))?;
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::frozen::double::Freezes;
    use crate::nlm::reach::tests::{Monitor, Says};
    use crate::test_waits::{WatchedUptime, within_an_hour};
    use std::sync::Arc;

    const NAME: &[u8] = b"nfs.example";

    /// What `asking` for the name comes to: it ends, 15 s after it began and
    /// a freeze.
    async fn ended<T>(asking: impl Future<Output = T>) -> T {
        within_an_hour("the end of the wait for the name", asking).await
    }

    /// Locks that freeze when the test says so, and the time they do not.
    fn freezing() -> (Arc<Freezes>, Unfrozen) {
        let clock = Arc::new(WatchedUptime::starting());
        let freezes = Freezes::on(clock.clone());
        (freezes.clone(), Unfrozen::new(clock, freezes))
    }

    /// A name that leads here is asked 16 times, and nothing is waited for
    /// between them: the time is that of the calls.
    #[tokio::test(start_paused = true)]
    async fn a_name_that_leads_here_is_not_waited_for() {
        let monitor = Monitor::new(Says::Answers);
        assert!(ended(leads_here(&*monitor, NAME, &freezing().1)).await);
        assert_eq!(monitor.epoch.elapsed(), Duration::ZERO);
        assert_eq!(monitor.itself_asked(), [Duration::ZERO; 16]);
    }

    /// While nothing is there it is asked again, each try a new one: 50 ms
    /// after one that is refused, and after 500 ms where nobody answers. It
    /// goes on the moment 16 are answered.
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
            assert!(ended(waits).await.unwrap());
            let asked = monitor.itself_asked();
            assert_eq!(asked[1] - asked[0], Duration::from_millis(every));
            assert_eq!(monitor.epoch.elapsed(), Duration::from_millis(1650));
        }
    }

    /// A refusal ends the row: after fifteen answers and one refusal it
    /// takes sixteen more. A try nobody answers ends it as well.
    #[tokio::test(start_paused = true)]
    async fn sixteen_answers_in_a_row_are_asked_for() {
        for (says, costs) in [(Says::Refuses, 50), (Says::Silent, 550)] {
            let monitor = Monitor::new(Says::Answers);
            monitor.itself_first([Says::Answers; 15].into_iter().chain([says]));
            assert!(ended(leads_here(&*monitor, NAME, &freezing().1)).await);
            let asked = monitor.itself_asked();
            assert_eq!(asked[..16], [Duration::ZERO; 16]);
            assert_eq!(asked[16..], [Duration::from_millis(costs); 16]);
            assert_eq!(monitor.epoch.elapsed(), Duration::from_millis(costs));
        }
    }

    /// A Service that names two pods, one of them gone, and takes turns: it
    /// never leads here, however many are answered, and the 15 s end it.
    #[tokio::test(start_paused = true)]
    async fn answers_that_alternate_never_lead_here() {
        for says in [Says::Refuses, Says::Silent] {
            let monitor = Monitor::new(Says::Answers);
            monitor.itself_first([Says::Answers, says].into_iter().cycle().take(1_000));
            assert!(!ended(leads_here(&*monitor, NAME, &freezing().1)).await);
            assert_eq!(monitor.epoch.elapsed(), Duration::from_secs(15));
            assert!(monitor.itself_asked().len() > 2 * 16);
        }
    }

    /// Of two addresses of the name, one that answers is enough, and the row
    /// is that one's: the other, asked first, costs its one try.
    #[tokio::test(start_paused = true)]
    async fn a_row_is_at_one_address_of_the_name() {
        let other = IpAddr::from([192, 0, 2, 99]);
        for (other_first, costs) in [(true, 550), (false, 0)] {
            let monitor = Monitor::new(Says::Answers);
            monitor.set(other, Says::Silent);
            let itself = monitor.addresses.lock().unwrap().clone().unwrap()[0];
            let both = if other_first {
                [other, itself]
            } else {
                [itself, other]
            };
            *monitor.addresses.lock().unwrap() = Ok(both.to_vec());
            assert!(ended(leads_here(&*monitor, NAME, &freezing().1)).await);
            assert_eq!(monitor.epoch.elapsed(), Duration::from_millis(costs));
            assert_eq!(monitor.itself_asked().len(), 16 + usize::from(other_first));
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
            let leads = ended(leads_here(&*monitor, NAME, &freezing().1)).await;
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
            assert_eq!(ended(waits).await.unwrap(), leads_at.is_some());
            assert_eq!(monitor.epoch.elapsed().as_secs(), ends_at);
        }
    }
}
