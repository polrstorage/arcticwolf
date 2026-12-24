//! The notices of a restart: SM_NOTIFY to each client recorded before
//! this start, at each server address its record names, so that its
//! kernel reclaims its locks (design 4.1, first row; 4.3, "NSM, phase
//! 1"). Run once a start, by [`notify`], once the listeners serve.
//!
//! # A notice
//!
//! For each recorded client and each of its contacts
//! (`crate::locks::restart::Recalled`), a [`Target`]: the client's
//! address, called from the server address it reached
//! (`super::reach`). The call is SM_NOTIFY with
//!
//! - `mon_name`: the server address the client reached, as text, or the
//!   `notify_name` given in its place. A Linux client registers the server
//!   with its statd under the address it mounted (fs/lockd/mon.c,
//!   `nsm_init_private`: `sm_mon_name` is `sm_addrbuf` unless
//!   `nsm_use_hostnames`), and its statd acts on a notice whose
//!   `mon_name`, or whose sender's address, matches a host it monitors
//!   (nfs-utils utils/statd/callback.c, `sm_notify_1_svc`). Both are
//!   given here: the name and the address it is sent from. Where clients
//!   mount an address that is not the server's own (a Kubernetes Service,
//!   a NAT), neither matches, and the name must be given.
//! - `state`: this start's number (`crate::fsal::state::StateNumber`),
//!   never one kept from before: statd acts only on a number other than
//!   the last it saw (`NL_STATE(lp) != argp->state`), and notices of the
//!   same number after the first are ignored, so trying again is safe.
//!
//! A client is told once SM_NOTIFY is answered SUCCESS at every one of
//! its targets. From then on the grace period waits for its reclaims
//! (`crate::locks::grace`, [`GraceClock::told`]). A client with no target
//! that can be called (a record whose contact is not an address) is never
//! told, and the grace period runs its full length.
//!
//! # When
//!
//! Not before `serving` says the listeners serve: a notice makes the
//! client reclaim at once (10 ms, design 1.3), and the reclaim must find
//! the lock manager listening. With a `notify_name`, not before that name
//! leads to this server either, 15 s at most (`super::routed`). Then, for
//! each target, `sm-notify`'s
//! schedule (nfs-utils utils/statd/sm-notify.c, `notify`: a wait of
//! `NSM_TIMEOUT`, 2 s, doubled after each try up to `NSM_MAX_TIMEOUT`,
//! 120 s, for `opt_max_retry`, 15 minutes), the grace period over or not
//! (decided 2026-12-17): a late notice is the only sign a client that was
//! unreachable at the restart ever gets that its locks are gone (its
//! kernel logs "failed to reclaim lock", fs/lockd/clntproc.c,
//! `nlmclnt_reclaim`).
//!
//! None while the books are frozen (`crate::locks::frozen`): the reclaim
//! it brings could not be answered. Asked before each try; the time frozen
//! is not counted, neither in the 15 minutes nor in the grace period, nor
//! in the 15 s for which a `notify_name` is waited for.
//!
//! # The first pass
//!
//! A client that does not answer must not keep the ones behind it from
//! their first try inside the grace period. With [`AT_ONCE`] notices in
//! flight and a first try of at most [`FIRST_TRY_WITHIN`], `Bounds::
//! clients` (256) targets whose first tries all time out are tried in
//! ceil(256 / 32) = 8 waves of 1.5 s: the last wave starts at 7 x 1.5 =
//! 10.5 s, inside the 15 s asked, and well inside the 45 s grace period
//! (behind the 15 s of `super::routed`, too).
//! A LAN client answers a connect in milliseconds; 1.5 s is a host that
//! does not answer. Later tries have [`TRY_WITHIN`], 5 s.
//!
//! What is held, and no more: every target's first try asks for its
//! place at the start, a second try 2 s after its first at the earliest,
//! and the places are handed out in the order asked (tokio's semaphore
//! is fair), so no second try goes before a first. Among the first tries
//! the order is the runtime's: the tasks are made first contact of every
//! client first, and a runtime of several threads does not promise that
//! they ask in that order. So the 10.5 s are for 256 targets, a client
//! with one address each; with n targets in all, the last first try
//! starts by (ceil(n / 32) - 1) x 1.5 s (1,024 targets, four addresses
//! each: 46.5 s).
//! Descriptors: [`AT_ONCE`] at most, one socket each
//! (`super::reach::DESCRIPTORS`).
//!
//! # Logged
//!
//! Per client and target: when told (with how many tries), the first
//! failure (then the tries go on quietly), and giving up after 15
//! minutes. At the end, how many were told.
//!
//! # NFSv4
//!
//! NLM's alone. NFSv4 ends the same grace period by RECLAIM_COMPLETE of
//! its own clients, and tells none of them: they learn of a restart from
//! the errors their next calls get.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::locks::frozen::Unfrozen;
use crate::locks::grace::GraceClock;
use crate::locks::records::Namer;
use crate::locks::restart::Recalled;
use crate::locks::{ClientName, Clock};
use crate::metrics::Metrics;

use super::reach::{Statd, Target, target};

/// How many notices are in flight at once.
pub const AT_ONCE: usize = 32;

/// How long a target's first try may take (the module's doc, "The first
/// pass").
pub const FIRST_TRY_WITHIN: Duration = Duration::from_millis(1500);

/// How long a later try may take.
pub const TRY_WITHIN: Duration = Duration::from_secs(5);

/// The wait after a first try that failed: `sm-notify`'s `NSM_TIMEOUT`.
pub const FIRST_WAIT: Duration = Duration::from_secs(2);

/// The longest wait between tries: `sm-notify`'s `NSM_MAX_TIMEOUT`.
pub const LONGEST_WAIT: Duration = Duration::from_secs(120);

/// How long the notices go on: `sm-notify`'s `opt_max_retry`.
pub const NOTIFY_FOR: Duration = Duration::from_secs(15 * 60);

/// What a start's notices are made of.
pub struct Notices {
    /// The clients recorded before this start, with their contacts.
    pub clients: Vec<Recalled>,
    /// This start's state number.
    pub number: u32,
    /// The name to send in place of the address reached
    /// (`[locks] notify_name`).
    pub notify_name: Option<Vec<u8>>,
    pub grace: Arc<GraceClock>,
    /// The grace period's time (`Books::unfrozen`).
    pub unfrozen: Unfrozen,
    pub statd: Arc<dyn Statd>,
    pub namer: Namer,
    /// Where each client's end is counted (`nlm_restart`: notified,
    /// given up, pending).
    pub metrics: Arc<Metrics>,
}

/// What the notices came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// Clients told at every target.
    pub told: usize,
    /// Clients not told at some target in 15 minutes, or with none to
    /// tell them at.
    pub not_told: usize,
}

/// One target's notices, on `sm-notify`'s schedule from `started`:
/// whether it was told.
async fn tell(
    notices: &Notices,
    places: &Semaphore,
    (client, target): (&ClientName, Target),
    started: Instant,
) -> bool {
    let mon_name = match &notices.notify_name {
        Some(name) => name.clone(),
        None => target.from.to_string().into_bytes(),
    };
    let (mut wait, mut within, mut tries) = (FIRST_WAIT, FIRST_TRY_WITHIN, 0u32);
    let mut last = started + NOTIFY_FOR;
    loop {
        let place = loop {
            last += notices.unfrozen.thawed().await;
            let place = places.acquire().await;
            if !notices.unfrozen.frozen() {
                break place;
            }
        };
        tries += 1;
        let answer = match place {
            Ok(_place) => {
                let deadline = Instant::now() + within;
                let call = notices
                    .statd
                    .notify(target, &mon_name, notices.number, deadline);
                tokio::time::timeout_at(deadline, call)
                    .await
                    .unwrap_or_else(|_| Err("no answer in time".into()))
            }
            Err(closed) => Err(closed.to_string()),
        };
        match answer {
            Ok(()) => {
                info!(
                    "{}: told of the restart at {} (state {}), at try {tries}",
                    (notices.namer)(client),
                    target.from,
                    notices.number
                );
                return true;
            }
            Err(why) if tries == 1 => info!(
                "{}: not told of the restart at {} yet ({why}); trying again for {} min",
                (notices.namer)(client),
                target.from,
                NOTIFY_FOR.as_secs() / 60
            ),
            Err(_) => {}
        }
        if Instant::now() + wait >= last {
            warn!(
                "{}: could not be told of the restart at {} in {} min: what it held \
                 before was not reclaimed, and its applications are not told",
                (notices.namer)(client),
                target.from,
                NOTIFY_FOR.as_secs() / 60
            );
            return false;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).clamp(FIRST_WAIT, LONGEST_WAIT);
        within = TRY_WITHIN;
    }
}

/// The notices of this start (the module's doc), once `serving` is sent
/// (or dropped: a server that stops before it serves tells nobody).
pub async fn notify(notices: Notices, serving: oneshot::Receiver<()>) -> Told {
    if serving.await.is_err() {
        return Told::default();
    }
    if let Some(name) = &notices.notify_name
        && !notices.clients.is_empty()
    {
        super::routed::leads_here(&*notices.statd, name, &notices.unfrozen).await;
    }
    let notices = Arc::new(notices);
    let places = Arc::new(Semaphore::new(AT_ONCE));
    let started = Instant::now();
    // Each client's targets, made first contact of every client first
    // (the order they then ask in is the runtime's: the module's doc).
    let most = notices
        .clients
        .iter()
        .map(|recalled| recalled.contacts.len())
        .max()
        .unwrap_or(0);
    let mut tasks = JoinSet::new();
    let mut unreachable = vec![false; notices.clients.len()];
    // How many targets of each client are still being tried.
    let mut left = vec![0usize; notices.clients.len()];
    for nth in 0..most {
        for (index, recalled) in notices.clients.iter().enumerate() {
            let Some(contact) = recalled.contacts.get(nth) else {
                continue;
            };
            let Some(target) = target(&recalled.client, contact) else {
                if let Some(cannot) = unreachable.get_mut(index) {
                    *cannot = true;
                }
                continue;
            };
            if let Some(tried) = left.get_mut(index) {
                *tried += 1;
            }
            let (notices, places) = (Arc::clone(&notices), Arc::clone(&places));
            tasks.spawn(async move {
                let client = notices.clients.get(index).map(|r| r.client.clone());
                let told = match &client {
                    Some(client) => tell(&notices, &places, (client, target), started).await,
                    None => false,
                };
                (index, told)
            });
        }
    }
    for (index, recalled) in notices.clients.iter().enumerate() {
        if recalled.contacts.is_empty()
            && let Some(cannot) = unreachable.get_mut(index)
        {
            *cannot = true;
        }
        if unreachable.get(index) == Some(&true) {
            warn!(
                "{}: its record names no address it can be told at: the grace period \
                 runs its full length",
                (notices.namer)(&recalled.client)
            );
        }
    }
    // A client with a target that cannot be called is never told; one
    // with none being tried is done with now, the others as their last
    // target's tries end.
    let mut failed = unreachable;
    let restart = &notices.metrics.nlm_restart;
    for (tried, failure) in left.iter().zip(&failed) {
        if *tried == 0 {
            restart.concluded(!failure);
        }
    }
    restart.notifying(left.iter().filter(|n| **n > 0).count());
    while let Some(done) = tasks.join_next().await {
        let Ok((index, told)) = done else {
            continue;
        };
        if !told && let Some(failure) = failed.get_mut(index) {
            *failure = true;
        }
        if let Some(tried) = left.get_mut(index) {
            *tried = tried.saturating_sub(1);
            if *tried == 0 {
                let told = failed.get(index) == Some(&false);
                restart.concluded(told);
                if told && let Some(recalled) = notices.clients.get(index) {
                    let now = notices.unfrozen.now();
                    notices.grace.told(&recalled.client, now);
                }
            }
        }
    }
    let not_told = failed.iter().filter(|failure| **failure).count();
    let told = Told {
        told: notices.clients.len().saturating_sub(not_told),
        not_told,
    };
    info!(
        "Locks: {} of {} recorded client(s) told of the restart",
        told.told,
        notices.clients.len()
    );
    told
}

#[cfg(test)]
mod tests;
