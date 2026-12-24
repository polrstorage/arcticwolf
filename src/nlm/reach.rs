//! Reaching a client's status monitor: the probe before a client's first
//! lock at a server address (design D1, [`Prober`]), and the calls the
//! restart's notices make (`super::notify`), both through [`Statd`]; and
//! its lock manager, for GRANTED (`super::grant`), through [`Lockd`]. And
//! this server's own lock manager by the name it gives its clients, before
//! those notices (`super::routed`).
//!
//! # Whom
//!
//! A [`Target`] is made of what the server knows of a client without
//! asking it: the address its calls came from, in its name
//! (`super::edge::address_of`), and the server address they reached, its
//! [`Contact`] (`super::edge::reached_of`). `caller_name` and every other
//! byte of a request's body are never called; the one name that is resolved
//! is the operator's, `[locks] notify_name`. Here is the one place that
//! makes a `Callee` (`tests/test_architecture.rs`,
//! `only_the_outbound_client_connects_out`).
//!
//! # The probe
//!
//! Before a client's record names a server address (its first lock, or
//! its first lock at another address: `crate::locks::records`), the
//! server asks the client's portmapper for its status monitor and calls
//! that monitor's NULL, from that address: the path a notice of a restart
//! takes. A client that does not answer gets NLM4_DENIED_NOLOCKS, which
//! its application sees as ENOLCK at once (design 1.3, measured), and no
//! record is written.
//!
//! - **Within [`PROBE_WITHIN`], 5 s.** The client's lockd sends a LOCK
//!   again after `nlm_timeout`, 10 s by default and 3 s at the least the
//!   sysctl takes (fs/lockd/host.c, `nlm_bind_host`: `to_initval =
//!   nlm_timeout * HZ`; fs/lockd/svc.c, `nlm_timeout_min`; include/linux/
//!   lockd/lockd.h, `LOCKD_DFLT_TIMEO`; v7.0). At the default the answer
//!   comes before the client asks again; at 3 or 4 s the second LOCK waits
//!   behind the first on its connection, which serves one request at a
//!   time (`crate::rpc::connections`), and finds the answer remembered.
//!   Only that client's own connection waits: each lockd host has one.
//! - **Remembered.** A client that did not answer is refused without a
//!   probe for [`REMEMBER_UNREACHABLE`], 60 s, keyed by its address and
//!   the server address: one line in the log for each, not one per call.
//!   One that answered is not remembered here: its record is what says
//!   so, and it is probed again only once forgotten (`records`,
//!   `FORGET_AFTER`). A probe that finds every one of
//!   [`PROBES_AT_ONCE`] places taken until its deadline is refused and
//!   not remembered: the server was busy, not the client.
//! - **TEST, UNLOCK and CANCEL make none**: they record nothing.
//! - **Counted**: each lock refused so, probed or remembered, in the
//!   metrics' `nlm_restart.probes_refused`.
//!
//! # Addresses no longer the server's
//!
//! With `[locks] notify_name` set ([`Prober::naming`]), before a record
//! gains a contact the probe says which of its contacts the kernel says
//! are not this machine's ([`Statd::ours`], `crate::rpc::outbound::owned`,
//! whose doc says the limits of that answer), and the record leaves them
//! out (`crate::locks::records`). A notice from such an address goes out
//! from the address the kernel picks, and the client's statd matches it
//! by the name (`sm_notify_1_svc`); an address still the server's, or one
//! the kernel says nothing certain of, is kept. Without a name nothing is
//! left out. The question waits for nothing (each one a bind of
//! microseconds, one at a time): the probe keeps its 5 s whole.
//!
//! # A limit
//!
//! The probe shows that something at the client's address answered for a
//! status monitor, not that it is the one that monitors this server. A
//! client behind a NAT host that runs its own rpcbind and rpc.statd (a
//! container that mounts for itself on another host, say) passes the
//! probe against that host, and the notices of a restart go to that
//! host's statd, which monitors nothing of ours and ignores them
//! (`sm_notify_1_svc`, nfs-utils utils/statd/callback.c): such a client
//! is never told, and its locks are lost at a restart. No call of NSM
//! version 1 that a remote host may make tells the two apart (MON and
//! STAT's answers are the caller's own: `caller_is_localhost`,
//! utils/statd/monitor.c).
//!
//! # NFSv4
//!
//! The probe and these calls are NLM's alone; the outbound client under
//! them (`crate::rpc::outbound`) is what NFSv4.0's callbacks would use.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::locks::records::Namer;
use crate::locks::{ClientName, Clock, Contact, Probe};
use crate::metrics::Metrics;
use crate::protocol::v3::nlm::NlmMessage;
use crate::protocol::v3::nsm::{NsmMessage, SM_NOTIFY, SM_NULL, SM_PROGRAM, SM_VERSION};
use crate::rpc::outbound::{
    CallError, Callee, Owned, Registered, call_registered, owned, registered,
};

use super::grant::{Answer, Lockd, Reached};
use super::{NLM_PROGRAM, NLM_V4, Procedure, edge};

/// How long a probe takes at most (the module's doc).
pub const PROBE_WITHIN: Duration = Duration::from_secs(5);

/// How long a client that did not answer a probe is refused without
/// another.
pub const REMEMBER_UNREACHABLE: Duration = Duration::from_secs(60);

/// How many probes run at once; one more waits for a place within its
/// own deadline.
pub const PROBES_AT_ONCE: usize = 8;

/// The most clients remembered as unreachable at once: past it, one more
/// is refused and not remembered.
const MOST_REMEMBERED: usize = 4096;

/// The descriptors the server's calls out hold at most at once: one for
/// each probe and each notice in flight (each call holds one socket at a
/// time, `crate::rpc::outbound`; `super::grant::AT_ONCE` more where
/// waiting clients are told; the calls of `super::routed` are over before
/// the first notice). What the connection budget is
/// to keep for them in a server that turns locks on; and one for the
/// question whether an address is still the server's, asked one at a time.
pub const DESCRIPTORS: usize = PROBES_AT_ONCE + super::notify::AT_ONCE + 1;

/// A client's status monitor or lock manager, as a call out reaches it:
/// its address and the server address to call it from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub client: IpAddr,
    pub from: IpAddr,
}

/// The target of `client` at `contact`; `None` when either is not an
/// NLM client's or contact.
pub fn target(client: &ClientName, contact: &Contact) -> Option<Target> {
    Some(Target {
        client: edge::address_of(client)?,
        from: edge::reached_of(contact)?,
    })
}

/// What reaches a client's status monitor: [`Network`], or a stand-in in
/// tests.
#[async_trait]
pub trait Statd: Send + Sync {
    /// Its NULL procedure, answered before `deadline`.
    async fn null(&self, target: Target, deadline: Instant) -> Result<(), String>;

    /// SM_NOTIFY of `mon_name` at state `state`, answered before
    /// `deadline`.
    async fn notify(
        &self,
        target: Target,
        mon_name: &[u8],
        state: u32,
        deadline: Instant,
    ) -> Result<(), String>;

    /// Whether `address` is still the server's (the module's doc).
    fn ours(&self, address: IpAddr) -> Owned;

    /// The addresses of `name`, the server's own `notify_name`
    /// (`super::routed`).
    async fn addresses(&self, name: &[u8]) -> Result<Vec<IpAddr>, String>;

    /// The NULL procedure of the lock manager at `address`, one of those,
    /// answered before `deadline`.
    async fn lock_manager_at(&self, address: IpAddr, deadline: Instant) -> Result<(), String>;
}

/// The status monitors on the network, through `crate::rpc::outbound`.
#[derive(Default)]
pub struct Network {
    /// Where the portmappers listen in tests: 111 otherwise.
    #[cfg(test)]
    pub portmapper: Option<u16>,
}

impl Network {
    fn callee(&self, target: Target) -> Callee {
        let callee = Callee::new(target.client, target.from);
        #[cfg(test)]
        let callee = match self.portmapper {
            Some(port) => callee.with_portmapper(port),
            None => callee,
        };
        callee
    }
}

#[async_trait]
impl Statd for Network {
    async fn null(&self, target: Target, deadline: Instant) -> Result<(), String> {
        let called = (SM_PROGRAM, SM_VERSION, SM_NULL);
        call_registered(&self.callee(target), called, &[], deadline)
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }

    async fn notify(
        &self,
        target: Target,
        mon_name: &[u8],
        state: u32,
        deadline: Instant,
    ) -> Result<(), String> {
        let args = NsmMessage::serialize_notify(mon_name, state).map_err(|e| e.to_string())?;
        let called = (SM_PROGRAM, SM_VERSION, SM_NOTIFY);
        call_registered(&self.callee(target), called, &args, deadline)
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }

    fn ours(&self, address: IpAddr) -> Owned {
        owned(address)
    }

    async fn addresses(&self, name: &[u8]) -> Result<Vec<IpAddr>, String> {
        let name = std::str::from_utf8(name).map_err(|error| error.to_string())?;
        let found = tokio::net::lookup_host((name, 0)).await;
        let found = found.map_err(|error| format!("it could not be resolved: {error}"))?;
        Ok(found.map(|at| at.ip()).collect())
    }

    async fn lock_manager_at(&self, address: IpAddr, deadline: Instant) -> Result<(), String> {
        // From the address the kernel picks, as any client's call.
        let from = Ipv4Addr::UNSPECIFIED.into();
        let itself = self.callee(Target {
            client: address,
            from,
        });
        let called = (NLM_PROGRAM, NLM_V4, Procedure::Null as u32);
        call_registered(&itself, called, &[], deadline)
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }
}

#[async_trait]
impl Lockd for Network {
    async fn lock_manager(
        &self,
        target: Target,
        deadline: Instant,
    ) -> Result<Box<dyn Reached>, CallError> {
        let connected = registered(&self.callee(target), (NLM_PROGRAM, NLM_V4), deadline).await?;
        Ok(Box::new(connected))
    }
}

#[async_trait]
impl Reached for Registered {
    async fn granted(self: Box<Self>, args: &[u8], deadline: Instant) -> Answer {
        match self.call(Procedure::Granted as u32, args, deadline).await {
            Ok(result) => match NlmMessage::deserialize_res(&result) {
                Ok(res) => Answer::Said(res.stat.stat),
                Err(_) => Answer::Silent("a reply that is no nlm4_res".into()),
            },
            Err(CallError::Rejected(why)) => Answer::Rejected(why),
            Err(error) => Answer::Silent(error.to_string()),
        }
    }
}

/// D1's probe (the module's doc), given to the records
/// (`crate::locks::records::DurableRecords::new`).
pub struct Prober {
    statd: Arc<dyn Statd>,
    /// The books' clock, which says how long a refusal is remembered.
    clock: Arc<dyn Clock>,
    namer: Namer,
    /// Where each refusal is counted (`nlm_restart.probes_refused`).
    metrics: Arc<Metrics>,
    places: Semaphore,
    /// Until when each target that did not answer is refused, on
    /// `clock`.
    unreachable: Mutex<HashMap<Target, Duration>>,
    /// A `notify_name` is set: contacts no longer the server's may be
    /// left out (the module's doc).
    named: bool,
}

impl Prober {
    pub fn new(
        statd: Arc<dyn Statd>,
        clock: Arc<dyn Clock>,
        namer: Namer,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            statd,
            clock,
            namer,
            metrics,
            places: Semaphore::new(PROBES_AT_ONCE),
            unreachable: Mutex::new(HashMap::new()),
            named: false,
        }
    }

    /// The same probe, of a server whose notices give a `notify_name`
    /// (`named`) or not.
    pub fn naming(self, named: bool) -> Self {
        Self { named, ..self }
    }

    fn remembered(&self) -> std::sync::MutexGuard<'_, HashMap<Target, Duration>> {
        self.unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `target` is refused until `REMEMBER_UNREACHABLE` after `now`.
    fn remember(&self, target: Target, now: Duration) {
        let mut remembered = self.remembered();
        remembered.retain(|_, until| now < *until);
        if remembered.len() < MOST_REMEMBERED {
            remembered.insert(target, now.saturating_add(REMEMBER_UNREACHABLE));
        }
    }
}

#[async_trait]
impl Probe for Prober {
    async fn probe(&self, client: &ClientName, contact: &Contact) -> Result<(), String> {
        let probed = self.probed(client, contact).await;
        if probed.is_err() {
            self.metrics.nlm_restart.probe_refused();
        }
        probed
    }

    fn gone(&self, recorded: &[Contact]) -> Vec<bool> {
        recorded
            .iter()
            .map(|contact| {
                self.named
                    && edge::reached_of(contact)
                        .is_some_and(|address| self.statd.ours(address) == Owned::Gone)
            })
            .collect()
    }
}

impl Prober {
    /// [`Probe::probe`], before its refusal is counted.
    async fn probed(&self, client: &ClientName, contact: &Contact) -> Result<(), String> {
        let Some(target) = target(client, contact) else {
            return Err("not a client this server can call".into());
        };
        let now = self.clock.now();
        if self
            .remembered()
            .get(&target)
            .is_some_and(|until| now < *until)
        {
            return Err("its status monitor did not answer a moment ago".into());
        }
        let deadline = Instant::now() + PROBE_WITHIN;
        let Ok(Ok(_place)) = tokio::time::timeout_at(deadline, self.places.acquire()).await else {
            debug!(
                "{}: no place for a probe within {} s",
                (self.namer)(client),
                PROBE_WITHIN.as_secs()
            );
            return Err("the server is probing others".into());
        };
        let answered = tokio::time::timeout_at(deadline, self.statd.null(target, deadline))
            .await
            .unwrap_or_else(|_| Err("no answer in time".into()));
        match answered {
            Ok(()) => {
                self.remembered().remove(&target);
                Ok(())
            }
            Err(why) => {
                self.remember(target, now);
                warn!(
                    "{}: its status monitor could not be reached from {} ({why}): its \
                     locks are refused (ENOLCK) for {} s. The server must reach the \
                     client's rpcbind (TCP 111) and rpc.statd to tell it of a restart; \
                     open them to the server, or mount with nolock",
                    (self.namer)(client),
                    target.from,
                    REMEMBER_UNREACHABLE.as_secs()
                );
                Err(why)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
