//! In-memory operational metrics (issue #25, Phase 7).
//!
//! A single [`Metrics`] value, constructed once at startup and shared as an
//! `Arc<Metrics>`, holds every operational counter the daemon exposes via
//! the admin `metrics` command. There is no HTTP scrape endpoint and no
//! external metrics crate — counters are plain [`AtomicU64`]s bumped with
//! [`Ordering::Relaxed`].
//!
//! ## Semantics
//!
//! - **Monotonic within a daemon lifetime.** Every counter only ever
//!   increases while the process runs; nothing decrements. Errors bump an
//!   error counter *in addition to* the op/request counter they belong to,
//!   they never roll one back.
//! - **Reset on restart.** Counters live only in memory. A daemon restart
//!   starts every counter back at zero; there is no persistence.
//! - **Lock-free, non-atomic snapshots.** [`Metrics::snapshot_json`] loads
//!   each counter independently with `Relaxed`. The resulting JSON is NOT a
//!   globally consistent point-in-time view: a request counted in
//!   `rpc_requests_total` may not yet be reflected in the per-op or
//!   per-export counter it also touches, and vice versa. This is
//!   deliberate — taking a global lock to make the snapshot atomic would
//!   serialize the hot NFS path against the rare admin read. Operators may
//!   observe `rpc_requests_total < sum(nfs_ops)` (or vice versa) when
//!   reading mid-request — counters are loaded in sequence and an in-flight
//!   RPC can advance one before the other is observed.
//! - **Per-export metrics are dropped on remove.** Each export's
//!   [`ExportMetrics`] lives behind an `Arc` on its export entry (see
//!   [`crate::fsal::multi_export`]). The same `Arc` is preserved across
//!   `update_export` snapshot rebuilds, so unrelated admin mutations don't
//!   reset an export's counters. But when an export is *removed*, its entry
//!   — and therefore its `Arc<ExportMetrics>` — is dropped once no in-flight
//!   request still holds a clone. v1 keeps no historical metrics for removed
//!   exports.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::admin::request::{KNOWN_ADMIN_COMMAND_TAGS, UNKNOWN_ADMIN_COMMAND_TAG};

/// Top-level metrics registry, constructed once and shared via `Arc`.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Metrics {
    /// Server-wide RPC counters (across portmap, mount, and NFS).
    pub server: ServerMetrics,
    /// Per-NFSv3-procedure invocation counters.
    pub nfs_ops: NfsOpsMetrics,
    /// Per-NLM-procedure invocation counters.
    pub nlm_ops: NlmOpsMetrics,
    /// What the lock books hold, and what TEST and LOCK came to.
    pub nlm_locks: NlmLockMetrics,
    /// What telling waiting clients that a lock came free came to.
    pub nlm_grants: NlmGrantMetrics,
    /// What a restart came to: notices, reclaims, probes refused.
    pub nlm_restart: NlmRestartMetrics,
    /// What clients' notices that they restarted came to.
    pub nsm: NsmMetrics,
    /// Admin-command counters.
    pub admin: AdminMetrics,
    /// The backend's read-only calls made on the runtime worker that asks
    /// (`crate::fsal::local`'s door): shared with the daemon's runtime,
    /// which is made before this registry is handed out.
    pub worker_calls: Arc<WorkerCalls>,
    /// Log lines lost, the output not taking them as fast as they came:
    /// shared with the log ([`crate::logging::Log`]), which counts them.
    pub log_lines_lost_total: Arc<AtomicU64>,
}

/// What the local backend's read-only calls did with the runtime's
/// workers, server-wide (`crate::fsal::local::daemon_runtime`, which is
/// given these counters, and its door): how many began on the worker that
/// asked, how many of those then went to the blocking pool, and how many
/// found every place taken and went there at once. Calls answered on a
/// worker, with no trip, are `on_worker_total - fell_back_total`.
/// Monotonic; zero on a runtime with the door closed.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct WorkerCalls {
    /// Calls begun on the runtime worker that asked, in a place.
    pub on_worker_total: AtomicU64,
    /// Calls that found no place free and went to the blocking pool at
    /// once: not among `on_worker_total`.
    pub no_place_total: AtomicU64,
    /// Of `on_worker_total`, the calls that handed themselves to the
    /// blocking pool and were made again there: READs that memory could not
    /// answer whole without waiting for a device (`RWF_NOWAIT`), every READ
    /// on a filesystem that takes no read without waiting (tmpfs), and a
    /// READ that would have had a kept file synced to take its place.
    pub fell_back_total: AtomicU64,
}

impl Metrics {
    /// Construct a fresh registry with every counter initialized to zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the JSON snapshot returned by the admin `metrics` command.
    ///
    /// Shape:
    /// ```json
    /// {
    ///   "server":  { "uptime_seconds": .., "rpc_requests_total": .., "rpc_errors_total": .., "rpc_decode_errors_total": .., "requests_in_flight": .., ..., "backend_calls_on_worker_total": .., "backend_calls_no_place_total": .., "reads_fell_back_total": .., "log_lines_lost_total": .. },
    ///   "nfs_ops": { "getattr": .., "read": .., ... },
    ///   "nlm_ops": { "test": .., "lock": .., ... },
    ///   "nlm_locks": { "held": .., "waiters": .., "clients": .., "owed": .., "frozen": .., "outcomes": { "granted": .., ... } },
    ///   "nlm_grants": { "offers": .., "granted": .., "denied": .., ... },
    ///   "nlm_restart": { "notified": .., "given_up": .., "pending": .., "reclaims_granted": .., ... },
    ///   "nsm": { "released": .., "not_newer": .., "unknown_client": .., ... },
    ///   "exports": [ { "uid": .., "name": .., "requests": .., "bytes_read": .., "bytes_written": .., "errors": .., "listing_looks_failed": .., "refused": .. } ],
    ///   "admin":   { "commands_total": .., "by_command": { "status": .., ... } }
    /// }
    /// ```
    ///
    /// `uptime_seconds` and `exports` are supplied by the caller (the
    /// uptime comes from `AdminContext::start_time`, the per-export
    /// snapshots from the filesystem) because they live outside this
    /// registry. Every counter is loaded with `Relaxed`; see the module
    /// doc on why the result is not cross-counter atomic.
    pub fn snapshot_json(&self, uptime_seconds: u64, exports: Vec<ExportMetricsSnapshot>) -> Value {
        json!({
            "server": {
                "uptime_seconds": uptime_seconds,
                "rpc_requests_total": self.server.rpc_requests_total.load(Ordering::Relaxed),
                "rpc_errors_total": self.server.rpc_errors_total.load(Ordering::Relaxed),
                "rpc_decode_errors_total": self.server.rpc_decode_errors_total.load(Ordering::Relaxed),
                "requests_in_flight": self.server.requests_in_flight.load(Ordering::Relaxed),
                "requests_in_flight_most": self.server.requests_in_flight_most.load(Ordering::Relaxed),
                "connection_requests_in_flight_most": self.server.connection_requests_in_flight_most.load(Ordering::Relaxed),
                "reply_cache_answered_total": self.server.reply_cache_answered_total.load(Ordering::Relaxed),
                "reply_cache_dropped_in_flight_total": self.server.reply_cache_dropped_in_flight_total.load(Ordering::Relaxed),
                "reply_cache_entries": self.server.reply_cache_entries.load(Ordering::Relaxed),
                "reply_cache_evicted_early_total": self.server.reply_cache_evicted_early_total.load(Ordering::Relaxed),
                "reply_cache_payload_mismatches_total": self.server.reply_cache_payload_mismatches_total.load(Ordering::Relaxed),
                "reply_cache_not_kept_total": self.server.reply_cache_not_kept_total.load(Ordering::Relaxed),
                "connections_refused_total": self.server.connections_refused_total.load(Ordering::Relaxed),
                "calls_from_unlisted_hosts_total": self.server.calls_from_unlisted_hosts_total.load(Ordering::Relaxed),
                "connections_refused_per_address_total": self.server.connections_refused_per_address_total.load(Ordering::Relaxed),
                "connections_closed_for_limit_total": self.server.connections_closed_for_limit_total.load(Ordering::Relaxed),
                "connections_closed_for_budget_total": self.server.connections_closed_for_budget_total.load(Ordering::Relaxed),
                "connections_idle_closed_total": self.server.connections_idle_closed_total.load(Ordering::Relaxed),
                "connections_write_timeout_total": self.server.connections_write_timeout_total.load(Ordering::Relaxed),
                "connection_errors_total": self.server.connection_errors_total.load(Ordering::Relaxed),
                "records_too_long_total": self.server.records_too_long_total.load(Ordering::Relaxed),
                "records_too_short_total": self.server.records_too_short_total.load(Ordering::Relaxed),
                "backend_calls_on_worker_total": self.worker_calls.on_worker_total.load(Ordering::Relaxed),
                "backend_calls_no_place_total": self.worker_calls.no_place_total.load(Ordering::Relaxed),
                "reads_fell_back_total": self.worker_calls.fell_back_total.load(Ordering::Relaxed),
                "log_lines_lost_total": self.log_lines_lost_total.load(Ordering::Relaxed),
            },
            "nfs_ops": self.nfs_ops.to_json(),
            "nlm_ops": self.nlm_ops.to_json(),
            "nlm_locks": self.nlm_locks.to_json(),
            "nlm_grants": self.nlm_grants.to_json(),
            "nlm_restart": self.nlm_restart.to_json(),
            "nsm": self.nsm.to_json(),
            "exports": exports,
            "admin": self.admin.to_json(),
        })
    }
}

/// Server-wide RPC counters, bumped in [`crate::rpc::server`] for every
/// program the daemon serves.
///
/// Three counters partition the lifecycle of an inbound RPC:
///
/// - `rpc_requests_total` — RPCs whose call header *decoded successfully*.
///   This is the denominator for "requests the server understood enough to
///   route", regardless of whether routing or the handler then succeeded.
/// - `rpc_errors_total` — decoded RPCs that were *accepted but failed*
///   downstream (a program, version or procedure not served, malformed
///   auth, handler `Err`). A request counted here was always first
///   counted in `rpc_requests_total`.
/// - `rpc_decode_errors_total` — frames dropped *before* decode, i.e. the
///   call header itself was undecodable, the record was not a CALL, or
///   its RPC version was not 2. These never reach
///   `rpc_requests_total` (we never learned program/proc) and are therefore
///   tracked separately rather than folded into `rpc_errors_total`.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ServerMetrics {
    /// Every RPC request whose call header decoded successfully (any
    /// program). Malformed frames that fail to decode are NOT counted here;
    /// they bump [`rpc_decode_errors_total`](Self::rpc_decode_errors_total)
    /// instead.
    pub rpc_requests_total: AtomicU64,
    /// Every decoded RPC whose routing or handler returned an error to the
    /// client. Does NOT include logical NFS errors returned in-band as
    /// `nfsstat3` codes (NFS3ERR_PERM, NFS3ERR_NOENT, etc.); only RPC-layer
    /// errors (PROG_UNAVAIL, PROG_MISMATCH, PROC_UNAVAIL, GARBAGE_ARGS,
    /// malformed auth, handler `Err`). The
    /// pre-decode case is covered by
    /// [`rpc_decode_errors_total`](Self::rpc_decode_errors_total), which
    /// applies before this counter could.
    pub rpc_errors_total: AtomicU64,
    /// Every inbound frame whose RPC call header failed to deserialize, so
    /// the server never learned which program/procedure it targeted (and
    /// replied PROG_UNAVAIL); that was not a CALL (not answered); or that
    /// was a call of an RPC version other than 2 (answered RPC_MISMATCH).
    /// Disjoint from `rpc_requests_total` (which only
    /// counts successful decodes) and from `rpc_errors_total` (which counts
    /// decoded-but-failed requests).
    pub rpc_decode_errors_total: AtomicU64,
    /// Requests in flight now, all connections together: read whole,
    /// given a permit, and their reply not yet written or dropped
    /// (`crate::rpc::server`). A gauge, not a counter.
    pub requests_in_flight: AtomicU64,
    /// The most requests in flight at once since the server started.
    pub requests_in_flight_most: AtomicU64,
    /// The most requests any one connection has had in flight at once
    /// since the server started: 1 while each is served one request at a
    /// time, and up to `rpc::connections::MOST_IN_FLIGHT`.
    pub connection_requests_in_flight_most: AtomicU64,
    /// Retransmissions answered with the reply kept for their original,
    /// unexecuted (`crate::rpc::reply_cache`): on its connection, or on
    /// the one a client made after the last broke.
    pub reply_cache_answered_total: AtomicU64,
    /// Records dropped, unexecuted and unanswered, as the retransmission
    /// of a request in flight (`crate::rpc::reply_cache`): the original's
    /// reply answers them, unless its connection has died; the client
    /// then sends the call again, and is answered from the cache.
    pub reply_cache_dropped_in_flight_total: AtomicU64,
    /// Replies kept now (`crate::rpc::reply_cache`), up to
    /// `reply_cache::ENTRIES`, those past their 120 seconds among them
    /// until their slot is taken again. A gauge, not a counter.
    pub reply_cache_entries: AtomicU64,
    /// Replies forgotten before their 120 seconds, their slot taken for a
    /// newer one: under this load a retransmission as late as they were
    /// old is executed again. The number to watch.
    pub reply_cache_evicted_early_total: AtomicU64,
    /// Calls of the client, xid and procedure of one in flight or kept,
    /// carrying something else (length, or first 256 bytes of arguments):
    /// executed, as nfsd executes them (its "payload misses").
    pub reply_cache_payload_mismatches_total: AtomicU64,
    /// Replies not kept because they did not fit a slot
    /// (`reply_cache::REPLY_ROOM`): none of the ten procedures makes
    /// one, so anything here is a fault to report.
    pub reply_cache_not_kept_total: AtomicU64,
    /// Connections closed at once on accept because the server held as
    /// many as its descriptor budget allows (`crate::rpc::connections`).
    pub connections_refused_total: AtomicU64,
    /// NFS and NLM calls, NULL aside, answered AUTH_BADCRED because no
    /// export lists the host they came from (`crate::rpc::server`,
    /// `route_rpc_call`). Refusals by one export's rules are counted with
    /// the export (`ExportMetrics::refused`).
    pub calls_from_unlisted_hosts_total: AtomicU64,
    /// Connections closed at once on accept because their address held
    /// as many as one may (`ConnectionBudget::most_from_one_address`).
    pub connections_refused_per_address_total: AtomicU64,
    /// Connections told to close because a listener had too many whose
    /// peer had not proven it may use the server.
    pub connections_closed_for_limit_total: AtomicU64,
    /// Unproven connections told to close because the server held as
    /// many connections as its budget allows, to make room for a new one.
    pub connections_closed_for_budget_total: AtomicU64,
    /// Connections closed after the idle timeout without a whole request.
    pub connections_idle_closed_total: AtomicU64,
    /// Connections closed because they took no more of a reply for
    /// `rpc::connections::REPLY_STALL`: closed for a stalled reply.
    pub connections_write_timeout_total: AtomicU64,
    /// Connections that ended on an I/O error, a record cut short among
    /// them.
    pub connection_errors_total: AtomicU64,
    /// Connections closed for a record longer than `limits::MAX_RECORD`.
    pub records_too_long_total: AtomicU64,
    /// Connections closed for a record shorter than an xid and a message
    /// type.
    pub records_too_short_total: AtomicU64,
}

impl ServerMetrics {
    /// Notes one more request in flight, with which its connection has
    /// `of_its_connection` in flight.
    pub fn request_begins(&self, of_its_connection: usize) {
        let in_flight = self.requests_in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        self.requests_in_flight_most
            .fetch_max(in_flight, Ordering::Relaxed);
        self.connection_requests_in_flight_most
            .fetch_max(of_its_connection as u64, Ordering::Relaxed);
    }

    /// Notes one request in flight fewer.
    pub fn request_ends(&self) {
        self.requests_in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One [`AtomicU64`] per NFSv3 procedure the dispatcher routes on.
///
/// A named-field struct rather than a `HashMap`. [`record`](Self::record)
/// dispatches on the NFSv3 procedure number to bump the matching counter.
/// The proc-number → field mapping is convention-enforced via the `match`
/// arm in `record`: adding a new procedure to the dispatcher requires *both*
/// adding a field to this struct *and* adding an arm to `record` (and a key
/// to [`to_json`](Self::to_json)). Adding only one and not the other will
/// silently miscount — there is no compile-time check that the three stay in
/// lockstep.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NfsOpsMetrics {
    pub null: AtomicU64,
    pub getattr: AtomicU64,
    pub setattr: AtomicU64,
    pub lookup: AtomicU64,
    pub access: AtomicU64,
    pub readlink: AtomicU64,
    pub read: AtomicU64,
    pub write: AtomicU64,
    pub create: AtomicU64,
    pub mkdir: AtomicU64,
    pub symlink: AtomicU64,
    pub mknod: AtomicU64,
    pub remove: AtomicU64,
    pub rmdir: AtomicU64,
    pub rename: AtomicU64,
    pub link: AtomicU64,
    pub readdir: AtomicU64,
    pub readdirplus: AtomicU64,
    pub fsstat: AtomicU64,
    pub fsinfo: AtomicU64,
    pub pathconf: AtomicU64,
    pub commit: AtomicU64,
}

impl NfsOpsMetrics {
    /// Bump the counter of NFSv3 procedure `procedure`. Every procedure
    /// has one: a number that is no procedure is answered PROC_UNAVAIL
    /// before the dispatcher (`crate::rpc::programs`) and counted nowhere
    /// here.
    pub fn record(&self, procedure: crate::nfs::Procedure) {
        use crate::nfs::Procedure;
        let counter = match procedure {
            Procedure::Null => &self.null,
            Procedure::Getattr => &self.getattr,
            Procedure::Setattr => &self.setattr,
            Procedure::Lookup => &self.lookup,
            Procedure::Access => &self.access,
            Procedure::Readlink => &self.readlink,
            Procedure::Read => &self.read,
            Procedure::Write => &self.write,
            Procedure::Create => &self.create,
            Procedure::Mkdir => &self.mkdir,
            Procedure::Symlink => &self.symlink,
            Procedure::Mknod => &self.mknod,
            Procedure::Remove => &self.remove,
            Procedure::Rmdir => &self.rmdir,
            Procedure::Rename => &self.rename,
            Procedure::Link => &self.link,
            Procedure::Readdir => &self.readdir,
            Procedure::Readdirplus => &self.readdirplus,
            Procedure::Fsstat => &self.fsstat,
            Procedure::Fsinfo => &self.fsinfo,
            Procedure::Pathconf => &self.pathconf,
            Procedure::Commit => &self.commit,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot every procedure counter into a JSON object keyed by the
    /// lowercase procedure name.
    fn to_json(&self) -> Value {
        json!({
            "null": self.null.load(Ordering::Relaxed),
            "getattr": self.getattr.load(Ordering::Relaxed),
            "setattr": self.setattr.load(Ordering::Relaxed),
            "lookup": self.lookup.load(Ordering::Relaxed),
            "access": self.access.load(Ordering::Relaxed),
            "readlink": self.readlink.load(Ordering::Relaxed),
            "read": self.read.load(Ordering::Relaxed),
            "write": self.write.load(Ordering::Relaxed),
            "create": self.create.load(Ordering::Relaxed),
            "mkdir": self.mkdir.load(Ordering::Relaxed),
            "symlink": self.symlink.load(Ordering::Relaxed),
            "mknod": self.mknod.load(Ordering::Relaxed),
            "remove": self.remove.load(Ordering::Relaxed),
            "rmdir": self.rmdir.load(Ordering::Relaxed),
            "rename": self.rename.load(Ordering::Relaxed),
            "link": self.link.load(Ordering::Relaxed),
            "readdir": self.readdir.load(Ordering::Relaxed),
            "readdirplus": self.readdirplus.load(Ordering::Relaxed),
            "fsstat": self.fsstat.load(Ordering::Relaxed),
            "fsinfo": self.fsinfo.load(Ordering::Relaxed),
            "pathconf": self.pathconf.load(Ordering::Relaxed),
            "commit": self.commit.load(Ordering::Relaxed),
        })
    }
}

/// One [`AtomicU64`] per procedure of NLM version 4, in the order of
/// [`crate::nlm::Procedure::ALL`], so that every procedure has one by
/// construction: the array's length is that list's.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NlmOpsMetrics {
    counters: [AtomicU64; crate::nlm::Procedure::ALL.len()],
}

impl NlmOpsMetrics {
    /// Bump the counter of NLM procedure `procedure`. A number that is no
    /// procedure is answered PROC_UNAVAIL before the dispatcher
    /// (`crate::rpc::programs`) and counted nowhere here.
    pub fn record(&self, procedure: crate::nlm::Procedure) {
        let at = crate::nlm::Procedure::ALL
            .iter()
            .position(|p| *p == procedure);
        if let Some(counter) = at.and_then(|at| self.counters.get(at)) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// What procedure `procedure` has been called, so far.
    pub fn count(&self, procedure: crate::nlm::Procedure) -> u64 {
        crate::nlm::Procedure::ALL
            .iter()
            .zip(&self.counters)
            .find(|(p, _)| **p == procedure)
            .map_or(0, |(_, counter)| counter.load(Ordering::Relaxed))
    }

    /// Every procedure's counter, keyed by its lowercase name.
    fn to_json(&self) -> Value {
        let counts: serde_json::Map<String, Value> = crate::nlm::Procedure::ALL
            .iter()
            .map(|p| (p.name().to_string(), Value::from(self.count(*p))))
            .collect();
        Value::Object(counts)
    }
}

/// What the lock books hold, as of the last lock call (`crate::locks::Counts`,
/// kept by `crate::nlm::service` after each call: zero while locks are
/// off), and what TEST and LOCK came to, by kind (`crate::locks::Outcome`);
/// and whether the locks are frozen (1) or not (0), as the task that reads
/// the state Secret last said (`crate::startup::locks`), which
/// `arcticwolfctl status` shows with the time since.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NlmLockMetrics {
    held: AtomicU64,
    waiters: AtomicU64,
    clients: AtomicU64,
    owed: AtomicU64,
    /// Since when the locks are frozen.
    frozen: Mutex<Option<Instant>>,
    outcomes: [AtomicU64; NlmLockMetrics::KINDS.len()],
}

impl NlmLockMetrics {
    /// The kinds of outcome, in the order of their counters.
    const KINDS: [&'static str; 8] = [
        "granted",
        "denied",
        "queued",
        "deadlock",
        "grace_period",
        "no_resources",
        "failed",
        // Put off, the books frozen (`crate::locks::frozen`).
        "frozen",
    ];

    /// Count `outcome` under its kind.
    pub fn record(&self, outcome: &crate::locks::Outcome) {
        use crate::locks::Outcome;
        let at = match outcome {
            Outcome::Granted => 0,
            Outcome::Denied(_) => 1,
            Outcome::Queued => 2,
            Outcome::Deadlock => 3,
            Outcome::GracePeriod => 4,
            Outcome::NoResources => 5,
            Outcome::Failed => 6,
            Outcome::Frozen => 7,
        };
        if let Some(counter) = self.outcomes.get(at) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Keep the books' `counts`.
    pub fn keep(&self, counts: crate::locks::Counts) {
        let as_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        self.held.store(as_u64(counts.locks), Ordering::Relaxed);
        self.waiters
            .store(as_u64(counts.waiters), Ordering::Relaxed);
        self.clients
            .store(as_u64(counts.clients), Ordering::Relaxed);
        self.owed.store(as_u64(counts.owed), Ordering::Relaxed);
    }

    /// The locks are frozen from now on, or no more.
    pub fn freeze(&self, frozen: bool) {
        *self.frozen.lock().unwrap_or_else(PoisonError::into_inner) = frozen.then(Instant::now);
    }

    /// For how long the locks have been frozen; `None` when they are not.
    pub fn frozen_for(&self) -> Option<Duration> {
        let since = *self.frozen.lock().unwrap_or_else(PoisonError::into_inner);
        since.map(|since| since.elapsed())
    }

    /// How many outcomes of `kind` (one of [`Self::KINDS`]) were counted.
    pub fn count(&self, kind: &str) -> u64 {
        Self::KINDS
            .iter()
            .zip(&self.outcomes)
            .find(|(k, _)| **k == kind)
            .map_or(0, |(_, counter)| counter.load(Ordering::Relaxed))
    }

    fn to_json(&self) -> Value {
        let outcomes: serde_json::Map<String, Value> = Self::KINDS
            .iter()
            .map(|kind| (kind.to_string(), Value::from(self.count(kind))))
            .collect();
        json!({
            "held": self.held.load(Ordering::Relaxed),
            "waiters": self.waiters.load(Ordering::Relaxed),
            "clients": self.clients.load(Ordering::Relaxed),
            "owed": self.owed.load(Ordering::Relaxed),
            "frozen": u64::from(self.frozen_for().is_some()),
            "outcomes": outcomes,
        })
    }
}

/// The locks that came free and were offered to a waiting client, and what
/// each attempt to tell it (GRANTED, `crate::nlm::grant`) came to. An offer
/// may take several attempts. Zero with locks off.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NlmGrantMetrics {
    counters: [AtomicU64; NlmGrantMetrics::KINDS.len()],
}

impl NlmGrantMetrics {
    /// The counters, in their order.
    const KINDS: [&'static str; 16] = [
        // Locks given to a waiter before it asked again.
        "offers",
        // Calls the client answered so.
        "granted",
        "denied",
        "grace_period",
        "other_status",
        // Calls its RPC layer refused.
        "rejected",
        // Calls written and not answered.
        "no_reply",
        // No connection to its lock manager.
        "not_reached",
        // No call made, for want of a port, a descriptor or memory here.
        "not_sent",
        // No call made: no place for it, or the client is not to be told.
        "not_told",
        // The client took the lock (or gave it back) before the call.
        "taken_before_told",
        // Waiters made to ask rather than be told, as a GRANTED to another
        // client may have woken them, or would (`crate::nlm::grant::window`);
        // refused for want of room; dropped as they asked no more.
        "crossed",
        "queued_behind",
        "asking_no_room",
        "lapsed",
        // Times two such were to be told all the same, and were not.
        "guarded",
    ];

    /// One more of `kind` (one of [`Self::KINDS`]).
    pub fn add(&self, kind: &str) {
        for (_, counter) in Self::KINDS
            .iter()
            .zip(&self.counters)
            .filter(|(k, _)| **k == kind)
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The counter `kind` (one of [`Self::KINDS`]).
    pub fn count(&self, kind: &str) -> u64 {
        let mut all = Self::KINDS.iter().zip(&self.counters);
        all.find(|(k, _)| **k == kind)
            .map_or(0, |(_, counter)| counter.load(Ordering::Relaxed))
    }

    fn to_json(&self) -> Value {
        let counts = Self::KINDS
            .iter()
            .map(|kind| (kind.to_string(), Value::from(self.count(kind))));
        Value::Object(counts.collect())
    }
}

/// What a restart came to, for the lock manager: the notices of this
/// start (`crate::nlm::notify`), the reclaims they brought, and the
/// first locks refused for a client the server could not reach
/// (`crate::nlm::reach`). Zero with locks off. All count up but
/// `pending`, the clients the notices are still trying.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NlmRestartMetrics {
    counters: [AtomicU64; NlmRestartMetrics::KINDS.len()],
}

impl NlmRestartMetrics {
    /// The counters, in their order.
    const KINDS: [&'static str; 7] = [
        // Clients recorded before this start told at every address.
        "notified",
        // Clients not told in 15 minutes, or with no address to tell.
        "given_up",
        // Clients still being told.
        "pending",
        // Reclaims granted in the grace period.
        "reclaims_granted",
        // Reclaims not granted (after the grace period, or in the way).
        "reclaims_refused",
        // Reclaims after the grace period of what their owner holds
        // (`crate::locks::Books::late_reclaim`), apart from the others.
        "late_reclaims_granted",
        // Lock calls refused because the client's status monitor did not
        // answer (or the server had no place to ask it).
        "probes_refused",
    ];

    fn at(&self, kind: &str) -> Option<&AtomicU64> {
        Self::KINDS
            .iter()
            .zip(&self.counters)
            .find(|(k, _)| **k == kind)
            .map(|(_, counter)| counter)
    }

    fn add(&self, kind: &str) {
        if let Some(counter) = self.at(kind) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The notices of this start begin, for `clients` clients.
    pub fn notifying(&self, clients: usize) {
        if let Some(pending) = self.at("pending") {
            pending.store(
                u64::try_from(clients).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
    }

    /// One client's notices ended: `told` at every address, or not.
    pub fn concluded(&self, told: bool) {
        self.add(if told { "notified" } else { "given_up" });
        if let Some(pending) = self.at("pending") {
            let _ = pending.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
        }
    }

    /// A reclaim came to `outcome`, after the grace period when `late`. One
    /// put off is counted when it comes again.
    pub fn reclaimed(&self, outcome: &crate::locks::Outcome, late: bool) {
        self.add(match (outcome, late) {
            (crate::locks::Outcome::Frozen, _) => return,
            (crate::locks::Outcome::Granted, true) => "late_reclaims_granted",
            (crate::locks::Outcome::Granted, false) => "reclaims_granted",
            _ => "reclaims_refused",
        });
    }

    /// A first lock was refused: its client could not be reached.
    pub fn probe_refused(&self) {
        self.add("probes_refused");
    }

    /// The counter `kind` (one of [`Self::KINDS`]).
    pub fn count(&self, kind: &str) -> u64 {
        self.at(kind)
            .map_or(0, |counter| counter.load(Ordering::Relaxed))
    }

    fn to_json(&self) -> Value {
        Value::Object(
            Self::KINDS
                .iter()
                .map(|kind| (kind.to_string(), Value::from(self.count(kind))))
                .collect(),
        )
    }
}

/// What the calls of the status monitor (`crate::nsm`) came to: each
/// notice under one kind, and the calls refused. Zero with locks off.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct NsmMetrics {
    counters: [AtomicU64; NsmMetrics::KINDS.len()],
}

impl NsmMetrics {
    /// The counters, in their order.
    const KINDS: [&'static str; 8] = [
        // Notices that released what the client held before.
        "released",
        // Those whose release was not done: not answered.
        "not_released",
        // Notices from a client that holds nothing older, sent again say.
        "not_newer",
        // Those from a client known by its reclaims alone, at no state.
        "only_reclaims",
        // Those from no client the server knows.
        "unknown_client",
        // Those over the number seen to at once: not answered.
        "too_many",
        // Calls refused: from a host no export lists.
        "unlisted_host",
        // Calls refused: from a port of 1024 or more.
        "unreserved_port",
    ];

    /// Counts one more of `kind`, one of [`Self::KINDS`].
    pub fn add(&self, kind: &str) {
        if let Some((_, counter)) = self.kinds().find(|(k, _)| *k == kind) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn kinds(&self) -> impl Iterator<Item = (&'static str, &AtomicU64)> {
        Self::KINDS.into_iter().zip(&self.counters)
    }

    pub(crate) fn to_json(&self) -> Value {
        self.kinds()
            .map(|(kind, counter)| (kind.to_string(), counter.load(Ordering::Relaxed).into()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

/// Per-export counters. Lives behind an `Arc` on each export entry so it
/// survives `update_export` snapshot rebuilds (the same `Arc` is cloned
/// into the new snapshot) and is dropped on `remove_export`.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ExportMetrics {
    /// Filesystem operations routed to this export (bumped before the call):
    /// one for each READ, WRITE, COMMIT, LOOKUP or READLINK, whose gate and
    /// work are one checked call (`crate::fsal::Filesystem::read_checked`
    /// and the others), a gate's refusal counted as no error.
    pub requests: AtomicU64,
    /// Bytes returned by successful `read` calls.
    pub bytes_read: AtomicU64,
    /// Bytes accepted by successful `write` calls.
    pub bytes_written: AtomicU64,
    /// Operations that returned an error from the backend.
    pub errors: AtomicU64,
    /// Entries a READDIRPLUS sent with neither handle nor attributes
    /// because the backend failed to look at them
    /// ([`crate::fsal::Listing::looks_failed`]): the listing itself
    /// succeeded, so `errors` does not show it. Other than zero, the
    /// server is short of something (descriptors, say), and clients are
    /// paying a LOOKUP an entry.
    pub listing_looks_failed: AtomicU64,
    /// Calls and MNTs of the export refused to a caller by its rules
    /// (`crate::clients`): a host it does not list, a port it does not
    /// take. Once a call, however many of its handles a RENAME or LINK
    /// sends and whatever it asked of the export first
    /// (`ExportsSnapshot::entry_for_handle` in `crate::fsal::multi_export`).
    pub refused: AtomicU64,
}

impl ExportMetrics {
    /// Bump [`errors`](Self::errors) if `result` is `Err`. Convenience for
    /// the router's trait-method impls, which all share this tail.
    pub fn record_result<T, E>(&self, result: &Result<T, E>) {
        if result.is_err() {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Flattened, owned snapshot of one export's counters, tagged with its
/// identity. Built by the filesystem and embedded verbatim in the metrics
/// JSON `exports` array.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct ExportMetricsSnapshot {
    pub uid: u32,
    pub name: String,
    pub requests: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub errors: u64,
    pub listing_looks_failed: u64,
    pub refused: u64,
}

/// Admin-command counters.
///
/// `by_command` is a `HashMap` rather than named fields because the tag set
/// includes runtime synthetic tags (`<undecodable>`, `<frame-error>`, …)
/// that don't correspond to a typed `AdminRequest` variant. `parking_lot` is
/// not a dependency, so this uses [`std::sync::RwLock`]; the map structure is
/// guarded by the lock, the values are `Arc<AtomicU64>` bumped lock-free.
///
/// The map is *bounded and fixed*: it is pre-populated at construction with
/// every entry in [`KNOWN_ADMIN_COMMAND_TAGS`] plus the
/// [`UNKNOWN_ADMIN_COMMAND_TAG`] catch-all bucket, all starting at 0, and no
/// keys are ever inserted afterwards. A client-supplied tag that isn't in the
/// allowlist is counted under `<unknown-command>` rather than allocating a
/// fresh entry, so a hostile client can't grow the map unboundedly. A
/// pleasant side effect: the snapshot always lists every known command, so an
/// operator can see at-a-glance which commands have never been used.
#[derive(Debug)]
#[non_exhaustive]
pub struct AdminMetrics {
    /// Every admin request the server accepts, including malformed ones.
    pub commands_total: AtomicU64,
    /// Per-command-tag counters, keyed by the same tag the audit log uses.
    /// Pre-populated with all known tags; never gains new keys at runtime.
    pub by_command: RwLock<HashMap<String, Arc<AtomicU64>>>,
}

impl Default for AdminMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AdminMetrics {
    /// Construct with `commands_total` at 0 and `by_command` pre-populated:
    /// one zeroed counter for every [`KNOWN_ADMIN_COMMAND_TAGS`] entry plus
    /// the [`UNKNOWN_ADMIN_COMMAND_TAG`] catch-all. After this, the map's key
    /// set is fixed for the lifetime of the value.
    pub fn new() -> Self {
        let mut map: HashMap<String, Arc<AtomicU64>> =
            HashMap::with_capacity(KNOWN_ADMIN_COMMAND_TAGS.len() + 1);
        for tag in KNOWN_ADMIN_COMMAND_TAGS {
            map.insert((*tag).to_string(), Arc::new(AtomicU64::new(0)));
        }
        map.insert(
            UNKNOWN_ADMIN_COMMAND_TAG.to_string(),
            Arc::new(AtomicU64::new(0)),
        );
        Self {
            commands_total: AtomicU64::new(0),
            by_command: RwLock::new(map),
        }
    }

    /// Record one admin request tagged `tag`. Always bumps
    /// [`commands_total`](Self::commands_total); also bumps the matching
    /// per-tag counter, or the [`UNKNOWN_ADMIN_COMMAND_TAG`] bucket if `tag`
    /// is not a known command.
    ///
    /// This only ever takes the *read* lock: every counter the map can hold
    /// was inserted at construction, so there is no first-observation write
    /// path and no way for a client-supplied tag to allocate a new entry.
    pub fn record(&self, tag: &str) {
        self.commands_total.fetch_add(1, Ordering::Relaxed);

        let map = self
            .by_command
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        // `new` inserts `UNKNOWN_ADMIN_COMMAND_TAG`, so an unrecognised tag
        // always has a bucket to land in.
        if let Some(counter) = map.get(tag).or_else(|| map.get(UNKNOWN_ADMIN_COMMAND_TAG)) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Snapshot the admin counters into a JSON object.
    fn to_json(&self) -> Value {
        let map = self
            .by_command
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        let by_command: serde_json::Map<String, Value> = map
            .iter()
            .map(|(tag, counter)| (tag.clone(), Value::from(counter.load(Ordering::Relaxed))))
            .collect();
        json!({
            "commands_total": self.commands_total.load(Ordering::Relaxed),
            "by_command": by_command,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_initializes_every_counter_to_zero() {
        let m = Metrics::new();
        let snap = m.snapshot_json(0, Vec::new());
        assert_eq!(snap["server"]["rpc_requests_total"], 0);
        assert_eq!(snap["server"]["rpc_errors_total"], 0);
        assert_eq!(snap["server"]["rpc_decode_errors_total"], 0);
        assert_eq!(snap["server"]["uptime_seconds"], 0);
        // Every nfs op present and zero.
        for op in [
            "null",
            "getattr",
            "setattr",
            "lookup",
            "access",
            "readlink",
            "read",
            "write",
            "create",
            "mkdir",
            "symlink",
            "mknod",
            "remove",
            "rmdir",
            "rename",
            "link",
            "readdir",
            "readdirplus",
            "fsstat",
            "fsinfo",
            "pathconf",
            "commit",
        ] {
            assert_eq!(snap["nfs_ops"][op], 0, "nfs_ops.{op} must start at 0");
        }
        assert_eq!(snap["admin"]["commands_total"], 0);
        // `by_command` is pre-populated with every known tag at 0 (finding
        // 10): no key is created at runtime, so all of them are present from
        // construction.
        for tag in KNOWN_ADMIN_COMMAND_TAGS {
            assert_eq!(
                snap["admin"]["by_command"][tag], 0,
                "known tag {tag} must be present at 0",
            );
        }
        assert_eq!(snap["admin"]["by_command"][UNKNOWN_ADMIN_COMMAND_TAG], 0);
        assert_eq!(
            snap["admin"]["by_command"]
                .as_object()
                .expect("by_command is an object")
                .len(),
            KNOWN_ADMIN_COMMAND_TAGS.len() + 1,
            "by_command must hold exactly the known tags plus the catch-all",
        );
        assert_eq!(snap["exports"], json!([]));
    }

    #[test]
    fn bumping_counters_reflects_in_snapshot() {
        let m = Metrics::new();
        m.server.rpc_requests_total.fetch_add(10, Ordering::Relaxed);
        m.server.rpc_errors_total.fetch_add(2, Ordering::Relaxed);
        m.nfs_ops.record(crate::nfs::Procedure::Getattr);
        m.nfs_ops.record(crate::nfs::Procedure::Getattr);
        m.nfs_ops.record(crate::nfs::Procedure::Read);

        let exports = vec![ExportMetricsSnapshot {
            uid: 1,
            name: "/data".to_string(),
            requests: 3,
            bytes_read: 100,
            bytes_written: 50,
            errors: 1,
            listing_looks_failed: 4,
            refused: 0,
        }];
        let snap = m.snapshot_json(42, exports);

        assert_eq!(snap["server"]["uptime_seconds"], 42);
        assert_eq!(snap["server"]["rpc_requests_total"], 10);
        assert_eq!(snap["server"]["rpc_errors_total"], 2);
        assert_eq!(snap["nfs_ops"]["getattr"], 2);
        assert_eq!(snap["nfs_ops"]["read"], 1);
        assert_eq!(snap["nfs_ops"]["write"], 0);
        assert_eq!(snap["exports"][0]["uid"], 1);
        assert_eq!(snap["exports"][0]["name"], "/data");
        assert_eq!(snap["exports"][0]["requests"], 3);
        assert_eq!(snap["exports"][0]["bytes_read"], 100);
        assert_eq!(snap["exports"][0]["bytes_written"], 50);
        assert_eq!(snap["exports"][0]["errors"], 1);
        assert_eq!(snap["exports"][0]["listing_looks_failed"], 4);
    }

    /// Each procedure bumps its own counter, the one named after it, and
    /// no other. (Numbers that are no procedure never get here: they are
    /// answered PROC_UNAVAIL by the RPC layer.)
    #[test]
    fn each_procedure_bumps_its_own_counter() {
        let m = Metrics::new();
        for (times, &procedure) in (1u64..).zip(crate::nfs::Procedure::ALL) {
            for _ in 0..times {
                m.nfs_ops.record(procedure);
            }
        }
        let snap = m.nfs_ops.to_json();
        for (times, &procedure) in (1u64..).zip(crate::nfs::Procedure::ALL) {
            let name = format!("{procedure:?}").to_lowercase();
            assert_eq!(snap[&name], times, "{name}");
        }
    }

    /// The same for NLM: each procedure's counter under its RFC name,
    /// every one of them in the snapshot, starting at zero.
    #[test]
    fn each_nlm_procedure_bumps_its_own_counter() {
        use crate::nlm::Procedure;
        let m = Metrics::new();
        let zero = m.snapshot_json(0, Vec::new());
        for &procedure in Procedure::ALL {
            assert_eq!(zero["nlm_ops"][procedure.name()], 0, "{procedure:?}");
        }
        for (times, &procedure) in (1u64..).zip(Procedure::ALL) {
            for _ in 0..times {
                m.nlm_ops.record(procedure);
            }
        }
        let snap = m.snapshot_json(0, Vec::new());
        let ops = snap["nlm_ops"].as_object().unwrap();
        assert_eq!(ops.len(), Procedure::ALL.len());
        for (times, &procedure) in (1u64..).zip(Procedure::ALL) {
            let name = format!("{procedure:?}")
                .to_lowercase()
                .replace("msg", "_msg");
            let name = name.replace("res", "_res").replace("nmlock", "nm_lock");
            let name = name.replace("freeall", "free_all");
            assert_eq!(procedure.name(), name);
            assert_eq!(ops[procedure.name()], times, "{name}");
            assert_eq!(m.nlm_ops.count(procedure), times, "{name}");
        }
    }

    #[test]
    fn by_command_bumps_known_tags_in_prepopulated_map() {
        let admin = AdminMetrics::default();
        admin.record("status");
        admin.record("status");
        admin.record("exports-add");
        admin.record("<undecodable>");

        assert_eq!(admin.commands_total.load(Ordering::Relaxed), 4);
        let snap = admin.to_json();
        assert_eq!(snap["commands_total"], 4);
        assert_eq!(snap["by_command"]["status"], 2);
        assert_eq!(snap["by_command"]["exports-add"], 1);
        assert_eq!(snap["by_command"]["<undecodable>"], 1);
        // A never-seen but known tag is present at 0 (pre-populated), not
        // absent — finding 10 changed this from the old insert-on-first-use
        // behavior.
        assert_eq!(snap["by_command"]["version"], 0);
    }

    #[test]
    fn admin_metrics_buckets_unknown_tag_under_unknown_command() {
        let admin = AdminMetrics::new();
        admin.record("definitely-not-a-command");
        admin.record("also-bogus");

        let snap = admin.to_json();
        assert_eq!(snap["commands_total"], 2);
        // Both unknown tags collapse into the catch-all bucket...
        assert_eq!(snap["by_command"][UNKNOWN_ADMIN_COMMAND_TAG], 2);
        // ...and no key was created for either of them.
        assert!(snap["by_command"].get("definitely-not-a-command").is_none());
        assert!(snap["by_command"].get("also-bogus").is_none());
        // `<unknown-command>` is distinct from `<unknown>`.
        assert_eq!(snap["by_command"]["<unknown>"], 0);
    }

    #[test]
    fn admin_metrics_record_never_takes_write_lock() {
        let admin = AdminMetrics::new();
        let key_count_before = admin.by_command.read().unwrap().len();

        // The old behavior inserted a fresh key on first observation (a write
        // lock). With finding 10's pre-populated, fixed map, recording an
        // unknown tag must instead route to the catch-all bucket and leave the
        // key set untouched — observable proof the write path is gone.
        admin.record("brand-new-unknown-tag");
        admin.record("another-unknown");

        let map = admin.by_command.read().unwrap();
        assert_eq!(
            map.len(),
            key_count_before,
            "record must not insert new keys (no write-lock path)",
        );
        assert!(
            map.get("brand-new-unknown-tag").is_none(),
            "the unknown tag must not have been inserted as its own key",
        );
        assert_eq!(
            map.get(UNKNOWN_ADMIN_COMMAND_TAG)
                .unwrap()
                .load(Ordering::Relaxed),
            2,
            "both unknown tags must have advanced the catch-all bucket",
        );
    }

    #[test]
    fn record_result_only_bumps_errors_on_err() {
        let em = ExportMetrics::default();
        em.record_result::<(), ()>(&Ok(()));
        assert_eq!(em.errors.load(Ordering::Relaxed), 0);
        em.record_result::<(), ()>(&Err(()));
        assert_eq!(em.errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn export_metrics_snapshot_serialization_shape() {
        let snap = ExportMetricsSnapshot {
            uid: 1,
            name: "/data".to_string(),
            requests: 0,
            bytes_read: 0,
            bytes_written: 0,
            errors: 0,
            listing_looks_failed: 0,
            refused: 0,
        };
        assert_eq!(
            serde_json::to_value(&snap).unwrap(),
            json!({
                "uid": 1,
                "name": "/data",
                "requests": 0,
                "bytes_read": 0,
                "bytes_written": 0,
                "errors": 0,
                "listing_looks_failed": 0,
                "refused": 0
            })
        );
    }

    /// Requests in flight are counted as they begin and end, and the
    /// most at once is kept: of all connections together, and of any one
    /// connection, which is told with each request that begins.
    #[test]
    fn requests_in_flight_are_counted_and_the_most_is_kept() {
        let metrics = Metrics::new();
        let server = &metrics.server;
        let read = || {
            let snap = metrics.snapshot_json(0, Vec::new());
            let of = |name: &str| snap["server"][name].as_u64().unwrap();
            (
                of("requests_in_flight"),
                of("requests_in_flight_most"),
                of("connection_requests_in_flight_most"),
            )
        };
        // Two of one connection, then one of another.
        server.request_begins(1);
        server.request_begins(2);
        server.request_begins(1);
        assert_eq!(read(), (3, 3, 2));
        server.request_ends();
        server.request_ends();
        assert_eq!(read(), (1, 3, 2));
        server.request_begins(1);
        assert_eq!(read(), (2, 3, 2));
    }

    /// The reply cache's counters, each under its own key: six different
    /// values, each where it belongs.
    #[test]
    fn the_reply_cache_counters_each_have_their_key() {
        let metrics = Metrics::new();
        let of = &metrics.server;
        let counters = [
            (&of.reply_cache_answered_total, "answered_total"),
            (
                &of.reply_cache_dropped_in_flight_total,
                "dropped_in_flight_total",
            ),
            (&of.reply_cache_entries, "entries"),
            (&of.reply_cache_evicted_early_total, "evicted_early_total"),
            (
                &of.reply_cache_payload_mismatches_total,
                "payload_mismatches_total",
            ),
            (&of.reply_cache_not_kept_total, "not_kept_total"),
        ];
        for (value, (counter, _)) in (3u64..).zip(counters) {
            counter.store(value, Ordering::Relaxed);
        }
        let snap = metrics.snapshot_json(0, Vec::new());
        for (value, (_, name)) in (3u64..).zip(counters) {
            assert_eq!(
                snap["server"][format!("reply_cache_{name}")],
                value,
                "{name}"
            );
        }
    }

    /// The counters of the calls on workers, each under its own key: three
    /// different values, each where it belongs.
    #[test]
    fn the_counters_of_the_calls_on_workers_each_have_their_key() {
        let metrics = Metrics::new();
        let calls = &metrics.worker_calls;
        calls.on_worker_total.store(7, Ordering::Relaxed);
        calls.no_place_total.store(11, Ordering::Relaxed);
        calls.fell_back_total.store(13, Ordering::Relaxed);
        let snap = metrics.snapshot_json(0, Vec::new());
        assert_eq!(snap["server"]["backend_calls_on_worker_total"], 7);
        assert_eq!(snap["server"]["backend_calls_no_place_total"], 11);
        assert_eq!(snap["server"]["reads_fell_back_total"], 13);
    }

    /// A restart's counters, each under its own key: a reclaim granted in
    /// the grace period, one after it apart, every other outcome refused;
    /// `pending` down by one for each client concluded, never below 0.
    #[test]
    fn a_restarts_counters_each_have_their_key() {
        use crate::locks::Outcome;
        let metrics = Metrics::new();
        let restart = &metrics.nlm_restart;
        restart.notifying(3);
        restart.concluded(true);
        restart.concluded(false);
        restart.reclaimed(&Outcome::Granted, false);
        restart.reclaimed(&Outcome::Granted, false);
        restart.reclaimed(&Outcome::Granted, true);
        restart.reclaimed(&Outcome::GracePeriod, true);
        restart.reclaimed(&Outcome::NoResources, false);
        restart.reclaimed(&Outcome::Queued, false);
        restart.reclaimed(&Outcome::Frozen, false);
        for _ in 0..4 {
            restart.probe_refused();
        }
        let snap = metrics.snapshot_json(0, Vec::new());
        assert_eq!(
            snap["nlm_restart"],
            json!({
                "notified": 1,
                "given_up": 1,
                "pending": 1,
                "reclaims_granted": 2,
                "reclaims_refused": 3,
                "late_reclaims_granted": 1,
                "probes_refused": 4,
            })
        );
        restart.concluded(true);
        restart.concluded(true);
        assert_eq!(restart.count("pending"), 0);
    }

    /// Golden shape for the full snapshot of a fresh registry: every section
    /// present, all server / nfs_ops counters at 0, exports empty, and the
    /// admin `by_command` map carrying exactly the pre-populated known tags
    /// (finding 10) at 0. Pinning the literal locks both the JSON shape and
    /// the "all known keys present from construction" guarantee.
    #[test]
    fn fresh_metrics_snapshot_golden_shape() {
        let snap = Metrics::new().snapshot_json(0, Vec::new());
        assert_eq!(
            snap,
            json!({
                "server": {
                    "uptime_seconds": 0,
                    "rpc_requests_total": 0,
                    "rpc_errors_total": 0,
                    "rpc_decode_errors_total": 0,
                    "requests_in_flight": 0,
                    "requests_in_flight_most": 0,
                    "connection_requests_in_flight_most": 0,
                    "reply_cache_answered_total": 0,
                    "reply_cache_dropped_in_flight_total": 0,
                    "reply_cache_entries": 0,
                    "reply_cache_evicted_early_total": 0,
                    "reply_cache_payload_mismatches_total": 0,
                    "reply_cache_not_kept_total": 0,
                    "connections_refused_total": 0,
                    "calls_from_unlisted_hosts_total": 0,
                    "connections_refused_per_address_total": 0,
                    "connections_closed_for_limit_total": 0,
                    "connections_closed_for_budget_total": 0,
                    "connections_idle_closed_total": 0,
                    "connections_write_timeout_total": 0,
                    "connection_errors_total": 0,
                    "records_too_long_total": 0,
                    "records_too_short_total": 0,
                    "backend_calls_on_worker_total": 0,
                    "backend_calls_no_place_total": 0,
                    "reads_fell_back_total": 0,
                    "log_lines_lost_total": 0,
                },
                "nfs_ops": {
                    "null": 0,
                    "getattr": 0,
                    "setattr": 0,
                    "lookup": 0,
                    "access": 0,
                    "readlink": 0,
                    "read": 0,
                    "write": 0,
                    "create": 0,
                    "mkdir": 0,
                    "symlink": 0,
                    "mknod": 0,
                    "remove": 0,
                    "rmdir": 0,
                    "rename": 0,
                    "link": 0,
                    "readdir": 0,
                    "readdirplus": 0,
                    "fsstat": 0,
                    "fsinfo": 0,
                    "pathconf": 0,
                    "commit": 0,
                },
                "nlm_ops": {
                    "null": 0,
                    "test": 0,
                    "lock": 0,
                    "cancel": 0,
                    "unlock": 0,
                    "granted": 0,
                    "test_msg": 0,
                    "lock_msg": 0,
                    "cancel_msg": 0,
                    "unlock_msg": 0,
                    "granted_msg": 0,
                    "test_res": 0,
                    "lock_res": 0,
                    "cancel_res": 0,
                    "unlock_res": 0,
                    "granted_res": 0,
                    "share": 0,
                    "unshare": 0,
                    "nm_lock": 0,
                    "free_all": 0,
                },
                "nlm_locks": {
                    "held": 0,
                    "waiters": 0,
                    "clients": 0,
                    "owed": 0,
                    "frozen": 0,
                    "outcomes": {
                        "granted": 0,
                        "denied": 0,
                        "queued": 0,
                        "deadlock": 0,
                        "grace_period": 0,
                        "no_resources": 0,
                        "failed": 0,
                        "frozen": 0,
                    },
                },
                "nlm_grants": {
                    "offers": 0,
                    "granted": 0,
                    "denied": 0,
                    "grace_period": 0,
                    "other_status": 0,
                    "rejected": 0,
                    "no_reply": 0,
                    "not_reached": 0,
                    "not_sent": 0,
                    "not_told": 0,
                    "taken_before_told": 0,
                    "crossed": 0,
                    "queued_behind": 0,
                    "asking_no_room": 0,
                    "lapsed": 0,
                    "guarded": 0,
                },
                "nlm_restart": {
                    "notified": 0,
                    "given_up": 0,
                    "pending": 0,
                    "reclaims_granted": 0,
                    "reclaims_refused": 0,
                    "late_reclaims_granted": 0,
                    "probes_refused": 0,
                },
                "nsm": {
                    "released": 0,
                    "not_released": 0,
                    "not_newer": 0,
                    "only_reclaims": 0,
                    "unknown_client": 0,
                    "too_many": 0,
                    "unlisted_host": 0,
                    "unreserved_port": 0,
                },
                "exports": [],
                "admin": {
                    "commands_total": 0,
                    "by_command": {
                        "status": 0,
                        "version": 0,
                        "log-level-get": 0,
                        "log-level-set": 0,
                        "exports-list": 0,
                        "exports-add": 0,
                        "exports-remove": 0,
                        "exports-update": 0,
                        "config-show": 0,
                        "locks-list": 0,
                        "locks-clear": 0,
                        "metrics": 0,
                        "<undecodable>": 0,
                        "<unknown>": 0,
                        "<frame-error>": 0,
                        "<unknown-command>": 0,
                    },
                },
            }),
        );
    }
}
