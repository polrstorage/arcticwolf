//! The connections an RPC listener takes: how many, for how long, and
//! what an `accept` that fails does
//!
//! nfsd is the model, as it is now: net/sunrpc/svc_xprt.c and
//! include/linux/sunrpc/svc_xprt.h at v6.14 and at master 693c2e0, which
//! agree. Followed where it fits a server that runs each connection as a
//! task:
//!
//! - **How many.** nfsd bounds the connections whose peer has not yet
//!   shown it may use the server: at most `XPT_MAX_TMP_CONN`, 64, per
//!   service. A connection stops being one of those (`XPT_PEER_VALID`,
//!   `svc_xprt_set_valid`) once it has presented a file handle that
//!   `fh_verify` accepts, flavor check included (fs/nfsd/nfsfh.c). On an
//!   accept with more than 64 such connections open, nfsd closes the
//!   oldest of them (`svc_check_conn_limits`); the new connection is
//!   accepted whatever happens, and connections whose peer is valid are
//!   neither counted nor closed for the limit. A connection is counted
//!   until it is deleted (`svc_delete_xprt`). Its limit is a constant:
//!   v6.14 took out the `max_connections` setting of earlier kernels. Here
//!   the same, per listener: [`MAX_UNPROVEN_CONNECTIONS`], 64, not
//!   configuration; a connection is counted until its task has ended; a
//!   connection is proven by an NFS call, other than NULL, answered
//!   NFS3_OK ([`shows_access`]): a call that needed a file handle the
//!   server accepted. That is stricter than nfsd's (`fh_verify` succeeding
//!   on a call that then fails proves a peer there), never looser.
//! - **For how long.** nfsd closes a connection, proven or not, that has
//!   completed no request for one to two periods of `svc_conn_age_period`,
//!   six minutes (`svc_age_temp_xprts`, a mark-and-sweep that skips one
//!   busy with a request). Here: [`IDLE_TIMEOUT`], six minutes with no
//!   whole request since the last reply or the accept.
//! - **Closing.** A connection told to close (for a limit, or at
//!   shutdown) closes at once while it waits for a record, is in the
//!   middle of one, or has one whole but not yet read: nothing it sent
//!   is executed. A request it has read whole is executed. If it
//!   succeeded (an NFS call, not NULL, answered NFS3_OK: [`shows_access`]),
//!   its reply is written: it may have changed something, and with no
//!   cache of replies a retransmitted REMOVE, RENAME or MKDIR would then
//!   be answered NOENT or EXIST; only a write the peer does not take for
//!   [`CLOSE_GRACE`] after the close loses to it. Any other reply loses to
//!   the close at once: NULL, a call refused or failed (it changed
//!   nothing a retransmission would be answered differently for), and
//!   every reply of the portmap and MOUNT listeners (PORTMAP SET and
//!   UNSET are refused; MNT keeps no state here, and a retransmitted MNT
//!   is answered as the first). So an unproven connection, which has had
//!   no request succeed, gets no grace at all. Here this server parts
//!   from nfsd, which does not send
//!   a reply on a transport marked to close (net/sunrpc/svcsock.c,
//!   `svc_tcp_sendto`: `svc_xprt_is_dead`, which is true for `XPT_CLOSE`
//!   as for `XPT_DEAD`, include/linux/sunrpc/svc_xprt.h, master
//!   693c2e0): nfsd has a duplicate reply cache (fs/nfsd/nfscache.c) that
//!   answers the retransmission from the reply it kept; this server has
//!   none, so it must not lose the reply. A connection
//!   takes no new request while its last reply is not written: one
//!   request at a time, so a peer not taking replies sends nothing more
//!   that is read, as nfsd takes no request from a transport without
//!   write space (`svc_xprt_ready`: `xpo_has_wspace`). A reply written may
//!   still not arrive: a socket closed with bytes of the peer's unread is
//!   reset (`tcp_close`, nfsd's close too). A reply the peer has not taken
//!   all of within [`IDLE_TIMEOUT`] closes the connection.
//! - **How many in all.** For this server, unlike nfsd, a connection
//!   holds a descriptor and up to [`CONNECTION_MEMORY`], and a backend that
//!   cannot open a descriptor answers every client NFS3ERR_IO. So the
//!   connections of all listeners together are bounded by
//!   [`ConnectionBudget`], set at startup (`crate::startup`) from the
//!   descriptor limit and the memory the process may use. At the budget a
//!   newcomer takes the place of the oldest unproven connection, which
//!   closes at once; it is refused when every open connection is proven,
//!   or when [`SPARE_CONNECTIONS`] told to close for it are still ending
//!   (each finishing a request it executed). nfsd has no such rule
//!   and needs none: its sockets are the kernel's, and take no descriptor.
//! - **An accept that fails.** nfsd's listener survives every failed
//!   accept: `svc_tcp_accept` returns no connection, and the listener
//!   waits for the next. Here too; [`AcceptFailures`] decides whether to
//!   try again at once or after a pause, and what is logged.
//! - **Finished connections** are reaped as they finish, not at shutdown.
//!
//! What this leaves a hostile host is in `crate::limits`.
//!
//! NFSv4: a connection bound to a session (the forechannel of 4.1, and
//! the backchannel the client's callbacks run on) must be exempt from the
//! idle close and from the limit: nfsd holds a reference on it for the
//! session, taken in `alloc_conn` (fs/nfsd/nfs4state.c), which the ageing
//! skips (`svc_age_temp_xprts`: `kref_read(&xprt->xpt_ref) > 1`), and
//! closing it would take the backchannel down.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::metrics::Metrics;
use crate::rpc::record::RecordError;
use crate::shutdown::{InFlight, InFlightGuard};

/// The most connections a listener holds whose peer has not proven it
/// may use the server: nfsd's `XPT_MAX_TMP_CONN` (include/linux/sunrpc/
/// svc_xprt.h, v6.14 and master).
pub const MAX_UNPROVEN_CONNECTIONS: usize = 64;

/// How long a connection may go without a whole request before it is
/// closed: nfsd's `svc_conn_age_period`, six minutes.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(6 * 60);

/// How long a reply being written may keep a connection told to close
/// open: a peer that reads its replies takes one in far less; one that
/// takes none of it for this long is not taking it.
pub const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// The first pause after an accept that failed for want of a resource
/// (a descriptor, memory), and the longest: it doubles from one to the
/// other while the failures go on, and starts again after an accept that
/// works.
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// How many accepts in a row may fail for the one connection they were
/// taking, and be tried again at once, before the next is paused for as
/// the others are: a listener that only ever fails so (a firewall that
/// refuses every peer, EPERM) does not spin.
const AT_ONCE_IN_ROW: u64 = 16;

/// At most one line of each kind (failed accepts, a full listener) in
/// this long: nfsd's `net_ratelimit` interval.
const REPORT_EVERY: Duration = Duration::from_secs(5);

/// How many unproven connections a listener holds, and for how long any
/// connection may be idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    pub max_unproven: usize,
    pub idle_timeout: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_unproven: MAX_UNPROVEN_CONNECTIONS,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// How many connections the server holds at once, all listeners together
/// (`crate::startup::connection_budget` sets it from the descriptor
/// limit and the memory the process may use).
///
/// At the budget a newcomer takes the place of the oldest unproven
/// connection, of any listener, which is told to close. A connection told
/// to close still counts until its task ends, which for an unproven one
/// is at once unless it is executing a request (it has no reply to finish
/// writing: "Closing" above). While such ones are still ending, at most
/// [`SPARE_CONNECTIONS`] more than the budget are open (the startup
/// arithmetic keeps descriptors for them). A newcomer is refused when
/// every open connection is proven, or when that many are still ending.
#[derive(Debug)]
pub struct ConnectionBudget {
    max: AtomicUsize,
    open: Mutex<Members>,
}

/// The connections holding a place, oldest first.
#[derive(Debug, Default)]
struct Members {
    by_age: BTreeMap<u64, Member>,
    accepted: u64,
}

#[derive(Debug)]
struct Member {
    close: CancellationToken,
    proven: Arc<AtomicBool>,
}

/// Connections beyond the budget while those told to close for it end.
pub const SPARE_CONNECTIONS: usize = 8;

/// What the memory budget counts for one connection, in bytes: four
/// records of the longest and 256 KiB. That was what a READ of the most
/// held on the heap while its data was copied on the way to its reply
/// (4,272,957 bytes, measured). No request's data is held more than once
/// now. Executing a request of the most, measured:
/// - WRITE of the most: the record, which the data is written from
///   (`nfs::write`), sent whole or in fragments (`rpc::record` gives a
///   record of several fragments its room once): 1,185,941 and 1,190,439
///   bytes;
/// - READ of the most: the reply, which the data is read into where it is
///   sent from (`nfs::read`), with room for its padding: 1,249,984 bytes,
///   and 1,250,368 at most for a count that is no multiple of four;
/// - SYMLINK with a target of the most: the record alone, 1,184,452
///   bytes. The handler refuses a target past NFS3_MAXPATHLEN by the
///   length it claims, NAMETOOLONG, before anything is decoded, as nfsd
///   refuses it before copying anything (`limits::MAX_PATH`);
/// - READDIR or READDIRPLUS with the largest counts, whatever the
///   directory holds: the reply, which the entries are written into as
///   they are read (`nfs::dir_reply`), a buffer of
///   `limits::MAX_DIR_REPLY` bytes, with at most 64 KiB of the directory
///   read ahead: 1,249,892 to 1,250,280 bytes, of a directory of 20,000
///   entries;
/// - a record waiting (1,057,384 bytes), or a reply waiting on its peer
///   (1,053,791), one.
///
/// `rpc::server`'s tests `what_one_executing_request_holds_at_most` and
/// `what_one_connection_holds_at_most` measure each, hold the first four
/// to one record and 256 KiB, whatever the length is modulo four, and
/// fail when anything is more than this.
///
/// It stays four records because it also has to stand for what those
/// tests do not measure, some of which it does not cover (measured in
/// review, Linux 6.8):
/// - the kernel's socket buffers, which are charged to the process's
///   cgroup and which nothing here sets or counts: about 4 MB a busy
///   connection in one direction with the default `tcp_rmem` and
///   `tcp_wmem` (16 connections put 128 MB in the cgroup's `sock`). The
///   three records beyond the one a request takes are what has covered
///   them;
/// - a name of the longest: `filename3` is bounded by the record alone
///   (xdr/v3/nfs.x), and a request with a name of 1,000,000 bytes peaks
///   about 5 MB beside its record (LOOKUP, CREATE, MKDIR, SYMLINK,
///   REMOVE, RMDIR, RENAME) and holds 2 to 4 MB while the backend has
///   the handle.
///
/// To lower it: bound `filename3` as nfsd does, set and count the socket
/// buffers, then measure `memory.current` of a limited cgroup with real
/// sockets at the full budget.
pub const CONNECTION_MEMORY: usize = 4 * crate::limits::MAX_RECORD + 256 * 1024;

/// What became of a connection that asked for a place.
enum Admission {
    /// It has one; `displaced` says whether an unproven connection was
    /// told to close to make it.
    Admitted {
        slot: Slot,
        displaced: bool,
    },
    Refused,
}

impl ConnectionBudget {
    pub fn new(max: usize) -> Self {
        Self {
            max: AtomicUsize::new(max),
            open: Mutex::new(Members::default()),
        }
    }

    fn members(&self) -> std::sync::MutexGuard<'_, Members> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for the connection that `close` closes and `proven` says
    /// proven, held until the [`Slot`] is dropped.
    fn admit(self: &Arc<Self>, close: &CancellationToken, proven: &Arc<AtomicBool>) -> Admission {
        let mut members = self.members();
        let max = self.max();
        let live = members.by_age.len();
        if live >= max.saturating_add(SPARE_CONNECTIONS) {
            return Admission::Refused;
        }
        let mut closing = members
            .by_age
            .values()
            .filter(|member| member.close.is_cancelled())
            .count();
        let mut displaced = false;
        if live - closing >= max {
            let oldest_unproven = members.by_age.values().find(|member| {
                !member.proven.load(Ordering::Relaxed) && !member.close.is_cancelled()
            });
            if let Some(member) = oldest_unproven {
                member.close.cancel();
                closing += 1;
                displaced = true;
            }
        }
        if live - closing >= max {
            return Admission::Refused;
        }
        let key = members.accepted;
        members.accepted += 1;
        members.by_age.insert(
            key,
            Member {
                close: close.clone(),
                proven: Arc::clone(proven),
            },
        );
        let slot = Slot {
            budget: Arc::clone(self),
            key,
        };
        Admission::Admitted { slot, displaced }
    }

    /// How many connections the server may hold now.
    pub fn max(&self) -> usize {
        self.max.load(Ordering::Relaxed)
    }

    /// Sets how many connections the server may hold, when exports added
    /// or removed at run time change what the descriptors allow
    /// (`crate::startup::ConnectionPlan`). Lowered below the connections
    /// open, none is closed for it; newcomers are refused, or make room,
    /// until they are fewer.
    pub fn set_max(&self, max: usize) {
        self.max.store(max, Ordering::Relaxed);
    }

    /// How many connections hold a place now.
    pub fn open(&self) -> usize {
        self.members().by_age.len()
    }

    /// Places for `count` proven connections, held until the value
    /// returned is dropped (or fewer, when refused).
    #[cfg(test)]
    pub(crate) fn hold_places(self: &Arc<Self>, count: usize) -> Vec<impl Drop> {
        (0..count)
            .filter_map(|_| {
                let proven = Arc::new(AtomicBool::new(true));
                match self.admit(&CancellationToken::new(), &proven) {
                    Admission::Admitted { slot, .. } => Some(slot),
                    Admission::Refused => None,
                }
            })
            .collect()
    }
}

/// One connection's place in the [`ConnectionBudget`], given back when
/// the connection's task ends.
struct Slot {
    budget: Arc<ConnectionBudget>,
    key: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.budget.members().by_age.remove(&self.key);
    }
}

/// The lines about connections that are logged at most once in
/// [`REPORT_EVERY`], shared by every connection of a listener.
#[derive(Debug, Default)]
pub(crate) struct Reports {
    too_long: Mutex<RateLimit>,
}

impl Reports {
    /// Whether the record error `error` that closes a connection is logged
    /// at warn now: a record too long, at most once in [`REPORT_EVERY`],
    /// as nfsd logs "RPC fragment too large" through
    /// `net_notice_ratelimited`; the others nfsd only traces, and they are
    /// counted (`crate::metrics::ServerMetrics`) and logged at debug.
    pub(crate) fn logs(&self, error: &RecordError, now: Instant) -> bool {
        let RecordError::TooLong { .. } = error else {
            return false;
        };
        let mut limit = self.too_long.lock().unwrap_or_else(PoisonError::into_inner);
        limit.allows(now)
    }
}

/// What a connection's handler is given besides its stream.
#[derive(Clone, Debug)]
pub(crate) struct Connection {
    /// Lines logged at most so often, shared with the listener's other
    /// connections.
    pub reports: Arc<Reports>,
    /// Cancelled when the connection is to close: it was the oldest
    /// unproven one when there were too many, or the server is shutting
    /// down.
    pub close: CancellationToken,
    pub idle_timeout: Duration,
    /// Set once its peer has proven it may use the server
    /// ([`shows_access`]): from then on the limit does not count or close
    /// it.
    pub proven: Arc<AtomicBool>,
}

impl Connection {
    /// Notes that `request` was answered with `reply`: proves the peer
    /// when [`shows_access`] says so, and says whether it did.
    pub(crate) fn answered(&self, request: &[u8], reply: &[u8]) -> bool {
        let succeeded = shows_access(request, reply);
        if succeeded {
            self.proven.store(true, Ordering::Relaxed);
        }
        succeeded
    }
}

/// Whether `reply` to `request` shows the caller may use the server: an
/// NFS call (program 100003) other than NULL, accepted, answered SUCCESS
/// and NFS3_OK. Every such call takes a file handle, and NFS3_OK means
/// the server accepted it for this caller (nfsd: `fh_verify`,
/// `svc_xprt_set_valid`). The reply's verifier is the empty AUTH_NONE one
/// the server sends.
pub(crate) fn shows_access(request: &[u8], reply: &[u8]) -> bool {
    let word = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
    };
    let nfs_call = word(request, 12) == Some(100003) && word(request, 20).is_some_and(|p| p != 0);
    // xid, REPLY, MSG_ACCEPTED, verifier flavor and empty body, SUCCESS,
    // then the procedure's status.
    let ok = word(reply, 4) == Some(1)
        && word(reply, 8) == Some(0)
        && word(reply, 16) == Some(0)
        && word(reply, 20) == Some(0)
        && word(reply, 24) == Some(0);
    nfs_call && ok
}

/// Where connections come from: a TCP listener, or in tests a listener
/// whose accepts can be made to fail.
pub(crate) trait Listener: Send {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;
}

impl Listener for &TcpListener {
    type Stream = TcpStream;
    fn accept(&mut self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send {
        TcpListener::accept(self)
    }
}

/// What a listener's accept loop shares with the rest of the server.
pub(crate) struct Listening<'a> {
    pub label: &'a str,
    pub limits: ConnectionLimits,
    pub budget: &'a Arc<ConnectionBudget>,
    pub metrics: &'a Metrics,
    pub shutdown: &'a CancellationToken,
    pub in_flight: &'a Arc<InFlight>,
}

/// Accepts connections from `listener` until `shutdown` is cancelled,
/// running each in a task `handler` makes; then waits for every task to
/// finish.
pub(crate) async fn accept_until_shutdown<L, H, F>(
    mut listener: L,
    listening: Listening<'_>,
    mut handler: H,
) where
    L: Listener,
    H: FnMut(L::Stream, SocketAddr, Connection) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let Listening {
        label,
        limits,
        budget,
        metrics,
        shutdown,
        in_flight,
    } = listening;
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut open = Open::default();
    let mut failures = AcceptFailures::default();
    let mut full = RateLimit::default();
    let mut over_budget = RateLimit::default();
    let reports = Arc::new(Reports::default());
    let mut paused_until: Option<Instant> = None;
    loop {
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            Some(finished) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                open.finished(match finished {
                    Ok((task, ())) => task,
                    Err(error) => error.id(),
                });
                continue;
            }
            () = sleep_until_some(paused_until), if paused_until.is_some() => {
                paused_until = None;
                continue;
            }
            accepted = listener.accept(), if paused_until.is_none() => accepted,
        };
        let now = Instant::now();
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                let (pause, report) = failures.failed(&error, now);
                match report {
                    Some(count) => warn!(
                        server = label,
                        "accept failed: {error} ({count} failed since the last report); \
                         the listener goes on"
                    ),
                    None => debug!(server = label, "accept failed: {error}"),
                }
                paused_until = pause.map(|pause| now + pause);
                continue;
            }
        };
        if let Some(failed) = failures.succeeded() {
            info!(
                server = label,
                "accepting again, after {failed} failed accepts"
            );
        }
        debug!("New connection from {}", peer);
        let connection = Connection {
            reports: Arc::clone(&reports),
            close: shutdown.child_token(),
            idle_timeout: limits.idle_timeout,
            proven: Arc::new(AtomicBool::new(false)),
        };
        let (close, proven) = (connection.close.clone(), connection.proven.clone());
        let slot = match budget.admit(&close, &proven) {
            Admission::Admitted { slot, displaced } => {
                if displaced {
                    metrics
                        .server
                        .connections_closed_for_budget_total
                        .fetch_add(1, Ordering::Relaxed);
                    if over_budget.allows(now) {
                        warn!(
                            server = label,
                            max = budget.max(),
                            "the server holds as many connections as it may: closing the \
                             oldest whose peer has not proven it may use the server"
                        );
                    }
                }
                slot
            }
            Admission::Refused => {
                // At the budget, with every open connection proven or
                // the spare ones still ending: this one is closed now,
                // those open go on.
                drop(stream);
                metrics
                    .server
                    .connections_refused_total
                    .fetch_add(1, Ordering::Relaxed);
                if over_budget.allows(now) {
                    warn!(
                        server = label,
                        max = budget.max(),
                        "connection from {peer} refused: the server holds as many \
                         connections as it may, none it may close to make room"
                    );
                }
                continue;
            }
        };
        if let Some(oldest) = open.make_room(limits.max_unproven) {
            metrics
                .server
                .connections_closed_for_limit_total
                .fetch_add(1, Ordering::Relaxed);
            if full.allows(now) {
                warn!(
                    server = label,
                    max = limits.max_unproven,
                    "too many connections whose peer has not proven it may use the \
                     server: closing the oldest"
                );
            }
            oldest.cancel();
        }
        // Count this handler in the shared in-flight gauge; the guard
        // moves into the task and decrements on completion (including
        // panic), so the gauge always settles.
        let guard = InFlightGuard::new(in_flight.clone());
        let handling = handler(stream, peer, connection);
        let task = tasks.spawn(async move {
            let _in_flight = guard;
            let _slot = slot;
            handling.await;
        });
        open.admit(task.id(), close, proven);
    }

    info!(
        server = label,
        in_flight = tasks.len(),
        "shutdown requested, draining in-flight requests"
    );
    // Every connection's `close` is a child of `shutdown`: each closes at
    // once, but one executing a request, which finishes it first.
    while tasks.join_next().await.is_some() {}
    info!(server = label, "drain complete");
}

/// Sleeps until `until`, which the caller has made sure is `Some`.
async fn sleep_until_some(until: Option<Instant>) {
    if let Some(until) = until {
        tokio::time::sleep_until(until).await;
    }
}

/// A connection whose task has not ended.
struct Entry {
    task: Id,
    close: CancellationToken,
    proven: Arc<AtomicBool>,
}

impl Entry {
    fn unproven(&self) -> bool {
        !self.proven.load(Ordering::Relaxed)
    }
}

/// The connections whose task has not ended, oldest first: each is
/// counted until then, as nfsd counts a transport until it is deleted.
#[derive(Default)]
struct Open {
    by_age: BTreeMap<u64, Entry>,
    accepted: u64,
}

impl Open {
    /// When `max` unproven connections are open, the `close` of the
    /// oldest unproven one not yet told to close, to be cancelled; `None`
    /// when every one is told already. nfsd chooses the oldest unvalidated
    /// transport whether or not it is marked `XPT_CLOSE`
    /// (`svc_check_conn_limits`), so the count passes 64 while closes are
    /// pending. Here a connection told to close ends at once in every
    /// state but executing a request, so choosing the next keeps the
    /// connections not told at the limit without pushing the closing onto
    /// newcomers: those told do not linger to take their place.
    fn make_room(&mut self, max: usize) -> Option<CancellationToken> {
        let unproven = self
            .by_age
            .values()
            .filter(|entry| entry.unproven())
            .count();
        if unproven < max {
            return None;
        }
        self.by_age
            .values()
            .find(|entry| entry.unproven() && !entry.close.is_cancelled())
            .map(|entry| entry.close.clone())
    }

    fn admit(&mut self, task: Id, close: CancellationToken, proven: Arc<AtomicBool>) {
        let entry = Entry {
            task,
            close,
            proven,
        };
        self.by_age.insert(self.accepted, entry);
        self.accepted += 1;
    }

    fn finished(&mut self, task: Id) {
        self.by_age.retain(|_, entry| entry.task != task);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_age.len()
    }
}

/// Lets a line out at most once in [`REPORT_EVERY`].
#[derive(Debug, Default)]
struct RateLimit {
    last: Option<Instant>,
}

impl RateLimit {
    fn allows(&mut self, now: Instant) -> bool {
        let allowed = self
            .last
            .is_none_or(|last| now.duration_since(last) >= REPORT_EVERY);
        if allowed {
            self.last = Some(now);
        }
        allowed
    }
}

/// The failed accepts: which are tried again at once and which after a
/// pause, and which are logged.
///
/// An error `accept(2)` gives for the one connection it was taking (the
/// peer reset or abandoned it, a firewall refused it, the call was
/// interrupted, the network under it went away; the man page: "Linux
/// accept() passes already-pending network errors on the new socket as
/// an error code ... should treat them like EAGAIN by retrying") is tried
/// again at once, up to [`AT_ONCE_IN_ROW`] in a row: the next connection
/// may well work. Any other (no descriptor left, EMFILE or ENFILE; no
/// memory, ENOBUFS or ENOMEM; or one not known), and one of the first
/// kind past that many in a row, is tried again after a pause, doubling
/// from [`FIRST_PAUSE`] to [`LONGEST_PAUSE`]: the connection that failed
/// stays in the backlog, and accepting it again at once would fail the
/// same way, as fast as the CPU goes. Open connections are served
/// meanwhile, and one that finishes frees what the accept was short of.
/// The pause (Go's `net/http` server's) is not nfsd's: in the kernel,
/// accepting takes no descriptor.
///
/// Logged: a line at most every [`REPORT_EVERY`], counting the failures
/// since the line before, whatever their kind; and after a run of
/// failures any of which was logged, a line when an accept works again.
#[derive(Debug, Default)]
struct AcceptFailures {
    /// Failures since the last accept that worked.
    in_row: u64,
    /// Whether a line was logged for one of them.
    in_row_reported: bool,
    /// Failures since the last line.
    unreported: u64,
    lines: RateLimit,
    next_pause: Option<Duration>,
}

impl AcceptFailures {
    /// Notes a failed accept at `now`: how long to wait before the next,
    /// and, when a line is to be logged, how many failed since the last.
    fn failed(&mut self, error: &io::Error, now: Instant) -> (Option<Duration>, Option<u64>) {
        self.in_row += 1;
        self.unreported += 1;
        let pause = if of_one_connection(error) && self.in_row <= AT_ONCE_IN_ROW {
            None
        } else {
            let pause = self.next_pause.unwrap_or(FIRST_PAUSE);
            self.next_pause = Some((pause * 2).min(LONGEST_PAUSE));
            Some(pause)
        };
        let report = self.lines.allows(now).then(|| {
            self.in_row_reported = true;
            std::mem::take(&mut self.unreported)
        });
        (pause, report)
    }

    /// Notes an accept that worked: how many failed before it, when one
    /// of those was logged.
    fn succeeded(&mut self) -> Option<u64> {
        let failed = std::mem::take(&mut self.in_row);
        self.next_pause = None;
        std::mem::take(&mut self.in_row_reported).then_some(failed)
    }
}

/// Whether `error` is one `accept(2)` gives for the one connection it was
/// taking, rather than for the listener or the process.
fn of_one_connection(error: &io::Error) -> bool {
    use io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::PermissionDenied
            | ErrorKind::TimedOut
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::mpsc;

    pub(crate) fn emfile() -> io::Error {
        // EMFILE has no ErrorKind of its own: it is "uncategorized".
        io::Error::from_raw_os_error(24)
    }

    /// A line about a record too long goes out at most once in five
    /// seconds, whatever the connection; other record errors are not
    /// logged at warn.
    #[test]
    fn records_too_long_are_reported_at_most_every_five_seconds() {
        let reports = Reports::default();
        let start = Instant::now();
        let long = RecordError::TooLong {
            so_far: 0,
            fragment: 1 << 30,
        };
        assert!(!reports.logs(&RecordError::TooShort(1), start));
        assert!(reports.logs(&long, start));
        assert!(!reports.logs(&long, start + Duration::from_millis(4_999)));
        assert!(!reports.logs(&RecordError::TooShort(1), start + REPORT_EVERY));
        assert!(reports.logs(&long, start + REPORT_EVERY));
    }

    /// nfsd's numbers: 64 unproven connections, six minutes of idleness.
    #[test]
    fn the_limits_are_nfsds() {
        let limits = ConnectionLimits::default();
        assert_eq!(limits.max_unproven, 64);
        assert_eq!(limits.idle_timeout, Duration::from_secs(360));
    }

    /// One that fails only for the connection it was taking (a firewall
    /// refusing every peer) is paused for once it has failed so 16 times
    /// in a row.
    #[test]
    fn a_failure_of_one_connection_that_goes_on_is_paused_for() {
        let now = Instant::now();
        let mut failures = AcceptFailures::default();
        let eperm = || io::Error::from(io::ErrorKind::PermissionDenied);
        for in_row in 1..=AT_ONCE_IN_ROW {
            assert_eq!(failures.failed(&eperm(), now).0, None, "{in_row}");
        }
        assert_eq!(failures.failed(&eperm(), now).0, Some(FIRST_PAUSE));
        assert_eq!(failures.failed(&eperm(), now).0, Some(FIRST_PAUSE * 2));
        failures.succeeded();
        assert_eq!(failures.failed(&eperm(), now).0, None);
    }

    /// Requests and replies as the server sees them: an NFS GETATTR (or
    /// NULL) call, and a reply with its accept and NFS statuses.
    fn call(prog: u32, proc_: u32) -> Vec<u8> {
        [1, 0, 2, prog, 3, proc_, 0, 0, 0, 0]
            .iter()
            .flat_map(|w: &u32| w.to_be_bytes())
            .collect()
    }

    fn reply(accept_stat: u32, nfs_status: u32) -> Vec<u8> {
        [1, 1, 0, 0, 0, accept_stat, nfs_status]
            .iter()
            .flat_map(|w: &u32| w.to_be_bytes())
            .collect()
    }

    #[test]
    fn an_nfs_call_answered_ok_shows_access_and_nothing_else_does() {
        assert!(shows_access(&call(100003, 1), &reply(0, 0)));
        assert!(!shows_access(&call(100003, 0), &reply(0, 0)), "NULL");
        assert!(!shows_access(&call(100005, 1), &reply(0, 0)), "MOUNT");
        assert!(!shows_access(&call(100000, 3), &reply(0, 0)), "PORTMAP");
        assert!(!shows_access(&call(100003, 1), &reply(0, 70)), "STALE");
        assert!(
            !shows_access(&call(100003, 1), &reply(1, 0)),
            "PROG_UNAVAIL"
        );
        let mut denied = reply(0, 0);
        denied[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert!(!shows_access(&call(100003, 1), &denied), "MSG_DENIED");
        let mut not_a_reply = reply(0, 0);
        not_a_reply[4..8].copy_from_slice(&0u32.to_be_bytes());
        assert!(!shows_access(&call(100003, 1), &not_a_reply));
        let mut verifier = reply(0, 0);
        verifier[16..20].copy_from_slice(&8u32.to_be_bytes());
        assert!(!shows_access(&call(100003, 1), &verifier));
        assert!(
            !shows_access(&call(100003, 1)[..20], &reply(0, 0)),
            "short call"
        );
        assert!(
            !shows_access(&call(100003, 1), &reply(0, 0)[..24]),
            "short reply"
        );
    }

    #[test]
    fn errors_of_one_connection_are_retried_at_once_the_others_after_a_pause() {
        let now = Instant::now();
        let mut failures = AcceptFailures::default();
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::TimedOut,
            io::ErrorKind::NetworkDown,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            assert_eq!(failures.failed(&kind.into(), now).0, None, "{kind:?}");
        }
        for error in [
            emfile(),
            io::Error::from_raw_os_error(23),  // ENFILE
            io::Error::from_raw_os_error(105), // ENOBUFS
            io::ErrorKind::OutOfMemory.into(),
            io::ErrorKind::InvalidInput.into(),
        ] {
            let mut failures = AcceptFailures::default();
            assert_eq!(failures.failed(&error, now).0, Some(FIRST_PAUSE), "{error}");
        }
    }

    #[test]
    fn the_pause_doubles_to_a_second_and_starts_again_after_an_accept() {
        let now = Instant::now();
        let mut failures = AcceptFailures::default();
        let pauses: Vec<_> = (0..11)
            .map(|_| failures.failed(&emfile(), now).0.unwrap().as_millis())
            .collect();
        assert_eq!(pauses, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000]);
        assert_eq!(failures.succeeded(), Some(11));
        assert_eq!(failures.succeeded(), None);
        assert_eq!(failures.failed(&emfile(), now).0, Some(FIRST_PAUSE));
    }

    #[test]
    fn failures_are_logged_at_most_every_five_seconds() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut failures = AcceptFailures::default();
        let aborted = || io::Error::from(io::ErrorKind::ConnectionAborted);
        assert_eq!(failures.failed(&emfile(), at(0)).1, Some(1));
        for ms in [1, 2, 4_999] {
            assert_eq!(failures.failed(&aborted(), at(ms)).1, None, "{ms}");
        }
        assert_eq!(failures.failed(&emfile(), at(5_000)).1, Some(4));
        assert_eq!(failures.failed(&emfile(), at(9_999)).1, None);
        assert_eq!(failures.failed(&emfile(), at(10_000)).1, Some(2));
        assert_eq!(failures.succeeded(), Some(7), "a run that was logged");

        // A failure between accepts that work, on a busy listener, logs
        // no more often.
        assert_eq!(failures.failed(&aborted(), at(10_001)).1, None);
        assert_eq!(failures.succeeded(), None, "a run nothing was logged of");
        assert_eq!(failures.failed(&aborted(), at(15_000)).1, Some(2));
        assert_eq!(failures.succeeded(), Some(1));
    }

    #[tokio::test]
    async fn the_oldest_unproven_is_told_to_close_and_counts_until_it_ends() {
        let mut tasks = JoinSet::new();
        let ids: Vec<_> = (0..4)
            .map(|_| tasks.spawn(std::future::pending::<()>()).id())
            .collect();
        let tokens: Vec<_> = (0..4).map(|_| CancellationToken::new()).collect();
        let proven: Vec<_> = (0..4).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let mut open = Open::default();
        assert!(open.make_room(2).is_none());
        open.admit(ids[0], tokens[0].clone(), proven[0].clone());
        assert!(open.make_room(2).is_none());
        open.admit(ids[1], tokens[1].clone(), proven[1].clone());

        // Full: the oldest is told, and still counts.
        open.make_room(2).unwrap().cancel();
        assert!(tokens[0].is_cancelled() && !tokens[1].is_cancelled());
        open.admit(ids[2], tokens[2].clone(), proven[2].clone());
        assert_eq!(open.len(), 3);
        // Still full while the oldest has not ended: the next not yet
        // told is.
        open.make_room(2).unwrap().cancel();
        assert!(tokens[1].is_cancelled() && !tokens[2].is_cancelled());
        open.finished(ids[0]);
        open.finished(ids[1]);
        assert_eq!(open.len(), 1);
        assert!(open.make_room(2).is_none());

        // A proven one is neither counted nor told.
        proven[2].store(true, Ordering::Relaxed);
        open.admit(ids[3], tokens[3].clone(), proven[3].clone());
        assert!(open.make_room(2).is_none(), "one unproven");
        open.make_room(1).unwrap().cancel();
        assert!(tokens[3].is_cancelled() && !tokens[2].is_cancelled());
        assert!(open.make_room(1).is_none(), "all unproven told: closing");
        open.finished(ids[2]);
        assert_eq!(open.len(), 1);
        tasks.abort_all();
    }

    /// A listener whose accepts are what the test sends it.
    pub(crate) struct Scripted(pub mpsc::UnboundedReceiver<io::Result<DuplexStream>>);

    impl Listener for Scripted {
        type Stream = DuplexStream;
        fn accept(
            &mut self,
        ) -> impl Future<Output = io::Result<(DuplexStream, SocketAddr)>> + Send {
            async {
                match self.0.recv().await {
                    Some(next) => {
                        next.map(|stream| (stream, SocketAddr::from(([127, 0, 0, 1], 9))))
                    }
                    None => std::future::pending().await,
                }
            }
        }
    }

    /// An echo of one-byte requests, ending as a connection does: on
    /// `close` while it waits, after `idle_timeout` without a request, or
    /// when the peer goes.
    async fn echo(mut stream: DuplexStream, connection: Connection) {
        loop {
            let mut byte = [0u8; 1];
            let read = tokio::select! {
                biased;
                read = tokio::time::timeout(connection.idle_timeout, stream.read(&mut byte)) => read,
                () = connection.close.cancelled() => return,
            };
            if !matches!(read, Ok(Ok(1))) || stream.write_all(&byte).await.is_err() {
                return;
            }
            // `P`: a request that proves the peer.
            if byte == *b"P" {
                connection.proven.store(true, Ordering::Relaxed);
            }
        }
    }

    struct Server {
        accepts: mpsc::UnboundedSender<io::Result<DuplexStream>>,
        shutdown: CancellationToken,
        in_flight: Arc<InFlight>,
        budget: Arc<ConnectionBudget>,
        metrics: Arc<Metrics>,
        task: tokio::task::JoinHandle<()>,
    }

    fn server(limits: ConnectionLimits) -> Server {
        server_with_budget(limits, usize::MAX)
    }

    fn server_with_budget(limits: ConnectionLimits, budget: usize) -> Server {
        let (accepts, script) = mpsc::unbounded_channel();
        let shutdown = CancellationToken::new();
        let in_flight = Arc::new(InFlight::new());
        let budget = Arc::new(ConnectionBudget::new(budget));
        let metrics = Arc::new(Metrics::new());
        let task = {
            let (shutdown, in_flight) = (shutdown.clone(), in_flight.clone());
            let (budget, metrics) = (budget.clone(), metrics.clone());
            tokio::spawn(async move {
                let listening = Listening {
                    label: "test",
                    limits,
                    budget: &budget,
                    metrics: &metrics,
                    shutdown: &shutdown,
                    in_flight: &in_flight,
                };
                accept_until_shutdown(Scripted(script), listening, |stream, _, connection| {
                    echo(stream, connection)
                })
                .await
            })
        };
        Server {
            accepts,
            shutdown,
            in_flight,
            budget,
            metrics,
            task,
        }
    }

    /// The reviewer's probe of the budget: at it, a newcomer takes the
    /// place of the oldest unproven connection, whatever the listener;
    /// hosts that prove nothing cannot fill it against a proving one.
    #[tokio::test(start_paused = true)]
    async fn at_the_budget_the_oldest_unproven_makes_room() {
        let server = server_with_budget(ConnectionLimits::default(), 3);
        let mut proven = server.connect();
        assert!(proves(&mut proven).await);
        let mut first = server.connect();
        let mut second = server.connect();
        assert!(answers(&mut first).await && answers(&mut second).await);

        let mut newcomer = server.connect();
        assert!(answers(&mut newcomer).await, "admitted");
        settle().await;
        assert!(!answers(&mut first).await, "the oldest unproven made room");
        assert!(answers(&mut proven).await && answers(&mut second).await);
        let counters = &server.metrics.server;
        assert_eq!(
            counters
                .connections_closed_for_budget_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            counters.connections_refused_total.load(Ordering::Relaxed),
            0
        );
        assert_eq!(server.budget.open(), 3);
        drained_after_shutdown(server).await;
    }

    /// Connections told to close already do not count against the budget
    /// while they end: below it, no one else is told to make room.
    #[tokio::test]
    async fn connections_closing_do_not_count_against_the_budget() {
        let budget = Arc::new(ConnectionBudget::new(3));
        let unproven = || Arc::new(AtomicBool::new(false));
        let (told, other, new) = (
            CancellationToken::new(),
            CancellationToken::new(),
            CancellationToken::new(),
        );
        let _a = budget.admit(&told, &unproven());
        let _b = budget.admit(&other, &unproven());
        told.cancel();
        let admitted = budget.admit(&new, &unproven());
        assert!(matches!(
            admitted,
            Admission::Admitted {
                displaced: false,
                ..
            }
        ));
        assert!(!other.is_cancelled());
    }

    /// Past the budget by the spare connections, while those told to close
    /// for it have not ended, a newcomer is refused.
    #[tokio::test]
    async fn no_more_than_the_spare_connections_past_the_budget() {
        let budget = Arc::new(ConnectionBudget::new(1));
        let mut slots = Vec::new();
        let mut closes = Vec::new();
        for _ in 0..=SPARE_CONNECTIONS {
            let close = CancellationToken::new();
            let proven = Arc::new(AtomicBool::new(false));
            match budget.admit(&close, &proven) {
                Admission::Admitted { slot, displaced } => {
                    assert_eq!(displaced, !slots.is_empty());
                    slots.push(slot);
                }
                Admission::Refused => panic!("refused at {}", slots.len()),
            }
            closes.push(close);
        }
        assert_eq!(budget.open(), 1 + SPARE_CONNECTIONS);
        let close = CancellationToken::new();
        let refused = budget.admit(&close, &Arc::new(AtomicBool::new(false)));
        assert!(matches!(refused, Admission::Refused));
        assert!(
            closes[..SPARE_CONNECTIONS]
                .iter()
                .all(CancellationToken::is_cancelled)
        );
        assert!(!closes[SPARE_CONNECTIONS].is_cancelled());
        drop(slots);
        assert_eq!(budget.open(), 0);
    }

    /// At the budget a newcomer is closed at once and counted; those open
    /// are still served, and one that ends gives its place back.
    #[tokio::test(start_paused = true)]
    async fn at_the_budget_a_newcomer_is_closed_and_those_open_go_on() {
        let server = server_with_budget(LIMITS, 2);
        let mut first = server.connect();
        let mut second = server.connect();
        assert!(proves(&mut first).await && proves(&mut second).await);
        assert_eq!(server.budget.open(), 2);

        let mut third = server.connect();
        assert!(!answers(&mut third).await, "refused");
        let refused = &server.metrics.server.connections_refused_total;
        assert_eq!(refused.load(Ordering::Relaxed), 1);
        assert!(answers(&mut first).await && answers(&mut second).await);
        assert_eq!(server.budget.open(), 2);

        drop(second);
        settle().await;
        assert_eq!(server.budget.open(), 1, "a place given back");
        let mut fourth = server.connect();
        assert!(answers(&mut fourth).await);
        assert_eq!(refused.load(Ordering::Relaxed), 1);
        drained_after_shutdown(server).await;
    }

    impl Server {
        /// The client end of a new connection the listener accepts.
        fn connect(&self) -> DuplexStream {
            let (client, server) = tokio::io::duplex(64);
            self.accepts.send(Ok(server)).unwrap();
            client
        }
    }

    /// Whether the server end of `client` answers a request that proves
    /// its peer.
    async fn proves(client: &mut DuplexStream) -> bool {
        if client.write_all(b"P").await.is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(CEILING, client.read(&mut byte)).await;
        matches!(read.expect("an answer, or the end"), Ok(1))
    }

    async fn drained_after_shutdown(server: Server) {
        server.shutdown.cancel();
        drained(server.task).await;
    }

    /// Whether the server end of `client` answers a request.
    async fn answers(client: &mut DuplexStream) -> bool {
        if client.write_all(b"?").await.is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(CEILING, client.read(&mut byte)).await;
        matches!(read.expect("an answer, or the end"), Ok(1))
    }

    /// The longest a test waits for an answer or a drain: only a server
    /// that does not give it gets there, and in paused time it gets there
    /// at once, when nothing else is left to run.
    const CEILING: Duration = Duration::from_secs(20);

    async fn drained(task: tokio::task::JoinHandle<()>) {
        let done = tokio::time::timeout(CEILING, task).await;
        done.expect("the drain ends").unwrap();
    }

    /// Lets every task that can run, run. The tests' time is paused: it
    /// moves only when every task waits on a timer, so a run cannot
    /// depend on how fast the machine is.
    pub(crate) async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    const LIMITS: ConnectionLimits = ConnectionLimits {
        max_unproven: 2,
        idle_timeout: Duration::from_secs(60),
    };

    #[tokio::test(start_paused = true)]
    async fn the_listener_survives_failed_accepts() {
        let server = server(LIMITS);
        let start = Instant::now();
        server.accepts.send(Err(emfile())).unwrap();
        server.accepts.send(Err(emfile())).unwrap();
        server
            .accepts
            .send(Err(io::ErrorKind::ConnectionAborted.into()))
            .unwrap();
        let mut client = server.connect();

        assert!(
            answers(&mut client).await,
            "a connection after the failures"
        );
        // Two pauses, 5 ms then 10 ms, and none for the aborted one.
        assert_eq!(start.elapsed(), FIRST_PAUSE * 3);
        assert!(!server.task.is_finished());
        server.shutdown.cancel();
        drained(server.task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn beyond_the_cap_the_oldest_is_closed() {
        let server = server(LIMITS);
        let mut first = server.connect();
        let mut second = server.connect();
        assert!(answers(&mut first).await && answers(&mut second).await);

        let mut third = server.connect();
        assert!(answers(&mut third).await);
        settle().await;
        assert!(!answers(&mut first).await, "the oldest is closed");
        assert!(answers(&mut second).await && answers(&mut third).await);

        let mut fourth = server.connect();
        assert!(answers(&mut fourth).await);
        settle().await;
        assert!(!answers(&mut second).await, "then the next oldest");
        assert!(answers(&mut third).await && answers(&mut fourth).await);
        assert_eq!(server.in_flight.load(), 2);
        server.shutdown.cancel();
        drained(server.task).await;
    }

    /// A proven connection is neither counted nor closed for the limit:
    /// the oldest unproven one is.
    #[tokio::test(start_paused = true)]
    async fn a_proven_connection_is_not_closed_for_the_limit() {
        let server = server(LIMITS);
        let mut proven = server.connect();
        assert!(proves(&mut proven).await);
        let mut first = server.connect();
        let mut second = server.connect();
        assert!(answers(&mut first).await && answers(&mut second).await);
        settle().await;
        assert!(answers(&mut proven).await, "two unproven: none closed");

        let mut third = server.connect();
        assert!(answers(&mut third).await);
        settle().await;
        assert!(!answers(&mut first).await, "the oldest unproven is closed");
        let closed = &server.metrics.server.connections_closed_for_limit_total;
        assert_eq!(closed.load(Ordering::Relaxed), 1);
        assert!(
            answers(&mut proven).await,
            "not the proven one, older still"
        );
        assert!(answers(&mut second).await && answers(&mut third).await);
        drained_after_shutdown(server).await;
    }

    /// A connection that has finished is reaped: it no longer counts, and
    /// the cap does not close a live one in its place.
    #[tokio::test(start_paused = true)]
    async fn a_finished_connection_is_not_counted() {
        let server = server(LIMITS);
        let mut first = server.connect();
        let mut second = server.connect();
        assert!(answers(&mut first).await && answers(&mut second).await);
        drop(second);
        settle().await;

        let mut third = server.connect();
        assert!(answers(&mut third).await);
        settle().await;
        assert!(answers(&mut first).await, "two open: none is closed");
        assert_eq!(server.in_flight.load(), 2);
        server.shutdown.cancel();
        drained(server.task).await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_closes_waiting_connections_and_drains() {
        let server = server(LIMITS);
        let mut client = server.connect();
        assert!(answers(&mut client).await);
        server.shutdown.cancel();
        drained(server.task).await;
        assert!(!answers(&mut client).await);
        assert_eq!(server.in_flight.load(), 0);
    }
}
