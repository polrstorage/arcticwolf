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
//!   whole request since the last reply or the accept; the time does not
//!   run while a request of the connection is in flight.
//! - **How many requests at once.** A connection whose peer has proven
//!   itself may have up to [`MOST_IN_FLIGHT`] requests in flight: read
//!   whole and being executed, or their reply not yet written. At that
//!   many its next record is not read, and what the client has sent waits
//!   in the socket's buffers. Any other connection has one, so a peer
//!   that has proven nothing and takes no replies sends nothing more that
//!   is read, as nfsd takes no request from a transport without write
//!   space (`svc_xprt_ready`: `xpo_has_wspace`). Every request in flight
//!   holds a [`Permit`] ("How many in all"). nfsd reads the next request
//!   of a connection while it executes the last, and what bounds it is
//!   its threads: its limit for one connection exists and is off unless
//!   set (`svc_rpc_per_connection_limit`, net/sunrpc/svc_xprt.c, v6.12).
//!   Replies are written one at a time, whole, in the order their
//!   requests end (`rpc::server`).
//! - **Closing.** A connection told to close (for a limit, or at
//!   shutdown) reads no more, at once, whether it waits for a record, is
//!   in the middle of one, or has one whole and not yet begun to be
//!   executed (it waited for a permit): nothing of that is executed. The
//!   requests it has begun to execute run to their end. If one
//!   succeeded (an NFS call, not NULL, answered NFS3_OK: [`shows_access`]),
//!   its reply is written: it may have changed something, and a
//!   retransmitted REMOVE, RENAME or MKDIR whose reply is no longer kept
//!   (`reply_cache`: the server has restarted, as it does when it closes
//!   its connections to stop) would then be answered NOENT or EXIST; only
//!   a write the peer does not take for
//!   [`CLOSE_GRACE`] after the close loses to it, and the replies still
//!   to come with it. Any other reply is not written: NULL, a call
//!   refused or failed (it changed nothing a retransmission would be
//!   answered differently for), and every reply of the portmap and MOUNT
//!   listeners (PORTMAP SET and UNSET are refused; MNT keeps no state
//!   here, and a retransmitted MNT is answered as the first). One of
//!   those being written when the close comes loses to it at once,
//!   unless other requests of the connection are in flight: a reply of
//!   one that succeeded could not follow a reply cut short, so it is
//!   given the same [`CLOSE_GRACE`]. So an unproven connection, which
//!   has one request and has had none succeed, gets no grace at all.
//!   Here this server parts from nfsd, which does not send
//!   a reply on a transport marked to close (net/sunrpc/svcsock.c,
//!   `svc_tcp_sendto`: `svc_xprt_is_dead`, which is true for `XPT_CLOSE`
//!   as for `XPT_DEAD`, include/linux/sunrpc/svc_xprt.h, master
//!   693c2e0): nfsd answers the retransmission from the reply its cache
//!   kept (fs/nfsd/nfscache.c). This server keeps its replies too
//!   (`reply_cache`), in memory, and still writes this one: a client
//!   that has it sends no copy to a server that may have forgotten it
//!   by then. A reply written may
//!   still not arrive: a socket closed with bytes of the peer's unread is
//!   reset (`tcp_close`, nfsd's close too). A reply the connection
//!   takes no more of for [`REPLY_STALL`] closes it, and the replies
//!   behind it are dropped. A record that is none (too long, too short, cut
//!   off) closes it the same way as being told to.
//! - **With a FIN or a reset.** A FIN, as nfsd's; but the lock manager's
//!   connections end with a reset when the server stops or is killed
//!   (`super::closing`).
//! - **How many in all.** For this server, unlike nfsd, a connection
//!   holds a descriptor and up to [`CONNECTION_MEMORY`], a request in
//!   flight up to [`REQUEST_MEMORY`] and the descriptors the backend opens
//!   for it, and a backend that cannot open a descriptor answers every
//!   client NFS3ERR_IO. So the connections of all listeners together, and
//!   the requests they have in flight, are bounded by [`ConnectionBudget`],
//!   set at startup (`crate::startup`) from the descriptor limit and the
//!   memory the process may use. A request is in flight only with a
//!   [`Permit`]: each connection has one of its own, which is what its
//!   place in the budget pays for, and the budget has a number more that
//!   proven connections share ([`Permits`]). At the budget a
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

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::metrics::Metrics;
use crate::rpc::closing;
use crate::rpc::peer::Peer;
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

/// How many unproven connections a listener holds, for how long any
/// connection may be idle, how many requests a proven one may have in
/// flight, and how each ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    pub max_unproven: usize,
    pub idle_timeout: Duration,
    pub most_in_flight: usize,
    /// Whether a connection ends with a reset, not a FIN, when the server
    /// stops or is killed (`super::closing`).
    pub reset_at_end: bool,
}

impl ConnectionLimits {
    /// The limits of a listener that serves `programs`: the default, but
    /// one request at a time for a listener of the lock manager alone,
    /// proven connections too, and its connections reset when the
    /// server ends (`super::closing`).
    ///
    /// An NLM connection runs its requests one at a time, in the order
    /// received, as lockd does (one thread: fs/lockd/svc.c, `lockd_get`).
    /// The hazard is the order, not a duplicate: a Linux client whose
    /// blocking lock call is killed sends UNLOCK behind its LOCK
    /// (fs/lockd/clntproc.c, `nlmclnt_lock`: `out_unlock`), and a LOCK
    /// executed after that UNLOCK leaves a lock nobody releases. With one
    /// request in flight the next record is not read before the reply to
    /// the last is written (`rpc::server`, `read_requests`).
    ///
    /// A listener that served NLM with another program would keep the
    /// default, so that NFS never drops to one request at a time; the
    /// order of its NLM calls would then not be held. No configuration
    /// makes one: each program has a port of its own, and two listeners
    /// may not share one (`crate::config`, `Server::validate`).
    pub fn for_programs(programs: &[u32]) -> Self {
        let nlm_alone = !programs.is_empty()
            && programs
                .iter()
                .all(|&program| program == crate::nlm::NLM_PROGRAM);
        Self {
            most_in_flight: if nlm_alone { 1 } else { MOST_IN_FLIGHT },
            reset_at_end: nlm_alone,
            ..Self::default()
        }
    }
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_unproven: MAX_UNPROVEN_CONNECTIONS,
            idle_timeout: IDLE_TIMEOUT,
            most_in_flight: MOST_IN_FLIGHT,
            reset_at_end: false,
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
///
/// It also holds the permits connections share for the requests they
/// have in flight beyond their own one ([`Permits`]).
#[derive(Debug)]
pub struct ConnectionBudget {
    max: AtomicUsize,
    open: Mutex<Members>,
    shared: Arc<Semaphore>,
    shared_in_all: usize,
}

/// The connections holding a place, oldest first, and how many of them
/// each address holds.
#[derive(Debug, Default)]
struct Members {
    by_age: BTreeMap<u64, Member>,
    accepted: u64,
    of_address: HashMap<IpAddr, usize>,
}

#[derive(Debug)]
struct Member {
    close: CancellationToken,
    proven: Arc<AtomicBool>,
    address: IpAddr,
}

/// Connections beyond the budget while those told to close for it end.
pub const SPARE_CONNECTIONS: usize = 8;

/// The most requests in flight at once of one connection whose peer has
/// proven itself: 16. A connection that has that many reads no more
/// until one of their replies is written or dropped. (Any other
/// connection has one: [`Connection::may_have_in_flight`].)
///
/// Basis, measured (2026-12-04, Linux 6.8 VM with 4 CPUs, a Linux client
/// and fio over loopback): 16 requests in flight, then on 16 connections
/// of one mount, did 4 to 8 times the 4 KiB reads of one request at a
/// time, and a client queue of 32 over one of 8 added little once 16
/// were in flight. More costs every busy connection that many more of
/// the shared permits ([`Permits`]) while it has them in flight. nfsd
/// has no such number unless one is set (`svc_rpc_per_connection_limit`):
/// its threads are what bounds it.
///
/// NFSv4: for a 4.1 session this becomes the session's, not a
/// connection's: the slots the server grants at CREATE_SESSION
/// (`ca_maxrequests`), whichever of the session's connections a request
/// comes on.
pub const MOST_IN_FLIGHT: usize = 16;

/// How long the writing of a reply may go without the connection taking
/// more of it before the connection is closed: 30 seconds. The time
/// starts again with each write that takes some.
///
/// What taking is, on a socket: a write returns once the kernel has put
/// some of the reply into the socket's send buffer, and with that full
/// the writer waits until the kernel says the socket can be written to
/// again, which it says only when a third of the buffer is free
/// (net/core/stream.c, `sk_stream_write_space`: the room left,
/// `sk_stream_wspace`, no less than `sk_stream_min_wspace`, half of what
/// is queued; include/net/sock.h, `__sk_stream_is_writeable`; v6.8 and
/// v7.0). So a peer is closed when it has not taken a third of the send
/// buffer in 30 seconds, not only when it has taken nothing: it is
/// stricter than "none of it". The server sets the buffer no size
/// (`crate::limits`), so the step is the kernel's, which sizes the
/// buffer by the connection's congestion window (net/ipv4/tcp_input.c,
/// `tcp_sndbuf_expand`) up to the most of `net.ipv4.tcp_wmem`: 4 MiB
/// unless set, a third of which in 30 seconds is about 45 KiB a second.
/// Measured (2026-12-05, Linux 6.8, over loopback, where the server's
/// send buffers came to 4 MiB; READ replies of 1 MiB, 16 in flight): a
/// peer that took nothing, 8 KiB or 32 KiB a second was closed after 30
/// seconds, and one that took 48 KiB a second after 58; one that took
/// 64 KiB a second or more was not, and kept 16 requests in flight for
/// as long as it went on. (In review, with send buffers held at
/// 416 KiB, a peer that took 2 KiB a second was closed and one that
/// took 8 KiB a second was not.)
///
/// nfsd gives each accepted socket a send timeout of 30 seconds
/// (net/sunrpc/svcsock.c, `svc_tcp_accept`: `sk_sndtimeo = HZ*30`) and
/// closes the connection when a reply was not sent whole
/// (`svc_tcp_sendto`: "shutting down socket"). Its time is all that one
/// reply's send may wait for room in the socket's buffer, and does not
/// start again (net/core/stream.c, `sk_stream_wait_memory`; v6.12); its
/// buffer takes a reply whole, where here a reply of the most waits for
/// the peer to take part of it.
///
/// While a connection had one request at a time, this bound was
/// [`IDLE_TIMEOUT`]. A reply that waits now keeps its request's permit,
/// and those behind it theirs, up to [`MOST_IN_FLIGHT`] of them, all but
/// one shared with every other connection: six minutes of that is too
/// long.
pub const REPLY_STALL: Duration = Duration::from_secs(30);

/// What the memory budget counts for one request in flight, in bytes: a
/// record of the longest and 256 KiB. No request's data is held more than
/// once. Executing a request of the most, measured:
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
/// `rpc::server`'s test `what_one_executing_request_holds_at_most`
/// measures each, holds the first four to one record and 256 KiB,
/// whatever the length is modulo four, and fails when anything is more.
/// A request with a name holds no more, which `nfs::entry_names`
/// measures at the dispatcher: a name of more than `limits::MAX_NAME`
/// bytes (255, nfsd's bound) is read past and kept nowhere, and refused
/// NAMETOOLONG, so one of a mebibyte allocates nothing of its size
/// beside its record (`protocol::v3::filename`).
pub const REQUEST_MEMORY: usize = crate::limits::MAX_RECORD + 256 * 1024;

/// What the memory budget counts for one connection, in bytes: one
/// record, being read or read whole and waiting for a permit; the one
/// request it may always have in flight ([`REQUEST_MEMORY`]). The replies
/// kept against retransmissions are the server's, not a connection's, and
/// counted once (`reply_cache::MEMORY`, `crate::startup::connection_budget`).
/// `rpc::server`'s test `what_one_connection_holds_at_most` measures a
/// record of the longest begun and a reply of the most waiting on its
/// peer, and holds each to one record and 256 KiB. A connection with
/// more requests in flight holds a permit for each beyond its own,
/// counted apart: `what_a_connection_with_the_most_in_flight_holds_at_most`
/// holds it to a request's memory for each and one record more.
///
/// What the kernel holds in the two buffers of the connection's socket
/// is not in it, and the server sets them no size: `crate::limits`,
/// "What the budget does not count", says what they can come to, what
/// the kernel does about it, and why no size is set.
pub const CONNECTION_MEMORY: usize = crate::limits::MAX_RECORD + REQUEST_MEMORY;

/// What became of a connection that asked for a place.
enum Admission {
    /// It has one; `displaced` says whether an unproven connection was
    /// told to close to make it.
    Admitted {
        slot: Slot,
        displaced: bool,
    },
    Refused,
    /// Its address holds as many as one may
    /// ([`ConnectionBudget::most_from_one_address`]): `held`.
    TooManyFromAddress {
        held: usize,
    },
}

impl ConnectionBudget {
    /// A budget of `max` connections, and as many shared permits as a
    /// semaphore holds: for tests, which bound what they test.
    pub fn new(max: usize) -> Self {
        Self::with_shared(max, Semaphore::MAX_PERMITS)
    }

    /// A budget of `max` connections, each with a permit of its own, and
    /// `shared` permits more for all of them together
    /// (`crate::startup::Budget`).
    pub fn with_shared(max: usize, shared: usize) -> Self {
        let shared = shared.min(Semaphore::MAX_PERMITS);
        Self {
            max: AtomicUsize::new(max),
            open: Mutex::new(Members::default()),
            shared: Arc::new(Semaphore::new(shared)),
            shared_in_all: shared,
        }
    }

    /// The permits of a new connection: one of its own, and its share in
    /// those of the budget.
    pub(crate) fn permits(&self) -> Permits {
        Permits {
            own: Arc::new(Semaphore::new(1)),
            shared: Arc::clone(&self.shared),
        }
    }

    /// How many shared permits no request holds now, and how many there
    /// are.
    pub fn shared_free(&self) -> (usize, usize) {
        (self.shared.available_permits(), self.shared_in_all)
    }

    fn members(&self) -> std::sync::MutexGuard<'_, Members> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The most connections one address holds at once: half of the
    /// budget ([`max`](Self::max), `[server] max_connections` or what
    /// startup worked out from the descriptors and the memory), and never
    /// fewer than one client mounting needs
    /// ([`crate::startup::FEWEST_CONNECTIONS`]). Without it one host,
    /// listed, could prove every place and keep every other host out
    /// (`crate::limits`). nfsd has no such bound: it does not even keep a
    /// connection's address (net/sunrpc/svc_xprt.c, `svc_check_conn_limits`,
    /// v6.12 and v7.0). Far above what a client needs: `nconnect` is at
    /// most 16 connections a mount.
    pub fn most_from_one_address(&self) -> usize {
        (self.max() / 2).max(crate::startup::FEWEST_CONNECTIONS)
    }

    /// A place for the connection from `address` that `close` closes and
    /// `proven` says proven, held until the [`Slot`] is dropped. An
    /// IPv4-mapped `address` is counted as the IPv4 address it maps.
    fn admit(
        self: &Arc<Self>,
        close: &CancellationToken,
        proven: &Arc<AtomicBool>,
        address: IpAddr,
    ) -> Admission {
        let address = address.to_canonical();
        let mut members = self.members();
        let max = self.max();
        let live = members.by_age.len();
        if live >= max.saturating_add(SPARE_CONNECTIONS) {
            return Admission::Refused;
        }
        let closing = members
            .by_age
            .values()
            .filter(|member| member.close.is_cancelled())
            .count();
        let oldest_unproven = if live - closing >= max {
            members
                .by_age
                .values()
                .find(|member| {
                    !member.proven.load(Ordering::Relaxed) && !member.close.is_cancelled()
                })
                .map(|member| member.close.clone())
        } else {
            None
        };
        if live - closing - usize::from(oldest_unproven.is_some()) >= max {
            if let Some(close) = oldest_unproven {
                close.cancel();
            }
            return Admission::Refused;
        }
        // Past its address's share, a connection is refused before it
        // takes anyone's place; at a budget it could not enter anyway,
        // the budget's refusal is what it is told.
        let held = members.of_address.get(&address).copied().unwrap_or(0);
        if held >= self.most_from_one_address() {
            return Admission::TooManyFromAddress { held };
        }
        let displaced = oldest_unproven.is_some_and(|close| {
            close.cancel();
            true
        });
        let key = members.accepted;
        members.accepted += 1;
        members.by_age.insert(
            key,
            Member {
                close: close.clone(),
                proven: Arc::clone(proven),
                address,
            },
        );
        *members.of_address.entry(address).or_default() += 1;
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
            .filter_map(|index| {
                let proven = Arc::new(AtomicBool::new(true));
                // Each from an address of its own: the bound per address
                // is not what these hold places for.
                let address = IpAddr::from((index as u32).to_be_bytes());
                match self.admit(&CancellationToken::new(), &proven, address) {
                    Admission::Admitted { slot, .. } => Some(slot),
                    Admission::Refused | Admission::TooManyFromAddress { .. } => None,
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
        let mut members = self.budget.members();
        if let Some(member) = members.by_age.remove(&self.key)
            && let Some(held) = members.of_address.get_mut(&member.address)
        {
            *held = held.saturating_sub(1);
            if *held == 0 {
                members.of_address.remove(&member.address);
            }
        }
    }
}

/// The right to have one request in flight: what bounds the requests the
/// server executes at once, and with them the memory and the descriptors
/// they hold ([`REQUEST_MEMORY`], `fsal::local::DESCRIPTORS_PER_REQUEST`).
/// It is held from before the request is executed until its reply is
/// written or dropped, and given back when dropped.
///
/// NFSv4: this is what a 4.1 session's slot table bounds. The server
/// answers CREATE_SESSION with the `ca_maxrequests` it grants, which
/// would be a number of these set aside for the session (nfsd grants at
/// most `NFSD_MAX_SLOTS_PER_SESSION`, 160, fewer when memory is short:
/// fs/nfsd/state.h, fs/nfsd/nfs4state.c, v6.12), and a slot in use holds
/// one. A session spans connections, so the permits would then be the
/// session's and not each connection's.
#[derive(Debug)]
pub(crate) struct Permit {
    _held: OwnedSemaphorePermit,
}

/// Where a connection's requests get their [`Permit`]s: one of its own,
/// so that a connection is never served worse than when it had one
/// request at a time, and those all proven connections share. A
/// connection whose peer has proven nothing has one request at a time,
/// for which its own permit is free: it takes none of those shared.
///
/// "Never worse" is all its own permit promises. Nothing bounds what one
/// proven connection takes of the shared ones but [`MOST_IN_FLIGHT`], so
/// a few connections slow to take their replies can hold them all, for
/// as long as [`REPLY_STALL`] lets them, and every other connection then
/// has its own and no more (`crate::limits`, "What a hostile host still
/// can do", has it measured: a tenth of what it does alone). That is
/// accepted for now: a limit on a connection's part of the shared
/// permits would stop it, and none is here.
#[derive(Clone, Debug)]
pub(crate) struct Permits {
    own: Arc<Semaphore>,
    shared: Arc<Semaphore>,
}

impl Permits {
    /// A permit for the next request: the connection's own when no
    /// request of its holds it, else whichever comes first, its own or a
    /// shared one. Those waiting for a shared one are served in the order
    /// they began to wait (`tokio::sync::Semaphore` is fair), each for one
    /// permit: connections that wait take turns. `None` never comes: no
    /// one closes the semaphores.
    pub(crate) async fn next(&self) -> Option<Permit> {
        if let Ok(held) = Arc::clone(&self.own).try_acquire_owned() {
            return Some(Permit { _held: held });
        }
        // Both are waited for from here: the try above is only the
        // shorter way to the first.
        let held = tokio::select! {
            biased;
            held = Arc::clone(&self.own).acquire_owned() => held,
            held = Arc::clone(&self.shared).acquire_owned() => held,
        };
        held.ok().map(|held| Permit { _held: held })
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
    /// Where its requests get the permit each is in flight with.
    pub permits: Permits,
    /// How many requests it may have in flight once its peer has proven
    /// itself ([`ConnectionLimits::most_in_flight`]).
    pub most_in_flight: usize,
    /// Where the requests in flight of every connection are counted, for
    /// the drain to say.
    pub in_flight: Arc<InFlight>,
    /// Who is at the other end: every call of the connection comes from
    /// it.
    pub peer: Peer,
    /// Set once a refusal of its calls was logged ([`Connection::unlisted`]).
    pub refusal_logged: Arc<AtomicBool>,
}

impl Connection {
    /// How many requests it may have in flight now: as many as a proven
    /// connection may, once its peer has proven itself; one until then,
    /// and so for good on the portmap and MOUNT listeners, where no call
    /// proves a peer ([`shows_access`]).
    pub(crate) fn may_have_in_flight(&self) -> usize {
        if self.proven.load(Ordering::Relaxed) {
            self.most_in_flight.max(1)
        } else {
            1
        }
    }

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

impl Connection {
    /// Notes that a call of the connection was refused because no export
    /// lists its peer: the connection is unproven from then on, counted
    /// and closed for the limit with the others, and has one request at a
    /// time, until a call of an export that lists it again proves it.
    /// nfsd never takes `XPT_PEER_VALID` back (it is only set, by
    /// `svc_xprt_set_valid`, include/linux/sunrpc/svc_xprt.h, v7.0), so
    /// a host taken off every list at run time would keep its proven
    /// connections for as long as it calls. Logged at warn once a
    /// connection; each refusal is counted
    /// (`calls_from_unlisted_hosts_total`).
    pub(crate) fn unlisted(&self) {
        self.proven.store(false, Ordering::Relaxed);
        if !self.refusal_logged.swap(true, Ordering::Relaxed) {
            warn!(
                "calls from {} refused (AUTH_BADCRED): no export lists the host; \
                 logged once a connection",
                self.peer
            );
        }
    }
}

/// Whether `reply` to `request` shows the caller may use the server: an
/// NFSv3 call other than NULL (`programs::nfs3_procedure_of`: the whole
/// header, version included), accepted, answered SUCCESS and NFS3_OK. Every such call takes a file handle, and NFS3_OK means
/// the server accepted it for this caller (nfsd: `fh_verify`,
/// `svc_xprt_set_valid`). The reply's verifier is the empty AUTH_NONE one
/// the server sends.
///
/// Or an NLM TEST or LOCK, accepted and answered SUCCESS, whose status
/// is one only a handle the server let the caller lock gets
/// ([`nlm_shows_access`]).
pub(crate) fn shows_access(request: &[u8], reply: &[u8]) -> bool {
    if crate::rpc::programs::nlm4_procedure_of(request).is_some() {
        return nlm_shows_access(request, reply);
    }
    let word = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
    };
    let nfs_call = crate::rpc::programs::nfs3_procedure_of(request)
        .is_some_and(|procedure| procedure != crate::nfs::Procedure::Null);
    // xid, REPLY, MSG_ACCEPTED, verifier flavor and empty body, SUCCESS,
    // then the procedure's status.
    let ok = word(reply, 4) == Some(1)
        && word(reply, 8) == Some(0)
        && word(reply, 16) == Some(0)
        && word(reply, 20) == Some(0)
        && word(reply, 24) == Some(0);
    nfs_call && ok
}

/// Whether `reply` to the NLM call `request` shows the caller may use
/// the server: a TEST or a LOCK, accepted, SUCCESS, and answered
/// NLM4_GRANTED, NLM4_DENIED, NLM4_BLOCKED or NLM4_DEADLCK, which come
/// only once the handle verified and the caller was let lock the file
/// (`crate::nlm::service`, the order). With locks off they are never
/// answered, so no NLM call proves a connection then. CANCEL and UNLOCK
/// never prove one: with locks off they are answered GRANTED from the
/// call alone. The status follows the reply's header and its cookie (a
/// length, then the bytes padded to four).
fn nlm_shows_access(request: &[u8], reply: &[u8]) -> bool {
    use crate::nlm::Procedure;
    let word = |at: usize| {
        reply
            .get(at..at.saturating_add(4))
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
    };
    let locking = matches!(
        crate::rpc::programs::nlm4_procedure_of(request),
        Some(Procedure::Test | Procedure::Lock)
    );
    let accepted =
        word(4) == Some(1) && word(8) == Some(0) && word(16) == Some(0) && word(20) == Some(0);
    let status = word(24).and_then(|cookie| {
        let padded = usize::try_from(cookie).ok()?.checked_next_multiple_of(4)?;
        word(28usize.checked_add(padded)?)
    });
    // NLM4_GRANTED, NLM4_DENIED, NLM4_BLOCKED, NLM4_DEADLCK.
    locking && accepted && matches!(status, Some(0 | 1 | 3 | 5))
}

/// Where connections come from: a TCP listener, or in tests a listener
/// whose accepts can be made to fail.
pub(crate) trait Listener: Send {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// The server's address `stream` was reached at; `None` where a
    /// stream has none (the tests' streams).
    fn reached(_stream: &Self::Stream) -> Option<std::net::IpAddr> {
        None
    }

    /// `super::closing::resets`. Each listener says it, the tests' too,
    /// whose streams end no other way than by being dropped: one that says
    /// nothing would end its connections with a FIN unseen.
    fn resets(stream: &Self::Stream) -> io::Result<()>;

    /// `super::closing::close`, of a stream [`Listener::resets`] was asked
    /// of.
    fn close(stream: Self::Stream, _stopping: bool) -> impl Future<Output = ()> + Send {
        async move { drop(stream) }
    }
}

impl Listener for &TcpListener {
    type Stream = TcpStream;
    fn accept(&mut self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send {
        TcpListener::accept(self)
    }

    fn reached(stream: &TcpStream) -> Option<std::net::IpAddr> {
        stream.local_addr().ok().map(|local| local.ip())
    }

    fn resets(stream: &TcpStream) -> io::Result<()> {
        closing::resets(stream)
    }

    fn close(stream: TcpStream, stopping: bool) -> impl Future<Output = ()> + Send {
        closing::close(stream, stopping)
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
    let mut one_address = RateLimit::default();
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
            permits: budget.permits(),
            most_in_flight: limits.most_in_flight,
            in_flight: Arc::clone(in_flight),
            peer: match L::reached(&stream) {
                Some(local) => Peer::new(peer).reached_at(local),
                None => Peer::new(peer),
            },
            refusal_logged: Arc::default(),
        };
        let (close, proven) = (connection.close.clone(), connection.proven.clone());
        let slot = match budget.admit(&close, &proven, peer.ip()) {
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
            Admission::TooManyFromAddress { held } => {
                // One address holds as many as it may: this one is closed
                // now, before it could take the place of anyone's.
                drop(stream);
                metrics
                    .server
                    .connections_refused_per_address_total
                    .fetch_add(1, Ordering::Relaxed);
                if one_address.allows(now) {
                    warn!(
                        server = label,
                        "connection from {} refused: the address holds {held} connections, the \
                         most one address may (half the server's)",
                        peer.ip().to_canonical()
                    );
                }
                continue;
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
        if limits.reset_at_end
            && let Err(error) = L::resets(&stream)
        {
            debug!(server = label, "{peer}: ends with a FIN: {error}");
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
        requests = in_flight.requests(),
        "shutdown requested, draining in-flight requests"
    );
    // Every connection's `close` is a child of `shutdown`: each closes at
    // once, but one with requests being executed, which finishes them
    // first.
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

    /// A TCP connection says the server address it reached: the address
    /// its NLM calls' records keep, and their callbacks go out from
    /// (`crate::nlm::reach`).
    #[tokio::test]
    async fn a_connection_says_the_address_it_reached() {
        let at = IpAddr::from([127, 0, 0, 2]);
        let listener = TcpListener::bind((at, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = tokio::spawn(TcpStream::connect((at, port)));
        let (stream, _) = listener.accept().await.unwrap();
        assert_eq!(<&TcpListener as Listener>::reached(&stream), Some(at));
        drop(client.await.unwrap().unwrap());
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
        // And one that is not: what a proven connection may have in
        // flight.
        assert_eq!((limits.most_in_flight, MOST_IN_FLIGHT), (16, 16));
    }

    /// A connection may have one request in flight until its peer has
    /// proven itself, and then as many as its listener's limits say: one
    /// at the least.
    #[test]
    fn a_connection_may_have_more_in_flight_once_its_peer_is_proven() {
        let mut connection = Connection {
            reports: Arc::default(),
            close: CancellationToken::new(),
            idle_timeout: IDLE_TIMEOUT,
            proven: Arc::new(AtomicBool::new(false)),
            permits: ConnectionBudget::new(1).permits(),
            most_in_flight: 16,
            in_flight: Arc::new(InFlight::new()),
            peer: Peer::IN_PROCESS,
            refusal_logged: Arc::default(),
        };
        assert_eq!(connection.may_have_in_flight(), 1);
        connection.proven.store(true, Ordering::Relaxed);
        assert_eq!(connection.may_have_in_flight(), 16);
        connection.most_in_flight = 0;
        assert_eq!(connection.may_have_in_flight(), 1);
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
        let mut v4 = call(100003, 1);
        v4[16..20].copy_from_slice(&4u32.to_be_bytes());
        assert!(!shows_access(&v4, &reply(0, 0)), "NFSv4 COMPOUND");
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

    /// An NLM call (version 4) of `proc_`, and a reply to it with a
    /// cookie of `cookie` bytes and `status`.
    fn nlm_call(proc_: u32) -> Vec<u8> {
        let mut call = call(100021, proc_);
        call[16..20].copy_from_slice(&4u32.to_be_bytes());
        call
    }

    fn nlm_reply(cookie: u32, status: u32) -> Vec<u8> {
        let mut reply = reply(0, cookie);
        reply.extend(std::iter::repeat_n(7, cookie.next_multiple_of(4) as usize));
        reply.extend_from_slice(&status.to_be_bytes());
        reply
    }

    /// A TEST or a LOCK answered GRANTED, DENIED, BLOCKED or DEADLCK
    /// proves its connection, whatever the cookie's length; another
    /// status, another procedure, or a reply cut short does not.
    #[test]
    fn an_nlm_lock_answered_after_its_handle_shows_access() {
        for status in [0, 1, 3, 5] {
            for cookie in [0, 1, 4, 5, 8] {
                assert!(shows_access(&nlm_call(2), &nlm_reply(cookie, status)));
                assert!(shows_access(&nlm_call(1), &nlm_reply(cookie, status)));
            }
        }
        for status in [2, 4, 6, 7, 8, 9] {
            assert!(
                !shows_access(&nlm_call(2), &nlm_reply(4, status)),
                "{status}"
            );
        }
        for proc_ in [0, 3, 4, 5, 20, 22] {
            assert!(!shows_access(&nlm_call(proc_), &nlm_reply(4, 0)), "{proc_}");
        }
        let short = nlm_reply(4, 0);
        assert!(!shows_access(&nlm_call(2), &short[..short.len() - 1]));
        let mut v1 = nlm_call(2);
        v1[16..20].copy_from_slice(&1u32.to_be_bytes());
        assert!(!shows_access(&v1, &nlm_reply(4, 0)), "version 1");
        assert!(!shows_access(&nlm_call(2), &reply(1, 0)), "PROG_UNAVAIL");
        // Each word of the reply's header alone: a call, not a reply; a
        // reply denied; a verifier with a body; an accept_stat other
        // than SUCCESS.
        for (at, word) in [(4, 0u32), (8, 1), (16, 4), (20, 1)] {
            let mut reply = nlm_reply(4, 0);
            reply[at..at + 4].copy_from_slice(&word.to_be_bytes());
            assert!(!shows_access(&nlm_call(2), &reply), "word {at}");
        }
        // And of the request's: a reply sent as a request, a call of
        // another RPC version.
        for (at, word) in [(4, 1u32), (8, 3)] {
            let mut request = nlm_call(2);
            request[at..at + 4].copy_from_slice(&word.to_be_bytes());
            assert!(!shows_access(&request, &nlm_reply(4, 0)), "word {at}");
        }
    }

    /// A listener of the lock manager alone runs one request at a time and
    /// ends its connections with a reset; every other listener, one that
    /// serves NLM with another program among them, keeps the default.
    #[test]
    fn a_lock_manager_listener_runs_one_request_at_a_time_and_resets() {
        let nlm = ConnectionLimits::for_programs(&[100021]);
        assert_eq!((nlm.most_in_flight, nlm.reset_at_end), (1, true));
        for programs in [&[100003][..], &[100021, 100003], &[100000], &[]] {
            let limits = ConnectionLimits::for_programs(programs);
            assert_eq!(limits, ConnectionLimits::default(), "{programs:?}");
        }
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

    /// A listener whose accepts are what the test sends it, each from an
    /// address of its own in 127.0.0.0/8: what a test of the budget holds
    /// places with is not the bound per address
    /// (`ConnectionBudget::most_from_one_address`).
    pub(crate) struct Scripted(pub mpsc::UnboundedReceiver<io::Result<DuplexStream>>);

    impl Listener for Scripted {
        type Stream = DuplexStream;
        fn resets(_stream: &DuplexStream) -> io::Result<()> {
            Ok(())
        }

        fn accept(
            &mut self,
        ) -> impl Future<Output = io::Result<(DuplexStream, SocketAddr)>> + Send {
            static ACCEPTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            async {
                match self.0.recv().await {
                    Some(next) => next.map(|stream| {
                        let n = ACCEPTED.fetch_add(1, Ordering::Relaxed) % 0xff_fffe + 1;
                        let address = std::net::Ipv4Addr::from(0x7f00_0000 | n);
                        (stream, SocketAddr::from((address, 9)))
                    }),
                    None => std::future::pending().await,
                }
            }
        }
    }

    /// [`Scripted`], every connection from 127.0.0.1.
    struct FromOneAddress(mpsc::UnboundedReceiver<io::Result<DuplexStream>>);

    impl Listener for FromOneAddress {
        type Stream = DuplexStream;
        fn resets(_stream: &DuplexStream) -> io::Result<()> {
            Ok(())
        }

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

    /// [`Scripted`], no connection of which can be made to end with a reset.
    struct NoReset(Scripted);

    impl Listener for NoReset {
        type Stream = DuplexStream;
        fn resets(_stream: &DuplexStream) -> io::Result<()> {
            Err(io::ErrorKind::InvalidInput.into())
        }

        fn accept(
            &mut self,
        ) -> impl Future<Output = io::Result<(DuplexStream, SocketAddr)>> + Send {
            self.0.accept()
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
        scripted_server(limits, budget, Scripted)
    }

    fn scripted_server<L>(
        limits: ConnectionLimits,
        budget: usize,
        listener: fn(mpsc::UnboundedReceiver<io::Result<DuplexStream>>) -> L,
    ) -> Server
    where
        L: Listener<Stream = DuplexStream> + Send + 'static,
    {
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
                accept_until_shutdown(listener(script), listening, |stream, _, connection| {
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

    /// One address holds at most half the budget's connections, never
    /// fewer than one client mounting needs; an IPv4-mapped address is
    /// its IPv4 one; a place is given back when its connection ends.
    #[test]
    fn one_address_holds_at_most_half_the_connections() {
        assert_eq!(ConnectionBudget::new(264).most_from_one_address(), 132);
        assert_eq!(ConnectionBudget::new(11).most_from_one_address(), 5);
        assert_eq!(ConnectionBudget::new(3).most_from_one_address(), 3);
        let budget = Arc::new(ConnectionBudget::new(10));
        let v4 = IpAddr::from([192, 0, 2, 7]);
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let admit = |address| {
            let proven = Arc::new(AtomicBool::new(true));
            budget.admit(&CancellationToken::new(), &proven, address)
        };
        let mut held = Vec::new();
        for n in 0..5 {
            match admit(if n % 2 == 0 { v4 } else { mapped }) {
                Admission::Admitted { slot, .. } => held.push(slot),
                _ => panic!("place {n} refused"),
            }
        }
        assert!(matches!(
            admit(v4),
            Admission::TooManyFromAddress { held: 5 }
        ));
        assert!(matches!(
            admit(mapped),
            Admission::TooManyFromAddress { held: 5 }
        ));
        assert!(matches!(
            admit(IpAddr::from([192, 0, 2, 8])),
            Admission::Admitted { .. }
        ));
        // One place given back is one: the four still held are counted.
        held.pop();
        match admit(v4) {
            Admission::Admitted { slot, .. } => held.push(slot),
            _ => panic!("a place given back"),
        }
        assert!(matches!(
            admit(v4),
            Admission::TooManyFromAddress { held: 5 }
        ));
    }

    /// At a budget held by unproven connections, a newcomer past its
    /// address's share takes nobody's place; one of another address does.
    /// At a budget it could not enter anyway, it is told the budget's
    /// refusal.
    #[test]
    fn past_its_share_a_connection_takes_no_place() {
        let budget = Arc::new(ConnectionBudget::new(6));
        let (one, other) = (IpAddr::from([192, 0, 2, 7]), IpAddr::from([192, 0, 2, 8]));
        let mut held = Vec::new();
        let mut closes = Vec::new();
        for (address, proven) in [(one, true), (one, true), (one, true)]
            .into_iter()
            .chain([(other, false); 3])
        {
            let close = CancellationToken::new();
            let proven = Arc::new(AtomicBool::new(proven));
            match budget.admit(&close, &proven, address) {
                Admission::Admitted { slot, .. } => held.push((slot, proven)),
                _ => panic!("refused below the budget"),
            }
            closes.push(close);
        }
        let admit = |address| {
            let proven = Arc::new(AtomicBool::new(false));
            budget.admit(&CancellationToken::new(), &proven, address)
        };
        assert!(matches!(
            admit(one),
            Admission::TooManyFromAddress { held: 3 }
        ));
        assert!(!closes.iter().any(CancellationToken::is_cancelled));
        for (_, proven) in &held {
            proven.store(true, Ordering::Relaxed);
        }
        assert!(matches!(admit(one), Admission::Refused));
        held[3].1.store(false, Ordering::Relaxed);
        let third = IpAddr::from([192, 0, 2, 9]);
        assert!(matches!(
            admit(third),
            Admission::Admitted {
                displaced: true,
                ..
            }
        ));
        assert!(closes[3].is_cancelled());
    }

    /// At the most one address may hold, its next connection is closed at
    /// once, counted, and takes nobody's place; one of its connections
    /// that closes lets the next in.
    #[tokio::test(start_paused = true)]
    async fn a_connection_past_its_addresss_share_is_closed_at_once() {
        // Every connection from 127.0.0.1: four of eight.
        let server = scripted_server(ConnectionLimits::default(), 8, FromOneAddress);
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut connection = server.connect();
            assert!(answers(&mut connection).await);
            held.push(connection);
        }
        let mut fifth = server.connect();
        assert!(!answers(&mut fifth).await, "closed at once");
        let counters = &server.metrics.server;
        let refused = &counters.connections_refused_per_address_total;
        assert_eq!(refused.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters
                .connections_closed_for_budget_total
                .load(Ordering::Relaxed),
            0
        );
        for connection in &mut held {
            assert!(answers(connection).await, "those held go on");
        }
        drop(held.pop());
        settle().await;
        let mut next = server.connect();
        assert!(answers(&mut next).await, "a place given back");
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
        let _a = budget.admit(&told, &unproven(), IpAddr::from([127, 0, 0, 1]));
        let _b = budget.admit(&other, &unproven(), IpAddr::from([127, 0, 0, 1]));
        told.cancel();
        let admitted = budget.admit(&new, &unproven(), IpAddr::from([127, 0, 0, 1]));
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
        // Each from an address of its own: the bound per address is not
        // what this holds places for.
        for n in 0..=SPARE_CONNECTIONS {
            let close = CancellationToken::new();
            let proven = Arc::new(AtomicBool::new(false));
            match budget.admit(&close, &proven, IpAddr::from([127, 0, 0, n as u8 + 1])) {
                Admission::Admitted { slot, displaced } => {
                    assert_eq!(displaced, !slots.is_empty());
                    slots.push(slot);
                }
                _ => panic!("refused at {}", slots.len()),
            }
            closes.push(close);
        }
        assert_eq!(budget.open(), 1 + SPARE_CONNECTIONS);
        let close = CancellationToken::new();
        let refused = budget.admit(
            &close,
            &Arc::new(AtomicBool::new(false)),
            IpAddr::from([127, 0, 0, 100]),
        );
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

    /// Whether `permits` gives its next permit without waiting: at once,
    /// in paused time, or not while nothing else changes.
    async fn at_once(permits: &Permits) -> Option<Permit> {
        tokio::time::timeout(Duration::from_secs(1), permits.next())
            .await
            .ok()
            .flatten()
    }

    /// A connection always has the permit of its own, whatever the others
    /// hold; beyond it, its requests take the permits all connections
    /// share, and wait when none is free.
    #[tokio::test(start_paused = true)]
    async fn a_connection_has_a_permit_of_its_own_and_shares_the_rest() {
        let budget = ConnectionBudget::with_shared(8, 2);
        let (busy, other) = (budget.permits(), budget.permits());
        assert_eq!(budget.shared_free(), (2, 2));

        let own = at_once(&busy).await.expect("its own");
        assert_eq!(
            budget.shared_free(),
            (2, 2),
            "its own is none of the shared"
        );
        let first = at_once(&busy).await.expect("a shared one");
        let second = at_once(&busy).await.expect("the other shared one");
        assert_eq!(budget.shared_free(), (0, 2));
        assert!(at_once(&busy).await.is_none(), "none left: it waits");

        // The other connection is served all the same, one request at a
        // time.
        let others_own = at_once(&other).await.expect("its own");
        assert!(at_once(&other).await.is_none(), "one at a time");
        drop(others_own);
        let others_own = at_once(&other).await.expect("its own again");

        // A shared permit given back goes to whoever waits; the
        // connection's own, given back, is taken before a shared one.
        drop(first);
        assert_eq!(budget.shared_free(), (1, 2));
        let shared = at_once(&other).await.expect("the shared one given back");
        assert_eq!(budget.shared_free(), (0, 2));
        drop(own);
        let own = at_once(&busy).await.expect("its own, given back");
        assert_eq!(budget.shared_free(), (0, 2));
        drop((own, second, shared, others_own));
        assert_eq!(budget.shared_free(), (2, 2));
    }

    /// A connection waiting for a permit gets its own as soon as it is
    /// given back, though no shared one is; and those waiting for a
    /// shared one get it in the order they began to wait.
    #[tokio::test(start_paused = true)]
    async fn a_waiting_connection_takes_whichever_permit_comes_first() {
        let budget = ConnectionBudget::with_shared(8, 1);
        let (first, second, holder) = (budget.permits(), budget.permits(), budget.permits());
        let owns = [
            at_once(&first).await.unwrap(),
            at_once(&second).await.unwrap(),
        ];
        let held = [
            at_once(&holder).await.unwrap(),
            at_once(&holder).await.unwrap(),
        ];
        assert_eq!(budget.shared_free(), (0, 1));
        let waiting = |permits: Permits| tokio::spawn(async move { permits.next().await });
        let (mut first_waits, mut second_waits) = (waiting(first), waiting(second));
        settle().await;
        assert!(!first_waits.is_finished() && !second_waits.is_finished());

        // The second's own comes back: it waits no longer, and the shared
        // permit stays taken.
        let [first_own, second_own] = owns;
        drop(second_own);
        let got = tokio::time::timeout(Duration::from_secs(1), &mut second_waits).await;
        assert!(got.expect("its own").unwrap().is_some());
        assert!(!first_waits.is_finished());
        assert_eq!(budget.shared_free(), (0, 1));

        // The shared one comes back: to the first, which has waited for
        // it longer than a third connection that came to wait after it.
        let third = budget.permits();
        let third_own = at_once(&third).await.unwrap();
        let mut third_waits = waiting(third);
        settle().await;
        drop(held);
        let got = tokio::time::timeout(Duration::from_secs(1), &mut first_waits).await;
        let shared = got.expect("the shared one").unwrap();
        assert!(shared.is_some());
        settle().await;
        assert!(!third_waits.is_finished(), "the third waits its turn");
        assert_eq!(
            budget.shared_free(),
            (0, 1),
            "the first holds the shared one"
        );
        drop(first_own);
        assert_eq!(budget.shared_free(), (0, 1));
        drop(shared);
        let got = tokio::time::timeout(Duration::from_secs(1), &mut third_waits).await;
        assert!(got.expect("the shared one, in its turn").unwrap().is_some());
        drop(third_own);
        assert_eq!(budget.shared_free(), (1, 1));
    }

    const LIMITS: ConnectionLimits = ConnectionLimits {
        max_unproven: 2,
        idle_timeout: Duration::from_secs(60),
        most_in_flight: MOST_IN_FLIGHT,
        reset_at_end: false,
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

    /// Where a connection of the lock manager cannot be made to end with a
    /// reset, it is served all the same, and so is the next.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_cannot_be_reset_is_served() {
        let limits = ConnectionLimits::for_programs(&[100021]);
        assert!(limits.reset_at_end);
        let server = scripted_server(limits, usize::MAX, |script| NoReset(Scripted(script)));
        let (mut first, mut second) = (server.connect(), server.connect());
        assert!(answers(&mut first).await && answers(&mut second).await);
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
