// RPC TCP Server with Record Marking
//
// Implements Sun RPC over TCP with record marking protocol (RFC 5531)

use anyhow::{Result, anyhow};
use bytes::{Buf, Bytes, BytesMut};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::fsal::ExportRegistry;
use crate::fsal::multi_export::Served;
use crate::metrics::Metrics;
use crate::nlm::Locks;
use crate::nlm::service::LockService;
use crate::portmap::Registry;
use crate::protocol::v3::rpc::{GarbageArgs, Header, RpcMessage, rpc_call_msg};
use crate::rpc::auth;
use crate::rpc::connections::{
    self, Connection, ConnectionBudget, ConnectionLimits, Listener, Listening, Permit,
};
use crate::rpc::peer::Peer;
use crate::rpc::programs::{self, Procedure};
use crate::rpc::record::{self, Next, RecordError};
use crate::rpc::reply_cache::{Pending, ReplyCache, Seen};
use crate::shutdown::InFlight;

/// RPC server handling TCP connections with record marking
///
/// Each server instance listens on a single port and only handles
/// requests for the specified RPC programs (allowed_programs).
pub struct RpcServer {
    listener: TcpListener,
    service: RpcService,
}

struct RpcService {
    registry: Registry,
    filesystem: Arc<dyn Served>,
    allowed_programs: Vec<u32>,
    metrics: Arc<Metrics>,
    limits: ConnectionLimits,
    budget: Arc<ConnectionBudget>,
    locks: Locks,
}

/// The capacity a connection's record buffer starts with and is brought
/// back to after a request: a large record's buffer is not kept while the
/// connection waits for the next.
const RECORD_BUFFER: usize = 8192;

impl RpcServer {
    /// Bind to the given address and create an RPC server.
    ///
    /// The server only accepts RPC calls for programs in `allowed_programs`.
    /// Use `local_port()` after binding to discover the actual port (useful when binding to port 0).
    pub async fn bind(
        addr: &str,
        registry: Registry,
        filesystem: Arc<dyn Served>,
        allowed_programs: Vec<u32>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let listener = listen(addr).await?;
        info!("RPC server bound to {}", listener.local_addr()?);
        Ok(Self {
            listener,
            service: RpcService::new(registry, filesystem, allowed_programs, metrics),
        })
    }

    /// Shares `budget`, the connections the whole server may hold, with
    /// this listener. Without one, the listener holds as many as come
    /// (tests); `main.rs` gives every listener the one budget
    /// `crate::startup::connection_budget` sets.
    pub fn with_budget(mut self, budget: Arc<ConnectionBudget>) -> Self {
        self.service.budget = budget;
        self
    }

    /// Has this listener's lock calls decided by `service` (locks on,
    /// `crate::nlm::service`) rather than refused (`Locks::Off`, which a
    /// listener has unless told this). Only a listener that serves NLM
    /// asks it.
    pub fn with_locks(mut self, service: Arc<LockService>) -> Self {
        self.service.locks = Locks::On(service);
        self
    }

    /// Get the actual local port this server is bound to.
    ///
    /// Useful when binding to port 0 (dynamic allocation).
    pub fn local_port(&self) -> Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    /// Start accepting connections and serving RPC requests until `shutdown`
    /// is cancelled (issue #25 Phase 8).
    ///
    /// The accept loop races `shutdown.cancelled()` against the next
    /// `accept()`: a cancellation breaks the loop so no new connections are
    /// taken, while connections already accepted continue to run. After the
    /// loop breaks we wait for every connection's task, so in-flight requests
    /// drain before returning: a connection waiting for a request closes at
    /// once, one with requests being executed answers them first
    /// (`crate::rpc::connections`, "Closing"). The whole-daemon drain
    /// timeout lives in `main.rs`, so this wait is intentionally unbounded
    /// here.
    ///
    /// How many connections are held, for how long, and what a failed
    /// `accept` does: `crate::rpc::connections`. A failed accept never ends
    /// this loop.
    ///
    /// `in_flight` is the process-wide handler counter shared by all five
    /// servers; each spawned handler holds a [`crate::shutdown::InFlightGuard`] so the
    /// drain-timeout warn can report the aggregate still-running count, and
    /// each request in flight is counted in it as well. (Fix 9)
    pub async fn serve(&self, shutdown: CancellationToken, in_flight: Arc<InFlight>) -> Result<()> {
        info!(
            "RPC server listening on {} for programs {:?}",
            self.listener.local_addr()?,
            self.service.allowed_programs
        );

        self.service
            .serve_from(&self.listener, shutdown, in_flight)
            .await;
        Ok(())
    }
}

impl RpcService {
    fn new(
        registry: Registry,
        filesystem: Arc<dyn Served>,
        allowed_programs: Vec<u32>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            limits: ConnectionLimits::for_programs(&allowed_programs),
            registry,
            filesystem,
            allowed_programs,
            metrics,
            budget: Arc::new(ConnectionBudget::new(usize::MAX)),
            locks: Locks::Off,
        }
    }

    /// Human-readable label for the single RPC program this instance serves,
    /// derived from `allowed_programs`. Used only for shutdown log lines.
    fn service_label(&self) -> &'static str {
        match self.allowed_programs.first().copied() {
            Some(100000) => "portmap",
            Some(100005) => "mount",
            Some(100003) => "nfs",
            Some(100021) => "nlm",
            _ => "rpc",
        }
    }

    async fn serve_from<L: Listener>(
        &self,
        listener: L,
        shutdown: CancellationToken,
        in_flight: Arc<InFlight>,
    ) {
        let listening = Listening {
            label: self.service_label(),
            limits: self.limits,
            budget: &self.budget,
            metrics: &self.metrics,
            shutdown: &shutdown,
            in_flight: &in_flight,
        };
        let serving = Arc::new(Serving {
            registry: self.registry.clone(),
            filesystem: self.filesystem.clone(),
            allowed_programs: self.allowed_programs.clone(),
            metrics: self.metrics.clone(),
            locks: self.locks.clone(),
            replies: ReplyCache::new(self.metrics.clone()),
        });
        let resets = self.limits.reset_at_end;
        let handler = |mut socket: L::Stream, peer_addr, connection| {
            let (serving, stopping) = (Arc::clone(&serving), shutdown.clone());
            async move {
                if let Err(e) = handle_connection(&mut socket, serving, connection).await {
                    debug!("Connection error from {}: {}", peer_addr, e);
                }
                if resets {
                    L::close(socket, stopping.is_cancelled()).await;
                }
            }
        };
        connections::accept_until_shutdown(listener, listening, handler).await;
    }
}

/// A listener ([`listen_on`]) on the first of the addresses `addr` names
/// that can be listened on, as `TcpListener::bind` takes the first.
async fn listen(addr: &str) -> Result<TcpListener> {
    let mut failed = None;
    for address in tokio::net::lookup_host(addr).await? {
        match listen_on(address) {
            Ok(listener) => return Ok(listener),
            Err(error) => failed = Some(error),
        }
    }
    match failed {
        Some(error) => Err(error.into()),
        None => Err(anyhow!("{addr} names no address to listen on")),
    }
}

/// A listener on `address` whose connections send what is written to
/// them at once (TCP_NODELAY), and are otherwise as the kernel makes
/// them: no size is set for their buffers (`crate::limits`, "What the
/// budget does not count").
///
/// Without the option the last segment of a reply, when it is not a full
/// one, is held back while an earlier such segment is not acknowledged
/// (Nagle's rule as Linux has it: net/ipv4/tcp_output.c,
/// `tcp_nagle_check` and `tcp_minshall_check`; v6.8 and v7.0). While a
/// connection had one request at a time that did not happen: a client
/// sent its next call once it had the reply, and the call carried the
/// acknowledgement. With several requests in flight replies follow one
/// another, and each small one waited for the one before to be
/// acknowledged: a round trip a reply. Measured (2026-12-04, Linux 6.8,
/// one connection, READs of 4 KiB at a queue depth of 8, 1 ms of delay
/// each way): 1611 a second without the option, 3138 with it. A reply is
/// written whole, its mark with it, in one write ([`write_reply`]), so
/// the delay has nothing to gather. nfsd sets the option on every
/// connection (net/sunrpc/svcsock.c, `svc_tcp_init`:
/// `tcp_sock_set_nodelay`, v6.12).
///
/// It is set on the listening socket, before it listens, and a
/// connection accepted has it from its first byte
/// (`an_accepted_connection_writes_without_delay`).
fn listen_on(address: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // As `TcpListener::bind` does: the port may be bound again while
    // connections of a server that just ended linger.
    socket.set_reuseaddr(true)?;
    socket.set_nodelay(true)?;
    socket.bind(address)?;
    // As long a queue of connections not yet accepted as the kernel
    // allows (`net.core.somaxconn`), which is what `TcpListener::bind`
    // asks for.
    socket.listen(i32::MAX as u32)
}

/// How many requests of one connection are in flight: read whole, given
/// a permit, and their reply not yet written or dropped. The
/// connection's reader reads the next record only while they are fewer
/// than it may have at once.
#[derive(Clone, Debug)]
struct Requests {
    of_connection: Arc<watch::Sender<Count>>,
    /// The requests in flight of every connection, for the drain to say.
    of_all: Arc<InFlight>,
    /// Where they are counted for `arcticwolfctl metrics`, with the most
    /// there have been at once.
    metrics: Arc<Metrics>,
}

/// How many requests of a connection are in flight, and when one last
/// ended: one value, so that the two are never seen apart. With none in
/// flight, `last_ended` is when the count fell to zero.
#[derive(Clone, Copy, Debug)]
struct Count {
    count: usize,
    /// When a request last ended, or when the connection began.
    last_ended: tokio::time::Instant,
}

/// One request in flight, from its permit until its reply is written or
/// dropped: it goes with the request and then with the reply, and counts
/// for as long as either is there.
#[derive(Debug)]
struct Running(Requests);

impl Requests {
    fn new(of_all: Arc<InFlight>, metrics: Arc<Metrics>) -> Self {
        let none = Count {
            count: 0,
            last_ended: tokio::time::Instant::now(),
        };
        Self {
            of_connection: Arc::new(watch::Sender::new(none)),
            of_all,
            metrics,
        }
    }

    /// Counts one more request in flight, until the [`Running`] is
    /// dropped.
    fn begin(&self) -> Running {
        let mut of_connection = 0;
        self.of_connection.send_modify(|running| {
            running.count += 1;
            of_connection = running.count;
        });
        self.of_all.request_begins();
        self.metrics.server.request_begins(of_connection);
        Running(self.clone())
    }

    /// How many are in flight now.
    fn in_flight(&self) -> usize {
        self.of_connection.borrow().count
    }

    /// Waits until fewer than `most` are in flight.
    async fn fewer_than(&self, most: usize) {
        // The sender is this value's own: the wait cannot fail for want
        // of one.
        let mut running = self.of_connection.subscribe();
        let _ = running.wait_for(|running| running.count < most).await;
    }

    /// Ends once no request has been in flight for `idle`, counted from
    /// when this wait began or from when the last request in flight
    /// ended, whichever is later; the time does not run while one is in
    /// flight.
    ///
    /// No reply wakes it: the requests are looked at only when the timer
    /// has run out. Waiting on their count instead would have each reply
    /// wake the connection's task (the writer drops a request's
    /// [`Running`] as it writes the reply), only to start the timer
    /// again: 3 µs of a 4 KiB READ's 52 measured, 6 of a stable WRITE's
    /// 70 (2026-12-08, `handoff-design-2026-12-08.md`, row a1). The count
    /// is waited on only when the timer finds a request in flight, which
    /// takes one longer than `idle`.
    ///
    /// Within this wait the count only falls: the reader, which waits,
    /// is the only one to begin a request.
    async fn idle_for(&self, idle: std::time::Duration) {
        let began = tokio::time::Instant::now();
        let mut left = idle;
        loop {
            tokio::time::sleep(left).await;
            // At once when none is in flight.
            self.fewer_than(1).await;
            let none_since = self.of_connection.borrow().last_ended.max(began);
            let idle_now = tokio::time::Instant::now().saturating_duration_since(none_since);
            left = idle.saturating_sub(idle_now);
            if left.is_zero() {
                return;
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.of_connection.send_modify(|running| {
            running.count = running.count.saturating_sub(1);
            running.last_ended = tokio::time::Instant::now();
        });
        self.0.of_all.request_ends();
        self.0.metrics.server.request_ends();
    }
}

/// A reply on its way to its connection's writer.
struct Reply {
    bytes: BytesMut,
    /// Whether its request succeeded (`Connection::answered`): it may have
    /// changed something a retransmission would then be answered
    /// differently for, so the reply is written even when the connection
    /// is told to close.
    succeeded: bool,
    /// What its request was in flight with, given back with the reply: a
    /// peer that takes no replies keeps the permits of those it is owed,
    /// and no more. Before `_running`, as in [`Request`]: the permit is
    /// back by the time the request no longer counts, so a connection
    /// that may have one request finds its own permit free for the next.
    _permit: Permit,
    /// Its request, in flight until this reply is written or dropped.
    _running: Running,
}

/// Handle a single connection: a reader, which takes its requests off
/// the socket and has each executed in a task of its own
/// ([`read_requests`]), and one writer, the only one to write to the
/// socket, which sends each reply whole ([`write_replies`]). It ends
/// when both have: the reader reads no more, every request it had
/// executed has ended, and every reply made has been written or
/// dropped. So a connection keeps its place in the budget, and its
/// descriptor, for as long as a request of its is executed.
///
/// NFSv4: the writer is where the server's own calls to a client (the
/// callbacks of a 4.0 client, the backchannel of a 4.1 session) would be
/// queued with the replies, each a record of its own; the reader then
/// has to tell a reply to such a call from a call.
async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    serving: Arc<Serving>,
    connection: Connection,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    // Cancelled when the connection is told to close, by its reader when
    // a record is none, by its writer once a reply could not be written
    // whole, and by a request that panics: the reader then reads no
    // more, and the writer does with each reply what a close has it do.
    let close = connection.close.child_token();
    let requests = Requests::new(
        Arc::clone(&connection.in_flight),
        Arc::clone(&serving.metrics),
    );
    // Shared with each request, which notes on it what its reply proves.
    let connection = Arc::new(connection);
    let link = Link {
        serving: &serving,
        connection: &connection,
        close: &close,
        requests: &requests,
    };
    // The sending end goes with the reader and with each request: the
    // writer ends once the reader has, and every request has ended. No
    // more replies wait in it than requests are in flight.
    let (replies, to_write) = mpsc::channel(connection.most_in_flight.max(1));
    let reading = read_requests(reader, link, replies);
    let writing = write_replies(writer, to_write, link);
    let (read, written) = tokio::join!(reading, writing);
    read.and(written)
}

/// What every request of a listener is executed with.
struct Serving {
    registry: Registry,
    filesystem: Arc<dyn Served>,
    allowed_programs: Vec<u32>,
    metrics: Arc<Metrics>,
    locks: Locks,
    /// The replies kept of the requests not to be executed twice, all
    /// the listener's connections together (`crate::rpc::reply_cache`):
    /// the NFS listener's, the server's one, is the only one to keep any.
    replies: Arc<ReplyCache>,
}

/// What a listener offers: its programs, and how NLM's lock calls are
/// decided on it.
#[derive(Clone, Copy)]
struct Offered<'a> {
    programs: &'a [u32],
    locks: &'a Locks,
}

impl<'a> Offered<'a> {
    /// `programs`, with locks off.
    #[cfg(test)]
    fn off(programs: &'a [u32]) -> Self {
        static OFF: Locks = Locks::Off;
        Offered {
            programs,
            locks: &OFF,
        }
    }
}

/// What a connection's reader and its writer share.
#[derive(Clone, Copy)]
struct Link<'a> {
    serving: &'a Arc<Serving>,
    connection: &'a Arc<Connection>,
    /// Cancelled when the connection is to read no more
    /// ([`handle_connection`]).
    close: &'a CancellationToken,
    requests: &'a Requests,
}

/// Cancels a connection's `close` when the request that holds it
/// panics: its reply will not come, and a client waits a `timeo` for one
/// before it sends the call again. Closed, the connection has the client
/// connect and send again at once, as when a connection was one task
/// and a panic ended it.
struct ClosesWhenUnwound(CancellationToken);

impl Drop for ClosesWhenUnwound {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.cancel();
        }
    }
}

/// A connection's reader: takes records off `socket`, one at a time,
/// and has each request executed in a task of its own, which hands the
/// reply to the writer through `replies`. It ends when the peer has
/// closed, when the connection is told to close or has been idle too
/// long, or with the error that made a record none; the requests it had
/// executed go on to their end.
///
/// How many requests it has in flight at once
/// (`Connection::may_have_in_flight`):
/// - a connection whose peer has not proven itself, and every connection
///   of the portmap and MOUNT listeners, which never does: one. The
///   next record is not read before the reply is written, so such a peer
///   that takes no replies sends nothing more that is read, and holds no
///   more than it did (`connections`, "How many");
/// - a proven connection: up to `connections::MOST_IN_FLIGHT`. Past that
///   it reads no more, and what the client has sent waits in the
///   socket's buffers until the client's window is closed.
///
/// Each request needs a permit (`connections::Permit`), which bounds
/// what the whole server executes at once: the connection's own, or one
/// of those shared, for which a record read whole waits; a connection
/// with one request at a time never needs a shared one. nfsd does the
/// same with threads: one reads a record and
/// gives the transport back to be read from before it executes the
/// request (net/sunrpc/svcsock.c, `svc_tcp_recvfrom`:
/// `svc_xprt_received`; net/sunrpc/svc_xprt.c, `svc_handle_xprt`,
/// v6.12), so its bound is its threads; its limit for one connection
/// exists and is off unless set (`svc_rpc_per_connection_limit`).
///
/// Order between the requests of a connection is not kept, as nfsd keeps
/// none: each is executed as soon as it is read, and the filesystem says
/// what two that overlap come to. What must hold is said of each reply:
/// a change answered is on stable storage (`fsal::durable`), whatever
/// else was in flight. A retransmission must not be executed beside its
/// original, or beside what the client sent later: `reply_cache`.
async fn read_requests<R: AsyncRead + Unpin>(
    mut socket: R,
    link: Link<'_>,
    replies: mpsc::Sender<Reply>,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let Link {
        serving,
        connection,
        close,
        requests,
    } = link;
    let mut buffer = BytesMut::with_capacity(RECORD_BUFFER);
    let idle = connection.idle_timeout;
    let counters = &serving.metrics.server;

    loop {
        // Room for one more request in flight, before its record is
        // read. A connection told to close meanwhile reads no more; the
        // writer sees to the replies of those in flight.
        let most = connection.may_have_in_flight();
        tokio::select! {
            biased;
            () = close.cancelled() => {
                debug!("Closing the connection, as asked");
                break;
            }
            () = requests.fewer_than(most) => {}
        }

        // The next record, whole, of `record::MIN_RECORD` to
        // `limits::MAX_RECORD` bytes (any other is an error, which closes
        // the connection). `close` closes it, heeded until a record is
        // whole (`record::read_record`); so does no record whole within
        // `idle` of the last reply written, or of the wait's start. The
        // time runs only while no request is in flight, so a request
        // that takes longer does not close its connection, as nfsd's
        // ageing skips a transport a request holds
        // (net/sunrpc/svc_xprt.c, `svc_age_temp_xprts`: `kref_read`).
        // A reply does not wake this wait ([`Requests::idle_for`]).
        let next = {
            let idle_too_long = requests.idle_for(idle);
            tokio::select! {
                biased;
                next = record::read_record(&mut socket, &mut buffer, close) => Some(next),
                () = idle_too_long => None,
            }
        };
        match next {
            Some(Ok(Next::Record)) => {}
            Some(Ok(Next::PeerClosed)) => {
                debug!("Connection closed by peer");
                break;
            }
            Some(Ok(Next::CloseRequested)) => {
                debug!("Closing the connection, as asked");
                break;
            }
            Some(Err(e)) => {
                let counter = match &e {
                    RecordError::TooLong { .. } => &counters.records_too_long_total,
                    RecordError::TooShort(_) => &counters.records_too_short_total,
                    RecordError::Io(_) => &counters.connection_errors_total,
                };
                counter.fetch_add(1, Relaxed);
                if connection.reports.logs(&e, tokio::time::Instant::now()) {
                    warn!("{e}");
                }
                // Nothing more can be read of this stream: closed, as
                // when told to, for the replies of the requests in
                // flight.
                close.cancel();
                return Err(e.into());
            }
            None => {
                counters.connections_idle_closed_total.fetch_add(1, Relaxed);
                debug!("Closing the connection: no whole request for {:?}", idle);
                break;
            }
        }

        // The record, to be shared and not copied: a WRITE's data goes
        // from it to the call that writes it. A large record's buffer is
        // not kept while the connection waits for the next one: a fresh
        // one, of the size it starts with, for each request.
        let record = std::mem::replace(&mut buffer, BytesMut::with_capacity(RECORD_BUFFER));
        let record = record.freeze();
        debug!("Complete RPC message received ({} bytes)", record.len());

        // A retransmission of a request in flight is dropped, and one of
        // a request answered is answered with the reply kept, on
        // whichever connection of the client it comes (`reply_cache`).
        let now = tokio::time::Instant::now();
        let (pending, kept) = match serving.replies.seen(&record, connection.peer, now) {
            Seen::Unkept | Seen::Other => (None, None),
            Seen::First(pending) => (Some(pending), None),
            // Its reply, still to come, answers the copy.
            Seen::InFlight => {
                debug!("A retransmission of a request in flight: dropped");
                continue;
            }
            Seen::Answered(reply) => {
                debug!("A retransmission of a request answered: its reply kept is sent again");
                (None, Some(reply))
            }
        };

        // No request is executed without a permit, which bounds what the
        // server executes at once (`connections::Permit`): the
        // connection's own, or a shared one when a request of its holds
        // that. The record waits for it, as it would for the rest of
        // itself: one record, being read or waiting, is what a
        // connection is counted for. A connection told to close
        // meanwhile executes nothing more: the record is dropped, as one
        // not yet whole would be.
        let permit = tokio::select! {
            biased;
            () = close.cancelled() => None,
            permit = connection.permits.next() => permit,
        };
        let Some(permit) = permit else {
            debug!("Closing the connection, as asked: a request read is not executed");
            break;
        };

        // One request, in a task of its own: answered, and the answer
        // handed to the writer. The task is not waited for here, and is
        // never stopped: a request the backend has begun runs to its
        // end, holding its permit, whatever becomes of the connection.
        let request = Request {
            record,
            pending,
            kept,
            permit,
            running: requests.begin(),
            close: close.clone(),
        };
        let (serving, connection) = (Arc::clone(serving), Arc::clone(connection));
        tokio::spawn(request.answered(serving, connection, replies.clone()));
    }

    Ok(())
}

/// A request read whole and given its permit, to be executed.
struct Request {
    record: Bytes,
    /// Its place in the reply cache, when its reply is to be kept.
    pending: Option<Pending>,
    /// The reply kept for it, when it is the copy of a request answered:
    /// sent again, and nothing executed.
    kept: Option<BytesMut>,
    permit: Permit,
    running: Running,
    /// Its connection's, to cancel should the request panic.
    close: CancellationToken,
}

impl Request {
    /// Executes the request and hands its reply to the connection's
    /// writer through `replies`.
    async fn answered(
        self,
        serving: Arc<Serving>,
        connection: Arc<Connection>,
        replies: mpsc::Sender<Reply>,
    ) {
        // Bound in this order so that, should the request end here, the
        // permit is given back before the request stops counting.
        let Request {
            record,
            pending,
            kept,
            running,
            permit,
            close,
        } = self;
        let _unwound = ClosesWhenUnwound(close);
        let (bytes, succeeded) = match kept {
            // Sent again as it was made. It proves nothing of this
            // connection, as an answer from nfsd's cache, made before
            // `fh_verify`, does not (fs/nfsd/nfssvc.c, `nfsd_dispatch`).
            Some(bytes) => {
                let succeeded = connections::shows_access(&record, &bytes);
                (bytes, succeeded)
            }
            None => {
                let Some(bytes) = answer(&record, &serving, connection.peer).await else {
                    return;
                };
                // Kept now, before it is written: a reply lost with its
                // connection answers the copy sent on the next
                // (`reply_cache`).
                if let Some(pending) = pending {
                    pending.made(&bytes, tokio::time::Instant::now());
                }
                // A peer that proved it may use the server is no longer
                // counted or closed for the limit, and may have several
                // requests in flight (`connections`). The same test says
                // whether this request may have changed something a
                // retransmission would then be answered differently for:
                // a reply to write even when told to close.
                let succeeded = connection.answered(&record, &bytes);
                note_refusal(&serving, &connection, &bytes);
                (bytes, succeeded)
            }
        };
        // The request is done with: its record, which may be as long as
        // the longest, is not held while the reply is.
        drop(record);
        let reply = Reply {
            bytes,
            succeeded,
            _permit: permit,
            _running: running,
        };
        // The writer takes replies until every request has ended.
        let _ = replies.send(reply).await;
    }
}

/// The reply to the request in `record`, which came from `peer`; none
/// when it is not answered (a record that is no call,
/// [`Header::NotACall`]) or when not even an error could be made into one.
async fn answer(record: &Bytes, serving: &Serving, peer: Peer) -> Option<BytesMut> {
    let handled = handle_rpc_message(
        record,
        &serving.registry,
        serving.filesystem.as_ref(),
        Offered {
            programs: &serving.allowed_programs,
            locks: &serving.locks,
        },
        &serving.metrics,
        peer,
    )
    .await;
    match handled {
        Ok(response) => response,
        Err(e) => {
            debug!("Failed to handle RPC message: {}", e);

            // The xid, for a proper error response: a record holds
            // at least `record::MIN_RECORD` bytes, so it is there.
            let xid = record.first_chunk().copied().map_or(0, u32::from_be_bytes);
            // Send PROG_UNAVAIL error response
            match RpcMessage::create_prog_unavail_reply(xid) {
                Ok(error_response) => {
                    debug!("Sending PROG_UNAVAIL error response for xid={}", xid);
                    Some(error_response)
                }
                Err(serialize_err) => {
                    error!("Failed to create error response: {}", serialize_err);
                    None
                }
            }
        }
    }
}

/// A call refused because no export lists the host (now: an update may
/// have taken it off) leaves its connection unproven
/// (`Connection::unlisted`). A credential of a flavor not served is
/// answered AUTH_BADCRED as well; from a listed host, it changes nothing.
fn note_refusal(serving: &Serving, connection: &Connection, reply: &[u8]) {
    if denies_credential(reply) && !serving.filesystem.names(connection.peer.address()) {
        connection.unlisted();
    }
}

/// Whether `reply` is MSG_DENIED, AUTH_ERROR, AUTH_BADCRED (RFC 5531
/// section 9): the words after the xid are REPLY (1), MSG_DENIED (1),
/// AUTH_ERROR (1) and AUTH_BADCRED (1).
fn denies_credential(reply: &[u8]) -> bool {
    reply.get(4..20).is_some_and(|words| {
        words
            .chunks_exact(4)
            .all(|word| word == 1u32.to_be_bytes().as_slice())
    })
}

/// Why a reply was not written whole.
enum Unwritten {
    Io(std::io::Error),
    /// The connection took no more of it for `REPLY_STALL`.
    NotTaken,
    /// The connection was told to close, and the reply lost to it.
    Closed,
}

/// A connection's writer, the only one to write to `socket`: each reply
/// that comes through `replies` goes out whole, its record mark and its
/// bytes in one write (`writev`), and none is begun before the one before
/// it has ended. nfsd holds a mutex of the transport around the one
/// `sendmsg` of a reply for the same (net/sunrpc/svcsock.c,
/// `svc_tcp_sendto`: `xpt_mutex`, v6.12).
///
/// Replies go out in the order their requests finish, which is not the
/// order the requests came in. RFC 5531 section 9 has the xid "only used
/// for clients matching reply messages with call messages or for servers
/// detecting retransmissions", and a client matches by it: Linux looks
/// each reply up by xid among the calls it waits for
/// (net/sunrpc/xprtsock.c, `xs_read_stream_reply`; net/sunrpc/xprt.c,
/// `xprt_lookup_rqst`; v6.12).
///
/// Once a reply is not written whole (an error, a peer that did not take
/// it, a close it lost to), part of it may be on the socket, and nothing
/// can follow it: the connection is given up (`close`, so that the reader
/// reads no more) and the replies that still come are dropped, each as
/// its request ends. A connection told to close writes the replies of
/// requests that succeeded and drops the others unwritten
/// ([`write_reply`]). It ends when no reply can come any more, with the
/// error that made it give up.
async fn write_replies<W: AsyncWrite + Unpin>(
    mut socket: W,
    mut replies: mpsc::Receiver<Reply>,
    link: Link<'_>,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = &link.serving.metrics.server;
    let mut given_up = None;
    while let Some(reply) = replies.recv().await {
        if given_up.is_some() {
            continue;
        }
        // Told to close, with nothing of this reply written: one whose
        // request changed nothing a retransmission would be answered
        // differently for is not begun, and what follows it can still be
        // written.
        if link.close.is_cancelled() && !reply.succeeded {
            debug!("Closing the connection, as asked: a reply not written");
            continue;
        }
        let unwritten = match write_reply(&mut socket, &reply, link).await {
            Ok(()) => {
                debug!("Sent response ({} bytes)", reply.bytes.len());
                continue;
            }
            Err(unwritten) => unwritten,
        };
        given_up = Some(match unwritten {
            Unwritten::Io(e) => {
                counters.connection_errors_total.fetch_add(1, Relaxed);
                Err(e.into())
            }
            Unwritten::NotTaken => {
                counters
                    .connections_write_timeout_total
                    .fetch_add(1, Relaxed);
                debug!(
                    "Closing the connection: no more of a reply taken for {:?}",
                    connections::REPLY_STALL
                );
                Ok(())
            }
            Unwritten::Closed => {
                debug!(
                    "Closing the connection, as asked: its reply not taken within {:?}",
                    connections::CLOSE_GRACE
                );
                Ok(())
            }
        });
        link.close.cancel();
    }
    given_up.unwrap_or(Ok(()))
}

/// Writes `reply` to `socket` whole, or says why not.
///
/// A reply the connection takes no more of for `REPLY_STALL` is not
/// being delivered, and the connection is closed for it; the time starts
/// again with each write that takes some. On a socket that is a third
/// of its send buffer at a time once the buffer is full, not any byte
/// the peer takes (`connections::REPLY_STALL`).
///
/// A connection told to close while a reply is being written finishes
/// it, if the peer takes it within `CLOSE_GRACE` of the close, when the
/// reply is of a request that succeeded, or when other requests of the
/// connection are in flight: a reply of one that succeeded may come
/// behind it, and could not be written after a reply cut short. Any
/// other reply loses to the close at once: that of an unproven
/// connection always does, which has one request and none that
/// succeeded.
async fn write_reply<W: AsyncWrite + Unpin>(
    socket: &mut W,
    reply: &Reply,
    link: Link<'_>,
) -> Result<(), Unwritten> {
    // The record mark and the reply, in one write (`writev`), and no
    // second copy of the reply beside it. The last-fragment bit, and the
    // length below it: a reply is far shorter than 2^31 bytes, so adding
    // is setting the bit.
    let mark = 0x8000_0000u32
        .wrapping_add(reply.bytes.len() as u32)
        .to_be_bytes();
    let mut record = (&mark[..]).chain(&reply.bytes[..]);
    let write = async {
        // Each write that takes some of the reply starts the time again.
        while record.has_remaining() {
            let taking = socket.write_buf(&mut record);
            match timeout(connections::REPLY_STALL, taking).await {
                Err(_) => return Err(Unwritten::NotTaken),
                Ok(Err(e)) => return Err(Unwritten::Io(e)),
                Ok(Ok(0)) => return Err(Unwritten::Io(std::io::ErrorKind::WriteZero.into())),
                Ok(Ok(_)) => {}
            }
        }
        match timeout(connections::REPLY_STALL, socket.flush()).await {
            Err(_) => Err(Unwritten::NotTaken),
            Ok(Err(e)) => Err(Unwritten::Io(e)),
            Ok(Ok(())) => Ok(()),
        }
    };
    let closing = async {
        link.close.cancelled().await;
        if reply.succeeded || link.requests.in_flight() > 1 {
            tokio::time::sleep(connections::CLOSE_GRACE).await;
        }
    };
    tokio::select! {
        biased;
        written = write => written,
        () = closing => Err(Unwritten::Closed),
    }
}

/// Handle a complete RPC message from `peer`: its reply, or none for a
/// record that is not answered.
///
/// Takes the exports as [`Served`]: each dispatcher is handed a view bound
/// to the caller, as the trait view it needs: MOUNT only touches
/// `ExportRegistry`, while NFS needs the full `Filesystem`. Trait
/// upcasting is stable since Rust 1.86.
///
/// What a call is answered before any program's code runs is decided
/// here, for every program alike, in the order nfsd decides it
/// (net/sunrpc/svc.c, `svc_process` and `svc_process_common`): a record
/// that is not a CALL is dropped; a call of an RPC version other than 2
/// is answered RPC_MISMATCH; then the credential is checked (AUTH_ERROR);
/// then the program, version and procedure (`crate::rpc::programs`).
async fn handle_rpc_message(
    data: &Bytes,
    registry: &Registry,
    filesystem: &dyn Served,
    offered: Offered<'_>,
    metrics: &Metrics,
    peer: Peer,
) -> Result<Option<BytesMut>> {
    use std::sync::atomic::Ordering::Relaxed;

    // Debug: dump complete RPC message
    debug!(
        "Complete RPC message ({} bytes): {:02x?}",
        data.len(),
        data.get(..100).unwrap_or(data)
    );

    match Header::of(data) {
        Header::Call | Header::Short => {}
        // Not executed, not answered; the connection stays, as nfsd
        // keeps it (over TCP `svc_tcp_recvfrom` drops it before
        // `svc_process`: `receive_cb_reply`, then -EAGAIN; over UDP
        // `svc_process`: `out_baddir`, then `svc_drop`).
        Header::NotACall => {
            metrics.server.rpc_decode_errors_total.fetch_add(1, Relaxed);
            debug!("A record that is not a CALL: dropped, unanswered");
            return Ok(None);
        }
        Header::OtherRpcVersion { xid } => {
            metrics.server.rpc_decode_errors_total.fetch_add(1, Relaxed);
            debug!("Answering xid={xid} RPC_MISMATCH: an RPC version other than 2");
            return RpcMessage::create_rpc_mismatch_reply(xid).map(Some);
        }
    }

    // Deserialize RPC call header. A failure here means the frame's RPC call
    // header was undecodable, so we never learned which program/procedure it
    // targeted — the caller replies PROG_UNAVAIL. Count it under
    // `rpc_decode_errors_total` *before* the early return, so this dropped
    // fraction stays visible and disjoint from both `rpc_requests_total`
    // (decoded RPCs) and `rpc_errors_total` (decoded-but-failed RPCs).
    let call = match RpcMessage::deserialize_call(data) {
        Ok(call) => call,
        Err(e) => {
            metrics.server.rpc_decode_errors_total.fetch_add(1, Relaxed);
            return Err(e);
        }
    };

    debug!(
        "RPC call: xid={}, prog={}, vers={}, proc={}",
        call.xid, call.prog, call.vers, call.proc_
    );

    // A decoded RPC call is a request the server has accepted, regardless of
    // which program it targets. Count it here, once, for portmap/mount/NFS
    // alike; the error counter is bumped below if it was refused or failed.
    metrics.server.rpc_requests_total.fetch_add(1, Relaxed);

    let result = route_rpc_call(&call, data, registry, filesystem, offered, metrics, peer).await;
    if !matches!(result, Ok(Routed::Answered(_) | Routed::Unanswered)) {
        metrics.server.rpc_errors_total.fetch_add(1, Relaxed);
    }
    match result {
        // Answered by its procedure, or without one running: AUTH_ERROR,
        // or a program, version or procedure not served.
        Ok(Routed::Answered(reply) | Routed::Refused(reply)) => Ok(Some(reply)),
        Ok(Routed::Unanswered) => Ok(None),
        // Arguments that do not decode are answered GARBAGE_ARGS (RFC
        // 5531 section 9); any other failure is answered by the caller.
        Err(e) if e.is::<GarbageArgs>() => {
            debug!("Answering xid={} GARBAGE_ARGS: {e}", call.xid);
            RpcMessage::create_garbage_args_reply(call.xid).map(Some)
        }
        Err(e) => Err(e),
    }
}

/// Where the arguments of `call` begin in its record: after the fixed
/// 24-byte call header and the two `opaque_auth` fields, whose bodies
/// `deserialize_call` already decoded: each is flavor(4) + length(4) +
/// body padded to a 4-byte boundary.
pub(super) fn args_offset(call: &rpc_call_msg) -> usize {
    let pad4 = |len: usize| (len + 3) & !3;
    24 + 8 + pad4(call.cred.body.len()) + 8 + pad4(call.verf.body.len())
}

/// What [`route_rpc_call`] made of a call.
enum Routed {
    /// Its procedure ran: this is its reply.
    Answered(BytesMut),
    /// Its procedure ran, and no reply is to be sent: the client sends the
    /// call again (`crate::nlm`, "The one call not answered").
    Unanswered,
    /// It was answered without a procedure running: this reply says why.
    Refused(BytesMut),
}

/// Route an already-decoded RPC call, from `peer`, to its program handler.
///
/// Split out of [`handle_rpc_message`] so the request/error counters wrap a
/// single call site: every `Err` this returns (a downstream handler
/// failure) and every call it refuses is counted once as an RPC error.
///
/// Every call of every program passes here, and each program's
/// dispatcher but portmap's is given the peer: what the caller may do
/// is decided with it (`crate::rpc::peer`).
async fn route_rpc_call(
    call: &rpc_call_msg,
    data: &Bytes,
    registry: &Registry,
    served: &dyn Served,
    offered: Offered<'_>,
    metrics: &Metrics,
    peer: Peer,
) -> Result<Routed> {
    // Authenticate before looking at the program, as nfsd does
    // (`svc_process_common`: `svc_authenticate` comes first). A denied
    // call gets a MSG_DENIED reply, not a handler `Err`.
    let cred = match auth::parse_credentials(&call.cred, &call.verf) {
        Ok(cred) => cred,
        Err(stat) => {
            debug!(
                "Denying xid={} prog={} proc={}: cred flavor {} rejected with {:?}",
                call.xid, call.prog, call.proc_, call.cred.flavor, stat
            );
            return RpcMessage::create_auth_error_reply(call.xid, stat).map(Routed::Refused);
        }
    };

    // A host no export lists is refused every NFS and NLM call but
    // procedure 0, at the RPC level, before its version and procedure are
    // looked at: nfsd asks `pg_authenticate` before `pg_init_request`
    // (net/sunrpc/svc.c, `svc_process_common`), and
    // `svcauth_unix_set_client` denies an address no client spec matches
    // with AUTH_BADCRED (net/sunrpc/svcauth_unix.c; v6.12 and v7.0). lockd
    // also lets its callbacks through, being a client that servers call
    // back; this server is none (`crate::nlm`, "No RPC-level refusal",
    // says why a Linux client does not loop on it). MOUNT and portmap are
    // not refused here: MNT answers ACCES itself (`crate::mount::mnt`).
    let checked = [crate::nfs::NFS_PROGRAM, crate::nlm::NLM_PROGRAM].contains(&call.prog)
        && offered.programs.contains(&call.prog);
    if checked && call.proc_ != 0 && !served.names(peer.address()) {
        metrics
            .server
            .calls_from_unlisted_hosts_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        debug!(
            "Denying xid={} prog={} proc={} from {peer}: no export lists the host",
            call.xid, call.prog, call.proc_
        );
        let denied = crate::protocol::v3::rpc::auth_stat::AUTH_BADCRED;
        return RpcMessage::create_auth_error_reply(call.xid, denied).map(Routed::Refused);
    }

    // The program, version and procedure, each one this port serves; or
    // the reply that says which is not (`programs`).
    let procedure = match programs::resolve(offered.programs, call.prog, call.vers, call.proc_) {
        Ok(procedure) => procedure,
        Err(refusal) => {
            debug!(
                "Answering xid={} prog={} vers={} proc={}: {refusal}",
                call.xid, call.prog, call.vers, call.proc_
            );
            let reply = RpcMessage::create_accepted_reply(call.xid, refusal.reply_data());
            return reply.map(Routed::Refused);
        }
    };

    // A share of the record, not a copy of it.
    let args = data.slice(args_offset(call).min(data.len())..);
    let args_data: &[u8] = &args;

    // Every export is reached through a view bound to the caller, which
    // asks each export's rules on it for every handle and name
    // (`crate::fsal::multi_export::ForClient`): a procedure, or a
    // program, added later is checked without knowing it.
    let bound = served.for_client(peer.into());
    let filesystem = bound.backend();
    let reply = match procedure {
        Procedure::Portmap2(procedure) => {
            crate::portmap::handle_portmap_call(procedure, call, args_data, registry)
        }
        Procedure::Mount3(procedure) => {
            let exports = filesystem as &dyn ExportRegistry;
            crate::mount::handle_mount_call(procedure, call, args_data, exports, peer).await
        }
        Procedure::Nfs3(procedure) => {
            crate::nfs::dispatch_procedure(procedure, call, &args, filesystem, metrics, &cred, peer)
                .await
        }
        // Lock calls are decided by the listener's locks: refused with
        // locks off, by the books with locks on (`crate::nlm`). The only
        // error is arguments that do not decode, answered GARBAGE_ARGS
        // below; nothing else can become the PROG_UNAVAIL a handler's
        // error is answered (`crate::nlm`, "No RPC-level refusal").
        Procedure::Nlm4(procedure) => {
            let asked = crate::nlm::Call {
                msg: call,
                cred: &cred,
                peer,
            };
            let locks = offered.locks;
            let reply = crate::nlm::handle_nlm_call(
                procedure, asked, args_data, filesystem, locks, metrics,
            )
            .await?;
            return Ok(reply.map_or(Routed::Unanswered, Routed::Answered));
        }
    };
    reply.map(Routed::Answered)
}

#[cfg(test)]
#[path = "server_client_rules.rs"]
mod client_rules;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExportConfig;
    use crate::fsal::MultiExportFilesystem;
    use std::sync::atomic::Ordering::Relaxed;

    /// [`super::handle_rpc_message`], given a record nobody shares yet, as
    /// a test has it; a record not answered is an error.
    async fn handle_rpc_message(
        data: &[u8],
        registry: &Registry,
        filesystem: &dyn Served,
        allowed_programs: &[u32],
        metrics: &Metrics,
    ) -> Result<BytesMut> {
        let record = Bytes::copy_from_slice(data);
        let peer = Peer::IN_PROCESS;
        super::handle_rpc_message(
            &record,
            registry,
            filesystem,
            Offered::off(allowed_programs),
            metrics,
            peer,
        )
        .await?
        .ok_or_else(|| anyhow!("not answered"))
    }

    /// A frame whose RPC call header can't be decoded must bump
    /// `rpc_decode_errors_total` while leaving `rpc_requests_total` (decoded
    /// RPCs) and `rpc_errors_total` (decoded-but-failed RPCs) untouched —
    /// finding 3.
    #[tokio::test]
    async fn malformed_rpc_header_bumps_decode_errors_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig::local("/data", 1, tmp.path().to_path_buf())];
        let filesystem: Arc<dyn Served> = Arc::new(
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config"),
        );
        let registry = Registry::new();
        let metrics = Metrics::new();

        // Three bytes — far too short to be a valid RPC call header, so
        // `deserialize_call` fails before any routing happens.
        let truncated = [0x00u8, 0x01, 0x02];
        let result = handle_rpc_message(
            &truncated,
            &registry,
            filesystem.as_ref(),
            &[100003],
            &metrics,
        )
        .await;

        assert!(result.is_err(), "a truncated header must fail to decode");
        assert_eq!(metrics.server.rpc_decode_errors_total.load(Relaxed), 1);
        assert_eq!(metrics.server.rpc_requests_total.load(Relaxed), 0);
        assert_eq!(metrics.server.rpc_errors_total.load(Relaxed), 0);
    }

    /// An unsupported credential flavor is answered with MSG_DENIED /
    /// AUTH_ERROR / AUTH_BADCRED and counted as a decoded-but-failed RPC.
    #[tokio::test]
    async fn unsupported_auth_flavor_is_denied_and_counted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig::local("/data", 1, tmp.path().to_path_buf())];
        let filesystem: Arc<dyn Served> = Arc::new(
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config"),
        );
        let registry = Registry::new();
        let metrics = Metrics::new();

        // NFS NULL call whose credential is AUTH_DH with an 8-byte body.
        let mut frame = Vec::new();
        for word in [7u32, 0, 2, 100003, 3, 0] {
            frame.extend_from_slice(&word.to_be_bytes());
        }
        frame.extend_from_slice(&3u32.to_be_bytes()); // cred flavor = AUTH_DH
        frame.extend_from_slice(&8u32.to_be_bytes());
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&0u32.to_be_bytes()); // verf = AUTH_NONE
        frame.extend_from_slice(&0u32.to_be_bytes());

        let reply = handle_rpc_message(&frame, &registry, filesystem.as_ref(), &[100003], &metrics)
            .await
            .expect("denial is a reply, not an error");

        // xid, REPLY, MSG_DENIED, AUTH_ERROR, AUTH_BADCRED
        let words: Vec<u32> = reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(words, vec![7, 1, 1, 1, 1]);
        assert_eq!(metrics.server.rpc_requests_total.load(Relaxed), 1);
        assert_eq!(metrics.server.rpc_errors_total.load(Relaxed), 1);
    }

    /// AUTH_SYS credentials must not disturb argument decoding: a NULL call
    /// with a non-empty credential body still succeeds.
    #[tokio::test]
    async fn auth_sys_call_is_accepted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig::local("/data", 1, tmp.path().to_path_buf())];
        let filesystem: Arc<dyn Served> = Arc::new(
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config"),
        );
        let registry = Registry::new();
        let metrics = Metrics::new();

        // AUTH_SYS body: stamp, machinename "c" (len 1 + 3 pad), uid, gid, 1 gid.
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // stamp
        body.extend_from_slice(&1u32.to_be_bytes()); // machinename len
        body.extend_from_slice(b"c\0\0\0");
        body.extend_from_slice(&1000u32.to_be_bytes()); // uid
        body.extend_from_slice(&100u32.to_be_bytes()); // gid
        body.extend_from_slice(&1u32.to_be_bytes()); // gids len
        body.extend_from_slice(&24u32.to_be_bytes());

        let mut frame = Vec::new();
        for word in [9u32, 0, 2, 100003, 3, 0] {
            frame.extend_from_slice(&word.to_be_bytes());
        }
        frame.extend_from_slice(&1u32.to_be_bytes()); // AUTH_SYS
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame.extend_from_slice(&0u32.to_be_bytes()); // verf = AUTH_NONE
        frame.extend_from_slice(&0u32.to_be_bytes());

        let reply = handle_rpc_message(&frame, &registry, filesystem.as_ref(), &[100003], &metrics)
            .await
            .expect("NULL with AUTH_SYS must succeed");
        let words: Vec<u32> = reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // xid, REPLY, MSG_ACCEPTED, verf AUTH_NONE (flavor, len), SUCCESS
        assert_eq!(words, vec![9, 1, 0, 0, 0, 0]);
        assert_eq!(metrics.server.rpc_errors_total.load(Relaxed), 0);
    }

    /// The arguments of a call start after its credential and its
    /// verifier, whatever the length of either: a GETATTR sent with an
    /// AUTH_SYS credential and a verifier that has a body is answered, its
    /// handle read from where it is.
    #[tokio::test]
    async fn the_arguments_are_found_after_a_credential_and_a_verifier_of_any_length() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig::local("/data", 1, tmp.path().to_path_buf())];
        let served =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config");
        let root = served
            .for_client(crate::clients::Client::IN_PROCESS)
            .root_handle_for("/data")
            .unwrap();
        let (registry, metrics) = (Registry::new(), Metrics::new());

        // AUTH_SYS body: stamp, machinename "client" (6 + 2 pad), uid, gid,
        // no more gids: 28 bytes. The verifier: AUTH_NONE, with 4 bytes.
        let mut frame = Vec::new();
        for word in [11u32, 0, 2, 100003, 3, 1, 1, 28, 1, 6] {
            frame.extend_from_slice(&word.to_be_bytes());
        }
        frame.extend_from_slice(b"client\0\0");
        for word in [1000u32, 100, 0, 0, 4, 0xfeed_f00d, root.len() as u32] {
            frame.extend_from_slice(&word.to_be_bytes());
        }
        frame.extend_from_slice(&root);
        frame.resize(frame.len().next_multiple_of(4), 0);

        let reply = handle_rpc_message(&frame, &registry, &served, &[100003], &metrics)
            .await
            .expect("GETATTR of the root");
        let words: Vec<u32> = reply
            .chunks_exact(4)
            .take(8)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // xid, REPLY, MSG_ACCEPTED, verf (flavor, length), SUCCESS; then
        // NFS3_OK and the attributes of a directory (NF3DIR, 2).
        assert_eq!(words, vec![11, 1, 0, 0, 0, 0, 0, 2]);
    }

    /// A backend of one empty export, for the calls that never reach it.
    fn empty_backend() -> (tempfile::TempDir, Arc<dyn Served>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Any port: a simulated client (turmoil) calls from a high one.
        let exports = vec![ExportConfig {
            insecure_ports: true,
            ..ExportConfig::local("/data", 1, tmp.path().to_path_buf())
        }];
        let filesystem: Arc<dyn Served> = Arc::new(
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config"),
        );
        (tmp, filesystem)
    }

    /// What the server answers the record of `words` on a port serving
    /// `programs`, as words; and the requests, errors and decode errors
    /// it counted.
    async fn answered_words(programs: &[u32], words: &[u32]) -> (Option<Vec<u32>>, [u64; 3]) {
        let (_tmp, filesystem) = empty_backend();
        let (registry, metrics) = (Registry::new(), Metrics::new());
        let record: Bytes = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        let reply = super::handle_rpc_message(
            &record,
            &registry,
            filesystem.as_ref(),
            Offered::off(programs),
            &metrics,
            Peer::IN_PROCESS,
        )
        .await
        .expect("a reply or none, not an error");
        let words = reply.map(|reply| {
            reply
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
                .collect()
        });
        let counted = [
            metrics.server.rpc_requests_total.load(Relaxed),
            metrics.server.rpc_errors_total.load(Relaxed),
            metrics.server.rpc_decode_errors_total.load(Relaxed),
        ];
        (words, counted)
    }

    /// A listener's name in the shutdown log is its program's, the lock
    /// manager's among them.
    #[tokio::test]
    async fn each_listener_is_named_after_its_program() {
        let (_tmp, filesystem) = empty_backend();
        for (programs, label) in [
            (vec![100000], "portmap"),
            (vec![100005], "mount"),
            (vec![100003], "nfs"),
            (vec![100021], "nlm"),
            (vec![100024], "rpc"),
        ] {
            let server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem.clone(),
                programs,
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap();
            assert_eq!(server.service.service_label(), label);
        }
    }

    /// What the server answers on the NLM port a call of `procedure`
    /// with arguments `args`, as words, and what it counted.
    async fn nlm_answer(procedure: u32, args: &[u8]) -> (Vec<u32>, [u64; 3]) {
        let (_tmp, filesystem) = empty_backend();
        let (registry, metrics) = (Registry::new(), Metrics::new());
        let mut record: Vec<u8> = [31u32, 0, 2, 100021, 4, procedure, 0, 0, 0, 0]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        record.extend_from_slice(args);
        let reply = super::handle_rpc_message(
            &Bytes::from(record),
            &registry,
            filesystem.as_ref(),
            Offered::off(&[100021]),
            &metrics,
            Peer::IN_PROCESS,
        )
        .await
        .expect("a reply, not an error")
        .expect("a reply, not none");
        let words = reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect();
        let counted = [
            metrics.server.rpc_requests_total.load(Relaxed),
            metrics.server.rpc_errors_total.load(Relaxed),
            metrics.server.rpc_decode_errors_total.load(Relaxed),
        ];
        (words, counted)
    }

    /// Through the server, on the NLM port: every procedure of NLM
    /// version 4 that decodes is answered SUCCESS and its result, the
    /// lock calls as the table in `crate::nlm` says, and is
    /// not counted as an RPC error; the same arguments cut short are
    /// GARBAGE_ARGS. Only numbers that are no procedure of the version,
    /// and the NFSv2 lock manager's versions, are refused at the RPC
    /// level. Before, the port did not exist, and a GETPORT for NLM was
    /// answered 0.
    #[tokio::test]
    async fn nlm_calls_that_decode_are_answered_with_an_nlm_status() {
        for &procedure in crate::nlm::Procedure::ALL {
            let (args, expected) = crate::nlm::as_a_client_sends(procedure);
            let (reply, counted) = nlm_answer(procedure as u32, &args).await;
            assert_eq!(reply[..6], [31, 1, 0, 0, 0, 0], "{procedure:?}");
            assert_eq!(reply[6..], expected[..], "{procedure:?}");
            assert_eq!(counted, [1, 0, 0], "{procedure:?}");
            if let Some(short) = args.len().checked_sub(1) {
                let (reply, counted) = nlm_answer(procedure as u32, &args[..short]).await;
                assert_eq!(reply, [31, 1, 0, 0, 0, 4], "{procedure:?} cut short");
                assert_eq!(counted, [1, 1, 0], "{procedure:?} cut short");
            }
        }
        for procedure in [16, 17, 18, 19, 24, u32::MAX] {
            let (reply, _) = nlm_answer(procedure, &[]).await;
            assert_eq!(reply, [31, 1, 0, 0, 0, 3], "procedure {procedure}");
        }
        for vers in [1, 3] {
            let words = [32, 0, 2, 100021, vers, 2, 0, 0, 0, 0];
            let (reply, _) = answered_words(&[100021], &words).await;
            assert_eq!(reply, Some(vec![32, 1, 0, 0, 0, 2, 4, 4]), "v{vers}");
        }
    }

    /// A call of a version of a program the port serves, that is not
    /// served: PROG_MISMATCH with the lowest and highest versions that
    /// are (RFC 5531 section 9), after the empty verifier, and nothing
    /// after them. NFSv4 and v2, MOUNT v1 and v2, and rpcbind v3 and v4
    /// on the portmap port. A Linux client takes it for EPROTONOSUPPORT,
    /// on which `mount.nfs` steps down from v4 to v3.
    #[tokio::test]
    async fn a_version_not_served_is_answered_prog_mismatch_with_the_range() {
        for (port, prog, vers, proc_, low, high) in [
            (100003, 100003, 4, 0, 3, 3),
            (100003, 100003, 4, 1, 3, 3),
            (100003, 100003, 2, 1, 3, 3),
            (100005, 100005, 1, 0, 3, 3),
            (100005, 100005, 2, 5, 3, 3),
            (100000, 100000, 3, 3, 2, 2),
            (100000, 100000, 4, 4, 2, 2),
        ] {
            let (reply, counted) =
                answered_words(&[port], &[21, 0, 2, prog, vers, proc_, 0, 0, 0, 0]).await;
            // xid, REPLY, MSG_ACCEPTED, verifier (AUTH_NONE, empty),
            // PROG_MISMATCH, low, high.
            let expected = vec![21, 1, 0, 0, 0, 2, low, high];
            assert_eq!(reply, Some(expected), "{prog} v{vers} proc {proc_}");
            assert_eq!(counted, [1, 1, 0], "{prog} v{vers}");
        }
    }

    /// A procedure a served version does not have: PROC_UNAVAIL, and
    /// nothing after it. NFS procedures past COMMIT (21) answered
    /// NFS3ERR_NOTSUPP inside SUCCESS before.
    #[tokio::test]
    async fn a_procedure_not_served_is_answered_proc_unavail() {
        for (prog, vers, proc_) in [
            (100003, 3, 22),
            (100003, 3, u32::MAX),
            (100005, 3, 6),
            (100000, 2, 5),
            (100000, 2, 6),
        ] {
            let (reply, counted) =
                answered_words(&[prog], &[22, 0, 2, prog, vers, proc_, 0, 0, 0, 0]).await;
            assert_eq!(reply, Some(vec![22, 1, 0, 0, 0, 3]), "{prog} proc {proc_}");
            assert_eq!(counted, [1, 1, 0], "{prog} proc {proc_}");
        }
    }

    /// A program the port does not serve: PROG_UNAVAIL. NLM on the NFS
    /// port (it has a port of its own), NSM, which is not served, and NFS
    /// on the MOUNT port.
    #[tokio::test]
    async fn a_program_not_served_on_the_port_is_answered_prog_unavail() {
        for (port, prog, vers) in [
            (100003, 100021, 4),
            (100003, 100024, 1),
            (100005, 100003, 3),
        ] {
            let (reply, counted) =
                answered_words(&[port], &[23, 0, 2, prog, vers, 0, 0, 0, 0, 0]).await;
            assert_eq!(reply, Some(vec![23, 1, 0, 0, 0, 1]), "{prog} on {port}");
            assert_eq!(counted, [1, 1, 0], "{prog} on {port}");
        }
    }

    /// A call of an RPC version other than 2: MSG_DENIED, RPC_MISMATCH,
    /// 2 to 2, as nfsd answers it (`svc_process_common`: `err_bad_rpc`),
    /// whatever program it names. Counted as a call header not decoded.
    #[tokio::test]
    async fn an_rpc_version_other_than_2_is_answered_rpc_mismatch() {
        for (rpcvers, prog) in [(1, 100003), (3, 100003), (0, 100000), (u32::MAX, 100021)] {
            let (reply, counted) =
                answered_words(&[100003], &[24, 0, rpcvers, prog, 3, 0, 0, 0, 0, 0]).await;
            // xid, REPLY, MSG_DENIED, RPC_MISMATCH, low, high.
            assert_eq!(reply, Some(vec![24, 1, 1, 0, 2, 2]), "rpcvers {rpcvers}");
            assert_eq!(counted, [0, 0, 1], "rpcvers {rpcvers}");
        }
    }

    /// A record that is not a CALL is not executed and not answered, as
    /// nfsd drops it (`svc_tcp_recvfrom`): a REPLY that would be an NFS
    /// MKDIR as a call, a word that is no `msg_type`, and real replies,
    /// whose third word is MSG_ACCEPTED (0) or MSG_DENIED (1), not an RPC
    /// version.
    #[tokio::test]
    async fn a_record_that_is_not_a_call_is_dropped() {
        let (tmp, filesystem) = empty_backend();
        let root = filesystem
            .for_client(crate::clients::Client::IN_PROCESS)
            .backend()
            .root_handle_for("/data")
            .unwrap();
        for (mtype, third) in [(1, 2), (2, 2), (u32::MAX, 2), (1, 0), (1, 1)] {
            let mut words = vec![25, mtype, third, 100003, 3, 9, 0, 0, 0, 0];
            words.push(root.len() as u32);
            let mut record: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
            record.extend_from_slice(&root);
            record.resize(record.len().next_multiple_of(4), 0);
            record.extend_from_slice(&[0, 0, 0, 3, b'n', b'e', b'w', 0]);
            record.extend_from_slice(&[0u8; 24]);
            let (registry, metrics) = (Registry::new(), Metrics::new());
            let reply = super::handle_rpc_message(
                &Bytes::from(record),
                &registry,
                filesystem.as_ref(),
                Offered::off(&[100003]),
                &metrics,
                Peer::IN_PROCESS,
            )
            .await
            .expect("not an error");
            assert!(reply.is_none(), "mtype {mtype}, then {third}");
            assert_eq!(metrics.server.rpc_decode_errors_total.load(Relaxed), 1);
            assert_eq!(metrics.server.rpc_requests_total.load(Relaxed), 0);
            assert_eq!(metrics.nfs_ops.mkdir.load(Relaxed), 0);
        }
        let entries = std::fs::read_dir(tmp.path()).unwrap().count();
        assert_eq!(entries, 0, "nothing was made");
    }

    /// The procedures served for `rpcinfo -p` and `showmount -a`, through
    /// the server's own dispatch: PMAPPROC_DUMP lists the registry,
    /// MOUNTPROC_DUMP is the empty list, MOUNTPROC_UMNTALL is void.
    #[tokio::test]
    async fn dump_and_umntall_are_answered_through_the_server() {
        let (_tmp, filesystem) = empty_backend();
        let (registry, metrics) = (Registry::new(), Metrics::new());
        registry.set(&crate::protocol::v3::portmap::mapping {
            prog: 100003,
            vers: 3,
            prot: 6,
            port: 2049,
        });
        let answered = |prog: u32, vers: u32, proc_: u32| {
            let (registry, filesystem, metrics) = (&registry, &filesystem, &metrics);
            async move {
                let words = [27u32, 0, 2, prog, vers, proc_, 0, 0, 0, 0];
                let record: Bytes = words.iter().flat_map(|w| w.to_be_bytes()).collect();
                let reply = super::handle_rpc_message(
                    &record,
                    registry,
                    filesystem.as_ref(),
                    Offered::off(&[prog]),
                    metrics,
                    Peer::IN_PROCESS,
                )
                .await
                .unwrap()
                .unwrap();
                reply
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
                    .collect::<Vec<u32>>()
            }
        };
        let header = [27, 1, 0, 0, 0, 0];
        // PMAP DUMP: one mapping, then the end of the list.
        let dump = answered(100000, 2, 4).await;
        assert_eq!(dump[..6], header);
        assert_eq!(dump[6..], [1, 100003, 3, 6, 2049, 0]);
        // MOUNT DUMP: the end of the list at once.
        let mounts = answered(100005, 3, 2).await;
        assert_eq!(mounts[..6], header);
        assert_eq!(mounts[6..], [0]);
        // MOUNT UMNTALL: void.
        assert_eq!(answered(100005, 3, 4).await, header);
    }

    /// A credential or verifier of a flavor the XDR enum does not list
    /// decodes, and is denied: AUTH_ERROR, AUTH_BADCRED for the
    /// credential (AUTH_TLS 7, and 4), AUTH_BADVERF for the verifier, as
    /// nfsd answers them (net/sunrpc/svcauth.c, `svc_authenticate`). They
    /// were answered PROG_UNAVAIL, as a header that did not decode.
    #[tokio::test]
    async fn a_flavor_the_enum_does_not_list_is_denied() {
        for (cred, verf, stat) in [(7, 0, 1), (4, 0, 1), (0, 7, 3), (7, 7, 1)] {
            let words = [28, 0, 2, 100003, 3, 0, cred, 0, verf, 0];
            let (reply, counted) = answered_words(&[100003], &words).await;
            // xid, REPLY, MSG_DENIED, AUTH_ERROR, the stat.
            assert_eq!(reply, Some(vec![28, 1, 1, 1, stat]), "{cred} {verf}");
            assert_eq!(counted, [1, 1, 0], "{cred} {verf}");
        }
    }

    /// The credential is checked before the program and version, as nfsd
    /// checks it (`svc_process_common`): a call of NFSv4 with a
    /// credential of a flavor not served is denied, not told the range.
    #[tokio::test]
    async fn the_credential_is_checked_before_the_version() {
        let (reply, counted) =
            answered_words(&[100003], &[26, 0, 2, 100003, 4, 0, 3, 0, 0, 0]).await;
        // xid, REPLY, MSG_DENIED, AUTH_ERROR, AUTH_BADCRED.
        assert_eq!(reply, Some(vec![26, 1, 1, 1, 1]));
        assert_eq!(counted, [1, 1, 0]);
    }

    /// What `handle_rpc_message` answers `frame`, and the requests and
    /// errors it counted, on a thread of its own: the test fails, saying
    /// why, when no answer comes within five seconds, as when a decoder
    /// waits for bytes that will never come, instead of holding the test
    /// binary (libtest says nothing of a failed test until every test has
    /// ended).
    fn answered_within_a_deadline(
        filesystem: &Arc<dyn Served>,
        frame: Vec<u8>,
    ) -> (Result<BytesMut>, u64, u64) {
        let (sender, answer) = std::sync::mpsc::channel();
        let filesystem = Arc::clone(filesystem);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let metrics = Metrics::new();
            let registry = Registry::new();
            let programs = [100000, 100005, 100003];
            let frame = Bytes::from(frame);
            let reply = runtime.block_on(handle_rpc_message(
                &frame,
                &registry,
                filesystem.as_ref(),
                &programs,
                &metrics,
            ));
            let requests = metrics.server.rpc_requests_total.load(Relaxed);
            let errors = metrics.server.rpc_errors_total.load(Relaxed);
            let _ = sender.send((reply, requests, errors));
        });
        let deadline = std::time::Duration::from_secs(5);
        match answer.recv_timeout(deadline) {
            Ok(answered) => answered,
            Err(e) => panic!("no answer within {deadline:?} ({e}): a decoder waits for bytes"),
        }
    }

    /// Arguments that do not decode, here cut short, are answered
    /// GARBAGE_ARGS (RFC 5531), for a procedure of each program and both
    /// of MOUNT's that take a path, and counted a decoded call that
    /// failed.
    #[test]
    fn arguments_that_do_not_decode_are_answered_garbage_args() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig::local("/data", 1, tmp.path().to_path_buf())];
        let filesystem: Arc<dyn Served> = Arc::new(
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config"),
        );
        let bytes =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_be_bytes()).collect() };
        // xid, CALL, RPC version 2, program, version, procedure, then an
        // AUTH_NONE credential and verifier.
        let call = |xid: u32, prog: u32, vers: u32, proc_: u32, args: &[u8]| {
            let mut frame = bytes(&[xid, 0, 2, prog, vers, proc_, 0, 0, 0, 0]);
            frame.extend_from_slice(args);
            frame
        };
        // READDIR: a handle of 8 bytes, a cookie, and 4 of the cookie
        // verifier's 8 bytes.
        let mut readdir = bytes(&[8, 1, 2, 0, 3]);
        readdir.extend_from_slice(&[1, 2, 3, 4]);
        // MNT and UMNT: 3 bytes of a path of 5.
        let mut path = bytes(&[5]);
        path.extend_from_slice(b"/da");
        // GETPORT: 3 words of a mapping's 4.
        let mapping = bytes(&[100003, 3, 6]);
        for (xid, prog, vers, proc_, args) in [
            (1, 100003, 3, 16, &readdir),
            (2, 100005, 3, 1, &path),
            (3, 100005, 3, 3, &path),
            (4, 100000, 2, 3, &mapping),
        ] {
            let frame = call(xid, prog, vers, proc_, args);
            let (reply, requests, errors) = answered_within_a_deadline(&filesystem, frame);
            let reply = reply.expect("answered");
            // xid, REPLY, MSG_ACCEPTED, verf AUTH_NONE (flavor, len),
            // GARBAGE_ARGS, and nothing after.
            assert_eq!(
                reply[..],
                bytes(&[xid, 1, 0, 0, 0, 4])[..],
                "{prog} {proc_}"
            );
            assert_eq!((requests, errors), (1, 1), "{prog} {proc_}");
        }
    }

    /// The connection tests, end to end through `serve`: what a client is
    /// answered, and when its connection is closed.
    mod connections {
        use super::*;
        use crate::rpc::connections::tests::{Scripted, emfile, settle};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
        use tokio::net::TcpStream;
        use tokio::sync::mpsc;

        /// The longest a test waits for what it waits for: only a server
        /// that does not do it gets there. A test of paused time gets
        /// there at once, when nothing else is left to run.
        const CEILING: Duration = Duration::from_secs(5);

        async fn nfs_server(limits: ConnectionLimits) -> (tempfile::TempDir, RpcServer) {
            let (tmp, filesystem) = empty_backend();
            let mut server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100003],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap();
            server.service.limits = limits;
            (tmp, server)
        }

        impl Listener for turmoil::net::TcpListener {
            type Stream = turmoil::net::TcpStream;
            fn resets(_stream: &Self::Stream) -> std::io::Result<()> {
                Ok(())
            }

            async fn accept(&mut self) -> std::io::Result<(Self::Stream, std::net::SocketAddr)> {
                turmoil::net::TcpListener::accept(self).await
            }
        }

        #[test]
        fn turmoil_serves_null_and_getattr_in_one_process() -> turmoil::Result {
            let (_export, filesystem) = empty_backend();
            let root = filesystem
                .for_client(crate::clients::Client::IN_PROCESS)
                .backend()
                .root_handle_for("/data")
                .unwrap();
            let service = Arc::new(RpcService::new(
                Registry::new(),
                filesystem,
                vec![100003],
                Arc::new(Metrics::new()),
            ));
            let ready = Arc::new(tokio::sync::Notify::new());
            let shutdown = CancellationToken::new();
            let stopped = Arc::new(tokio::sync::Notify::new());
            let mut sim = turmoil::Builder::new()
                .rng_seed(81)
                .simulation_duration(Duration::from_secs(30))
                .build();

            sim.host("server", || {
                let service = Arc::clone(&service);
                let (ready, shutdown, stopped) = (ready.clone(), shutdown.clone(), stopped.clone());
                async move {
                    let listener = turmoil::net::TcpListener::bind("0.0.0.0:2049").await?;
                    ready.notify_one();
                    service
                        .serve_from(listener, shutdown, Arc::new(InFlight::new()))
                        .await;
                    stopped.notify_one();
                    Ok(())
                }
            });
            let (ready, shutdown, stopped) = (ready.clone(), shutdown.clone(), stopped.clone());
            sim.client("client", async move {
                ready.notified().await;
                let mut stream = turmoil::net::TcpStream::connect("server:2049").await?;
                stream.write_all(&null_call(41)).await?;
                let (xid, reply) = reply_of(&mut stream).await.expect("NULL reply");
                assert_eq!(xid, 41);
                // REPLY, MSG_ACCEPTED, empty AUTH_NONE verifier, SUCCESS.
                let expected = [1u32, 0, 0, 0, 0].map(u32::to_be_bytes).concat();
                assert_eq!(&reply[4..], expected);

                // GETATTR reopens the export root by its kernel file handle.
                stream.write_all(&getattr_call(42, &root)).await?;
                assert_eq!(nfs_status(&mut stream).await, Some(0), "GETATTR OK");
                drop(stream);
                shutdown.cancel();
                stopped.notified().await;
                Ok(())
            });
            sim.run()
        }

        /// An NFS NULL call of `xid`, with its record mark.
        fn null_call(xid: u32) -> Vec<u8> {
            let mut call = 0x8000_0028u32.to_be_bytes().to_vec();
            for word in [xid, 0, 2, 100003, 3, 0, 0, 0, 0, 0] {
                call.extend_from_slice(&word.to_be_bytes());
            }
            call
        }

        /// Reads one reply and gives its xid; `None` when the connection
        /// was closed instead.
        async fn reply_xid<S: AsyncRead + Unpin>(client: &mut S) -> Option<u32> {
            let mut reply = [0u8; 28];
            tokio::time::timeout(CEILING, client.read_exact(&mut reply))
                .await
                .expect("a reply, or the end of the connection")
                .ok()?;
            assert_eq!(&reply[..4], &0x8000_0018u32.to_be_bytes(), "one NULL reply");
            Some(u32::from_be_bytes(reply[4..8].try_into().unwrap()))
        }

        /// Whether the server has closed `client`: it reads the end, or
        /// is reset. Waits as long as it takes, up to a ceiling that only
        /// a server that never closes reaches.
        async fn closed<S: AsyncRead + Unpin>(client: &mut S) -> bool {
            let mut rest = Vec::new();
            match tokio::time::timeout(CEILING, client.read_to_end(&mut rest)).await {
                Ok(Ok(_)) | Ok(Err(_)) => true,
                Err(_) => false,
            }
        }

        /// A server serving `limits` on connections the test hands it.
        struct Served {
            accepts: mpsc::UnboundedSender<std::io::Result<DuplexStream>>,
            /// Connections from the address and port the test names.
            from: mpsc::UnboundedSender<(DuplexStream, std::net::SocketAddr)>,
            shutdown: CancellationToken,
            task: tokio::task::JoinHandle<()>,
            in_flight: Arc<InFlight>,
            metrics: Arc<Metrics>,
            /// The export root's handle, for a call that proves a peer.
            root: Vec<u8>,
            _export: tempfile::TempDir,
        }

        async fn served(limits: ConnectionLimits) -> Served {
            let (export, server) = nfs_server(limits).await;
            served_by(export, server)
        }

        fn served_by(export: tempfile::TempDir, server: RpcServer) -> Served {
            let root = server
                .service
                .filesystem
                .for_client(crate::clients::Client::IN_PROCESS)
                .backend()
                .root_handle_for("/data")
                .unwrap();
            let metrics = server.service.metrics.clone();
            let in_flight = Arc::new(InFlight::new());
            let (accepts, script) = mpsc::unbounded_channel();
            let (from, named) = mpsc::unbounded_channel();
            let listener = Addressed {
                scripted: Scripted(script),
                named,
            };
            let shutdown = CancellationToken::new();
            let task = {
                let (shutdown, in_flight) = (shutdown.clone(), in_flight.clone());
                tokio::spawn(async move {
                    server
                        .service
                        .serve_from(listener, shutdown, in_flight)
                        .await
                })
            };
            Served {
                accepts,
                from,
                shutdown,
                task,
                in_flight,
                metrics,
                root,
                _export: export,
            }
        }

        /// [`Scripted`]'s connections, each from an address of its own,
        /// and those from the address and port a test names
        /// ([`Served::connect_from`]): a client that connects again.
        struct Addressed {
            scripted: Scripted,
            named: mpsc::UnboundedReceiver<(DuplexStream, std::net::SocketAddr)>,
        }

        impl Listener for Addressed {
            type Stream = DuplexStream;
            fn resets(_stream: &DuplexStream) -> std::io::Result<()> {
                Ok(())
            }

            fn accept(
                &mut self,
            ) -> impl std::future::Future<
                Output = std::io::Result<(DuplexStream, std::net::SocketAddr)>,
            > + Send {
                async {
                    tokio::select! {
                        next = self.scripted.accept() => next,
                        Some(named) = self.named.recv() => Ok(named),
                    }
                }
            }
        }

        /// An NFS GETATTR call of `xid` for `handle`, with its record mark.
        fn getattr_call(xid: u32, handle: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100003, 3, 1, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            body.extend_from_slice(&(handle.len() as u32).to_be_bytes());
            body.extend_from_slice(handle);
            body.resize(body.len().next_multiple_of(4), 0);
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            call
        }

        /// Reads one reply of any length and gives its NFS status; `None`
        /// when the connection was closed instead.
        async fn nfs_status<S: AsyncRead + Unpin>(client: &mut S) -> Option<u32> {
            let mut mark = [0u8; 4];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut mark)).await;
            read.expect("a reply, or the end of the connection").ok()?;
            let mut body = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut body)).await;
            read.expect("the rest of the reply").ok()?;
            Some(u32::from_be_bytes(body[24..28].try_into().unwrap()))
        }

        impl Served {
            fn connect(&self) -> DuplexStream {
                self.connect_buffered(4096)
            }

            /// A connection whose two directions each buffer `bytes`.
            fn connect_buffered(&self, bytes: usize) -> DuplexStream {
                let (client, server) = tokio::io::duplex(bytes);
                self.accepts.send(Ok(server)).unwrap();
                client
            }

            /// A connection from `peer`, which the test names: the same
            /// address and port as one before it, or not.
            fn connect_from(&self, peer: &str) -> DuplexStream {
                let (client, server) = tokio::io::duplex(4096);
                self.from.send((server, peer.parse().unwrap())).unwrap();
                client
            }

            /// A connection that sends `calls` NULL calls and reads no
            /// reply: once the replies fill what the connection buffers,
            /// the server's write of the next waits on it. Its writer, to
            /// keep it open.
            fn pinned(&self, calls: u32) -> tokio::task::JoinHandle<DuplexStream> {
                let mut client = self.connect_buffered(64);
                tokio::spawn(async move {
                    for xid in 0..calls {
                        if client.write_all(&null_call(xid)).await.is_err() {
                            break;
                        }
                    }
                    client
                })
            }

            async fn stop(self) {
                self.shutdown.cancel();
                tokio::time::timeout(CEILING + crate::rpc::connections::CLOSE_GRACE, self.task)
                    .await
                    .expect("the drain ends")
                    .unwrap();
            }
        }

        const LIMITS: ConnectionLimits = ConnectionLimits {
            max_unproven: 2,
            idle_timeout: Duration::from_secs(60),
            most_in_flight: crate::rpc::connections::MOST_IN_FLIGHT,
            reset_at_end: false,
        };

        /// A record mark claiming 2 GiB closes the connection when it is
        /// read, before anything is allocated or read for it.
        #[tokio::test]
        async fn a_fragment_header_claiming_2_gib_closes_the_connection() {
            let (_export, server) = nfs_server(ConnectionLimits::default()).await;
            let port = server.local_port().unwrap();
            let shutdown = CancellationToken::new();
            let serving = {
                let shutdown = shutdown.clone();
                tokio::spawn(async move { server.serve(shutdown, Arc::new(InFlight::new())).await })
            };

            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client
                .write_all(&0xffff_ffffu32.to_be_bytes())
                .await
                .unwrap();
            client.write_all(b"a few bytes of it").await.unwrap();

            assert!(closed(&mut client).await, "the connection is closed");
            // The listener goes on.
            let mut next = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            next.write_all(&null_call(5)).await.unwrap();
            assert_eq!(reply_xid(&mut next).await, Some(5));
            shutdown.cancel();
            let drained = tokio::time::timeout(CEILING, serving).await;
            drained.expect("the drain ends").unwrap().unwrap();
        }

        /// Small fragments without end close the connection once the
        /// record would pass `limits::MAX_RECORD`: the server takes the
        /// fragments that fit and the mark of the one that does not
        /// (`record::read_record`), and no more.
        ///
        /// The connection is an in-memory one that buffers one fragment,
        /// so what the writer gets written is what the server took and
        /// that buffer, which the test bounds from both sides. It used to
        /// be loopback TCP, bounding what the writer got written before
        /// a write failed: that counts what the kernel's socket buffers
        /// took after the server stopped reading, until the reset came
        /// back, which autotuning lets grow to tcp_wmem's and tcp_rmem's
        /// maxima (4 MiB and 6 MiB on Ubuntu 24.04, 4 MiB and 32 MiB on
        /// 26.04), and it failed once at 4259840 bytes under a parallel
        /// run.
        #[tokio::test]
        async fn a_record_of_endless_small_fragments_closes_the_connection() {
            const FRAGMENT: usize = 64 * 1024;
            let server = served(ConnectionLimits::default()).await;
            let client = server.connect_buffered(FRAGMENT);
            let (mut reader, mut writer) = tokio::io::split(client);
            let writing = tokio::spawn(async move {
                let header = (FRAGMENT as u32).to_be_bytes();
                let fragment = vec![0u8; FRAGMENT];
                let mut written = 0;
                loop {
                    if writer.write_all(&header).await.is_err() {
                        break;
                    }
                    written += header.len();
                    if writer.write_all(&fragment).await.is_err() {
                        break;
                    }
                    written += FRAGMENT;
                }
                written
            });

            assert!(closed(&mut reader).await, "the connection is closed");
            let written = tokio::time::timeout(CEILING, writing)
                .await
                .expect("the close stops the writer")
                .unwrap();
            // The fragments that fit, each with its mark, and the mark of
            // the one that does not: all a record may hold and less than
            // one fragment more.
            let fit = crate::limits::MAX_RECORD / FRAGMENT;
            let took = fit * (4 + FRAGMENT) + 4;
            assert!(
                (took..=took + FRAGMENT).contains(&written),
                "{written} bytes written: the server took {took}, and \
                 the connection buffers {FRAGMENT}"
            );
            server.stop().await;
        }

        /// A connection with no whole request for the idle timeout is
        /// closed, one in the middle of a record as much as one between
        /// records; one that made a request since is not.
        #[tokio::test(start_paused = true)]
        async fn an_idle_connection_is_closed() {
            let server = served(LIMITS).await;
            let mut idle = server.connect();
            let mut begun = server.connect();
            idle.write_all(&null_call(1)).await.unwrap();
            assert_eq!(reply_xid(&mut idle).await, Some(1));
            begun.write_all(&null_call(2)[..10]).await.unwrap();

            tokio::time::sleep(LIMITS.idle_timeout + Duration::from_secs(1)).await;

            assert!(closed(&mut idle).await, "idle between records");
            assert!(closed(&mut begun).await, "idle in a record");
            let mut active = server.connect();
            for xid in 3..6 {
                tokio::time::sleep(LIMITS.idle_timeout - Duration::from_secs(1)).await;
                active.write_all(&null_call(xid)).await.unwrap();
                assert_eq!(reply_xid(&mut active).await, Some(xid));
            }
            server.stop().await;
        }

        /// The reviewer's probe: unproven connections that each keep a
        /// record begun, and finish it just inside the idle timeout, are
        /// still bounded by the limit: past it the oldest is closed at
        /// once, in the middle of its record. The one idle client among
        /// them is closed as well, as the oldest.
        #[tokio::test(start_paused = true)]
        async fn unproven_connections_past_the_limit_close_even_mid_record() {
            let server = served(LIMITS).await;
            let mut idle = server.connect();
            idle.write_all(&null_call(1)).await.unwrap();
            assert_eq!(reply_xid(&mut idle).await, Some(1));
            let mut trickling = Vec::new();
            for _ in 0..40 {
                let mut client = server.connect();
                client.write_all(&null_call(0)[..1]).await.unwrap();
                settle().await;
                trickling.push(client);
            }
            for round in 0..5u32 {
                tokio::time::sleep(LIMITS.idle_timeout - Duration::from_secs(1)).await;
                for (at, client) in trickling.iter_mut().enumerate() {
                    let xid = round * 100 + at as u32;
                    let mut rest = null_call(xid)[1..].to_vec();
                    rest.push(0x80);
                    let wrote = client.write_all(&rest).await.is_ok();
                    let answered = wrote && reply_xid(client).await == Some(xid);
                    assert_eq!(answered, at >= 38, "round {round}, connection {at}");
                }
            }
            assert!(closed(&mut idle).await, "the idle client is closed");
            server.stop().await;
        }

        /// A connection whose peer has proven it may use the server (an
        /// NFS call answered NFS3_OK) is neither counted nor closed for the
        /// limit; unproven ones past it are.
        #[tokio::test(start_paused = true)]
        async fn a_proven_connection_is_not_closed_for_the_limit() {
            let server = served(LIMITS).await;
            let mut proven = server.connect();
            proven
                .write_all(&getattr_call(1, &server.root))
                .await
                .unwrap();
            assert_eq!(nfs_status(&mut proven).await, Some(0), "GETATTR OK");
            let mut others = Vec::new();
            for xid in 2..6 {
                let mut client = server.connect();
                client.write_all(&null_call(xid)).await.unwrap();
                assert_eq!(reply_xid(&mut client).await, Some(xid));
                settle().await;
                others.push(client);
            }
            proven.write_all(&null_call(9)).await.unwrap();
            assert_eq!(reply_xid(&mut proven).await, Some(9), "the proven stays");
            for (at, client) in others.iter_mut().enumerate() {
                assert_eq!(closed_now(client).await, at < 2, "unproven {at}");
            }
            server.stop().await;
        }

        /// A server on a backend whose GETATTR, once it has answered, runs
        /// what the test asks: to tell a connection to close while its
        /// request is being executed.
        async fn faulty_served(
            limits: ConnectionLimits,
        ) -> (
            Served,
            Arc<crate::fsal::faulty::FaultyBackend<crate::fsal::multi_export::InProcess>>,
        ) {
            let unbounded = Arc::new(ConnectionBudget::new(usize::MAX));
            faulty_served_within(limits, unbounded).await
        }

        /// [`faulty_served`], its connections and their requests within
        /// `budget`.
        async fn faulty_served_within(
            limits: ConnectionLimits,
            budget: Arc<ConnectionBudget>,
        ) -> (
            Served,
            Arc<crate::fsal::faulty::FaultyBackend<crate::fsal::multi_export::InProcess>>,
        ) {
            let (export, server, faulty) = faulty_nfs_server(limits).await;
            (served_by(export, server.with_budget(budget)), faulty)
        }

        /// [`nfs_server`] on a backend that fails, holds and runs what a
        /// test asks ([`crate::fsal::faulty::FaultyBackend`]).
        async fn faulty_nfs_server(
            limits: ConnectionLimits,
        ) -> (
            tempfile::TempDir,
            RpcServer,
            Arc<crate::fsal::faulty::FaultyBackend<crate::fsal::multi_export::InProcess>>,
        ) {
            let (export, plain) = nfs_server(limits).await;
            let root = plain
                .service
                .filesystem
                .for_client(crate::clients::Client::IN_PROCESS)
                .backend()
                .root_handle_for("/data")
                .unwrap();
            // Any port, as `empty_backend`'s: a client of a real socket
            // calls from a high one.
            let exports = vec![ExportConfig {
                insecure_ports: true,
                ..ExportConfig::local("/data", 1, export.path().to_path_buf())
            }];
            drop(plain);
            let faulty = Arc::new(crate::fsal::faulty::FaultyBackend::new(
                MultiExportFilesystem::build_from_config(
                    &exports,
                    crate::fsal::HandleKey::for_test(),
                )
                .unwrap()
                .serving(crate::clients::Client::IN_PROCESS),
            ));
            let filesystem: Arc<dyn crate::fsal::multi_export::Served> =
                Arc::new(crate::fsal::multi_export::Everyone(Arc::clone(&faulty)));
            let mut server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100003],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap();
            server.service.limits = limits;
            assert_eq!(
                server
                    .service
                    .filesystem
                    .for_client(crate::clients::Client::IN_PROCESS)
                    .backend()
                    .root_handle_for("/data")
                    .unwrap(),
                root
            );
            (export, server, faulty)
        }

        /// The reviewer's probe of a request executed while its connection
        /// is told to close: shutdown comes while the GETATTR is executed,
        /// and the client, which reads its replies, still gets the reply.
        #[tokio::test(start_paused = true)]
        async fn a_request_executed_at_shutdown_is_answered() {
            let (server, faulty) = faulty_served(LIMITS).await;
            let shutdown = server.shutdown.clone();
            faulty.after_next(crate::fsal::faulty::Op::Getattr, move || shutdown.cancel());
            let mut client = server.connect();
            client
                .write_all(&getattr_call(4, &server.root))
                .await
                .unwrap();
            assert_eq!(nfs_status(&mut client).await, Some(0), "answered");
            assert!(closed(&mut client).await, "then closed");
            server.stop().await;
        }

        /// A connection told to close while the reply of a request that
        /// succeeded is being written, to a client that reads it slowly,
        /// still delivers the reply.
        #[tokio::test(start_paused = true)]
        async fn a_reply_being_written_when_told_to_close_is_delivered() {
            let server = served(LIMITS).await;
            let mut slow = server.connect_buffered(16);
            // A GETATTR that succeeds: its reply, over a hundred bytes,
            // does not fit the 16 the connection buffers.
            within(slow.write_all(&getattr_call(5, &server.root)))
                .await
                .unwrap();
            settle().await;
            server.shutdown.cancel();
            settle().await;
            assert_eq!(nfs_status(&mut slow).await, Some(0), "the reply is whole");
            assert!(closed(&mut slow).await, "then closed");
            server.stop().await;
        }

        /// A connection told to close for the limit while the reply of a
        /// NULL call is being written closes at once: the reply changed
        /// nothing a retransmission would be answered differently for.
        #[tokio::test(start_paused = true)]
        async fn an_unproven_reply_being_written_when_told_to_close_is_dropped() {
            let server = served(LIMITS).await;
            let mut slow = server.connect_buffered(16);
            // Its reply, 32 bytes with its mark, does not fit the 16 the
            // connection buffers.
            within(slow.write_all(&null_call(5))).await.unwrap();
            settle().await;
            let _second = server.connect();
            let _third = server.connect();
            settle().await;
            let closed_for_limit = &server.metrics.server.connections_closed_for_limit_total;
            assert_eq!(
                closed_for_limit.load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            assert_eq!(server.in_flight.load(), 2, "closed with no grace");
            assert_eq!(reply_xid(&mut slow).await, None, "the reply cut short");
            server.stop().await;
        }

        /// The reviewer's probe of the budget's grace: with a budget of
        /// four, twelve connections that take no replies, each told to
        /// close for the next, would have sat out the grace and filled the
        /// budget and its spare places, and a newcomer been refused. An
        /// unproven connection has no grace: each closes at once, and the
        /// newcomer is answered.
        #[tokio::test(start_paused = true)]
        async fn unproven_connections_that_take_no_replies_do_not_fill_the_budget() {
            let (export, server) = nfs_server(LIMITS).await;
            let server = server.with_budget(Arc::new(ConnectionBudget::new(4)));
            let server = served_by(export, server);
            let mut pinned = Vec::new();
            for _ in 0..12 {
                pinned.push(server.pinned(8));
                settle().await;
            }
            let mut newcomer = server.connect();
            newcomer.write_all(&null_call(9)).await.unwrap();
            assert_eq!(reply_xid(&mut newcomer).await, Some(9), "answered");
            let refused = &server.metrics.server.connections_refused_total;
            assert_eq!(refused.load(std::sync::atomic::Ordering::Relaxed), 0);
            drop(pinned);
            server.stop().await;
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// What one connection makes the server hold at most, measured
        /// over 16 of them: with a record of the longest begun, and with
        /// the reply of a READ of the most waiting on a peer that takes
        /// none of it. Each is one record and less than 256 KiB, which
        /// is what `CONNECTION_MEMORY` counts a record at and a request
        /// at: a second copy of either fails this.
        fn what_one_connection_holds_at_most(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(what_one_connection_holds());
        }
        }

        async fn what_one_connection_holds() {
            use crate::limits::{MAX_DATA, MAX_RECORD};
            use crate::test_allocations::live_bytes;
            const N: usize = 16;
            let most = crate::rpc::connections::REQUEST_MEMORY;
            assert_eq!(most, MAX_RECORD + 256 * 1024);
            let server = served(ConnectionLimits::default()).await;

            let before = live_bytes();
            let mut clients = Vec::new();
            for _ in 0..N {
                let mut client = server.connect_buffered(64);
                let header = (MAX_RECORD as u32) | 0x8000_0000;
                within(client.write_all(&header.to_be_bytes()))
                    .await
                    .unwrap();
                clients.push(client);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let begun = usize::try_from(live_bytes() - before).unwrap() / N;
            println!("a begun record: {begun} bytes a connection");
            assert!(begun >= MAX_RECORD && begun <= most, "{begun}");
            let begun_clients = clients;

            // A file of the most a READ returns, and READs of it no one
            // takes the reply of.
            use std::os::unix::fs::PermissionsExt;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(export.join("big"), vec![7u8; MAX_DATA as usize]).unwrap();
            let mut finder = server.connect();
            let file = lookup_in(&mut finder, &server.root, "big").await;
            drop(finder);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let before = live_bytes();
            let mut clients = Vec::new();
            for xid in 0..N as u32 {
                let mut client = server.connect_buffered(64);
                within(client.write_all(&read_call(xid, &file, MAX_DATA)))
                    .await
                    .unwrap();
                clients.push(client);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let reply = usize::try_from(live_bytes() - before).unwrap() / N;
            println!("an untaken READ reply: {reply} bytes a connection");
            assert!(reply >= MAX_DATA as usize && reply <= most, "{reply}");
            server.stop().await;
            drop((clients, begun_clients));
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// The most one connection makes the server hold while a request
        /// of the longest is executed, measured as the process's peak:
        /// WRITE of the most, sent whole and in fragments, READ of the
        /// most, each also at the three lengths below the most that are no
        /// multiple of four, SYMLINK with a target of the most, which is
        /// refused by its claimed length before anything is made of it,
        /// and a READDIR and a READDIRPLUS of a directory of 20,000
        /// entries with the largest counts. Each holds its data once: the
        /// record, the reply a READ's data is read into, or the reply a
        /// listing's entries are written into, with what is read ahead of
        /// the directory. The client streams what it sends and reads,
        /// so that what is measured is the server's. None is more than one
        /// record and 256 KiB: a copy made of a request's data anywhere on
        /// its way fails this. `REQUEST_MEMORY`, which the memory budget
        /// counts for a request in flight, is no less.
        fn what_one_executing_request_holds_at_most(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(what_one_executing_request_holds());
        }
        }

        /// Sends a record of `head` followed by `zeros` zero bytes, 64 KiB
        /// at a time, then reads the reply 64 KiB at a time: its length.
        async fn streamed(client: &mut DuplexStream, head: &[u8], zeros: usize) -> usize {
            let length = (head.len() + zeros) as u32 | 0x8000_0000;
            within(client.write_all(&length.to_be_bytes()))
                .await
                .unwrap();
            within(client.write_all(head)).await.unwrap();
            let chunk = vec![0u8; 64 * 1024];
            let mut left = zeros;
            while left > 0 {
                let now = left.min(chunk.len());
                within(client.write_all(&chunk[..now])).await.unwrap();
                left -= now;
            }
            let mut mark = [0u8; 4];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut mark)).await;
            read.unwrap().unwrap();
            let reply = (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize;
            let mut buffer = vec![0u8; 64 * 1024];
            let mut got = 0;
            while got < reply {
                let now = (reply - got).min(buffer.len());
                let read = tokio::time::timeout(CEILING, client.read_exact(&mut buffer[..now]));
                read.await.unwrap().unwrap();
                got += now;
            }
            reply
        }

        /// [`streamed`], the record sent as fragments of at most 64 KiB:
        /// the head as one, then the zero bytes, the last marked last.
        async fn streamed_in_fragments(
            client: &mut DuplexStream,
            head: &[u8],
            zeros: usize,
        ) -> usize {
            let chunk = vec![0u8; 64 * 1024];
            within(client.write_all(&(head.len() as u32).to_be_bytes()))
                .await
                .unwrap();
            within(client.write_all(head)).await.unwrap();
            let mut left = zeros;
            while left > 0 {
                let now = left.min(chunk.len());
                left -= now;
                let last = if left == 0 { 0x8000_0000 } else { 0 };
                let header = (now as u32 | last).to_be_bytes();
                within(client.write_all(&header)).await.unwrap();
                within(client.write_all(&chunk[..now])).await.unwrap();
            }
            reply_length(client).await
        }

        /// Reads a reply 64 KiB at a time: its length.
        async fn reply_length(client: &mut DuplexStream) -> usize {
            let mut mark = [0u8; 4];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut mark)).await;
            read.unwrap().unwrap();
            let reply = (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize;
            let mut buffer = vec![0u8; 64 * 1024];
            let mut got = 0;
            while got < reply {
                let now = (reply - got).min(buffer.len());
                let read = tokio::time::timeout(CEILING, client.read_exact(&mut buffer[..now]));
                read.await.unwrap().unwrap();
                got += now;
            }
            reply
        }

        /// The words of a call of `proc_` and an opaque handle.
        fn call_head(proc_: u32, handle: &[u8]) -> Vec<u8> {
            let mut head = Vec::new();
            for word in [1u32, 0, 2, 100003, 3, proc_, 0, 0, 0, 0] {
                head.extend_from_slice(&word.to_be_bytes());
            }
            head.extend_from_slice(&(handle.len() as u32).to_be_bytes());
            head.extend_from_slice(handle);
            head.resize(head.len().next_multiple_of(4), 0);
            head
        }

        async fn what_one_executing_request_holds() {
            use crate::limits::MAX_DATA;
            use crate::test_allocations::{live_bytes, peak_bytes, peak_reset};
            use std::os::unix::fs::PermissionsExt;
            let most = crate::rpc::connections::REQUEST_MEMORY;
            let server = served(ConnectionLimits::default()).await;
            let export = server._export.path().to_path_buf();
            std::fs::set_permissions(&export, std::fs::Permissions::from_mode(0o777)).unwrap();
            std::fs::write(export.join("big"), vec![7u8; MAX_DATA as usize]).unwrap();
            std::fs::set_permissions(export.join("big"), std::fs::Permissions::from_mode(0o666))
                .unwrap();
            let mut finder = server.connect();
            let file = lookup_in(&mut finder, &server.root, "big").await;
            drop(finder);
            tokio::time::sleep(Duration::from_secs(1)).await;

            let data = MAX_DATA as usize;
            let write_of = |length: u32| {
                let mut write = call_head(7, &file);
                for word in [0u32, 0, length, 2, length] {
                    write.extend_from_slice(&word.to_be_bytes());
                }
                write
            };
            let read_of = |count: u32| {
                let mut read = call_head(6, &file);
                for word in [0u32, 0, count] {
                    read.extend_from_slice(&word.to_be_bytes());
                }
                read
            };
            let mut symlink = call_head(10, &server.root);
            symlink.extend_from_slice(&1u32.to_be_bytes());
            symlink.extend_from_slice(b"s\0\0\0");
            symlink.extend_from_slice(&[0u8; 24]);
            symlink.extend_from_slice(&MAX_DATA.to_be_bytes());
            // A directory of 20,000 entries, listed with the largest
            // counts there are: from its start, with no verifier.
            let many = export.join("many");
            std::fs::create_dir(&many).unwrap();
            for at in 0..20_000 {
                std::fs::write(many.join(format!("entry-{at:05}")), b"").unwrap();
            }
            let mut finder = server.connect();
            let many = lookup_in(&mut finder, &server.root, "many").await;
            drop(finder);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut readdir = call_head(16, &many);
            readdir.extend_from_slice(&[0u8; 16]);
            readdir.extend_from_slice(&u32::MAX.to_be_bytes());
            let mut readdirplus = call_head(17, &many);
            readdirplus.extend_from_slice(&[0u8; 16]);
            readdirplus.extend_from_slice(&u32::MAX.to_be_bytes());
            readdirplus.extend_from_slice(&u32::MAX.to_be_bytes());

            let mut cases = vec![
                ("WRITE".to_string(), write_of(MAX_DATA), data),
                ("WRITE in fragments".to_string(), write_of(MAX_DATA), data),
                ("READ".to_string(), read_of(MAX_DATA), 0),
                ("SYMLINK".to_string(), symlink, data),
            ];
            // And every length modulo four at the most: XDR pads the data
            // of a WRITE's record and of a READ's reply to a multiple of
            // four, and the padding takes no second copy of either.
            for short in 1..4 {
                let length = MAX_DATA - short;
                let padded = (length as usize).next_multiple_of(4);
                cases.push((format!("WRITE of {length}"), write_of(length), padded));
                cases.push((format!("READ of {length}"), read_of(length), 0));
            }
            let mut held = Vec::new();
            cases.push(("READDIR".to_string(), readdir, 0));
            cases.push(("READDIRPLUS".to_string(), readdirplus, 0));
            let mut replies = Vec::new();
            for (name, head, zeros) in &cases {
                let (name, zeros) = (name.as_str(), *zeros);
                let base = live_bytes();
                peak_reset();
                let mut client = server.connect_buffered(64 * 1024);
                let reply = if name == "WRITE in fragments" {
                    streamed_in_fragments(&mut client, head, zeros).await
                } else {
                    streamed(&mut client, head, zeros).await
                };
                let peak = usize::try_from(peak_bytes() - base).unwrap();
                drop(client);
                tokio::time::sleep(Duration::from_secs(1)).await;
                println!("{name}: {peak} bytes at most, a reply of {reply}");
                held.push((name, peak));
                replies.push((name, reply));
            }
            server.stop().await;
            for (name, peak) in &held {
                assert!(
                    *peak <= most,
                    "{name}: {peak} bytes, more than {most}: {held:?}"
                );
            }
            // Each holds its data once, and no less: the record a WRITE or
            // a SYMLINK came in (a SYMLINK's target is refused by its
            // length, before anything is made of it), sent whole or in
            // fragments, the reply a READ's data is read into, whatever
            // the length is modulo four, and the reply a listing is
            // written into, of the most a reply may be whatever the
            // directory holds, with the 64 KiB read ahead of the
            // directory. (Before: a WRITE three times, a READ four, a
            // listing every entry of the directory.) What is beside it:
            // the connection's own buffers, and a reply's few bytes.
            // `REQUEST_MEMORY` counts no more.
            let once = crate::rpc::connections::REQUEST_MEMORY;
            assert_eq!(once, crate::limits::MAX_RECORD + 256 * 1024);
            for (name, peak) in &held {
                assert!(
                    (data..=once).contains(peak),
                    "{name}: {peak} bytes: {held:?}"
                );
            }
            // The READDIR's reply holds the whole directory (36 bytes an
            // entry), the READDIRPLUS's as much as a reply may.
            let limit = crate::limits::MAX_DIR_REPLY as usize;
            let reply =
                |listing: &str| replies.iter().find(|(name, _)| *name == listing).unwrap().1;
            assert_eq!(reply("READDIR"), 28 + 104 + 2 * 28 + 20_000 * 36);
            let plus = reply("READDIRPLUS");
            assert!(plus <= 28 + limit && plus > 28 + limit - 440, "{plus}");
        }

        /// A LOOKUP of `name` in `dir` on a duplex client: the handle.
        async fn lookup_in(client: &mut DuplexStream, dir: &[u8], name: &str) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [9u32, 0, 2, 100003, 3, 3, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            for field in [dir, name.as_bytes()] {
                body.extend_from_slice(&(field.len() as u32).to_be_bytes());
                body.extend_from_slice(field);
                body.resize(body.len().next_multiple_of(4), 0);
            }
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            within(client.write_all(&call)).await.unwrap();
            let mut mark = [0u8; 4];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut mark)).await;
            read.unwrap().unwrap();
            let mut reply = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut reply)).await;
            read.unwrap().unwrap();
            assert_eq!(&reply[24..28], &[0, 0, 0, 0], "LOOKUP {name}");
            let length = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
            reply[32..32 + length].to_vec()
        }

        /// A READ call of `count` bytes of `file` from its start.
        fn read_call(xid: u32, file: &[u8], count: u32) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100003, 3, 6, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            body.extend_from_slice(&(file.len() as u32).to_be_bytes());
            body.extend_from_slice(file);
            body.resize(body.len().next_multiple_of(4), 0);
            body.extend_from_slice(&0u64.to_be_bytes());
            body.extend_from_slice(&count.to_be_bytes());
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            call
        }

        /// The reviewer's first probe: connections that take no replies,
        /// past the limit of two unproven, are closed when told, their
        /// reply unsent; they do not stay, pinned in a write.
        #[tokio::test(start_paused = true)]
        async fn connections_that_take_no_replies_close_when_told() {
            let server = served(LIMITS).await;
            let writers: Vec<_> = (0..20).map(|_| server.pinned(8)).collect();
            // Until every task waits on its peer or on a timer.
            tokio::time::sleep(crate::rpc::connections::CLOSE_GRACE + Duration::from_secs(1)).await;
            assert_eq!(server.in_flight.load(), 2, "the two newest stay");
            let closed = &server.metrics.server.connections_closed_for_limit_total;
            assert_eq!(closed.load(std::sync::atomic::Ordering::Relaxed), 18);
            drop(writers);
            server.stop().await;
        }

        /// The reviewer's second probe: with connections that take no
        /// replies, a newcomer in the middle of its request is not closed
        /// in their place by the next connections.
        #[tokio::test(start_paused = true)]
        async fn a_newcomer_mid_request_is_not_closed_in_place_of_pinned_ones() {
            let server = served(LIMITS).await;
            let pinned = [server.pinned(8), server.pinned(8)];
            tokio::time::sleep(crate::rpc::connections::CLOSE_GRACE + Duration::from_secs(1)).await;
            let mut midway = server.connect();
            let call = null_call(7);
            midway.write_all(&call[..20]).await.unwrap();
            settle().await;
            for xid in [8, 9, 10] {
                let mut next = server.connect();
                next.write_all(&null_call(xid)).await.unwrap();
                assert_eq!(reply_xid(&mut next).await, Some(xid));
                // A connection told to close for this one, unproven, ends
                // at once: it has no reply to finish writing.
                drop(next);
                settle().await;
            }
            midway.write_all(&call[20..]).await.unwrap();
            assert_eq!(reply_xid(&mut midway).await, Some(7), "not closed midway");
            drop(pinned);
            server.stop().await;
        }

        /// A record too long, one too short, and an idle connection are
        /// each counted.
        #[tokio::test(start_paused = true)]
        async fn closes_for_records_and_idleness_are_counted() {
            use std::sync::atomic::Ordering::Relaxed;
            let server = served(LIMITS).await;
            let counters = &server.metrics.server;
            let mut long = server.connect();
            long.write_all(&0xffff_ffffu32.to_be_bytes()).await.unwrap();
            assert!(closed(&mut long).await);
            let mut short = server.connect();
            short
                .write_all(&0x8000_0001u32.to_be_bytes())
                .await
                .unwrap();
            short.write_all(b"x").await.unwrap();
            assert!(closed(&mut short).await);
            let mut idle = server.connect();
            tokio::time::sleep(LIMITS.idle_timeout + Duration::from_secs(1)).await;
            assert!(closed(&mut idle).await);
            let mut cut = server.connect();
            cut.write_all(&null_call(1)[..10]).await.unwrap();
            drop(cut);
            settle().await;
            assert_eq!(counters.records_too_long_total.load(Relaxed), 1);
            assert_eq!(counters.records_too_short_total.load(Relaxed), 1);
            assert_eq!(counters.connections_idle_closed_total.load(Relaxed), 1);
            assert_eq!(counters.connection_errors_total.load(Relaxed), 1);
            server.stop().await;
        }

        /// A peer that takes none of a reply for `REPLY_STALL`, 30
        /// seconds, is closed, and counted: well before the idle timeout,
        /// which is not what bounds a reply.
        #[tokio::test(start_paused = true)]
        async fn a_reply_not_taken_closes_the_connection() {
            use crate::rpc::connections::REPLY_STALL;
            use std::sync::atomic::Ordering::Relaxed;
            assert_eq!(REPLY_STALL, Duration::from_secs(30));
            let server = served(ConnectionLimits::default()).await;
            let writer = server.pinned(8);
            let timeouts = &server.metrics.server.connections_write_timeout_total;
            tokio::time::sleep(REPLY_STALL - Duration::from_secs(1)).await;
            assert_eq!((server.in_flight.load(), timeouts.load(Relaxed)), (1, 0));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!((server.in_flight.load(), timeouts.load(Relaxed)), (0, 1));
            drop(writer);
            server.stop().await;
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// What 64 unproven connections, the most a listener holds, make
        /// the process hold, measured: each with a record of the most the
        /// server reads begun, about 64 records; each pinned in a reply
        /// after a record of the most, no record at all, only what the
        /// connection buffers, the record's buffer not kept. Ten more
        /// connections than that are closed in both.
        fn what_unproven_connections_hold_is_bounded(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(what_unproven_connections_hold());
        }
        }

        async fn what_unproven_connections_hold() {
            use crate::limits::MAX_RECORD;
            use crate::test_allocations::live_bytes;
            const MOST: usize = crate::rpc::connections::MAX_UNPROVEN_CONNECTIONS;
            let limits = ConnectionLimits::default();

            // Begun records.
            let server = served(limits).await;
            let before = live_bytes();
            let mut clients = Vec::new();
            for _ in 0..MOST + 10 {
                let mut client = server.connect();
                let header = (MAX_RECORD as u32) | 0x8000_0000;
                client.write_all(&header.to_be_bytes()).await.unwrap();
                clients.push(client);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let held = usize::try_from(live_bytes() - before).unwrap();
            println!("{MOST} begun records: {held} bytes held");
            assert_eq!(server.in_flight.load(), MOST);
            assert!(held >= (MOST - 4) * MAX_RECORD, "{held}");
            assert!(
                held <= MOST * (MAX_RECORD + 16 * 1024) + (1 << 20),
                "{held}"
            );
            server.stop().await;
            drop(clients);

            // Pinned after a record of the most.
            let server = served(limits).await;
            let before = live_bytes();
            let mut writers = Vec::new();
            for _ in 0..MOST + 10 {
                let mut client = server.connect_buffered(64 * 1024);
                writers.push(tokio::spawn(async move {
                    // The test's own copy of the record is not kept.
                    let wrote = {
                        let mut big = null_call(1);
                        big.resize(MAX_RECORD + 4, 0);
                        let length = (MAX_RECORD as u32) | 0x8000_0000;
                        big[..4].copy_from_slice(&length.to_be_bytes());
                        client.write_all(&big).await.is_ok()
                    };
                    if wrote {
                        for xid in 2..4000 {
                            if client.write_all(&null_call(xid)).await.is_err() {
                                break;
                            }
                        }
                    }
                    client
                }));
            }
            tokio::time::sleep(crate::rpc::connections::CLOSE_GRACE + Duration::from_secs(1)).await;
            let held = usize::try_from(live_bytes() - before).unwrap();
            println!("{MOST} pinned connections: {held} bytes held");
            assert_eq!(server.in_flight.load(), MOST);
            // What the test's connection buffers each way, here 64 KiB,
            // in buffers that grow by doubling, and a little; no record:
            // at most five times 64 KiB a connection.
            assert!(held <= MOST * 5 * 64 * 1024, "{held}");
            drop(writers);
            server.stop().await;
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// With the descriptor limit low, the budget is reached: a
        /// newcomer is closed, and with every permit of the budget busy
        /// in the backend at once, each connection's own and the shared
        /// ones, the descriptors left are those the budget keeps aside
        /// and, for each request, what the backend opens most for one
        /// (LOOKUP of `..` three directories down): no fewer. And no
        /// more are needed: with all the others taken, each request is
        /// answered with its four, where one that opened a fifth would
        /// fail.
        fn at_the_budget_the_backend_still_opens(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(at_the_budget());
        }
        }

        /// A LOOKUP of `name` in `dir` on `client`: the handle found.
        async fn lookup(client: &mut TcpStream, xid: u32, dir: &[u8], name: &str) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100003, 3, 3, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            for field in [dir, name.as_bytes()] {
                body.extend_from_slice(&(field.len() as u32).to_be_bytes());
                body.extend_from_slice(field);
                body.resize(body.len().next_multiple_of(4), 0);
            }
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            client.write_all(&call).await.unwrap();
            let mut mark = [0u8; 4];
            tokio::time::timeout(CEILING, client.read_exact(&mut mark))
                .await
                .unwrap()
                .unwrap();
            let mut reply = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
            tokio::time::timeout(CEILING, client.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[24..28], &[0, 0, 0, 0], "LOOKUP {name} is NFS3_OK");
            let length = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
            reply[32..32 + length].to_vec()
        }

        async fn at_the_budget() {
            use crate::fsal::faulty::Op;
            use std::os::unix::fs::PermissionsExt;
            // How many connections, and as many shared requests, the
            // budget is made to come to: the fewest a server starts with.
            const EACH: usize = crate::startup::FEWEST_CONNECTIONS;
            let (export, server, faulty) = faulty_nfs_server(ConnectionLimits::default()).await;
            let deep = export.path().join("a/b/c");
            std::fs::create_dir_all(&deep).unwrap();
            for dir in [
                export.path().to_path_buf(),
                export.path().join("a"),
                export.path().join("a/b"),
                deep,
            ] {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let root = server
                .service
                .filesystem
                .for_client(crate::clients::Client::IN_PROCESS)
                .backend()
                .root_handle_for("/data")
                .unwrap();
            let metrics = server.service.metrics.clone();
            let port = server.local_port().unwrap();

            // A limit that leaves `EACH` connections and as many shared
            // requests, soft and hard: the budget raises the soft one to
            // the hard one.
            let open_now = || std::fs::read_dir("/proc/self/fd").unwrap().count() - 1;
            let open = open_now();
            let per_request = crate::fsal::local::DESCRIPTORS_PER_REQUEST;
            let per_connection = 1 + per_request;
            let spare = crate::rpc::connections::SPARE_CONNECTIONS;
            let aside = crate::startup::DESCRIPTOR_HEADROOM + spare * per_connection;
            let limit = open + aside + EACH * per_connection + EACH * per_request;
            let mut was = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `was` is a valid rlimit for getrlimit to fill in.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
            let lowered = libc::rlimit {
                rlim_cur: limit as u64,
                rlim_max: limit as u64,
            };
            // SAFETY: a valid rlimit, lowering this process's limits (root
            // may raise the hard one again); it runs this test alone.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
            let nothing_set = crate::startup::Configured::default();
            let budget = crate::startup::connection_budget(nothing_set, 0, 0, 0)
                .unwrap()
                .0;
            assert_eq!((budget.connections, budget.shared), (EACH, EACH));
            let budget = ConnectionBudget::with_shared(budget.connections, budget.shared);
            let budget = Arc::new(budget);
            let server = server.with_budget(budget.clone());
            let shutdown = CancellationToken::new();
            let serving = {
                let shutdown = shutdown.clone();
                tokio::spawn(async move { server.serve(shutdown, Arc::new(InFlight::new())).await })
            };

            // As many proven connections: none is closed to make room.
            let mut clients = Vec::new();
            for xid in 0..EACH as u32 {
                let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                client.write_all(&getattr_call(xid, &root)).await.unwrap();
                assert_eq!(nfs_status(&mut client).await, Some(0), "GETATTR proves it");
                clients.push(client);
            }
            let mut refused = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert!(
                closed(&mut refused).await,
                "the newcomer is closed (limit {limit}, open at start {open})"
            );
            drop(refused);
            let count = metrics
                .server
                .connections_refused_total
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(count, 1);

            let client = &mut clients[0];
            let a = lookup(client, 10, &root, "a").await;
            let b = lookup(client, 11, &a, "b").await;
            let c = lookup(client, 12, &b, "c").await;
            let up = lookup(client, 13, &c, "..").await;
            assert_eq!(up, b, "the backend opened what it needed");

            // Every permit busy in the backend at once: two LOOKUPs of
            // `..` on each connection, its own and a shared one, each
            // held where it comes to the backend, in the order sent.
            let held = faulty.hold(Op::Lookup);
            let in_flight = 2 * EACH;
            let mut sent = Vec::new();
            for xid in 0..in_flight {
                let at = xid % EACH;
                let call = lookup_call(xid as u32, &c, "..");
                clients[at].write_all(&call).await.unwrap();
                within(held.arrived(xid + 1)).await;
                sent.push(at);
            }
            assert_eq!(budget.shared_free(), (0, EACH), "every permit is busy");

            // What is left of the limit now is what each request may
            // open, and what the budget keeps aside (less this test's
            // own ends of its connections, which a server does not
            // have): the arithmetic left every request its descriptors,
            // and nothing it did not say.
            let free = limit - open_now();
            assert_eq!(
                free,
                in_flight * per_request + aside - EACH,
                "limit {limit}, {open} open at the start, {} now",
                open_now()
            );
            // All of it taken but what one request needs, as when every
            // other request holds the most it may: each in its turn is
            // answered. A request that opened a fifth descriptor would
            // not be.
            let null = || std::fs::File::open("/dev/null").unwrap();
            let taken: Vec<_> = (0..free - per_request).map(|_| null()).collect();
            assert_eq!(limit - open_now(), per_request);
            let answered = |xid: u32, reply: Vec<u8>, what: &str| {
                assert_eq!(&reply[24..28], &[0; 4], "LOOKUP {xid}, {what}");
                let length = u32::from_be_bytes(reply[28..32].try_into().unwrap());
                assert_eq!(&reply[32..32 + length as usize], &b[..], "LOOKUP {xid}");
            };
            for (xid, at) in sent.iter().enumerate() {
                held.let_go(1);
                let (answer, reply) = reply_of(&mut clients[*at]).await.expect("a reply");
                assert_eq!(answer, xid as u32, "in the order they came to the backend");
                answered(answer, reply, "with a request's descriptors left");
            }
            drop(taken);

            // And with what the requests in flight may open left, no
            // more, they are answered when they run at once, again and
            // again.
            held.let_all_go();
            let taken: Vec<_> = (0..free - in_flight * per_request)
                .map(|_| null())
                .collect();
            for round in 0..32u32 {
                for client in &mut clients {
                    for xid in [round, round + 1000] {
                        let call = lookup_call(xid, &c, "..");
                        client.write_all(&call).await.unwrap();
                    }
                }
                for client in &mut clients {
                    for _ in 0..2 {
                        let (xid, reply) = reply_of(client).await.expect("a reply");
                        answered(xid, reply, &format!("round {round}"));
                    }
                }
            }
            drop(taken);

            // SAFETY: as above, the limit as it was.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
            shutdown.cancel();
            drop(clients);
            let drained = tokio::time::timeout(CEILING, serving).await;
            drained.expect("the drain ends").unwrap().unwrap();
        }

        /// A connection of `server` whose peer has proven itself (a
        /// GETATTR of the export's root answered NFS3_OK), each direction
        /// buffering `bytes`.
        async fn proven(server: &Served, bytes: usize) -> DuplexStream {
            let mut client = server.connect_buffered(bytes);
            let call = getattr_call(1000, &server.root);
            within(client.write_all(&call)).await.unwrap();
            assert_eq!(nfs_status(&mut client).await, Some(0), "GETATTR proves it");
            client
        }

        /// Reads one reply of any length: its xid, and all of it; `None`
        /// when the connection was closed instead.
        async fn reply_of<S: AsyncRead + Unpin>(client: &mut S) -> Option<(u32, Vec<u8>)> {
            let mut mark = [0u8; 4];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut mark)).await;
            read.expect("a reply, or the end of the connection").ok()?;
            let mut body = vec![0u8; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
            let read = tokio::time::timeout(CEILING, client.read_exact(&mut body)).await;
            read.expect("the rest of the reply").ok()?;
            Some((u32::from_be_bytes(body[..4].try_into().unwrap()), body))
        }

        /// The xids of the next `count` replies, in order of xid.
        async fn xids_of<S: AsyncRead + Unpin>(client: &mut S, count: usize) -> Vec<u32> {
            let mut xids = Vec::new();
            for _ in 0..count {
                xids.push(reply_of(client).await.expect("a reply").0);
            }
            xids.sort();
            xids
        }

        /// What `wait` waits for, within the ceiling only a server that
        /// does not do it reaches: a reply, and as much a request sent
        /// on a connection that buffers less than the request, which
        /// goes no further than the server reads.
        async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
            tokio::time::timeout(CEILING, wait).await.expect("in time")
        }

        /// How many of two GETATTRs, sent one behind the other on one
        /// connection, are in the backend before either is answered, and
        /// the most the server says a connection has had in flight. The
        /// backend holds each until the test lets it go, which it does
        /// once both are there, or once the second has not come within
        /// the ceiling (in paused time: at once, when nothing is left to
        /// run). Both are answered in the end.
        async fn in_the_backend_at_once(
            limits: ConnectionLimits,
            proven_first: bool,
        ) -> (usize, u64) {
            let (server, faulty) = faulty_served(limits).await;
            let mut client = if proven_first {
                proven(&server, 4096).await
            } else {
                server.connect()
            };
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            for xid in [2, 3] {
                let call = getattr_call(xid, &server.root);
                within(client.write_all(&call)).await.unwrap();
            }
            let _ = tokio::time::timeout(CEILING, held.arrived(2)).await;
            let at_once = held.arrived_now();
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 2).await, [2, 3]);
            let most = &server.metrics.server.connection_requests_in_flight_most;
            let most = most.load(std::sync::atomic::Ordering::Relaxed);
            server.stop().await;
            (at_once, most)
        }

        /// Two requests of one proven connection overlap: the backend,
        /// which holds the first until the second has reached it, gets
        /// both. Served one request at a time, the second never reaches
        /// it while the first is held.
        #[tokio::test(start_paused = true)]
        async fn requests_of_a_proven_connection_are_executed_at_once() {
            assert_eq!(LIMITS.most_in_flight, 16);
            assert_eq!(in_the_backend_at_once(LIMITS, true).await, (2, 2));
            let one_at_a_time = ConnectionLimits {
                most_in_flight: 1,
                ..LIMITS
            };
            assert_eq!(in_the_backend_at_once(one_at_a_time, true).await, (1, 1));
        }

        /// A connection whose peer has proven nothing has one request at
        /// a time: its second is not executed before its first is
        /// answered, whatever a proven connection may have in flight.
        #[tokio::test(start_paused = true)]
        async fn an_unproven_connection_has_one_request_at_a_time() {
            assert_eq!(in_the_backend_at_once(LIMITS, false).await, (1, 1));
        }

        /// The replies of requests executed at once arrive whole, each
        /// once, whatever their sizes and the order they finish in: 96
        /// READs of files of one byte to the most a READ returns, sent
        /// in one go on a connection that buffers 64 KiB, each answered
        /// with its own file's bytes.
        #[tokio::test]
        async fn replies_of_requests_executed_at_once_arrive_whole_each_once() {
            use crate::limits::MAX_DATA;
            use std::os::unix::fs::PermissionsExt;
            const CALLS: u32 = 96;
            let server = served(LIMITS).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            let sizes = [1, 3, 4, 1000, 4096, 65_537, 300_000, MAX_DATA as usize];
            let mut client = proven(&server, 64 * 1024).await;
            let mut files = Vec::new();
            for (at, size) in sizes.iter().enumerate() {
                let name = format!("file{at}");
                std::fs::write(export.join(&name), vec![at as u8 + 1; *size]).unwrap();
                files.push(lookup_in(&mut client, &server.root, &name).await);
            }
            let calls: Vec<u8> = (0..CALLS)
                .flat_map(|xid| read_call(xid, &files[xid as usize % files.len()], MAX_DATA))
                .collect();
            let (mut reader, mut writer) = tokio::io::split(client);
            let sending = tokio::spawn(async move {
                writer.write_all(&calls).await.unwrap();
                writer
            });
            let mut answered = std::collections::BTreeSet::new();
            for _ in 0..CALLS {
                let (xid, reply) = reply_of(&mut reader).await.expect("a reply");
                assert!(answered.insert(xid), "xid {xid} answered twice");
                let at = xid as usize % files.len();
                // The reply's header, NFS3_OK, the file's attributes,
                // `count` and `eof`, then the data: its length, its
                // bytes and their padding.
                assert_eq!(&reply[24..28], &[0; 4], "READ {xid}");
                let length = u32::from_be_bytes(reply[124..128].try_into().unwrap()) as usize;
                assert_eq!(length, sizes[at], "READ {xid}");
                assert_eq!(reply.len(), 128 + length.next_multiple_of(4), "READ {xid}");
                let data = &reply[128..128 + length];
                assert!(data.iter().all(|byte| *byte == at as u8 + 1), "READ {xid}");
            }
            assert_eq!(answered.len(), CALLS as usize);
            within(sending).await.unwrap();
            server.stop().await;
        }

        /// A proven peer that sends more requests than a connection may
        /// have in flight, and takes no reply: as many as it may have are
        /// executed and no more, the next record is not read, and each
        /// holds its permit. Once the peer has taken none of a reply for
        /// `REPLY_STALL` the connection is closed, and every permit is
        /// back.
        #[tokio::test(start_paused = true)]
        async fn a_peer_that_takes_no_replies_has_no_more_in_flight_than_it_may() {
            use crate::rpc::connections::{MOST_IN_FLIGHT, REPLY_STALL};
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::Ordering::Relaxed;
            const SHARED: usize = 2 * MOST_IN_FLIGHT;
            let (export, server) = nfs_server(ConnectionLimits::default()).await;
            let budget = Arc::new(ConnectionBudget::with_shared(8, SHARED));
            let server = served_by(export, server.with_budget(budget.clone()));
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(export.join("data"), vec![7u8; 8192]).unwrap();
            // What the connection buffers, 64 bytes, holds no reply.
            let mut client = proven(&server, 64).await;
            let file = lookup_in(&mut client, &server.root, "data").await;

            let calls: Vec<u8> = (0..3 * MOST_IN_FLIGHT as u32)
                .flat_map(|xid| read_call(xid, &file, 8192))
                .collect();
            let sending = tokio::spawn(async move {
                let _ = client.write_all(&calls).await;
                client
            });
            let executed = &server.metrics.nfs_ops.read;
            let counters = &server.metrics.server;
            let stalled = &counters.connections_write_timeout_total;
            for after in [Duration::from_secs(1), REPLY_STALL - Duration::from_secs(2)] {
                tokio::time::sleep(after).await;
                assert_eq!(server.in_flight.requests(), MOST_IN_FLIGHT);
                assert_eq!(counters.requests_in_flight.load(Relaxed), 16);
                assert_eq!(executed.load(Relaxed), MOST_IN_FLIGHT as u64);
                let free = SHARED - (MOST_IN_FLIGHT - 1);
                assert_eq!(budget.shared_free(), (free, SHARED), "its own, and shared");
                assert_eq!((server.in_flight.load(), stalled.load(Relaxed)), (1, 0));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(server.in_flight.load(), 0, "closed");
            assert_eq!(stalled.load(Relaxed), 1);
            assert_eq!(server.in_flight.requests(), 0);
            assert_eq!(
                budget.shared_free(),
                (SHARED, SHARED),
                "every permit is back"
            );
            let most = (
                counters.requests_in_flight.load(Relaxed),
                counters.requests_in_flight_most.load(Relaxed),
                counters.connection_requests_in_flight_most.load(Relaxed),
            );
            assert_eq!(most, (0, 16, 16), "in flight now, and the most");
            assert_eq!(
                executed.load(Relaxed),
                MOST_IN_FLIGHT as u64,
                "no more read"
            );
            let mut client = within(sending).await.unwrap();
            assert!(closed(&mut client).await);
            server.stop().await;
        }

        /// The stall time starts again with each write that takes some
        /// of a reply. Held on an in-memory pipe that takes 64 bytes
        /// whenever its peer has read as many: a reply read 64 bytes at
        /// a time, each just within `REPLY_STALL`, arrives whole though
        /// it takes many times as long, and its connection is not closed
        /// for it. No TCP socket takes in such steps: one takes again
        /// only when a third of its send buffer is free (`REPLY_STALL`
        /// says how), and a peer as slow as this one is closed there.
        #[tokio::test(start_paused = true)]
        async fn the_stall_time_starts_again_with_each_write_that_takes_some() {
            use crate::rpc::connections::REPLY_STALL;
            use std::os::unix::fs::PermissionsExt;
            let server = served(ConnectionLimits::default()).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(export.join("data"), vec![7u8; 1024]).unwrap();
            let mut client = proven(&server, 64).await;
            let file = lookup_in(&mut client, &server.root, "data").await;
            within(client.write_all(&read_call(5, &file, 1024)))
                .await
                .unwrap();
            // 64 bytes of it at a time, each just within the time: the
            // whole takes several times `REPLY_STALL`.
            let mut reply = vec![0u8; 4 + 128 + 1024];
            for part in reply.chunks_mut(64) {
                tokio::time::sleep(REPLY_STALL - Duration::from_secs(1)).await;
                within(client.read_exact(part)).await.expect("more of it");
            }
            assert_eq!(
                &reply[..4],
                &0x8000_0480u32.to_be_bytes(),
                "the whole reply"
            );
            assert_eq!(&reply[4..8], &5u32.to_be_bytes());
            let stalled = &server.metrics.server.connections_write_timeout_total;
            assert_eq!(stalled.load(std::sync::atomic::Ordering::Relaxed), 0);
            server.stop().await;
        }

        /// With every shared permit held by a connection that takes no
        /// replies, another proven connection is still served: one
        /// request at a time, with the permit of its own.
        #[tokio::test(start_paused = true)]
        async fn with_every_shared_permit_held_a_connection_still_has_its_own() {
            use crate::fsal::faulty::Op;
            use std::os::unix::fs::PermissionsExt;
            let budget = Arc::new(ConnectionBudget::with_shared(8, 3));
            let (server, faulty) = faulty_served_within(LIMITS, budget.clone()).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(export.join("data"), vec![7u8; 8192]).unwrap();
            let mut pinned = proven(&server, 64).await;
            let file = lookup_in(&mut pinned, &server.root, "data").await;
            let mut other = proven(&server, 4096).await;

            let calls: Vec<u8> = (0..8).flat_map(|xid| read_call(xid, &file, 8192)).collect();
            let sending = tokio::spawn(async move {
                let _ = pinned.write_all(&calls).await;
                pinned
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(budget.shared_free(), (0, 3), "all held");
            assert_eq!(server.in_flight.requests(), 4, "its own and the three");

            let held = faulty.hold(Op::Getattr);
            for xid in [2, 3] {
                let call = getattr_call(xid, &server.root);
                within(other.write_all(&call)).await.unwrap();
            }
            let _ = tokio::time::timeout(CEILING, held.arrived(2)).await;
            assert_eq!(held.arrived_now(), 1, "one at a time");
            held.let_all_go();
            assert_eq!(xids_of(&mut other, 2).await, [2, 3], "and both answered");
            drop(sending);
            server.stop().await;
        }

        /// An NFS LOOKUP call of `xid` for `name` in `dir`, with its
        /// record mark.
        fn lookup_call(xid: u32, dir: &[u8], name: &str) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100003, 3, 3, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            for field in [dir, name.as_bytes()] {
                body.extend_from_slice(&(field.len() as u32).to_be_bytes());
                body.extend_from_slice(field);
                body.resize(body.len().next_multiple_of(4), 0);
            }
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            call
        }

        /// Requests being executed when the connection is told to close
        /// run to their end, and the reply of each that succeeded is
        /// written: as many replies as requests succeeded. The reply of
        /// one that failed, which changed nothing, is not written, and
        /// does not keep the others from being.
        #[tokio::test(start_paused = true)]
        async fn requests_executed_at_shutdown_are_each_answered() {
            use crate::fsal::faulty::Op;
            use std::os::unix::fs::PermissionsExt;
            let (server, faulty) = faulty_served(LIMITS).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut client = proven(&server, 4096).await;
            // A LOOKUP of a name that is not there, held where it looks
            // the name up; then GETATTRs, held as well.
            let missing = faulty.hold(Op::Lookup);
            let call = lookup_call(2, &server.root, "missing");
            within(client.write_all(&call)).await.unwrap();
            within(missing.arrived(1)).await;
            let held = faulty.hold(Op::Getattr);
            for xid in [1, 3, 4] {
                let call = getattr_call(xid, &server.root);
                within(client.write_all(&call)).await.unwrap();
            }
            within(held.arrived(3)).await;
            server.shutdown.cancel();
            settle().await;
            assert_eq!(server.in_flight.requests(), 4);
            // The LOOKUP ends first, answered NFS3ERR_NOENT: not written.
            missing.let_all_go();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(server.in_flight.requests(), 3);
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 3).await, [1, 3, 4]);
            assert!(
                closed(&mut client).await,
                "then closed, with no fourth reply"
            );
            assert_eq!(server.in_flight.requests(), 0);
            server.stop().await;
        }

        /// A connection told to close while it writes a reply that
        /// changed nothing, with another request still being executed:
        /// the reply is finished, since nothing could follow one cut
        /// short, and the other's, which succeeded, is written behind it.
        #[tokio::test(start_paused = true)]
        async fn a_reply_being_written_at_the_close_is_finished_for_those_behind_it() {
            let (server, faulty) = faulty_served(LIMITS).await;
            // The reply to a NULL call, 32 bytes with its mark, does not
            // fit the 16 the connection buffers.
            let mut client = proven(&server, 16).await;
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            let call = getattr_call(1, &server.root);
            within(client.write_all(&call)).await.unwrap();
            within(held.arrived(1)).await;
            within(client.write_all(&null_call(2))).await.unwrap();
            settle().await;
            server.shutdown.cancel();
            settle().await;
            assert_eq!(reply_xid(&mut client).await, Some(2), "finished");
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 1).await, [1], "and the one behind it");
            assert!(closed(&mut client).await);
            server.stop().await;
        }

        /// A request read whole that waits for a permit when its
        /// connection is told to close is not executed; the one being
        /// executed is answered.
        #[tokio::test(start_paused = true)]
        async fn a_request_read_and_not_begun_when_told_to_close_is_not_executed() {
            let budget = Arc::new(ConnectionBudget::with_shared(8, 0));
            let (server, faulty) = faulty_served_within(LIMITS, budget).await;
            let mut client = proven(&server, 4096).await;
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            for xid in [1, 2] {
                let call = getattr_call(xid, &server.root);
                within(client.write_all(&call)).await.unwrap();
            }
            within(held.arrived(1)).await;
            // The second is read, and waits: no permit is free.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(server.in_flight.requests(), 1);
            server.shutdown.cancel();
            settle().await;
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 1).await, [1]);
            assert!(closed(&mut client).await, "and no second reply");
            assert_eq!(held.arrived_now(), 1, "the second was not executed");
            server.stop().await;
        }

        /// A request in flight for longer than the idle timeout does not
        /// close its connection: the time runs from its reply.
        #[tokio::test(start_paused = true)]
        async fn a_request_in_flight_past_the_idle_timeout_keeps_its_connection() {
            use std::sync::atomic::Ordering::Relaxed;
            let (server, faulty) = faulty_served(LIMITS).await;
            let mut client = proven(&server, 4096).await;
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            let call = getattr_call(4, &server.root);
            within(client.write_all(&call)).await.unwrap();
            within(held.arrived(1)).await;
            tokio::time::sleep(3 * LIMITS.idle_timeout).await;
            let idle_closed = &server.metrics.server.connections_idle_closed_total;
            assert_eq!(idle_closed.load(Relaxed), 0);
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 1).await, [4], "answered, however late");
            // Idle from then: open just short of the timeout, closed past it.
            tokio::time::sleep(LIMITS.idle_timeout - Duration::from_secs(1)).await;
            assert_eq!((server.in_flight.load(), idle_closed.load(Relaxed)), (1, 0));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(closed(&mut client).await);
            assert_eq!(idle_closed.load(Relaxed), 1);
            server.stop().await;
        }

        /// `client`, the one connection of `server`, answered just now:
        /// still open just short of the idle timeout from now, closed for
        /// idleness just past it.
        async fn idle_from_now(server: &Served, client: &mut DuplexStream) {
            use std::sync::atomic::Ordering::Relaxed;
            let idle_closed = &server.metrics.server.connections_idle_closed_total;
            tokio::time::sleep(LIMITS.idle_timeout - Duration::from_secs(1)).await;
            let open = (server.in_flight.load(), idle_closed.load(Relaxed));
            assert_eq!(open, (1, 0), "open just short of the timeout");
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(closed(client).await, "closed just past it");
            assert_eq!(idle_closed.load(Relaxed), 1);
        }

        /// The reader's wait begins with a request in flight, which is
        /// answered half a timeout later: when the wait's timer runs out
        /// the connection has been idle for only half of it, and it is
        /// closed a timeout after the reply, not earlier.
        #[tokio::test(start_paused = true)]
        async fn the_idle_time_runs_from_the_reply_not_from_the_wait() {
            let (server, faulty) = faulty_served(LIMITS).await;
            let mut client = proven(&server, 4096).await;
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            within(client.write_all(&getattr_call(4, &server.root)))
                .await
                .unwrap();
            within(held.arrived(1)).await;
            tokio::time::sleep(LIMITS.idle_timeout / 2).await;
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 1).await, [4]);
            idle_from_now(&server, &mut client).await;
            server.stop().await;
        }

        /// A request that arrives just before the idle timeout runs out
        /// starts the time again from its reply.
        #[tokio::test(start_paused = true)]
        async fn a_request_just_before_the_timeout_starts_it_again() {
            let server = served(LIMITS).await;
            let mut client = proven(&server, 4096).await;
            tokio::time::sleep(LIMITS.idle_timeout - Duration::from_millis(10)).await;
            within(client.write_all(&null_call(5))).await.unwrap();
            assert_eq!(reply_xid(&mut client).await, Some(5));
            idle_from_now(&server, &mut client).await;
            server.stop().await;
        }

        /// With several requests in flight the time runs from the last
        /// reply, not from the first.
        #[tokio::test(start_paused = true)]
        async fn with_several_in_flight_the_last_reply_starts_the_time() {
            let (server, faulty) = faulty_served(LIMITS).await;
            let mut client = proven(&server, 4096).await;
            let held = faulty.hold(crate::fsal::faulty::Op::Getattr);
            for xid in 1..=4 {
                within(client.write_all(&getattr_call(xid, &server.root)))
                    .await
                    .unwrap();
            }
            within(held.arrived(4)).await;
            held.let_go(3);
            assert_eq!(xids_of(&mut client, 3).await.len(), 3);
            tokio::time::sleep(LIMITS.idle_timeout / 2).await;
            held.let_go(1);
            assert_eq!(xids_of(&mut client, 1).await.len(), 1);
            idle_from_now(&server, &mut client).await;
            server.stop().await;
        }

        /// How many times a future's waker was woken.
        struct Wakes(std::sync::atomic::AtomicUsize);

        impl std::task::Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        /// The reader's idle wait is not woken by replies: neither by
        /// many requests in flight answered one after another, nor by
        /// requests made one at a time, each in a wait of its own as the
        /// reader makes them. Each wake would be one more run of the
        /// connection's task, to no end. The wait is polled after each
        /// reply, as the connection's task is: its reader and writer are
        /// one task, so whatever wakes the writer polls the wait too, and
        /// it is the wakes, not the polls, that a reply must not add.
        ///
        /// The wait of before (the count waited on, then the timer) was
        /// woken by every reply: 32 here.
        #[tokio::test(start_paused = true)]
        async fn replies_do_not_wake_the_idle_wait() {
            use std::future::Future;
            const REPLIES: usize = 16;
            let requests = Requests::new(Arc::new(InFlight::new()), Arc::new(Metrics::new()));
            let wakes = Arc::new(Wakes(Default::default()));
            let waker = std::task::Waker::from(Arc::clone(&wakes));
            let mut cx = std::task::Context::from_waker(&waker);

            let running: Vec<_> = (0..REPLIES).map(|_| requests.begin()).collect();
            let mut wait = std::pin::pin!(requests.idle_for(LIMITS.idle_timeout));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
            for reply in running {
                drop(reply);
                assert!(wait.as_mut().poll(&mut cx).is_pending());
            }
            for _ in 0..REPLIES {
                let reply = requests.begin();
                let mut wait = std::pin::pin!(requests.idle_for(LIMITS.idle_timeout));
                assert!(wait.as_mut().poll(&mut cx).is_pending());
                drop(reply);
                assert!(wait.as_mut().poll(&mut cx).is_pending());
            }

            let woken = wakes.0.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(woken, 0, "woken {woken} times by {} replies", 2 * REPLIES);
        }

        /// An NFS MKDIR call of `xid` for `name` in `dir`, no attribute
        /// set, with its record mark.
        fn mkdir_call(xid: u32, dir: &[u8], name: &str) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100003, 3, 9, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            for field in [dir, name.as_bytes()] {
                body.extend_from_slice(&(field.len() as u32).to_be_bytes());
                body.extend_from_slice(field);
                body.resize(body.len().next_multiple_of(4), 0);
            }
            // `sattr3`: none of its six set.
            body.extend_from_slice(&[0u8; 24]);
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            call
        }

        /// The NFS status of a whole reply.
        fn status_of(reply: &[u8]) -> u32 {
            u32::from_be_bytes(reply[24..28].try_into().unwrap())
        }

        /// A server whose export anyone may make directories in, on a
        /// backend that holds what the test asks.
        async fn writable_faulty_served() -> (
            Served,
            Arc<crate::fsal::faulty::FaultyBackend<crate::fsal::multi_export::InProcess>>,
        ) {
            use std::os::unix::fs::PermissionsExt;
            let limits = ConnectionLimits {
                idle_timeout: 4 * crate::rpc::reply_cache::KEPT_FOR,
                ..LIMITS
            };
            let (server, faulty) = faulty_served(limits).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o777)).unwrap();
            (server, faulty)
        }

        /// Waits until the reply cache keeps `entries` replies: the reply
        /// of a request whose connection is gone is made, and kept, with
        /// no one to read it. In paused time the clock stands still while
        /// the backend works (tokio holds it for `spawn_blocking`).
        async fn kept(metrics: &Metrics, entries: u64) {
            use std::sync::atomic::Ordering::Relaxed;
            within(async {
                while metrics.server.reply_cache_entries.load(Relaxed) < entries {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
        }

        /// A retransmission on the connection of its original: dropped
        /// while the original is in flight (executed once, answered
        /// once); answered with the reply kept, byte for byte and
        /// unexecuted, for 120 seconds from when the reply was made, its
        /// answers from the cache not extending that; executed again
        /// after. An idempotent call is executed each time it comes, and
        /// a call refused before its procedure keeps nothing.
        #[tokio::test(start_paused = true)]
        async fn a_retransmission_on_its_connection_is_answered_with_the_reply_kept() {
            use crate::fsal::faulty::Op;
            use crate::rpc::reply_cache::KEPT_FOR;
            use std::sync::atomic::Ordering::Relaxed;
            let (server, faulty) = writable_faulty_served().await;
            let mut client = proven(&server, 4096).await;
            let executed = &server.metrics.nfs_ops.mkdir;
            let counters = &server.metrics.server;
            let mkdir = mkdir_call(7, &server.root, "made");
            let getattr = |xid: u32| getattr_call(xid, &server.root);

            // The original, held in the backend, and its copy behind it:
            // a GETATTR behind both is answered, so the copy was read.
            let held = faulty.hold(Op::Mkdir);
            within(client.write_all(&mkdir)).await.unwrap();
            within(held.arrived(1)).await;
            within(client.write_all(&mkdir)).await.unwrap();
            within(client.write_all(&getattr(8))).await.unwrap();
            assert_eq!(xids_of(&mut client, 1).await, [8]);
            assert_eq!((held.arrived_now(), executed.load(Relaxed)), (1, 1));
            assert_eq!(
                counters.reply_cache_dropped_in_flight_total.load(Relaxed),
                1
            );
            held.let_all_go();
            let (xid, made) = reply_of(&mut client).await.unwrap();
            assert_eq!((xid, status_of(&made)), (7, 0), "answered once, NFS3_OK");
            assert_eq!(counters.reply_cache_entries.load(Relaxed), 1);

            // Its copies, at once and until 120 seconds after, are
            // answered with that reply, and nothing is executed.
            for after in [Duration::ZERO, KEPT_FOR - Duration::from_secs(1)] {
                tokio::time::sleep(after).await;
                within(client.write_all(&mkdir)).await.unwrap();
                let (_, again) = reply_of(&mut client).await.unwrap();
                assert_eq!(again, made, "the reply kept");
            }
            assert_eq!(executed.load(Relaxed), 1);
            assert_eq!(counters.reply_cache_answered_total.load(Relaxed), 2);

            // 120 seconds after it was made it is forgotten, though it
            // answered a copy a second before: the next is executed, and
            // finds the directory there.
            tokio::time::sleep(Duration::from_secs(1)).await;
            within(client.write_all(&mkdir)).await.unwrap();
            let (xid, reply) = reply_of(&mut client).await.unwrap();
            assert_eq!((xid, status_of(&reply)), (7, 17), "NFS3ERR_EXIST");
            assert_eq!(executed.load(Relaxed), 2);
            // That reply, a failure, is kept as well.
            within(client.write_all(&mkdir)).await.unwrap();
            let (_, again) = reply_of(&mut client).await.unwrap();
            assert_eq!(again, reply);
            assert_eq!(executed.load(Relaxed), 2);
            assert_eq!(counters.reply_cache_entries.load(Relaxed), 1);

            // An idempotent call sent twice is executed twice.
            let held = faulty.hold(Op::Getattr);
            within(client.write_all(&getattr(11))).await.unwrap();
            within(client.write_all(&getattr(11))).await.unwrap();
            within(held.arrived(2)).await;
            held.let_all_go();
            assert_eq!(xids_of(&mut client, 2).await, [11, 11]);

            // A MKDIR cut short after its directory's handle is garbage,
            // each time it comes: nothing was executed, nothing is kept.
            let mut cut = mkdir_call(12, &server.root, "cut");
            cut.truncate(4 + 40 + 4 + server.root.len().next_multiple_of(4));
            let length = (cut.len() as u32 - 4) | 0x8000_0000;
            cut[..4].copy_from_slice(&length.to_be_bytes());
            for _ in 0..2 {
                within(client.write_all(&cut)).await.unwrap();
                let (xid, reply) = reply_of(&mut client).await.unwrap();
                let accept_stat = u32::from_be_bytes(reply[20..24].try_into().unwrap());
                assert_eq!((xid, accept_stat), (12, 4), "GARBAGE_ARGS");
            }
            assert_eq!(counters.reply_cache_entries.load(Relaxed), 1);
            server.stop().await;
        }

        /// The reply to a request whose connection died before it was
        /// written answers the copy the client sends on its next
        /// connection, from the same address and port; from another port
        /// of the address, or another address, the same call is another
        /// client's, and executed. A copy of a request still in flight on
        /// a connection that has died is dropped, as nfsd drops it, and
        /// the next is answered from the cache.
        #[tokio::test(start_paused = true)]
        async fn a_retransmission_on_the_next_connection_is_answered_with_the_reply_kept() {
            use crate::fsal::faulty::Op;
            use std::sync::atomic::Ordering::Relaxed;
            let (server, faulty) = writable_faulty_served().await;
            let executed = &server.metrics.nfs_ops.mkdir;
            let counters = &server.metrics.server;
            let (client, other_port, other_address) =
                ("127.9.0.1:800", "127.9.0.1:801", "127.9.0.2:800");
            let mkdir = mkdir_call(7, &server.root, "made");

            // Executed while its connection dies.
            let held = faulty.hold(Op::Mkdir);
            let mut first = server.connect_from(client);
            within(first.write_all(&mkdir)).await.unwrap();
            within(held.arrived(1)).await;
            drop(first);
            held.let_all_go();
            kept(&server.metrics, 1).await;

            // Its copy, on the client's next connection.
            let mut next = server.connect_from(client);
            within(next.write_all(&mkdir)).await.unwrap();
            let (xid, reply) = reply_of(&mut next).await.unwrap();
            assert_eq!((xid, status_of(&reply)), (7, 0), "the reply kept");
            assert_eq!(executed.load(Relaxed), 1);

            // The same call from elsewhere is executed.
            for elsewhere in [other_port, other_address] {
                let mut connection = server.connect_from(elsewhere);
                within(connection.write_all(&mkdir)).await.unwrap();
                let (_, reply) = reply_of(&mut connection).await.unwrap();
                assert_eq!(status_of(&reply), 17, "{elsewhere}: NFS3ERR_EXIST");
            }
            assert_eq!(executed.load(Relaxed), 3);

            // A request in flight on a connection that dies: its copy on
            // the next is dropped; once the original is answered (to no
            // one), the copy after is answered from the cache.
            let second = mkdir_call(20, &server.root, "second");
            let held = faulty.hold(Op::Mkdir);
            let mut dying = server.connect_from(client);
            within(dying.write_all(&second)).await.unwrap();
            within(held.arrived(1)).await;
            drop(dying);
            let mut next = server.connect_from(client);
            within(next.write_all(&second)).await.unwrap();
            within(next.write_all(&getattr_call(21, &server.root)))
                .await
                .unwrap();
            assert_eq!(xids_of(&mut next, 1).await, [21], "the copy dropped");
            assert_eq!(
                counters.reply_cache_dropped_in_flight_total.load(Relaxed),
                1
            );
            held.let_all_go();
            // One for each request executed: this is the fourth.
            kept(&server.metrics, 4).await;
            within(next.write_all(&second)).await.unwrap();
            let (xid, reply) = reply_of(&mut next).await.unwrap();
            assert_eq!((xid, status_of(&reply)), (20, 0), "the reply kept");
            assert_eq!(executed.load(Relaxed), 4);
            assert_eq!(counters.reply_cache_answered_total.load(Relaxed), 2);
            server.stop().await;
        }

        /// A retransmission dropped, unanswered, starts its connection's
        /// idle time again from when it came, though no request of that
        /// connection ended then: the record was whole, and the reader
        /// waits anew. (Its original is in flight on the client's
        /// connection before, which is busy and not closed for idleness.)
        #[tokio::test(start_paused = true)]
        async fn a_retransmission_dropped_starts_the_time_again() {
            use crate::fsal::faulty::Op;
            use std::sync::atomic::Ordering::Relaxed;
            let (server, faulty) = faulty_served(LIMITS).await;
            let counters = &server.metrics.server;
            let mkdir = mkdir_call(7, &server.root, "made");
            let held = faulty.hold(Op::Mkdir);
            let mut first = server.connect_from("127.9.0.1:800");
            within(first.write_all(&mkdir)).await.unwrap();
            within(held.arrived(1)).await;
            let mut next = server.connect_from("127.9.0.1:800");
            tokio::time::sleep(LIMITS.idle_timeout - Duration::from_millis(10)).await;
            within(next.write_all(&mkdir)).await.unwrap();
            tokio::time::sleep(LIMITS.idle_timeout - Duration::from_secs(1)).await;
            let idle_closed = || counters.connections_idle_closed_total.load(Relaxed);
            assert_eq!(idle_closed(), 0, "open just short of the timeout");
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(closed(&mut next).await, "closed just past it");
            let dropped = counters.reply_cache_dropped_in_flight_total.load(Relaxed);
            assert_eq!((idle_closed(), dropped), (1, 1), "the copy was dropped");
            held.let_all_go();
            server.stop().await;
        }

        /// Two listening sockets of one server: a client that connects
        /// again reaches the other.
        struct TwoPorts(TcpListener, TcpListener);

        impl Listener for TwoPorts {
            type Stream = TcpStream;
            fn resets(_stream: &TcpStream) -> std::io::Result<()> {
                Ok(())
            }

            fn accept(
                &mut self,
            ) -> impl std::future::Future<
                Output = std::io::Result<(TcpStream, std::net::SocketAddr)>,
            > + Send {
                async {
                    tokio::select! {
                        one = self.0.accept() => one,
                        other = self.1.accept() => other,
                    }
                }
            }
        }

        /// Over real sockets, a client's address and port as the kernel
        /// gives them to `accept`: a MKDIR executed while its connection
        /// is reset, and its copy, sent on the client's next connection
        /// from the same local address and port, answered with the reply
        /// kept.
        ///
        /// Tests run side by side in this binary, and none can take the
        /// port or stand in the way. The next connection's socket binds
        /// the port while the first still holds it (both with
        /// SO_REUSEADDR), on 127.86.67.1, which no other test binds: a
        /// port so held is given to no socket that asks for any port
        /// (net/ipv4/inet_connection_sock.c, `inet_csk_find_open_port`
        /// and `inet_bind_conflict` with `relax` false, v6.12). And the
        /// next connection goes to a second port of the server, the
        /// client's end being all the cache looks at, so that it does
        /// not wait for the kernel to let go of the first: a child that
        /// another test starts holds a copy of the first's descriptor
        /// until its exec (`crate::test_children`), and the reset is
        /// sent only once that copy is gone.
        #[tokio::test]
        async fn a_client_that_connects_again_from_its_port_is_answered_from_the_cache() {
            use crate::fsal::faulty::Op;
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::Ordering::Relaxed;
            const CLIENT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 86, 67, 1);
            let (export, server, faulty) = faulty_nfs_server(LIMITS).await;
            std::fs::set_permissions(export.path(), std::fs::Permissions::from_mode(0o777))
                .unwrap();
            let RpcServer { listener, service } = server;
            let root = service
                .filesystem
                .for_client(crate::clients::Client::IN_PROCESS)
                .backend()
                .root_handle_for("/data")
                .unwrap();
            let metrics = service.metrics.clone();
            let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (one, other) = (listener.local_addr().unwrap(), second.local_addr().unwrap());
            let shutdown = CancellationToken::new();
            let serving = {
                let (shutdown, listeners) = (shutdown.clone(), TwoPorts(listener, second));
                let in_flight = Arc::new(InFlight::new());
                tokio::spawn(
                    async move { service.serve_from(listeners, shutdown, in_flight).await },
                )
            };
            let bound_to = |port: u16| {
                let socket = TcpSocket::new_v4().unwrap();
                socket.set_reuseaddr(true).unwrap();
                socket.bind((CLIENT, port).into()).unwrap();
                socket
            };
            let mkdir = mkdir_call(7, &root, "made");

            let held = faulty.hold(Op::Mkdir);
            let first = bound_to(0);
            let port = first.local_addr().unwrap().port();
            let mut first = within(first.connect(one)).await.unwrap();
            within(first.write_all(&mkdir)).await.unwrap();
            within(held.arrived(1)).await;
            let next = bound_to(port);
            first.set_zero_linger().unwrap();
            drop(first);
            held.let_all_go();
            kept(&metrics, 1).await;

            let mut next = within(next.connect(other)).await.unwrap();
            assert_eq!(next.local_addr().unwrap(), (CLIENT, port).into());
            within(next.write_all(&mkdir)).await.unwrap();
            let (xid, reply) = reply_of(&mut next).await.unwrap();
            assert_eq!((xid, status_of(&reply)), (7, 0), "the reply kept");
            assert_eq!(metrics.nfs_ops.mkdir.load(Relaxed), 1);
            assert_eq!(metrics.server.reply_cache_answered_total.load(Relaxed), 1);
            shutdown.cancel();
            within(serving).await.unwrap();
        }

        /// A request that panics closes its connection, which the client
        /// then knows to connect again and send on, and gives back what
        /// it held: here a shared permit, the connection's own being
        /// held by another request of its, which runs to its end. The
        /// server goes on. (With the connection's own permit, which goes
        /// with the connection, a permit forgotten would not show.)
        #[tokio::test(start_paused = true)]
        async fn a_request_that_panics_closes_its_connection() {
            use crate::fsal::faulty::Op;
            let budget = Arc::new(ConnectionBudget::with_shared(8, 3));
            let (server, faulty) = faulty_served_within(LIMITS, budget.clone()).await;
            let mut client = proven(&server, 4096).await;
            // A LOOKUP held in the backend has the connection's own
            // permit.
            let first = faulty.hold(Op::Lookup);
            let call = lookup_call(4, &server.root, "missing");
            within(client.write_all(&call)).await.unwrap();
            within(first.arrived(1)).await;
            assert_eq!(budget.shared_free(), (3, 3), "the first has its own");
            // So the GETATTR behind it has a shared one, and panics with
            // it once the backend has answered.
            let second = faulty.hold(Op::Getattr);
            faulty.after_next(Op::Getattr, || panic!("a request panics, for the test"));
            let call = getattr_call(5, &server.root);
            within(client.write_all(&call)).await.unwrap();
            within(second.arrived(1)).await;
            assert_eq!(budget.shared_free(), (2, 3), "the second has a shared one");
            assert_eq!(server.in_flight.requests(), 2);
            second.let_all_go();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(server.in_flight.requests(), 1, "the one held");
            assert_eq!(budget.shared_free(), (3, 3), "the shared permit is back");
            // The other runs to its end; its reply, of a LOOKUP that
            // found nothing, is not written to a connection that closes.
            first.let_all_go();
            assert!(closed(&mut client).await);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(
                (server.in_flight.load(), server.in_flight.requests()),
                (0, 0)
            );
            assert_eq!(budget.shared_free(), (3, 3));
            let mut next = proven(&server, 4096).await;
            within(next.write_all(&null_call(6))).await.unwrap();
            assert_eq!(reply_xid(&mut next).await, Some(6));
            server.stop().await;
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// What a proven connection with as many requests in flight as it
        /// may have makes the server hold at most, measured over four of
        /// them: each has sent twice as many READs of the most as it may
        /// have in flight and takes no reply. Each holds as many replies
        /// as it may have requests in flight, each once, and of the
        /// calls behind them one record at the most: no more than a
        /// record and 256 KiB for each request in flight
        /// (`REQUEST_MEMORY`) and one record. A second copy of the
        /// replies fails this; the budget counts no less for the
        /// connection and the permits it holds beyond its own.
        fn what_a_connection_with_the_most_in_flight_holds_at_most(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(what_a_connection_with_the_most_in_flight_holds());
        }
        }

        async fn what_a_connection_with_the_most_in_flight_holds() {
            use crate::limits::{MAX_DATA, MAX_RECORD};
            use crate::rpc::connections::{CONNECTION_MEMORY, MOST_IN_FLIGHT, REQUEST_MEMORY};
            use crate::test_allocations::live_bytes;
            use std::os::unix::fs::PermissionsExt;
            const N: usize = 4;
            let most = MOST_IN_FLIGHT * REQUEST_MEMORY + MAX_RECORD;
            assert!(most <= CONNECTION_MEMORY + (MOST_IN_FLIGHT - 1) * REQUEST_MEMORY);
            assert!(most < 2 * MOST_IN_FLIGHT * MAX_DATA as usize);
            let server = served(ConnectionLimits::default()).await;
            let export = server._export.path();
            std::fs::set_permissions(export, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(export.join("big"), vec![7u8; MAX_DATA as usize]).unwrap();
            let mut finder = server.connect();
            let file = lookup_in(&mut finder, &server.root, "big").await;
            drop(finder);
            tokio::time::sleep(Duration::from_secs(1)).await;

            let before = live_bytes();
            let mut clients = Vec::new();
            for _ in 0..N {
                let mut client = proven(&server, 64).await;
                let file = file.clone();
                clients.push(tokio::spawn(async move {
                    for xid in 0..2 * MOST_IN_FLIGHT as u32 {
                        if client
                            .write_all(&read_call(xid, &file, MAX_DATA))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    client
                }));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(server.in_flight.requests(), N * MOST_IN_FLIGHT);
            let held = usize::try_from(live_bytes() - before).unwrap() / N;
            println!("{MOST_IN_FLIGHT} untaken READ replies: {held} bytes a connection");
            assert!(held >= MOST_IN_FLIGHT * MAX_DATA as usize, "{held}");
            assert!(held <= most, "{held} bytes, not within {most}");
            drop(clients);
            server.stop().await;
        }

        /// A connection a listener accepts writes without delay: the
        /// option set on the listening socket is the accepted one's. And
        /// the listening socket was given no size for its buffers, which
        /// the kernel then goes on sizing: they are what a socket nothing
        /// was asked of has.
        #[tokio::test]
        async fn an_accepted_connection_writes_without_delay() {
            use nix::sys::socket::{getsockopt, sockopt};
            let (_export, server) = nfs_server(ConnectionLimits::default()).await;
            let port = server.local_port().unwrap();
            let _client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut listener = &server.listener;
            let (accepted, _peer) = within(Listener::accept(&mut listener)).await.unwrap();
            assert!(accepted.nodelay().unwrap(), "TCP_NODELAY");
            let plain = TcpSocket::new_v4().unwrap();
            assert!(!plain.nodelay().unwrap(), "not what a socket has unasked");
            let listener = (
                getsockopt(&server.listener, sockopt::RcvBuf).unwrap(),
                getsockopt(&server.listener, sockopt::SndBuf).unwrap(),
            );
            let unasked = (
                plain.recv_buffer_size().unwrap() as usize,
                plain.send_buffer_size().unwrap() as usize,
            );
            assert_eq!(listener, unasked, "to receive and to send");
        }

        /// Whether `client` has been closed: it answers a NULL call
        /// otherwise.
        async fn closed_now(client: &mut DuplexStream) -> bool {
            if client.write_all(&null_call(77)).await.is_err() {
                return true;
            }
            reply_xid(client).await.is_none()
        }

        /// A record shorter than an xid and a message type closes the
        /// connection, as nfsd's `svc_tcp_recvfrom` does.
        #[tokio::test(start_paused = true)]
        async fn a_record_under_eight_bytes_closes_the_connection() {
            let server = served(LIMITS).await;
            let mut client = server.connect();
            client
                .write_all(&0x8000_0004u32.to_be_bytes())
                .await
                .unwrap();
            client.write_all(b"abcd").await.unwrap();
            assert!(closed(&mut client).await);
            server.stop().await;
        }

        /// Records that are REPLYs, not calls, are not answered, do not
        /// close the connection and give back the permit each was read
        /// with: the call after them is answered, with no shared permit
        /// to fall back on. nfsd drops such a record over TCP and keeps
        /// the transport (net/sunrpc/svcsock.c, `svc_tcp_recvfrom`:
        /// `receive_cb_reply`, -EAGAIN for a server with no backchannel).
        #[tokio::test]
        async fn replies_sent_to_the_server_are_dropped_and_the_connection_stays() {
            let (export, server) = nfs_server(LIMITS).await;
            let budget = Arc::new(ConnectionBudget::with_shared(8, 0));
            let server = served_by(export, server.with_budget(budget));
            let mut client = server.connect();
            // A REPLY-typed NULL call, and a real accepted reply.
            let mut typed = null_call(7);
            typed[8..12].copy_from_slice(&1u32.to_be_bytes());
            client.write_all(&typed).await.unwrap();
            let mut real = 0x8000_0018u32.to_be_bytes().to_vec();
            for word in [6u32, 1, 0, 0, 0, 0] {
                real.extend_from_slice(&word.to_be_bytes());
            }
            client.write_all(&real).await.unwrap();
            client.write_all(&null_call(8)).await.unwrap();
            assert_eq!(reply_xid(&mut client).await, Some(8));
            server.stop().await;
        }

        /// Shutdown closes a connection waiting for a request at once.
        #[tokio::test(start_paused = true)]
        async fn shutdown_closes_a_waiting_connection() {
            let server = served(LIMITS).await;
            let mut client = server.connect();
            client.write_all(&null_call(1)).await.unwrap();
            assert_eq!(reply_xid(&mut client).await, Some(1));
            let start = tokio::time::Instant::now();
            server.stop().await;
            assert!(closed(&mut client).await);
            assert_eq!(start.elapsed(), Duration::ZERO);
        }

        /// Shutdown closes at once a connection that has sent nothing and
        /// one in the middle of its record, as it does one that was
        /// answered (polrstorage/arcticwolf#30). The answered connection,
        /// accepted after them, shows that both were accepted first.
        #[tokio::test(start_paused = true)]
        async fn shutdown_closes_a_silent_connection_and_one_mid_record() {
            let limits = ConnectionLimits {
                max_unproven: 8,
                ..LIMITS
            };
            let server = served(limits).await;
            let mut silent = server.connect();
            let mut begun = server.connect();
            let call = null_call(1);
            begun.write_all(&call[..12]).await.unwrap();
            let mut answered = server.connect();
            answered.write_all(&null_call(2)).await.unwrap();
            assert_eq!(reply_xid(&mut answered).await, Some(2));
            let start = tokio::time::Instant::now();
            server.stop().await;
            assert_eq!(start.elapsed(), Duration::ZERO);
            assert!(closed(&mut silent).await, "the silent connection");
            assert!(closed(&mut begun).await, "the one mid-record");
        }

        /// A failed accept does not stop the listener.
        #[tokio::test(start_paused = true)]
        async fn a_failed_accept_does_not_stop_the_listener() {
            let server = served(LIMITS).await;
            server.accepts.send(Err(emfile())).unwrap();
            let mut client = server.connect();
            client.write_all(&null_call(3)).await.unwrap();
            assert_eq!(reply_xid(&mut client).await, Some(3));
            assert!(!server.task.is_finished());
            server.stop().await;
        }

        /// A listener passing on what the bound one accepts, and saying
        /// which accepts failed with which OS error.
        struct Reporting<'a> {
            listener: &'a TcpListener,
            failed: mpsc::UnboundedSender<Option<i32>>,
        }

        impl Listener for Reporting<'_> {
            type Stream = TcpStream;
            fn resets(_stream: &TcpStream) -> std::io::Result<()> {
                Ok(())
            }

            fn accept(
                &mut self,
            ) -> impl std::future::Future<
                Output = std::io::Result<(TcpStream, std::net::SocketAddr)>,
            > + Send {
                async move {
                    let accepted = self.listener.accept().await;
                    if let Err(error) = &accepted {
                        let _ = self.failed.send(error.raw_os_error());
                    }
                    accepted
                }
            }
        }

        crate::test_children::alone_test! {
        crate::test_children::Setup::Plain,
        /// A real EMFILE, in a child of its own, which lowers its own limit
        /// of descriptors so that the client's socket takes the last one
        /// and the server's accept finds none. The listener waits, and
        /// accepts the connection once the limit is raised again.
        fn an_accept_without_a_descriptor_waits_and_goes_on(_alone) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(emfile_in_this_process());
        }
        }

        async fn emfile_in_this_process() {
            let (_export, server) = nfs_server(LIMITS).await;
            let port = server.local_port().unwrap();
            let (failed, mut failures) = mpsc::unbounded_channel();
            let shutdown = CancellationToken::new();
            let serving = {
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let listener = Reporting {
                        listener: &server.listener,
                        failed,
                    };
                    server
                        .service
                        .serve_from(listener, shutdown, Arc::new(InFlight::new()))
                        .await
                })
            };

            // The lowest descriptor free is the last one allowed.
            let probe = std::fs::File::open("/dev/null").unwrap();
            let lowest = std::os::fd::AsRawFd::as_raw_fd(&probe) as u64;
            drop(probe);
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a valid rlimit for getrlimit to fill in.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            let lowered = libc::rlimit {
                rlim_cur: lowest + 1,
                rlim_max: limit.rlim_max,
            };
            // SAFETY: a valid rlimit; lowering the soft limit of this
            // process, which runs this test alone.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);

            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let error = tokio::time::timeout(CEILING, failures.recv())
                .await
                .expect("the accept failed")
                .unwrap();

            // SAFETY: as above, the limit as it was.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            assert_eq!(error, Some(libc::EMFILE));
            client.write_all(&null_call(11)).await.unwrap();
            assert_eq!(reply_xid(&mut client).await, Some(11));
            assert!(!serving.is_finished());
            shutdown.cancel();
            tokio::time::timeout(CEILING, serving)
                .await
                .expect("the drain ends")
                .unwrap();
        }

        /// An NLM call of `procedure`, xid `xid`, AUTH_NONE, with `args`,
        /// with its record mark.
        fn nlm_call(xid: u32, procedure: u32, args: impl xdr_codec::Pack<Vec<u8>>) -> Vec<u8> {
            let mut body = Vec::new();
            for word in [xid, 0, 2, 100021, 4, procedure, 0, 0, 0, 0] {
                body.extend_from_slice(&word.to_be_bytes());
            }
            args.pack(&mut body).unwrap();
            let mut call = (body.len() as u32 | 0x8000_0000).to_be_bytes().to_vec();
            call.extend_from_slice(&body);
            call
        }

        /// A reclaim while the lock books are frozen gets no reply, and
        /// is no error: the call behind it is answered. Sent again after
        /// the thaw, the same call is.
        #[tokio::test]
        async fn a_reclaim_while_frozen_is_answered_when_sent_again() {
            use crate::nlm::stage::{A, Stage};
            use crate::protocol::v3::nlm::{netobj, nlm4_lockargs};
            let stage = Stage::new();
            let f = stage.file("f", 1000, 0o666).await;
            let filesystem: Arc<dyn crate::fsal::multi_export::Served> =
                Arc::new(crate::fsal::multi_export::Everyone(stage.backend.clone()));
            let server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100021],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap()
            .with_locks(stage.service());
            let served = served_by(tempfile::tempdir().unwrap(), server);
            let lock = |reclaim| nlm4_lockargs {
                cookie: netobj(vec![1]),
                block: false,
                exclusive: true,
                alock: A.process(0).alock(&f, 0, 0),
                reclaim,
                state: 0,
            };
            stage.in_grace(true);
            stage.frozen(true);
            let mut client = served.connect();
            for (xid, reclaim) in [(1, true), (2, false)] {
                let call = nlm_call(xid, 2, lock(reclaim));
                client.write_all(&call).await.unwrap();
            }
            let (got, body) = reply_of(&mut client).await.expect("a reply");
            assert_eq!((got, &body[32..36]), (2, &[0, 0, 0, 4][..]), "grace");
            let errors = &served.metrics.server.rpc_errors_total;
            assert_eq!(errors.load(Relaxed), 0);
            stage.frozen(false);
            client.write_all(&nlm_call(1, 2, lock(true))).await.unwrap();
            let (got, body) = reply_of(&mut client).await.expect("a reply");
            assert_eq!((got, &body[32..36]), (1, &[0, 0, 0, 0][..]), "granted");
            served.stop().await;
        }

        /// How a client's connection ended, once it has read `client` to
        /// its end: all it was sent, and the error, if it was one.
        async fn ended(client: &mut TcpStream) -> (Vec<u8>, Option<std::io::ErrorKind>) {
            let mut got = Vec::new();
            let end = within(client.read_to_end(&mut got)).await;
            (got, end.err().map(|error| error.kind()))
        }

        /// On real sockets: the lock manager's connections end with a reset
        /// when the server stops or is gone, and with a FIN when it closes
        /// one and goes on (idle, refused at the budget, a record that is
        /// none); NFS's always with a FIN. A reply that arrived before the
        /// reset, and was not read yet, is still read.
        #[tokio::test]
        async fn the_lock_managers_connections_are_reset_when_the_server_ends() {
            const RESET: Option<std::io::ErrorKind> = Some(std::io::ErrorKind::ConnectionReset);
            let null = |program: u32, version: u32| {
                let mut call = null_call(7);
                call[16..20].copy_from_slice(&program.to_be_bytes());
                call[20..24].copy_from_slice(&version.to_be_bytes());
                call
            };
            for (program, version, end) in [(100021, 4, RESET), (100003, 3, None)] {
                // The idle time, and the connections the server may hold.
                let serve = async |idle: Duration, budget: usize| {
                    let (export, filesystem) = empty_backend();
                    let (registry, metrics) = (Registry::new(), Arc::new(Metrics::new()));
                    let programs = vec![program];
                    let server =
                        RpcServer::bind("127.0.0.1:0", registry, filesystem, programs, metrics);
                    let mut server = server.await.unwrap();
                    server.service.limits.idle_timeout = idle;
                    server.service.budget = Arc::new(ConnectionBudget::new(budget));
                    let port = server.local_port().unwrap();
                    let stop = CancellationToken::new();
                    let stopped = stop.clone();
                    let task = tokio::spawn(async move {
                        let _export = export;
                        let in_flight = Arc::new(InFlight::new());
                        server.serve(stopped, in_flight).await.unwrap();
                    });
                    let connecting = TcpStream::connect(("127.0.0.1", port));
                    (within(connecting).await.unwrap(), stop, task)
                };
                let long = Duration::from_secs(60);

                for stops in [true, false] {
                    let (mut client, stop, task) = serve(long, 2).await;
                    let call = null(program, version);
                    within(client.write_all(&call)).await.unwrap();
                    let mut arrived = [0u8; 28];
                    while within(client.peek(&mut arrived)).await.unwrap() < 28 {
                        tokio::task::yield_now().await;
                    }
                    if stops {
                        stop.cancel();
                        within(task).await.unwrap();
                    } else {
                        // Every connection dropped as it is, as at a kill.
                        task.abort();
                        assert!(within(task).await.unwrap_err().is_cancelled());
                    }
                    let (got, ended_by) = ended(&mut client).await;
                    assert_eq!((got.len(), &got[4..8]), (28, &7u32.to_be_bytes()[..]));
                    assert_eq!(ended_by, end, "{program}, stopped: {stops}");
                }

                let short = Duration::from_millis(1);
                for (idle, budget, sent, why) in [
                    (short, 2, &[][..], "idle"),
                    (long, 0, &[], "refused"),
                    (long, 2, &[0x80, 0, 0, 4, 1, 2, 3, 4], "a record too short"),
                ] {
                    let (mut client, stop, task) = serve(idle, budget).await;
                    within(client.write_all(sent)).await.unwrap();
                    let fin = (Vec::new(), None);
                    assert_eq!(ended(&mut client).await, fin, "{program}, {why}");
                    stop.cancel();
                    within(task).await.unwrap();
                }
            }
        }

        /// One request at a time, in the order received, on an NLM
        /// connection that a granted LOCK has proven (an unproven one has
        /// one at a time whatever the listener): a LOCK held at the
        /// backend and the UNLOCK its client sent behind it run one after
        /// the other. The UNLOCK is not dispatched while the LOCK waits,
        /// the replies come in order, and no lock is left. Run side by
        /// side, the UNLOCK would release nothing and the LOCK would be
        /// left held.
        #[tokio::test]
        async fn an_nlm_connection_runs_its_calls_one_at_a_time_in_order() {
            use crate::fsal::faulty::Op;
            use crate::nlm::stage::{A, Stage};
            use crate::protocol::v3::nlm::{netobj, nlm4_lockargs, nlm4_unlockargs};
            let stage = Stage::new();
            let f = stage.file("f", 1000, 0o666).await;
            let g = stage.file("g", 1000, 0o666).await;
            let filesystem: Arc<dyn crate::fsal::multi_export::Served> =
                Arc::new(crate::fsal::multi_export::Everyone(stage.backend.clone()));
            let server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100021],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap()
            .with_locks(stage.service());
            assert_eq!(server.service.limits.most_in_flight, 1);
            let served = served_by(tempfile::tempdir().unwrap(), server);
            let who = A.process(0);
            let lock = |fh| nlm4_lockargs {
                cookie: netobj(vec![1]),
                block: false,
                exclusive: true,
                alock: who.alock(fh, 0, 0),
                reclaim: false,
                state: 3,
            };
            let unlock = nlm4_unlockargs {
                cookie: netobj(vec![2]),
                alock: who.alock(&f, 0, 0),
            };
            let mut client = served.connect();
            client.write_all(&nlm_call(1, 2, lock(&g))).await.unwrap();
            let (got, body) = reply_of(&mut client).await.expect("a reply");
            assert_eq!((got, &body[32..36]), (1, &[0, 0, 0, 0][..]), "proven");
            let held = stage.backend.hold(Op::Look);
            client.write_all(&nlm_call(2, 2, lock(&f))).await.unwrap();
            client.write_all(&nlm_call(3, 4, unlock)).await.unwrap();
            tokio::time::timeout(CEILING, held.arrived(1))
                .await
                .expect("the LOCK reaches the backend");
            let unlocks = || served.metrics.nlm_ops.count(crate::nlm::Procedure::Unlock);
            for _ in 0..1000 {
                if unlocks() > 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(unlocks(), 0, "the UNLOCK waits behind the LOCK");
            held.let_all_go();
            for xid in [2, 3] {
                let (got, body) = reply_of(&mut client).await.expect("a reply");
                assert_eq!(got, xid);
                assert_eq!(body[32..36], [0, 0, 0, 0], "NLM4_GRANTED");
            }
            assert_eq!(stage.counts().locks, 1, "g's alone");
            served.stop().await;
        }
    }
}
