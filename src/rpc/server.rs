// RPC TCP Server with Record Marking
//
// Implements Sun RPC over TCP with record marking protocol (RFC 5531)

use anyhow::{Result, anyhow};
use bytes::{Buf, Bytes, BytesMut};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::fsal::{ExportRegistry, NfsBackend};
use crate::metrics::Metrics;
use crate::portmap::Registry;
use crate::protocol::v3::rpc::{GarbageArgs, RpcMessage, rpc_call_msg};
use crate::rpc::auth;
use crate::rpc::connections::{
    self, Connection, ConnectionBudget, ConnectionLimits, Listener, Listening, MOST_IN_FLIGHT,
    Permit,
};
use crate::rpc::record::{self, Next, RecordError};
use crate::shutdown::InFlight;

/// RPC server handling TCP connections with record marking
///
/// Each server instance listens on a single port and only handles
/// requests for the specified RPC programs (allowed_programs).
pub struct RpcServer {
    listener: TcpListener,
    registry: Registry,
    filesystem: Arc<dyn NfsBackend>,
    allowed_programs: Vec<u32>,
    metrics: Arc<Metrics>,
    limits: ConnectionLimits,
    budget: Arc<ConnectionBudget>,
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
        filesystem: Arc<dyn NfsBackend>,
        allowed_programs: Vec<u32>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        info!("RPC server bound to {}", listener.local_addr()?);
        Ok(Self {
            listener,
            registry,
            filesystem,
            allowed_programs,
            metrics,
            limits: ConnectionLimits::default(),
            budget: Arc::new(ConnectionBudget::new(usize::MAX)),
        })
    }

    /// Shares `budget`, the connections the whole server may hold, with
    /// this listener. Without one, the listener holds as many as come
    /// (tests); `main.rs` gives every listener the one budget
    /// `crate::startup::connection_budget` sets.
    pub fn with_budget(mut self, budget: Arc<ConnectionBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// Get the actual local port this server is bound to.
    ///
    /// Useful when binding to port 0 (dynamic allocation).
    pub fn local_port(&self) -> Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    /// Human-readable label for the single RPC program this instance serves,
    /// derived from `allowed_programs`. Used only for shutdown log lines.
    fn service_label(&self) -> &'static str {
        match self.allowed_programs.first().copied() {
            Some(100000) => "portmap",
            Some(100005) => "mount",
            Some(100003) => "nfs",
            _ => "rpc",
        }
    }

    /// Start accepting connections and serving RPC requests until `shutdown`
    /// is cancelled (issue #25 Phase 8).
    ///
    /// The accept loop races `shutdown.cancelled()` against the next
    /// `accept()`: a cancellation breaks the loop so no new connections are
    /// taken, while connections already accepted continue to run. After the
    /// loop breaks we wait for every connection's task, so in-flight requests
    /// drain before returning: a connection waiting for a request closes at
    /// once, one with a request answers it first. The whole-daemon drain
    /// timeout lives in `main.rs`, so this wait is intentionally unbounded
    /// here.
    ///
    /// How many connections are held, for how long, and what a failed
    /// `accept` does: `crate::rpc::connections`. A failed accept never ends
    /// this loop.
    ///
    /// `in_flight` is the process-wide handler counter shared by all four
    /// servers; each spawned handler holds a [`crate::shutdown::InFlightGuard`] so the
    /// drain-timeout warn can report the aggregate still-running count. (Fix 9)
    pub async fn serve(&self, shutdown: CancellationToken, in_flight: Arc<InFlight>) -> Result<()> {
        info!(
            "RPC server listening on {} for programs {:?}",
            self.listener.local_addr()?,
            self.allowed_programs
        );

        self.serve_from(&self.listener, shutdown, in_flight).await;
        Ok(())
    }

    /// [`Self::serve`], taking connections from `listener`: the bound one,
    /// or in tests one whose accepts can be made to fail.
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
        connections::accept_until_shutdown(listener, listening, |socket, peer_addr, connection| {
            let registry = self.registry.clone();
            let filesystem = self.filesystem.clone();
            let allowed_programs = self.allowed_programs.clone();
            let metrics = self.metrics.clone();
            async move {
                if let Err(e) = handle_connection(
                    socket,
                    registry,
                    filesystem,
                    &allowed_programs,
                    metrics,
                    connection,
                )
                .await
                {
                    debug!("Connection error from {}: {}", peer_addr, e);
                }
            }
        })
        .await;
    }
}

/// How many requests of one connection are in flight: read whole, and
/// their reply not yet written or dropped. The connection's reader reads
/// the next record only while they are fewer than it may have at once.
#[derive(Debug)]
struct Requests(Arc<watch::Sender<usize>>);

/// One request in flight, from its record read whole until its reply is
/// written or dropped: it goes with the request and then with the reply,
/// and counts for as long as either is there.
#[derive(Debug)]
struct Running(Arc<watch::Sender<usize>>);

impl Requests {
    fn new() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }

    /// Counts one more request in flight, until the [`Running`] is
    /// dropped.
    fn begin(&self) -> Running {
        self.0.send_modify(|running| *running += 1);
        Running(Arc::clone(&self.0))
    }

    /// Waits until fewer than `most` are in flight.
    async fn fewer_than(&self, most: usize) {
        // The sender is this value's own: the wait cannot fail for want
        // of one.
        let _ = self.0.subscribe().wait_for(|running| *running < most).await;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0
            .send_modify(|running| *running = running.saturating_sub(1));
    }
}

/// A reply on its way to its connection's writer.
struct Reply {
    bytes: BytesMut,
    /// Whether its request succeeded (`Connection::answered`): it may have
    /// changed something a retransmission would then be answered
    /// differently for, so the reply is kept being written for a while
    /// when the connection is told to close.
    succeeded: bool,
    /// Its request, in flight until this reply is written or dropped.
    _running: Running,
    /// What its request was in flight with, given back with the reply: a
    /// peer that takes no replies keeps the permits of those it is owed.
    _permit: Permit,
}

/// Handle a single connection: a reader, which takes its requests off
/// the socket and has them executed ([`read_requests`]), and one writer,
/// the only one to write to the socket, which sends each reply whole
/// ([`write_replies`]). It ends when both have: the reader reads no more,
/// and every reply made has been written or dropped.
///
/// NFSv4: the writer is where the server's own calls to a client (the
/// callbacks of a 4.0 client, the backchannel of a 4.1 session) would be
/// queued with the replies, each a record of its own; the reader then
/// has to tell a reply to such a call from a call.
async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    registry: Registry,
    filesystem: Arc<dyn NfsBackend>,
    allowed_programs: &[u32],
    metrics: Arc<Metrics>,
    connection: Connection,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    // Cancelled when the connection is told to close, and by its own
    // writer once a reply could not be written whole: the reader then
    // reads no more.
    let close = connection.close.child_token();
    let serving = Serving {
        registry: &registry,
        filesystem: filesystem.as_ref(),
        allowed_programs,
        metrics: &metrics,
        connection: &connection,
        close: &close,
    };
    // The sending end goes with the reader: the writer ends once the
    // reader has, and every reply has come to it.
    let (replies, to_write) = mpsc::channel(MOST_IN_FLIGHT);
    let reading = read_requests(reader, &serving, replies);
    let writing = write_replies(writer, to_write, &serving);
    let (read, written) = tokio::join!(reading, writing);
    read.and(written)
}

/// What a connection's reader and its writer share.
struct Serving<'a> {
    registry: &'a Registry,
    filesystem: &'a dyn NfsBackend,
    allowed_programs: &'a [u32],
    metrics: &'a Metrics,
    connection: &'a Connection,
    /// Cancelled when the connection is to read no more
    /// ([`handle_connection`]).
    close: &'a CancellationToken,
}

/// A connection's reader: takes records off `socket` one at a time,
/// executes each request and hands its reply to the writer through
/// `replies`. It ends when the peer has closed, when the connection is
/// told to close or has been idle too long, or with the error that made
/// a record none.
async fn read_requests<R: AsyncRead + Unpin>(
    mut socket: R,
    serving: &Serving<'_>,
    replies: mpsc::Sender<Reply>,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let (connection, close) = (serving.connection, serving.close);
    let mut buffer = BytesMut::with_capacity(RECORD_BUFFER);
    let idle = connection.idle_timeout;
    let counters = &serving.metrics.server;
    let requests = Requests::new();

    loop {
        // The reply is written whole before the next request is read: a
        // peer that takes no replies sends nothing more that is read. A
        // connection told to close meanwhile reads no more; the writer
        // sees to its reply.
        tokio::select! {
            biased;
            () = requests.fewer_than(MOST_IN_FLIGHT) => {}
            () = close.cancelled() => {
                debug!("Closing the connection, as asked");
                break;
            }
        }

        // The next record, whole, of `record::MIN_RECORD` to
        // `limits::MAX_RECORD` bytes (any other is an error, which closes
        // the connection). None whole within `idle` closes it, as does
        // `close`, heeded until a record is whole
        // (`record::read_record`).
        match timeout(idle, record::read_record(&mut socket, &mut buffer, close)).await {
            Ok(Ok(Next::Record)) => {}
            Ok(Ok(Next::PeerClosed)) => {
                debug!("Connection closed by peer");
                break;
            }
            Ok(Ok(Next::CloseRequested)) => {
                debug!("Closing the connection, as asked");
                break;
            }
            Ok(Err(e)) => {
                let counter = match &e {
                    RecordError::TooLong { .. } => &counters.records_too_long_total,
                    RecordError::TooShort(_) => &counters.records_too_short_total,
                    RecordError::Io(_) => &counters.connection_errors_total,
                };
                counter.fetch_add(1, Relaxed);
                if connection.reports.logs(&e, tokio::time::Instant::now()) {
                    warn!("{e}");
                }
                return Err(e.into());
            }
            Err(_) => {
                counters.connections_idle_closed_total.fetch_add(1, Relaxed);
                debug!("Closing the connection: no whole request for {:?}", idle);
                break;
            }
        }

        // The record, to be shared and not copied: a WRITE's data goes
        // from it to the call that writes it.
        let record = std::mem::take(&mut buffer).freeze();
        debug!("Complete RPC message received ({} bytes)", record.len());

        // No request is executed without a permit, which bounds what the
        // server executes at once (`connections::Permit`). The record
        // waits for it, as it would for the rest of itself: one record,
        // being read or waiting, is what a connection is counted for. A
        // connection told to close meanwhile executes nothing more: the
        // record is dropped, as one not yet whole would be.
        let permit = tokio::select! {
            biased;
            () = close.cancelled() => None,
            permit = connection.permits.next() => permit,
        };
        let Some(permit) = permit else {
            debug!("Closing the connection, as asked: a request read is not executed");
            break;
        };

        // One request: answered, and the answer handed to the writer.
        let running = requests.begin();
        if let Some(bytes) = answer(&record, serving).await {
            // A peer that proved it may use the server is no longer
            // counted or closed for the limit (`connections`). The same
            // test says whether this request may have changed something
            // a retransmission would then be answered differently for: a
            // reply to keep writing for a while when told to close.
            let succeeded = connection.answered(&record, &bytes);
            // The request is done with: its record, which may be as long
            // as the longest, is not held while the reply is.
            drop(record);
            let reply = Reply {
                bytes,
                succeeded,
                _running: running,
                _permit: permit,
            };
            // The writer takes replies for as long as the reader lives.
            if replies.send(reply).await.is_err() {
                break;
            }
        }
        // A large record's buffer is not kept while the connection waits
        // for the next one: a fresh one, of the size it starts with, for
        // each request.
        buffer = BytesMut::with_capacity(RECORD_BUFFER);
    }

    Ok(())
}

/// The reply to the request in `record`; none when not even an error
/// could be made into one, and the request goes unanswered.
async fn answer(record: &Bytes, serving: &Serving<'_>) -> Option<BytesMut> {
    let handled = handle_rpc_message(
        record,
        serving.registry,
        serving.filesystem,
        serving.allowed_programs,
        serving.metrics,
    )
    .await;
    match handled {
        Ok(response) => Some(response),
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

/// Why a reply was not written whole.
enum Unwritten {
    Io(std::io::Error),
    /// The peer did not take all of it in time.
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
/// Once a reply is not written whole (an error, a peer that did not take
/// it, a close it lost to), part of it may be on the socket, and nothing
/// can follow it: the connection is given up (`close`, so that the reader
/// reads no more) and replies that still come are dropped. It ends when
/// no reply can come any more, with the error that made it give up.
async fn write_replies<W: AsyncWrite + Unpin>(
    mut socket: W,
    mut replies: mpsc::Receiver<Reply>,
    serving: &Serving<'_>,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let counters = &serving.metrics.server;
    let idle = serving.connection.idle_timeout;
    let mut given_up = None;
    while let Some(reply) = replies.recv().await {
        if given_up.is_some() {
            continue;
        }
        let unwritten = match write_reply(&mut socket, &reply, serving).await {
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
                    "Closing the connection: a reply not taken within {:?}",
                    idle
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
        serving.close.cancel();
    }
    given_up.unwrap_or(Ok(()))
}

/// Writes `reply` to `socket` whole, or says why not.
///
/// The reply of a request that succeeded is written even when the
/// connection is told to close meanwhile: only a write the peer has not
/// taken within `CLOSE_GRACE` of the close loses to it. Any other reply
/// loses to the close at once (`connections`, "Closing"). A reply the
/// peer has not taken all of within the idle timeout is not being
/// delivered either.
async fn write_reply<W: AsyncWrite + Unpin>(
    socket: &mut W,
    reply: &Reply,
    serving: &Serving<'_>,
) -> Result<(), Unwritten> {
    // The record mark and the reply, in one write (`writev`), and no
    // second copy of the reply beside it. The last-fragment bit, and the
    // length below it: a reply is far shorter than 2^31 bytes, so adding
    // is setting the bit.
    let mark = 0x8000_0000u32
        .wrapping_add(reply.bytes.len() as u32)
        .to_be_bytes();
    let mut record = (&mark[..]).chain(&reply.bytes[..]);
    let write = timeout(serving.connection.idle_timeout, async {
        socket.write_all_buf(&mut record).await?;
        socket.flush().await
    });
    let closing = async {
        serving.connection.close.cancelled().await;
        if reply.succeeded {
            tokio::time::sleep(connections::CLOSE_GRACE).await;
        }
    };
    tokio::select! {
        biased;
        written = write => match written {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Unwritten::Io(e)),
            Err(_) => Err(Unwritten::NotTaken),
        },
        () = closing => Err(Unwritten::Closed),
    }
}

/// Handle a complete RPC message.
///
/// Takes `&dyn NfsBackend` so each dispatcher can be handed the trait view
/// it actually needs: MOUNT only touches `ExportRegistry`, while NFS still
/// needs the full `Filesystem`. Trait upcasting is stable since Rust 1.86.
async fn handle_rpc_message(
    data: &Bytes,
    registry: &Registry,
    filesystem: &dyn NfsBackend,
    allowed_programs: &[u32],
    metrics: &Metrics,
) -> Result<BytesMut> {
    use std::sync::atomic::Ordering::Relaxed;

    // Debug: dump complete RPC message
    debug!(
        "Complete RPC message ({} bytes): {:02x?}",
        data.len(),
        data.get(..100).unwrap_or(data)
    );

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
    // alike; the per-program error counter is bumped below if routing fails.
    metrics.server.rpc_requests_total.fetch_add(1, Relaxed);

    let result = route_rpc_call(&call, data, registry, filesystem, allowed_programs, metrics).await;
    if result.is_err() {
        metrics.server.rpc_errors_total.fetch_add(1, Relaxed);
    }
    match result {
        // Arguments that do not decode are answered GARBAGE_ARGS (RFC
        // 5531 section 9); any other failure is answered by the caller.
        Err(e) if e.is::<GarbageArgs>() => {
            debug!("Answering xid={} GARBAGE_ARGS: {e}", call.xid);
            RpcMessage::create_garbage_args_reply(call.xid)
        }
        other => other,
    }
}

/// Route an already-decoded RPC call to its program handler.
///
/// Split out of [`handle_rpc_message`] so the request/error counters wrap a
/// single call site: every `Err` this returns (unknown program, malformed
/// auth, downstream handler failure) is counted once as an RPC error.
async fn route_rpc_call(
    call: &rpc_call_msg,
    data: &Bytes,
    registry: &Registry,
    filesystem: &dyn NfsBackend,
    allowed_programs: &[u32],
    metrics: &Metrics,
) -> Result<BytesMut> {
    // Check if this program is allowed on this server instance
    if !allowed_programs.contains(&call.prog) {
        debug!(
            "Program {} not allowed on this port (allowed: {:?})",
            call.prog, allowed_programs
        );
        return Err(anyhow!("Program {} not served on this port", call.prog));
    }

    // Authenticate before touching the procedure arguments. A denied call
    // gets a MSG_DENIED reply (not a handler `Err`), so count it here to
    // keep the "decoded but failed" semantics of `rpc_errors_total`.
    let cred = match auth::parse_credentials(&call.cred, &call.verf) {
        Ok(cred) => cred,
        Err(stat) => {
            debug!(
                "Denying xid={} prog={} proc={}: cred flavor {:?} rejected with {:?}",
                call.xid, call.prog, call.proc_, call.cred.flavor, stat
            );
            metrics
                .server
                .rpc_errors_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return RpcMessage::create_auth_error_reply(call.xid, stat);
        }
    };
    // Procedure arguments follow the fixed 24-byte call header and the two
    // opaque_auth fields, whose bodies `deserialize_call` already decoded:
    // each is flavor(4) + length(4) + body padded to a 4-byte boundary.
    let pad4 = |len: usize| (len + 3) & !3;
    let args_offset = 24 + 8 + pad4(call.cred.body.len()) + 8 + pad4(call.verf.body.len());
    // A share of the record, not a copy of it.
    let args = data.slice(args_offset.min(data.len())..);
    let args_data: &[u8] = &args;

    // Route to appropriate handler based on program number
    match call.prog {
        100000 => {
            // Portmapper protocol (program 100000)
            debug!("Routing to PORTMAP protocol handler");
            crate::portmap::handle_portmap_call(call, args_data, registry)
        }
        100005 => {
            // MOUNT protocol (program 100005)
            debug!("Routing to MOUNT protocol handler");
            crate::mount::handle_mount_call(call, args_data, filesystem as &dyn ExportRegistry)
                .await
        }
        100003 => {
            // NFS protocol (program 100003)
            debug!("Routing to NFS protocol handler");
            crate::nfs::dispatch_record(call, &args, filesystem, metrics, &cred).await
        }
        _ => {
            debug!("Unknown program number: {}", call.prog);
            Err(anyhow!("Unknown program number: {}", call.prog))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BackendConfig, ExportConfig};
    use crate::fsal::MultiExportFilesystem;
    use std::sync::atomic::Ordering::Relaxed;

    /// [`super::handle_rpc_message`], given a record nobody shares yet, as
    /// a test has it.
    async fn handle_rpc_message(
        data: &[u8],
        registry: &Registry,
        filesystem: &dyn NfsBackend,
        allowed_programs: &[u32],
        metrics: &Metrics,
    ) -> Result<BytesMut> {
        let record = Bytes::copy_from_slice(data);
        super::handle_rpc_message(&record, registry, filesystem, allowed_programs, metrics).await
    }

    /// A frame whose RPC call header can't be decoded must bump
    /// `rpc_decode_errors_total` while leaving `rpc_requests_total` (decoded
    /// RPCs) and `rpc_errors_total` (decoded-but-failed RPCs) untouched —
    /// finding 3.
    #[tokio::test]
    async fn malformed_rpc_header_bumps_decode_errors_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: tmp.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let filesystem: Arc<dyn NfsBackend> = Arc::new(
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
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: tmp.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let filesystem: Arc<dyn NfsBackend> = Arc::new(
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
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: tmp.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let filesystem: Arc<dyn NfsBackend> = Arc::new(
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
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: tmp.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let served =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config");
        let root = served.root_handle_for("/data").unwrap();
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

    /// What `handle_rpc_message` answers `frame`, and the requests and
    /// errors it counted, on a thread of its own: the test fails, saying
    /// why, when no answer comes within five seconds, as when a decoder
    /// waits for bytes that will never come, instead of holding the test
    /// binary (libtest says nothing of a failed test until every test has
    /// ended).
    fn answered_within_a_deadline(
        filesystem: &Arc<dyn NfsBackend>,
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
    /// failed. A call that fails for another reason is still an error,
    /// for the caller to answer.
    #[test]
    fn arguments_that_do_not_decode_are_answered_garbage_args() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: tmp.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let filesystem: Arc<dyn NfsBackend> = Arc::new(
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
        // PORTMAP DUMP, which the server does not serve: an error.
        let frame = call(5, 100000, 2, 4, &[]);
        let (dump, _, _) = answered_within_a_deadline(&filesystem, frame);
        assert!(dump.is_err());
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

        /// An NFS server on a loopback port, with an empty export.
        async fn nfs_server(limits: ConnectionLimits) -> (tempfile::TempDir, RpcServer) {
            let tmp = tempfile::tempdir().unwrap();
            let exports = vec![ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: false,
                squash: Default::default(),
                anonuid: crate::config::DEFAULT_ANON_ID,
                anongid: crate::config::DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: tmp.path().to_path_buf(),
                    handles: crate::config::Handles::Kernel,
                },
            }];
            let filesystem: Arc<dyn NfsBackend> = Arc::new(
                MultiExportFilesystem::build_from_config(
                    &exports,
                    crate::fsal::HandleKey::for_test(),
                )
                .unwrap(),
            );
            let mut server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100003],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap();
            server.limits = limits;
            (tmp, server)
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
            let root = server.filesystem.root_handle_for("/data").unwrap();
            let metrics = server.metrics.clone();
            let in_flight = Arc::new(InFlight::new());
            let (accepts, script) = mpsc::unbounded_channel();
            let shutdown = CancellationToken::new();
            let task = {
                let (shutdown, in_flight) = (shutdown.clone(), in_flight.clone());
                tokio::spawn(async move {
                    server
                        .serve_from(Scripted(script), shutdown, in_flight)
                        .await
                })
            };
            Served {
                accepts,
                shutdown,
                task,
                in_flight,
                metrics,
                root,
                _export: export,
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
        /// record would pass `limits::MAX_RECORD`.
        #[tokio::test]
        async fn a_record_of_endless_small_fragments_closes_the_connection() {
            let (_export, server) = nfs_server(ConnectionLimits::default()).await;
            let port = server.local_port().unwrap();
            let shutdown = CancellationToken::new();
            let serving = {
                let shutdown = shutdown.clone();
                tokio::spawn(async move { server.serve(shutdown, Arc::new(InFlight::new())).await })
            };

            let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut reader, mut writer) = client.into_split();
            let fragment = vec![0u8; 64 * 1024];
            let writing = tokio::spawn(async move {
                let mut sent = 0;
                while sent <= 4 * crate::limits::MAX_RECORD {
                    let header = (fragment.len() as u32).to_be_bytes();
                    if writer.write_all(&header).await.is_err()
                        || writer.write_all(&fragment).await.is_err()
                    {
                        break;
                    }
                    sent += fragment.len();
                }
                (sent, writer)
            });

            assert!(closed(&mut reader).await, "the connection is closed");
            let (sent, _writer) = tokio::time::timeout(CEILING, writing)
                .await
                .expect("the writer is stopped")
                .unwrap();
            assert!(
                sent < 4 * crate::limits::MAX_RECORD,
                "{sent} bytes were taken"
            );
            shutdown.cancel();
            let drained = tokio::time::timeout(CEILING, serving).await;
            drained.expect("the drain ends").unwrap().unwrap();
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
            Arc<crate::fsal::faulty::FaultyBackend<MultiExportFilesystem>>,
        ) {
            let (export, plain) = nfs_server(limits).await;
            let root = plain.filesystem.root_handle_for("/data").unwrap();
            let exports = vec![ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: false,
                squash: Default::default(),
                anonuid: crate::config::DEFAULT_ANON_ID,
                anongid: crate::config::DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: export.path().to_path_buf(),
                    handles: crate::config::Handles::Kernel,
                },
            }];
            drop(plain);
            let faulty = Arc::new(crate::fsal::faulty::FaultyBackend::new(
                MultiExportFilesystem::build_from_config(
                    &exports,
                    crate::fsal::HandleKey::for_test(),
                )
                .unwrap(),
            ));
            let filesystem: Arc<dyn NfsBackend> = faulty.clone();
            let mut server = RpcServer::bind(
                "127.0.0.1:0",
                Registry::new(),
                filesystem,
                vec![100003],
                Arc::new(Metrics::new()),
            )
            .await
            .unwrap();
            server.limits = limits;
            assert_eq!(server.filesystem.root_handle_for("/data").unwrap(), root);
            (served_by(export, server), faulty)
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
            slow.write_all(&getattr_call(5, &server.root))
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
            slow.write_all(&null_call(5)).await.unwrap();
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
                client.write_all(&header.to_be_bytes()).await.unwrap();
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
                client
                    .write_all(&read_call(xid, &file, MAX_DATA))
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
            client.write_all(&length.to_be_bytes()).await.unwrap();
            client.write_all(head).await.unwrap();
            let chunk = vec![0u8; 64 * 1024];
            let mut left = zeros;
            while left > 0 {
                let now = left.min(chunk.len());
                client.write_all(&chunk[..now]).await.unwrap();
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
            client
                .write_all(&(head.len() as u32).to_be_bytes())
                .await
                .unwrap();
            client.write_all(head).await.unwrap();
            let mut left = zeros;
            while left > 0 {
                let now = left.min(chunk.len());
                left -= now;
                let last = if left == 0 { 0x8000_0000 } else { 0 };
                let header = (now as u32 | last).to_be_bytes();
                client.write_all(&header).await.unwrap();
                client.write_all(&chunk[..now]).await.unwrap();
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
            client.write_all(&call).await.unwrap();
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

        /// A peer that takes no reply within the idle timeout is closed,
        /// and counted.
        #[tokio::test(start_paused = true)]
        async fn a_reply_not_taken_closes_the_connection() {
            let server = served(ConnectionLimits {
                max_unproven: 64,
                idle_timeout: Duration::from_secs(60),
            })
            .await;
            let writer = server.pinned(8);
            tokio::time::sleep(Duration::from_secs(61)).await;
            assert_eq!(server.in_flight.load(), 0);
            let timeouts = &server.metrics.server.connections_write_timeout_total;
            assert_eq!(timeouts.load(std::sync::atomic::Ordering::Relaxed), 1);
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
        /// newcomer is closed, and a connection open still gets what the
        /// backend opens most for one request (LOOKUP of `..` three
        /// directories down).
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
            use std::os::unix::fs::PermissionsExt;
            let (export, server) = nfs_server(ConnectionLimits::default()).await;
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
            let root = server.filesystem.root_handle_for("/data").unwrap();
            let metrics = server.metrics.clone();
            let port = server.local_port().unwrap();

            // A limit that leaves four connections with no shared
            // requests, soft and hard: the budget raises the soft one to
            // the hard one.
            let open = std::fs::read_dir("/proc/self/fd").unwrap().count() - 1;
            let per_connection = 1 + crate::fsal::local::DESCRIPTORS_PER_REQUEST;
            let spare = crate::rpc::connections::SPARE_CONNECTIONS;
            let limit =
                (open + crate::startup::DESCRIPTOR_HEADROOM + (4 + spare) * per_connection) as u64;
            let mut was = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `was` is a valid rlimit for getrlimit to fill in.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
            let lowered = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            // SAFETY: a valid rlimit, lowering this process's limits (root
            // may raise the hard one again); it runs this test alone.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
            let alone = crate::startup::Configured {
                connections: None,
                shared: Some(0),
            };
            let budget = crate::startup::connection_budget(alone, 0, 0).unwrap().0;
            assert_eq!((budget.connections, budget.shared), (4, 0));
            let budget = ConnectionBudget::with_shared(budget.connections, budget.shared);
            let server = server.with_budget(Arc::new(budget));
            let shutdown = CancellationToken::new();
            let serving = {
                let shutdown = shutdown.clone();
                tokio::spawn(async move { server.serve(shutdown, Arc::new(InFlight::new())).await })
            };

            // Four proven connections: none is closed to make room.
            let mut clients = Vec::new();
            for xid in 0..4 {
                let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                client.write_all(&getattr_call(xid, &root)).await.unwrap();
                assert_eq!(nfs_status(&mut client).await, Some(0), "GETATTR proves it");
                clients.push(client);
            }
            let mut refused = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let fds: Vec<_> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .collect();
            assert!(
                closed(&mut refused).await,
                "the newcomer is closed (limit {limit}, open at start {open}, fds now {fds:?}, \
                 refused {})",
                metrics
                    .server
                    .connections_refused_total
                    .load(std::sync::atomic::Ordering::Relaxed)
            );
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

            // SAFETY: as above, the limit as it was.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
            shutdown.cancel();
            drop(clients);
            let drained = tokio::time::timeout(CEILING, serving).await;
            drained.expect("the drain ends").unwrap().unwrap();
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
    }
}
