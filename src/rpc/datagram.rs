//! RPC over UDP: the calls a client's `sm-notify` makes, and nothing
//! else. Only a server with locks on listens on UDP
//! (`crate::startup::locks`), and this file is the one place that does
//! (`only_the_outbound_client_connects_out`, tests/test_architecture.rs).
//!
//! # No reply is longer than its request
//!
//! The source address of a datagram can be forged, so a reply goes to
//! whoever the sender names: one longer than its request would make the
//! server an amplifier. The one way to send here is
//! [`Datagram::answer`], which writes the reply over the request's own
//! bytes and sends those, to where they came from: a longer reply does
//! not fit, and is not sent.
//!
//! # A datagram that is no call served here
//!
//! In the order of Linux's `svc_process` and `svc_process_common`
//! (net/sunrpc/svc.c, v6.12):
//!
//! | Datagram | Answer |
//! |---|---|
//! | under 8 bytes, or not a CALL ("bad direction") | none |
//! | under 24 bytes: no whole program, version and procedure (`err_short_len`) | none |
//! | an RPC version other than 2 | RPC_MISMATCH, 2 to 2 |
//! | a credential or verifier that does not decode | GARBAGE_ARGS |
//! | a credential not accepted (`super::auth`) | AUTH_ERROR |
//! | a program, version or procedure not served | as over TCP (`super::programs`) |
//! | an NSM call from a host or a port not let in | AUTH_ERROR (`crate::nsm`, "Who is answered") |
//! | arguments that do not decode | GARBAGE_ARGS |
//!
//! A datagram longer than [`MOST_BYTES`] is dropped too.
//!
//! # A notice does not hold the others
//!
//! What a notice releases takes as long as the backend does, so each is
//! seen to in a task of its own and answered from there, and the loop
//! goes on. At most [`MOST_NOTICES`] at once; one more is not answered,
//! and `sm-notify` sends it again.
//!
//! # Where a reply comes from
//!
//! The socket listens on `[server] bind_address`. When that is every
//! address (`0.0.0.0`), the kernel chooses the reply's source by its
//! routes, which on a host of several addresses may not be the address
//! the client sent to. `sm-notify` takes it (it goes by the xid alone:
//! nfs-utils 2.6.4 utils/statd/sm-notify.c, `recv_reply`), but a stateful
//! firewall on the client may drop it: `sm-notify` then sends again for
//! 15 minutes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use anyhow::Result;
use bytes::BytesMut;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use super::peer::Peer;
use super::programs::{self, DatagramProcedure};
use super::{auth, server};
use crate::metrics::Metrics;
use crate::nsm::notify::{self, Notice};
use crate::nsm::{Answered, Monitor};
use crate::portmap::Registry;
use crate::protocol::v3::nsm::SM_PROGRAM;
use crate::protocol::v3::rpc::{GarbageArgs, Header, RpcMessage};
use crate::shutdown::{InFlight, InFlightGuard};

/// The longest datagram taken: over the longest call served here, which
/// is an SM_NOTIFY of 1,896 bytes (24 of header, a credential and a
/// verifier of 8 and at most 400 each, a name of 4 and at most 1,024,
/// the state's 4), and room to spare.
pub const MOST_BYTES: usize = 2048;

/// How many notices may be seen to at once.
pub const MOST_NOTICES: usize = 8;

/// The shortest datagram answered: the six words before the credential.
const LEAST_BYTES: usize = 24;

/// One program served over UDP, on a socket of its own.
pub struct DatagramServer {
    socket: Arc<UdpSocket>,
    serving: Serving,
}

/// What the calls on a socket are answered with.
struct Serving {
    /// The one program served on this socket, of those in the table
    /// (`programs::resolve_datagram`).
    program: u32,
    registry: Registry,
    monitor: Arc<Monitor>,
    metrics: Arc<Metrics>,
}

/// A request, and the only way to answer it.
struct Datagram {
    socket: Arc<UdpSocket>,
    from: SocketAddr,
    bytes: Vec<u8>,
}

impl Datagram {
    /// Sends `reply` to where the request came from, in the request's own
    /// bytes; one that does not fit in them is not sent.
    async fn answer(mut self, reply: &[u8]) {
        let from = self.from;
        let Some(room) = self.bytes.get_mut(..reply.len()) else {
            error!("A UDP reply longer than its request from {from}: not sent");
            return;
        };
        room.copy_from_slice(reply);
        if let Err(e) = self.socket.send_to(room, self.from).await {
            debug!("A UDP reply to {from} was not sent: {e}");
        }
    }
}

impl DatagramServer {
    /// Listens on `addr` over UDP for calls of `program`.
    pub async fn bind(
        addr: &str,
        program: u32,
        registry: Registry,
        monitor: Arc<Monitor>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let serving = Serving {
            program,
            registry,
            monitor,
            metrics,
        };
        Ok(Self { socket, serving })
    }

    /// The port it listens on.
    pub fn local_port(&self) -> Result<u16> {
        Ok(self.socket.local_addr()?.port())
    }

    /// Answers calls until `shutdown`, then the notices it is seeing to,
    /// each counted in `in_flight` as a connection is.
    pub async fn serve(self, shutdown: CancellationToken, in_flight: Arc<InFlight>) -> Result<()> {
        info!(
            "RPC over UDP on {} for program {}",
            self.socket.local_addr()?,
            self.serving.program
        );
        // One byte more than is taken, so that a longer datagram, which
        // the kernel cuts to the buffer, is seen to be longer.
        let mut buffer = vec![0; MOST_BYTES + 1];
        let mut notices = JoinSet::new();
        loop {
            let received = tokio::select! {
                () = shutdown.cancelled() => break,
                received = self.socket.recv_from(&mut buffer) => received,
            };
            let (length, from) = match received {
                Ok(received) => received,
                Err(e) => {
                    // The socket stays: a moment, so that an error that
                    // lasts does not take a whole CPU.
                    debug!("A UDP datagram was not received: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let datagram = Datagram {
                socket: Arc::clone(&self.socket),
                from,
                bytes: buffer.get(..length).unwrap_or_default().to_vec(),
            };
            while notices.try_join_next().is_some() {}
            match self.serving.reply(&datagram.bytes, Peer::new(from)) {
                None => {}
                Some(Answered::Reply(reply)) => datagram.answer(&reply).await,
                Some(Answered::Notice(_)) if notices.len() >= MOST_NOTICES => {
                    self.serving.metrics.nsm.add("too_many");
                    debug!("{MOST_NOTICES} notices are seen to: one from {from} is dropped");
                }
                Some(Answered::Notice(notice)) => {
                    let seen_to = InFlightGuard::new(Arc::clone(&in_flight));
                    let monitor = Arc::clone(&self.serving.monitor);
                    notices.spawn(see_to(monitor, notice, datagram, seen_to));
                }
            }
        }
        while notices.join_next().await.is_some() {}
        Ok(())
    }
}

/// `notice` seen to, and `datagram`, which it came in, answered.
async fn see_to(monitor: Arc<Monitor>, notice: Notice, datagram: Datagram, _until: InFlightGuard) {
    if let Some(reply) = notify::handle(&monitor, notice).await {
        datagram.answer(&reply).await;
    }
}

impl Serving {
    /// What the datagram `record` from `peer` is answered; `None` for one
    /// that is dropped (the module's doc). Counted as a record over TCP is
    /// (`crate::metrics::ServerMetrics`).
    fn reply(&self, record: &[u8], peer: Peer) -> Option<Answered> {
        let whole = |reply: Result<BytesMut>| reply.ok().map(Answered::Reply);
        let server = &self.metrics.server;
        let undecodable = || server.rpc_decode_errors_total.fetch_add(1, Relaxed);
        let header = Header::of(record);
        if header == Header::NotACall || !(LEAST_BYTES..=MOST_BYTES).contains(&record.len()) {
            undecodable();
            debug!("{} bytes over UDP from {peer}: dropped", record.len());
            return None;
        }
        let xid = record.first_chunk().copied().map(u32::from_be_bytes)?;
        if let Header::OtherRpcVersion { .. } = header {
            undecodable();
            return whole(RpcMessage::create_rpc_mismatch_reply(xid));
        }
        let Ok(call) = RpcMessage::deserialize_call(record) else {
            undecodable();
            return whole(RpcMessage::create_garbage_args_reply(xid));
        };
        server.rpc_requests_total.fetch_add(1, Relaxed);
        let refused = |reply: Result<BytesMut>| {
            server.rpc_errors_total.fetch_add(1, Relaxed);
            whole(reply)
        };
        if let Err(stat) = auth::parse_credentials(&call.cred, &call.verf) {
            return refused(RpcMessage::create_auth_error_reply(xid, stat));
        }
        if call.prog == SM_PROGRAM
            && self.program == SM_PROGRAM
            && let Some(stat) = self.monitor.refused(call.proc_, peer)
        {
            return refused(RpcMessage::create_auth_error_reply(xid, stat));
        }
        let args = record.get(server::args_offset(&call)..).unwrap_or_default();
        let resolved =
            programs::resolve_datagram(&[self.program], call.prog, call.vers, call.proc_);
        debug!(
            "UDP call from {peer}: xid={xid}, prog={}, vers={}, proc={}: {resolved:?}",
            call.prog, call.vers, call.proc_
        );
        let answered = match resolved {
            Err(refusal) => {
                return refused(RpcMessage::create_accepted_reply(xid, refusal.reply_data()));
            }
            Ok(DatagramProcedure::Portmap2(procedure)) => {
                crate::portmap::handle_datagram(procedure, &call, args, &self.registry)
                    .map(Answered::Reply)
            }
            Ok(DatagramProcedure::Nsm1(procedure)) => self
                .monitor
                .handle(procedure, &call, args, peer)
                .map_err(anyhow::Error::from),
        };
        match answered {
            Ok(answered) => Some(answered),
            Err(e) if e.is::<GarbageArgs>() => refused(RpcMessage::create_garbage_args_reply(xid)),
            Err(e) => refused(Err(e)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
