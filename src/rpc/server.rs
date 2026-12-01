// RPC TCP Server with Record Marking
//
// Implements Sun RPC over TCP with record marking protocol (RFC 5531)

use anyhow::{Result, anyhow};
use bytes::{BufMut, BytesMut};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::fsal::{ExportRegistry, NfsBackend};
use crate::metrics::Metrics;
use crate::portmap::Registry;
use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};
use crate::rpc::auth;
use crate::shutdown::{InFlight, InFlightGuard};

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
}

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
        })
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
    /// taken, while connections already accepted continue to run. Every
    /// per-connection handler is tracked in a [`JoinSet`]; after the loop
    /// breaks we await the set so in-flight requests drain before returning.
    /// The whole-daemon drain timeout lives in `main.rs`, so this await is
    /// intentionally unbounded here.
    ///
    /// Known limitation (follow-up to #25): per-connection handlers do not
    /// currently check `shutdown` between requests, so a *connected but idle*
    /// client (no traffic, handler parked in `read_exact`) keeps its task
    /// alive and blocks the drain until the whole-daemon timeout ceiling fires.
    /// Active connections drain promptly; only silent-idle ones hit the
    /// ceiling. Nudging idle connections on cancel is tracked as a follow-up.
    ///
    /// `in_flight` is the process-wide handler counter shared by all four
    /// servers; each spawned handler holds an [`InFlightGuard`] so the
    /// drain-timeout warn can report the aggregate still-running count. (Fix 9)
    pub async fn serve(&self, shutdown: CancellationToken, in_flight: Arc<InFlight>) -> Result<()> {
        let label = self.service_label();
        info!(
            "RPC server listening on {} for programs {:?}",
            self.listener.local_addr()?,
            self.allowed_programs
        );

        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                accept_result = self.listener.accept() => {
                    let (socket, peer_addr) = accept_result?;
                    info!("New connection from {}", peer_addr);

                    let registry = self.registry.clone();
                    let filesystem = self.filesystem.clone();
                    let allowed_programs = self.allowed_programs.clone();
                    let metrics = self.metrics.clone();
                    // Count this handler in the shared in-flight gauge; the
                    // guard moves into the task and decrements on completion
                    // (including panic), so the gauge always settles. (Fix 9)
                    let guard = InFlightGuard::new(in_flight.clone());
                    tasks.spawn(async move {
                        let _in_flight = guard;
                        if let Err(e) = handle_connection(
                            socket,
                            registry,
                            filesystem,
                            &allowed_programs,
                            metrics,
                        )
                        .await
                        {
                            error!("Connection error from {}: {}", peer_addr, e);
                        }
                    });
                }
            }
        }

        info!(
            server = label,
            in_flight = tasks.len(),
            "shutdown requested, draining in-flight requests"
        );
        while tasks.join_next().await.is_some() {}
        info!(server = label, "drain complete");
        Ok(())
    }
}

/// Handle a single TCP connection
async fn handle_connection(
    mut socket: TcpStream,
    registry: Registry,
    filesystem: Arc<dyn NfsBackend>,
    allowed_programs: &[u32],
    metrics: Arc<Metrics>,
) -> Result<()> {
    let mut buffer = BytesMut::with_capacity(8192);

    loop {
        // TODO(follow-up to #25): nudge idle connections on cancel. This loop
        // blocks in `read_exact` waiting for the next request; it does not race
        // the shutdown token, so an idle client holds its handler (and the
        // drain) open until the whole-daemon timeout ceiling.
        // Read record marking fragment header (4 bytes)
        let mut header = [0u8; 4];
        if socket.read_exact(&mut header).await.is_err() {
            debug!("Connection closed by peer");
            break;
        }

        // Parse record marking header
        // Bit 31: last fragment (1 = last, 0 = more fragments)
        // Bits 0-30: fragment length
        let header_u32 = u32::from_be_bytes(header);
        let is_last = (header_u32 & 0x80000000) != 0;
        let fragment_len = (header_u32 & 0x7FFFFFFF) as usize;

        debug!("Record marking: last={}, length={}", is_last, fragment_len);

        // Read fragment data
        let mut fragment = vec![0u8; fragment_len];
        socket.read_exact(&mut fragment).await?;
        buffer.put_slice(&fragment);

        // If this is the last fragment, process the complete RPC message
        if is_last {
            debug!("Complete RPC message received ({} bytes)", buffer.len());

            let response = match handle_rpc_message(
                &buffer,
                &registry,
                filesystem.as_ref(),
                allowed_programs,
                &metrics,
            )
            .await
            {
                Ok(response) => response,
                Err(e) => {
                    error!("Failed to handle RPC message: {}", e);

                    // Try to parse XID from buffer to send proper error response
                    if let Some(xid) = buffer.first_chunk().copied().map(u32::from_be_bytes) {
                        // Send PROG_UNAVAIL error response
                        match RpcMessage::create_prog_unavail_reply(xid) {
                            Ok(error_response) => {
                                warn!("Sending PROG_UNAVAIL error response for xid={}", xid);
                                error_response
                            }
                            Err(serialize_err) => {
                                error!("Failed to create error response: {}", serialize_err);
                                continue; // Skip this message and wait for next one
                            }
                        }
                    } else {
                        error!("Buffer too short to extract XID");
                        continue; // Skip this message and wait for next one
                    }
                }
            };

            // Send response with record marking
            // IMPORTANT: Record mark and payload must be sent in a single write()
            // to avoid TCP fragmentation causing client parsing issues
            let response_len = response.len() as u32;
            let record_header = response_len | 0x80000000; // Set last fragment bit

            // Combine record mark + payload into single buffer
            let mut full_response = Vec::with_capacity(4 + response.len());
            full_response.extend_from_slice(&record_header.to_be_bytes());
            full_response.extend_from_slice(&response);

            socket.write_all(&full_response).await?;
            socket.flush().await?;

            debug!("Sent response ({} bytes)", response.len());

            // Clear buffer for next message
            buffer.clear();
        }
    }

    Ok(())
}

/// Handle a complete RPC message.
///
/// Takes `&dyn NfsBackend` so each dispatcher can be handed the trait view
/// it actually needs: MOUNT only touches `ExportRegistry`, while NFS still
/// needs the full `Filesystem`. Trait upcasting is stable since Rust 1.86.
async fn handle_rpc_message(
    data: &[u8],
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
    result
}

/// Route an already-decoded RPC call to its program handler.
///
/// Split out of [`handle_rpc_message`] so the request/error counters wrap a
/// single call site: every `Err` this returns (unknown program, malformed
/// auth, downstream handler failure) is counted once as an RPC error.
async fn route_rpc_call(
    call: &rpc_call_msg,
    data: &[u8],
    registry: &Registry,
    filesystem: &dyn NfsBackend,
    allowed_programs: &[u32],
    metrics: &Metrics,
) -> Result<BytesMut> {
    // Check if this program is allowed on this server instance
    if !allowed_programs.contains(&call.prog) {
        warn!(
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
            warn!(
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
    let args_data = data.get(args_offset..).unwrap_or(&[]);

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
            crate::nfs::dispatch(call, args_data, filesystem, metrics, &cred).await
        }
        _ => {
            warn!("Unknown program number: {}", call.prog);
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
}
