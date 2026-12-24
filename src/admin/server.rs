//! Unix-domain-socket admin server.
//!
//! `serve()` is the entry point invoked from `main.rs`. It owns the
//! listener (already bound and chmod'd by `bind_admin_socket()`) and
//! spawns one task per accepted connection. Each connection is a framed
//! JSON request/response stream; for Phase 1 every request is answered
//! with a not-implemented error.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::net::UnixListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::audit::{AuditEvent, PeerCreds, peer_creds, rfc3339_micros_now};
use super::commands;
use super::context::AdminContext;
use super::protocol::{decode_request, encode_response, framed};
use super::request::AdminRequest;
use super::response::AdminResponse;
use crate::shutdown::{InFlight, InFlightGuard};

/// How long the whole of one response may take to send, an answer or the
/// error after a malformed frame: a client that does not read it holds
/// its handler, and at shutdown the daemon's exit, no longer than this.
///
/// The socket takes about 214 KiB unread (`net.core.wmem_default`,
/// 212,992, measured on 6.8 and 7.0: 219,264 bytes of one write), and a
/// response may be up to `protocol::MAX_FRAME_BYTES`; the reader,
/// `arcticwolfctl`, takes a megabyte in milliseconds. The whole send is
/// bounded, not each step of it as the RPC replies are
/// (`rpc::connections::REPLY_STALL`): there a reply of the most may be
/// read slowly across a network, here a peer that trickles would hold
/// the handler a bound for each quarter of the buffer it takes.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bind the admin Unix domain socket at `socket_path` with the mode
/// `socket_mode`. Fails fast if the parent directory does not exist, so
/// the operator sees a clear startup error rather than a vague "bind
/// failed" deep in the listener; one the daemon may not write to fails the
/// bind, whose error names the socket's path and says "Permission denied".
///
/// The socket file is made with `socket_mode` and never has another mode:
/// `bind(2)` makes it with the mode of the socket's own inode less the
/// umask (net/unix/af_unix.c, `unix_bind_bsd`), that inode is given
/// `socket_mode` before the bind ([`bind_with_mode`]), and the daemon runs
/// with no umask (`startup::clear_umask`). No `chmod(2)` follows, so there
/// is no moment with any other mode. Nothing here reads or changes the
/// umask.
pub fn bind_admin_socket(socket_path: &Path, socket_mode: u32) -> Result<UnixListener> {
    let parent = socket_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "admin socket_path {} has no parent directory",
            socket_path.display()
        )
    })?;

    if !parent.as_os_str().is_empty() && !parent.exists() {
        anyhow::bail!(
            "admin socket parent directory {} does not exist (refusing to start with [admin] enabled = true)",
            parent.display(),
        );
    }

    // Remove a stale socket file from a previous run, if any. We only
    // unlink a path of file-type socket; refusing to remove regular files
    // protects an operator who accidentally configured `socket_path` to
    // an existing data file.
    if socket_path.exists() {
        let metadata = std::fs::symlink_metadata(socket_path).with_context(|| {
            format!(
                "failed to stat existing admin socket path {}",
                socket_path.display()
            )
        })?;
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_socket() {
            std::fs::remove_file(socket_path).with_context(|| {
                format!(
                    "failed to remove stale admin socket {}",
                    socket_path.display()
                )
            })?;
        } else {
            anyhow::bail!(
                "admin socket_path {} already exists and is not a socket; refusing to overwrite",
                socket_path.display(),
            );
        }
    }

    let listener = bind_with_mode(socket_path, socket_mode)
        .with_context(|| format!("failed to bind admin socket at {}", socket_path.display()))?;

    info!(
        "admin socket bound at {} (mode {:o})",
        socket_path.display(),
        socket_mode,
    );
    Ok(listener)
}

/// A Unix stream socket bound at `path` and listening, whose file is made
/// with `mode` less the umask: the socket's inode is given `mode`
/// (`fchmod(2)`) before `bind(2)` makes the file from it. The path is
/// held to the same limit as a plain bind's (`sun_path`, 107 bytes).
fn bind_with_mode(path: &Path, mode: u32) -> std::io::Result<UnixListener> {
    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, UnixAddr, bind, listen, socket,
    };
    use std::os::fd::AsRawFd;
    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        // Non-blocking, as tokio takes it.
        SockFlag::SOCK_CLOEXEC.union(SockFlag::SOCK_NONBLOCK),
        None,
    )?;
    rustix::fs::fchmod(&socket, rustix::fs::Mode::from_raw_mode(mode))?;
    bind(socket.as_raw_fd(), &UnixAddr::new(path)?)?;
    listen(&socket, Backlog::MAXCONN)?;
    UnixListener::from_std(std::os::unix::net::UnixListener::from(socket))
}

/// Best-effort RAII unlink of the admin socket file. Removing the socket on
/// *every* exit from [`serve_with_shutdown`] — clean drain, an `accept()`
/// error propagated via `?`, or a panic — is what stops a failed accept from
/// leaking the socket file. `main.rs` has its own fallback unlink for the
/// timeout path, but tests that call `serve_with_shutdown` directly have no
/// such fallback and relied on this guard. (Fix 15)
struct SocketCleanup<'a> {
    path: &'a Path,
}

impl Drop for SocketCleanup<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.path);
    }
}

/// Run the admin server until `shutdown` is cancelled (issue #25 Phase 8).
///
/// The accept loop races `shutdown.cancelled()` against the next
/// `accept()`: a cancellation breaks the loop so no new connections are
/// taken, while connections already accepted keep running. Per-connection
/// handlers are tracked in a [`JoinSet`] and drained after the loop breaks,
/// so an admin command in flight when the signal arrives completes rather
/// than being cut off. The whole-daemon drain timeout lives in `main.rs`, so
/// this await is intentionally unbounded here.
///
/// Each handler is given `shutdown` too ([`handle_connection`]): one that
/// waits for its client's next frame, or has part of one, closes its
/// connection as soon as the shutdown is asked, so a connected but quiet
/// client does not hold the drain (polrstorage/arcticwolf#30). A response
/// its client does not read holds it for [`RESPONSE_TIMEOUT`] at most;
/// what can still hold it until the drain timeout is a command that does
/// not end.
///
/// On any exit the socket file is unlinked by the [`SocketCleanup`] guard.
/// `main.rs` also unlinks it as a fallback for the timeout path (both use a
/// best-effort remove, so the double-unlink is harmless).
///
/// `in_flight` is the process-wide handler counter shared by all four servers;
/// each spawned handler holds an [`InFlightGuard`] so the drain-timeout warn
/// can report the aggregate still-running count. (Fix 9)
pub async fn serve_with_shutdown(
    listener: UnixListener,
    socket_path: PathBuf,
    context: Arc<AdminContext>,
    shutdown: CancellationToken,
    in_flight: Arc<InFlight>,
) -> Result<()> {
    info!("admin server accepting on {}", socket_path.display());
    // Arm the unconditional socket-file cleanup before the first fallible
    // `accept()` so an `accept` error (propagated via `?`) can't leak it. (Fix 15)
    let _cleanup = SocketCleanup { path: &socket_path };
    let mut tasks: JoinSet<()> = JoinSet::new();
    // At most `startup::ADMIN_CONNECTIONS` at once: their descriptors come
    // out of the headroom the connection budget keeps.
    let places = Arc::new(tokio::sync::Semaphore::new(
        crate::startup::ADMIN_CONNECTIONS,
    ));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accept_result = listener.accept() => {
                let (socket, _) = accept_result
                    .with_context(|| format!("admin accept failed on {}", socket_path.display()))?;
                let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
                    warn!(
                        "admin connection refused: {} are open already",
                        crate::startup::ADMIN_CONNECTIONS
                    );
                    drop(socket);
                    continue;
                };
                debug!("admin connection accepted");

                // Extract `SO_PEERCRED` once per connection. The triple is
                // fixed for the lifetime of the socket (the kernel snapshots
                // it at connect time), so we don't re-query on every request.
                let peer = peer_creds(&socket);

                let context = context.clone();
                let shutdown = shutdown.clone();
                // Count this handler in the shared in-flight gauge; the guard
                // moves into the task and decrements on completion (including
                // panic), so the gauge always settles. (Fix 9)
                let guard = InFlightGuard::new(in_flight.clone());
                tasks.spawn(async move {
                    let _in_flight = guard;
                    let _place = place;
                    if let Err(err) = handle_connection(socket, context, peer, &shutdown).await {
                        warn!("admin connection error: {err:#}");
                    }
                });
            }
        }
    }

    info!(
        in_flight = tasks.len(),
        "admin server shutting down, draining connections"
    );
    while tasks.join_next().await.is_some() {}

    // Close the listener fd so the path is no longer bound, then drop the
    // cleanup guard to unlink the socket file at a defined point (rather than
    // at the end of scope) so the log line below reflects reality. The guard
    // also runs on the early `?`/panic paths above, where this explicit drop
    // is never reached.
    drop(listener);
    drop(_cleanup);
    info!("admin socket {} removed", socket_path.display());
    Ok(())
}

/// Serves one admin connection: each frame read is executed, audited,
/// counted and answered, one after another, until the client closes, a
/// frame is malformed, or `shutdown` is cancelled.
///
/// The shutdown is looked at only while the handler waits for a frame,
/// before the first and after each answer: a command read whole is
/// executed and its response sent whatever happens to the token
/// meanwhile, and the handler then returns without reading another.
/// A response not sent whole within [`RESPONSE_TIMEOUT`] closes the
/// connection, with one warning that names its command; the command was
/// executed, and stays audited and counted. Once
/// the token is cancelled, a frame not yet taken (none begun, part of one,
/// or one whole and not yet begun) is not executed and nothing is
/// answered: the connection
/// closes, and the client reads the end of the stream, never part of a
/// response. Dropping the wait for the frame loses nothing: what the
/// codec holds of a partial frame is in `framed`, which goes with the
/// connection: `next()` only borrows it, and the buffer and the decoder's
/// state live in it (tokio-util 0.7.18, codec/framed_impl.rs,
/// `FramedImpl::poll_next`, `ReadFrame`).
async fn handle_connection<S>(
    socket: S,
    context: Arc<AdminContext>,
    peer: Option<PeerCreds>,
    shutdown: &CancellationToken,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut framed = framed(socket);

    loop {
        // `biased`: when the shutdown has been asked and a frame is also
        // ready, the frame is not begun, as on the RPC listeners
        // (`rpc::connections`, "Closing").
        let frame = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                debug!("admin connection closed for the shutdown");
                break;
            }
            frame = framed.next() => frame,
        };
        let Some(frame) = frame else { break };
        let bytes = match frame {
            Ok(bytes) => bytes,
            Err(err) => {
                // Codec-level errors (oversize frame, eof mid-frame). Record
                // a synthetic audit event *before* anything else, so an
                // operator who triggers a frame error (e.g. an oversize
                // payload) still leaves an audit trail even though the
                // request never decoded. `duration_ms` is 0: there is no
                // per-request decode→dispatch span to measure here.
                context.audit.record(AuditEvent {
                    ts: rfc3339_micros_now(),
                    peer,
                    command: "<frame-error>".to_string(),
                    request: serde_json::Value::Null,
                    result: "err",
                    error: Some(format!("{err:#}")),
                    duration_ms: 0,
                });

                // A frame error is still an admin request the server
                // accepted (and rejected). Count it under the same synthetic
                // tag the audit uses so the two surfaces agree.
                context.metrics.admin.record("<frame-error>");

                // Try to send a structured error back, then close. The
                // client may not be reading (it sent an oversize frame and
                // walked away): `send_response` bounds the send.
                let response = AdminResponse::error(format!("frame error: {err}"));
                match send_response(&mut framed, &response).await {
                    Ok(()) => {}
                    Err(Unsent::Failed(send_err)) => {
                        debug!("admin: failed to deliver frame-error response: {send_err:#}");
                    }
                    Err(Unsent::NotTaken) => {
                        warn!(
                            "admin: timed out after {:?} sending frame-error response; closing connection",
                            RESPONSE_TIMEOUT,
                        );
                    }
                }
                return Err(err.into());
            }
        };

        // Phase 6: build the audit event around dispatch and hand it to
        // the writer *before* the response is encoded. `record` is
        // fire-and-forget — the call returns immediately.
        let start = Instant::now();
        let (command_tag, request_payload) = extract_command_and_request(&bytes);
        // Count every accepted request under the same tag the audit records,
        // before dispatch — `metrics` itself counts, matching the spec.
        context.metrics.admin.record(&command_tag);
        let response = dispatch(&context, &bytes).await;
        let duration = start.elapsed();
        let event = build_audit_event(
            command_tag.clone(),
            request_payload,
            &response,
            peer,
            duration.as_millis(),
        );
        context.audit.record(event);

        match send_response(&mut framed, &response).await {
            Ok(()) => {}
            Err(Unsent::Failed(err)) => return Err(err),
            // Part of it may be on the socket: nothing can follow it.
            Err(Unsent::NotTaken) => {
                warn!(
                    "admin: the response to {command_tag:?} was not taken within {RESPONSE_TIMEOUT:?}; connection closed",
                );
                break;
            }
        }
    }
    Ok(())
}

/// Why a response was not sent whole.
enum Unsent {
    Failed(anyhow::Error),
    /// The client did not take it within [`RESPONSE_TIMEOUT`].
    NotTaken,
}

/// Peel the `command` discriminator out of the wire frame and return both
/// the tag (`"exports-add"`, `"<undecodable>"`, …) and the request body
/// minus the tag — that's what the audit `request` field carries.
///
/// We don't reuse [`crate::admin::protocol::decode_request`] for this: the
/// audit schema wants the payload "verbatim", and parsing into the typed
/// `AdminRequest` enum would drop omitted-default fields and renormalize
/// member order. Parsing as a free-form `Value` keeps the wire shape.
fn extract_command_and_request(bytes: &[u8]) -> (String, serde_json::Value) {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Object(mut map)) => {
            let tag = map
                .remove("command")
                .and_then(|v| match v {
                    serde_json::Value::String(s) => Some(s),
                    _ => None,
                })
                .unwrap_or_else(|| "<unknown>".to_string());
            (tag, serde_json::Value::Object(map))
        }
        Ok(other) => ("<unknown>".to_string(), other),
        Err(_) => ("<undecodable>".to_string(), serde_json::Value::Null),
    }
}

fn build_audit_event(
    command: String,
    request: serde_json::Value,
    response: &AdminResponse,
    peer: Option<PeerCreds>,
    duration_ms: u128,
) -> AuditEvent {
    let (result, error) = match response {
        AdminResponse::Ok { .. } => ("ok", None),
        AdminResponse::Err { error } => ("err", Some(error.clone())),
    };
    AuditEvent {
        ts: rfc3339_micros_now(),
        peer,
        command,
        request,
        result,
        error,
        duration_ms,
    }
}

/// Sends `response` whole within [`RESPONSE_TIMEOUT`], or says why not.
async fn send_response<S>(
    framed: &mut tokio_util::codec::Framed<S, tokio_util::codec::LengthDelimitedCodec>,
    response: &AdminResponse,
) -> Result<(), Unsent>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let encoded: Bytes = encode_response(response)
        .context("encoding admin response")
        .map_err(Unsent::Failed)?;
    match tokio::time::timeout(RESPONSE_TIMEOUT, framed.send(encoded)).await {
        Ok(sent) => sent
            .context("sending admin response")
            .map_err(Unsent::Failed),
        Err(_) => Err(Unsent::NotTaken),
    }
}

/// Decode an admin request frame and route it to its handler.
///
/// Only the `locks` handlers wait, for the lock books; the others read or
/// change what is at hand.
async fn dispatch(context: &AdminContext, frame: &[u8]) -> AdminResponse {
    let request = match decode_request(frame) {
        Ok(request) => request,
        // Includes the "Unknown command: ..." prefix the CLI keys on for
        // its user-facing error.
        Err(err) => return AdminResponse::error(err),
    };
    debug!("admin: dispatching {request:?}");
    match request {
        AdminRequest::Status => commands::status::handle(context),
        AdminRequest::Version => commands::version::handle(),
        AdminRequest::LogLevelGet => commands::log_level::handle_get(context),
        AdminRequest::LogLevelSet { level } => commands::log_level::handle_set(context, &level),
        AdminRequest::ExportsList => commands::exports_list::handle(context),
        AdminRequest::ExportsAdd { config, dry_run } => {
            commands::exports_add::handle(context, &config, dry_run)
        }
        AdminRequest::ExportsRemove { selector, dry_run } => {
            commands::exports_remove::handle(context, &selector, dry_run)
        }
        AdminRequest::ExportsUpdate {
            selector,
            change,
            dry_run,
        } => commands::exports_update::handle(context, &selector, &change, dry_run),
        AdminRequest::ConfigShow => commands::config_show::handle(context),
        AdminRequest::LocksList => commands::locks_list::handle(context).await,
        AdminRequest::LocksClear { client, dry_run } => {
            commands::locks_clear::handle(context, &client, dry_run).await
        }
        AdminRequest::Metrics => commands::metrics::handle(context),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};

    #[expect(clippy::await_holding_lock, reason = "the guard keeps other tests out")]
    async fn check_dispatch(frame: &[u8]) -> AdminResponse {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        dispatch(&context, frame).await
    }

    fn client_codec() -> LengthDelimitedCodec {
        // Match the server's framing: 4-byte BE length prefix, 1 MiB cap.
        // Kept inline (rather than calling into the protocol helper) so a
        // future change to either side of the wire fails this test loudly.
        LengthDelimitedCodec::builder()
            .length_field_length(4)
            .max_frame_length(1024 * 1024)
            .new_codec()
    }

    #[tokio::test]
    async fn dispatch_status_returns_ok_snapshot() {
        // Phase 2: `status` is wired end to end and answers with an Ok
        // carrier whose `data` is the health snapshot.
        let payload = serde_json::to_vec(&AdminRequest::Status).unwrap();
        match check_dispatch(&payload).await {
            AdminResponse::Ok { data } => {
                assert_eq!(data["daemon_version"], env!("CARGO_PKG_VERSION"));
                assert!(data.get("export_count").is_some());
            }
            AdminResponse::Err { error } => panic!("status must return Ok; got: {error}"),
        }
    }

    #[tokio::test]
    async fn dispatch_version_returns_ok_build_info() {
        let payload = serde_json::to_vec(&AdminRequest::Version).unwrap();
        match check_dispatch(&payload).await {
            AdminResponse::Ok { data } => {
                assert_eq!(data["daemon_version"], env!("CARGO_PKG_VERSION"));
                assert!(data["build_profile"].is_string());
            }
            AdminResponse::Err { error } => panic!("version must return Ok; got: {error}"),
        }
    }

    #[tokio::test]
    async fn dispatch_unknown_command_returns_unknown_command_error() {
        // The server layer is responsible for surfacing "Unknown command:
        // foo" through `AdminResponse::Err` (not for example by closing
        // the socket). Pins the AC from issue #25's "unknown command error
        // shape" test bullet.
        let frame = br#"{"command":"banana"}"#;
        let response = check_dispatch(frame).await;
        match response {
            AdminResponse::Err { error } => {
                assert!(
                    error.contains("Unknown command"),
                    "unknown commands must surface as 'Unknown command: ...'; got: {error}",
                );
            }
            AdminResponse::Ok { .. } => panic!("unknown command must not return Ok"),
        }
    }

    #[test]
    fn bind_admin_socket_fails_fast_on_missing_parent_dir() {
        // Acceptance criterion from issue #25: the daemon must refuse to
        // start with `[admin] enabled = true` if the socket's parent
        // directory does not exist. `bind_admin_socket` is the choke
        // point — `main.rs` propagates this error via `?` so verifying
        // the failure here pins the AC end-to-end without needing to
        // boot the full daemon.
        let socket_path = std::path::PathBuf::from("/does/not/exist/admin.sock");
        let err = bind_admin_socket(&socket_path, 0o600)
            .expect_err("missing parent dir must error")
            .to_string();
        assert!(
            err.contains("does not exist"),
            "error should mention the missing parent dir; got: {err}",
        );
    }

    /// What inotify says happened in a directory: each event's mask and
    /// the name it is about.
    struct Watch {
        fd: std::os::fd::OwnedFd,
    }

    impl Watch {
        fn new(dir: &Path) -> Self {
            use std::os::fd::FromRawFd;
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: inotify_init1 takes no pointer; a negative result is
            // checked before the descriptor is owned.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            assert!(fd >= 0, "{}", std::io::Error::last_os_error());
            // SAFETY: `fd` is a new descriptor no one else owns.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
            use std::os::fd::AsRawFd;
            // SAFETY: `path` is a NUL-terminated string that outlives the call.
            let watch = unsafe {
                libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), libc::IN_ALL_EVENTS)
            };
            assert!(watch >= 0, "{}", std::io::Error::last_os_error());
            Self { fd }
        }

        /// The events so far, in order.
        fn events(&self) -> Vec<(u32, String)> {
            use std::io::Read;
            let mut file = std::fs::File::from(self.fd.try_clone().unwrap());
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                match file.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => bytes.extend_from_slice(&buffer[..read]),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("reading inotify events: {error}"),
                }
            }
            let mut events = Vec::new();
            let mut at = 0;
            while at < bytes.len() {
                let word =
                    |from: usize| u32::from_ne_bytes(bytes[from..from + 4].try_into().unwrap());
                let (mask, len) = (word(at + 4), word(at + 12) as usize);
                let name = &bytes[at + 16..at + 16 + len];
                let name = name.split(|byte| *byte == 0).next().unwrap();
                events.push((mask, String::from_utf8_lossy(name).into_owned()));
                at += 16 + len;
            }
            events
        }
    }

    /// The admin socket file is made with `socket_mode` and has no other
    /// mode, ever: at its path inotify sees it made (`IN_CREATE`) and
    /// nothing else, no `IN_ATTRIB`, so the mode it has afterwards, 0640, is
    /// the mode it was made with. In a daemon started under a permissive
    /// and under a restrictive umask alike (0640 is asked for, which 077
    /// would cut): each child is started under its umask and clears it as
    /// the daemon does (`test_children::under_umasks`); this process's
    /// umask is not changed.
    #[test]
    fn the_admin_socket_is_made_with_its_mode_under_any_umask() {
        let Some(mask) = crate::test_children::under_umasks(&["000", "077"]) else {
            return;
        };
        use std::os::unix::fs::PermissionsExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("admin.sock");
        let watch = Watch::new(dir.path());
        let _listener = bind_admin_socket(&socket_path, 0o640).unwrap();
        let events = watch.events();
        let at_its_path: Vec<u32> = events
            .iter()
            .filter(|(_, name)| name == "admin.sock")
            .map(|(event, _)| *event)
            .collect();
        assert_eq!(at_its_path, vec![libc::IN_CREATE], "{events:?}");
        let mode = std::fs::metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o640, "started under umask {mask:03o}");
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap();
    }

    /// A socket path as long as a plain `bind(2)` takes (107 bytes, the
    /// size of `sun_path` less its NUL) binds; one byte longer fails, as a
    /// plain bind does, and the error names the path.
    #[tokio::test]
    async fn bind_admin_socket_takes_the_paths_a_plain_bind_takes() {
        let dir = tempfile::tempdir().unwrap();
        // A path of `length` bytes in `dir`, its name made of `letter`.
        let path = |length: usize, letter: &str| {
            dir.path()
                .join(letter.repeat(length - dir.path().as_os_str().len() - 1))
        };
        assert_eq!(path(107, "s").as_os_str().len(), 107);

        let _plain = std::os::unix::net::UnixListener::bind(path(107, "p")).unwrap();
        let _listener = bind_admin_socket(&path(107, "s"), 0o600).unwrap();
        std::os::unix::net::UnixStream::connect(path(107, "s")).unwrap();

        std::os::unix::net::UnixListener::bind(path(108, "p")).unwrap_err();
        let too_long = path(108, "s");
        let error = bind_admin_socket(&too_long, 0o600).unwrap_err();
        assert!(
            format!("{error:#}").contains(&too_long.display().to_string()),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn bind_admin_socket_sets_requested_mode() {
        // The chmod step is what gives operators the `0o600` permission
        // they configured. Round-trip the mode through `stat(2)` so a
        // future refactor can't silently drop it. `bind_admin_socket` is
        // itself synchronous but it registers the listener with the Tokio
        // reactor, which `#[tokio::test]` supplies.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("admin.sock");
        let _listener = bind_admin_socket(&socket_path, 0o600).expect("bind admin sock");
        let mode = std::fs::metadata(&socket_path)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "bind_admin_socket must apply the requested mode; got {mode:o}",
        );
    }

    #[tokio::test]
    async fn bind_admin_socket_unlinks_stale_socket() {
        // A previous daemon process may have exited without unlinking its
        // socket file (kill -9, container OOM, etc.). The next start must
        // recover by removing the stale entry and binding fresh, otherwise
        // operators would have to manually `rm` the socket after every
        // unclean shutdown.
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("admin.sock");
        let stale = UnixListener::bind(&socket_path).expect("create stale socket");
        // Drop the listener without `remove_file` — same shape as a previous
        // run that died before its Drop ran.
        drop(stale);
        assert!(
            socket_path.exists(),
            "test precondition: stale socket file must remain after drop",
        );
        let _listener = bind_admin_socket(&socket_path, 0o600)
            .expect("bind_admin_socket must recover from a stale socket file");
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap();
    }

    #[tokio::test]
    async fn bind_admin_socket_refuses_non_socket_path() {
        // If the operator typos `socket_path` to point at an existing data
        // file (e.g. `/etc/passwd`, or some innocent file under
        // `/run/arcticwolf/`), the daemon MUST refuse rather than unlink
        // and overwrite. The branch in `bind_admin_socket` that gates the
        // unlink on `file_type().is_socket()` is the guard for this; this
        // test pins it.
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("not-actually-a-socket");
        std::fs::write(&socket_path, b"hello").expect("create regular file");
        let err = bind_admin_socket(&socket_path, 0o600)
            .expect_err("regular file at socket_path must error")
            .to_string();
        assert!(
            err.contains("not a socket"),
            "error should explain why the path can't be reused; got: {err}",
        );
        // Critical: the daemon must NOT have removed the operator's file.
        let contents = std::fs::read(&socket_path).expect("file must still exist");
        assert_eq!(
            contents, b"hello",
            "daemon must leave the existing non-socket file untouched",
        );
    }

    /// A symbolic link at the socket's path is refused, the link and what
    /// it points at left as they are; a dangling one too, by the bind,
    /// which does not follow it.
    #[tokio::test]
    async fn bind_admin_socket_refuses_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"hello").unwrap();
        for (name, to) in [
            ("link", target.clone()),
            ("dangling", dir.path().join("nowhere")),
        ] {
            let socket_path = dir.path().join(name);
            std::os::unix::fs::symlink(&to, &socket_path).unwrap();
            bind_admin_socket(&socket_path, 0o600).unwrap_err();
            let link = std::fs::symlink_metadata(&socket_path).unwrap();
            assert!(link.file_type().is_symlink(), "{name}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"hello");
        assert!(!dir.path().join("nowhere").exists());
    }

    /// End-to-end wire test: bind a socket in a tempdir, connect a client,
    /// send a length-prefixed `AdminRequest::Status` frame, and assert the
    /// server replies with an Ok `AdminResponse` carrying the snapshot.
    /// Exercises the same code path `main.rs` uses, just over a tempdir
    /// socket instead of `/run/arcticwolf/admin.sock`.
    #[tokio::test]
    async fn end_to_end_round_trip_through_unix_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("admin.sock");

        let listener = bind_admin_socket(&socket_path, 0o600).expect("bind admin sock");
        let (context, _export_tmp, _log_guard) = AdminContext::for_test();
        let socket_path_for_serve = socket_path.clone();
        let token = CancellationToken::new();
        let server = tokio::spawn(serve_with_shutdown(
            listener,
            socket_path_for_serve,
            context,
            token.clone(),
            Arc::new(InFlight::new()),
        ));

        let stream = tokio::net::UnixStream::connect(&socket_path)
            .await
            .expect("connect to admin socket");
        let mut framed: Framed<tokio::net::UnixStream, LengthDelimitedCodec> =
            Framed::new(stream, client_codec());

        let payload = serde_json::to_vec(&AdminRequest::Status).expect("serialize");
        framed
            .send(bytes::Bytes::from(payload))
            .await
            .expect("send request");

        let frame = tokio::time::timeout(Duration::from_secs(2), framed.next())
            .await
            .expect("server replied within 2s")
            .expect("server produced a frame")
            .expect("frame is well-formed");
        let response: AdminResponse = serde_json::from_slice(&frame).expect("response decodes");
        match response {
            AdminResponse::Ok { data } => {
                assert_eq!(data["daemon_version"], env!("CARGO_PKG_VERSION"));
            }
            AdminResponse::Err { error } => {
                panic!("phase 2 server must answer status with Ok; got: {error}")
            }
        }

        // Close the client so its handler task ends, then cancel and await a
        // clean drain — the representative shutdown path (Fix 18).
        drop(framed);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serve drains within 5s")
            .expect("serve task joins")
            .expect("serve returns Ok");
    }

    /// At most `ADMIN_CONNECTIONS` admin connections are served at once: one
    /// more is closed, and once one ends another is served.
    #[tokio::test]
    async fn admin_connections_past_the_limit_are_closed() {
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("admin.sock");
        let listener = bind_admin_socket(&socket_path, 0o600).expect("bind admin sock");
        let (context, _export_tmp, _log_guard) = AdminContext::for_test();
        let token = CancellationToken::new();
        let server = tokio::spawn(serve_with_shutdown(
            listener,
            socket_path.clone(),
            context,
            token.clone(),
            Arc::new(InFlight::new()),
        ));
        let ask = |stream: tokio::net::UnixStream| async move {
            let mut framed = Framed::new(stream, client_codec());
            let payload = serde_json::to_vec(&AdminRequest::Status).expect("serialize");
            if framed.send(bytes::Bytes::from(payload)).await.is_err() {
                return (false, framed);
            }
            let frame = tokio::time::timeout(Duration::from_secs(5), framed.next()).await;
            (frame.expect("an answer or the end").is_some(), framed)
        };

        let mut open = Vec::new();
        for _ in 0..crate::startup::ADMIN_CONNECTIONS {
            let stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
            let (answered, framed) = ask(stream).await;
            assert!(answered);
            open.push(framed);
        }
        let mut refused = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), refused.read_to_end(&mut rest));
        assert!(
            read.await.expect("closed").is_ok() && rest.is_empty(),
            "closed"
        );

        drop(open.pop());
        let mut answered = false;
        for _ in 0..50 {
            let stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
            let (got, framed) = ask(stream).await;
            if got {
                answered = true;
                open.push(framed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(answered, "a place given back is taken again");
        drop(open);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serve drains within 5s")
            .expect("serve task joins")
            .expect("serve returns Ok");
    }

    /// The RAII `SocketCleanup` guard is what makes `serve_with_shutdown`
    /// unlink the socket file on *every* exit — including the `accept()`-error
    /// `?` return that, before Fix 15, leaked the file (tests have no
    /// `main.rs` fallback unlink). Rather than fight tokio's readiness-based
    /// accept loop to synthesize that error path, we pin the guard's contract
    /// directly: it removes the file on a normal drop.
    #[test]
    fn socket_cleanup_guard_removes_file_on_drop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("admin.sock");
        std::fs::write(&path, b"").expect("create placeholder socket file");
        assert!(path.exists(), "precondition: file present");
        {
            let _guard = SocketCleanup {
                path: path.as_path(),
            };
        } // guard drops here
        assert!(
            !path.exists(),
            "SocketCleanup must remove the socket file when it drops (Fix 15)",
        );
    }

    /// The guard must also fire on the panic-unwind path, since a panicking
    /// connection handler must not leave the socket file behind.
    #[test]
    fn socket_cleanup_guard_runs_on_panic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("admin.sock");
        std::fs::write(&path, b"").expect("create placeholder socket file");
        assert!(path.exists(), "precondition: file present");
        let path_for_closure = path.clone();
        let result = std::panic::catch_unwind(|| {
            let _guard = SocketCleanup {
                path: path_for_closure.as_path(),
            };
            panic!("simulated handler panic");
        });
        assert!(result.is_err(), "the closure must have panicked");
        assert!(
            !path.exists(),
            "SocketCleanup must remove the socket file even on a panic unwind (Fix 15)",
        );
    }

    /// A codec-level frame error must still leave an audit trail. We point
    /// the context at a `FileAuditWriter` over a tempfile, connect a raw
    /// client, and write a 4-byte length prefix declaring a ~4 GiB frame —
    /// far past the server codec's 1 MiB cap, so the decoder errors on the
    /// length field alone (without waiting for the body). The connection
    /// then dies, but the synthetic `<frame-error>` event must have been
    /// recorded first.
    #[tokio::test]
    async fn frame_error_records_synthetic_audit_event() {
        use crate::admin::audit::FileAuditWriter;
        use tokio::io::AsyncWriteExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("admin.sock");
        let audit_path = dir.path().join("audit.jsonl");

        let listener = bind_admin_socket(&socket_path, 0o600).expect("bind admin sock");
        let audit = Arc::new(FileAuditWriter::open(&audit_path).expect("open audit writer"));
        let (context, _export_tmp, _log_guard) = AdminContext::for_test_with_audit(audit);
        let socket_path_for_serve = socket_path.clone();
        let token = CancellationToken::new();
        let server = tokio::spawn(serve_with_shutdown(
            listener,
            socket_path_for_serve,
            context,
            token.clone(),
            Arc::new(InFlight::new()),
        ));

        let mut stream = tokio::net::UnixStream::connect(&socket_path)
            .await
            .expect("connect to admin socket");
        stream
            .write_all(&[0xFF, 0xFF, 0xFF, 0xFF])
            .await
            .expect("write oversize length prefix");
        stream.flush().await.expect("flush");

        let lines = wait_for_audit_lines(&audit_path, 1).await;
        let value: serde_json::Value =
            serde_json::from_str(&lines[0]).expect("audit line is valid JSON");
        assert_eq!(value["command"], "<frame-error>");
        assert_eq!(value["result"], "err");
        assert!(
            value["error"].as_str().is_some(),
            "frame-error event must carry an error string; got: {value}",
        );
        assert!(
            value["request"].is_null(),
            "frame-error event request must be null; got: {value}",
        );

        // The frame-error handler has already returned (the server closed the
        // connection), so cancel + await drains cleanly (Fix 18).
        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serve drains within 5s")
            .expect("serve task joins")
            .expect("serve returns Ok");
    }

    /// How long a shutdown may take in the tests below: far under the
    /// drain timeout (30 s), so that a handler that does not see the
    /// shutdown fails the test instead of waiting for the ceiling.
    const PROMPT: Duration = Duration::from_secs(1);

    /// An admin server on a socket of its own, for the shutdown tests.
    struct Serving {
        socket_path: PathBuf,
        context: Arc<AdminContext>,
        token: CancellationToken,
        in_flight: Arc<InFlight>,
        server: tokio::task::JoinHandle<Result<()>>,
        _dir: tempfile::TempDir,
        _export: tempfile::TempDir,
        _log_guard: crate::admin::context::TestLogFilterGuard,
    }

    impl Serving {
        fn new(audit: Arc<dyn crate::admin::audit::AuditWriter>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("admin.sock");
            let listener = bind_admin_socket(&socket_path, 0o600).unwrap();
            let (context, export, log_guard) = AdminContext::for_test_with_audit(audit);
            let token = CancellationToken::new();
            let in_flight = Arc::new(InFlight::new());
            let server = tokio::spawn(serve_with_shutdown(
                listener,
                socket_path.clone(),
                context.clone(),
                token.clone(),
                in_flight.clone(),
            ));
            Self {
                socket_path,
                context,
                token,
                in_flight,
                server,
                _dir: dir,
                _export: export,
                _log_guard: log_guard,
            }
        }

        /// Waits until `count` connections have a handler.
        async fn accepted(&self, count: usize) {
            let deadline = Instant::now() + PROMPT;
            while self.in_flight.load() != count {
                assert!(Instant::now() < deadline, "{count} connections accepted");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// Asks the shutdown: the server returns within [`PROMPT`] and its
        /// socket file is gone.
        async fn stopped_promptly(self) {
            self.token.cancel();
            tokio::time::timeout(PROMPT, self.server)
                .await
                .expect("the server returns within a second of the shutdown")
                .unwrap()
                .unwrap();
            assert!(!self.socket_path.exists(), "the socket file is removed");
        }
    }

    /// Everything the server sends `stream` until it closes it. A close
    /// with bytes of the client's still unread is a reset
    /// (net/unix/af_unix.c, `unix_release_sock`), which ends it the same.
    async fn the_rest(stream: &mut UnixStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut rest = Vec::new();
        let read = tokio::time::timeout(PROMPT, stream.read_to_end(&mut rest))
            .await
            .expect("the connection is closed");
        if let Err(error) = read {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        rest
    }

    /// A client that connected and sent nothing does not hold the
    /// shutdown: its connection is closed at once (#30).
    #[tokio::test]
    async fn shutdown_closes_a_connection_that_sent_nothing() {
        let serving = Serving::new(Arc::new(crate::admin::audit::NoopAuditWriter));
        let mut client = UnixStream::connect(&serving.socket_path).await.unwrap();
        serving.accepted(1).await;
        serving.stopped_promptly().await;
        assert!(the_rest(&mut client).await.is_empty());
    }

    /// A client quiet after one command answered does not hold the
    /// shutdown either.
    #[tokio::test]
    async fn shutdown_closes_a_connection_quiet_after_an_answer() {
        let serving = Serving::new(Arc::new(crate::admin::audit::NoopAuditWriter));
        let stream = UnixStream::connect(&serving.socket_path).await.unwrap();
        let mut framed = Framed::new(stream, client_codec());
        let payload = serde_json::to_vec(&AdminRequest::Status).unwrap();
        framed.send(Bytes::from(payload)).await.unwrap();
        let answer = tokio::time::timeout(PROMPT, framed.next()).await.unwrap();
        assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
        serving.stopped_promptly().await;
        let after = tokio::time::timeout(PROMPT, framed.next()).await.unwrap();
        assert!(after.is_none(), "{after:?}");
    }

    /// A frame begun and not finished at the shutdown is not executed and
    /// not answered: the connection closes, and the client reads its end
    /// and no byte of a response.
    #[tokio::test]
    async fn shutdown_closes_a_connection_mid_frame_unanswered() {
        use tokio::io::AsyncWriteExt;
        let serving = Serving::new(Arc::new(crate::admin::audit::NoopAuditWriter));
        let metrics = serving.context.metrics.clone();
        let mut client = UnixStream::connect(&serving.socket_path).await.unwrap();
        let payload = serde_json::to_vec(&AdminRequest::Status).unwrap();
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        client.write_all(&length).await.unwrap();
        client
            .write_all(&payload[..payload.len() / 2])
            .await
            .unwrap();
        serving.accepted(1).await;
        serving.stopped_promptly().await;
        assert!(the_rest(&mut client).await.is_empty());
        let counted = metrics
            .admin
            .commands_total
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(counted, 0, "nothing was executed");
    }

    /// An audit writer that holds the handler in `record` until the test
    /// lets it go: a command executed and not yet answered. It keeps the
    /// tags of the events it was given.
    struct Holding {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        recorded: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl crate::admin::audit::AuditWriter for Holding {
        fn record(&self, event: AuditEvent) {
            self.entered.send(()).unwrap();
            let release = self.release.lock().unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
            self.recorded.lock().unwrap().push(event.command);
        }

        async fn shutdown(&self) {}
    }

    /// A command being executed when the shutdown is asked completes: its
    /// response is sent whole, it is audited and counted, and the server
    /// then returns without waiting for another frame from the client,
    /// which stays connected and quiet. (Two workers: the handler holds
    /// one in `record` while the accept loop sees the shutdown on the
    /// other.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_command_in_flight_at_shutdown_is_answered_whole() {
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release) = std::sync::mpsc::channel();
        let holding = Arc::new(Holding {
            entered,
            release: std::sync::Mutex::new(release),
            recorded: std::sync::Mutex::new(Vec::new()),
        });
        let serving = Serving::new(holding.clone());
        let metrics = serving.context.metrics.clone();
        let stream = UnixStream::connect(&serving.socket_path).await.unwrap();
        let mut framed = Framed::new(stream, client_codec());
        let payload = serde_json::to_vec(&AdminRequest::Status).unwrap();
        framed.send(Bytes::from(payload)).await.unwrap();
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the command is executed");

        serving.token.cancel();
        release_tx.send(()).unwrap();
        let answer = tokio::time::timeout(PROMPT, framed.next())
            .await
            .expect("answered")
            .expect("a frame, not the end")
            .expect("a whole frame");
        let answer: AdminResponse = serde_json::from_slice(&answer).unwrap();
        assert!(matches!(answer, AdminResponse::Ok { .. }), "{answer:?}");
        serving.stopped_promptly().await;

        assert_eq!(*holding.recorded.lock().unwrap(), vec!["status"]);
        let counted = metrics
            .admin
            .commands_total
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(counted, 1);
        let after = tokio::time::timeout(PROMPT, framed.next()).await.unwrap();
        assert!(after.is_none(), "{after:?}");
    }

    /// An audit writer that keeps the tag of each event it is given.
    #[derive(Default)]
    struct Recording(std::sync::Mutex<Vec<String>>);

    impl Recording {
        fn tags(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl crate::admin::audit::AuditWriter for Recording {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event.command);
        }

        async fn shutdown(&self) {}
    }

    /// A `log-level set` refused with its directive in the error twice: a
    /// response of about 600 KB, more than the socket takes unread (about
    /// 214 KiB, [`RESPONSE_TIMEOUT`]) and less than a frame's most.
    fn large_request() -> Bytes {
        let level = format!("a={}", "x".repeat(300_000));
        Bytes::from(serde_json::to_vec(&AdminRequest::LogLevelSet { level }).unwrap())
    }

    /// Connects to `serving` and sends [`large_request`]; reads nothing.
    async fn ask_and_read_nothing(serving: &Serving) -> Framed<UnixStream, LengthDelimitedCodec> {
        let stream = UnixStream::connect(&serving.socket_path).await.unwrap();
        let mut framed = Framed::new(stream, client_codec());
        framed.send(large_request()).await.unwrap();
        serving.accepted(1).await;
        framed
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A command whose response the socket cannot hold, from a client that
    /// reads none of it: the handler returns at [`RESPONSE_TIMEOUT`] (on the
    /// test's clock), one warning names the command, and the command stays
    /// audited and counted. The client reads part of a frame and the end.
    fn a_response_not_taken_closes_its_connection_at_the_bound(alone) {
        let logged = alone.capture();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let recording = Arc::new(Recording::default());
            let serving = Serving::new(recording.clone());
            let mut framed = ask_and_read_nothing(&serving).await;
            let started = tokio::time::Instant::now();
            tokio::time::timeout(RESPONSE_TIMEOUT + PROMPT, async {
                while serving.in_flight.load() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the handler returns at the bound");
            let took = started.elapsed();
            assert!(took >= RESPONSE_TIMEOUT, "{took:?}");

            assert_eq!(recording.tags(), vec!["log-level-set"]);
            let counted = serving
                .context
                .metrics
                .admin
                .commands_total
                .load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(counted, 1);
            let lines = logged.lines("was not taken");
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains("WARN") && lines[0].contains("\"log-level-set\""),
                "{lines:?}"
            );
            let read = tokio::time::timeout(PROMPT, framed.next())
                .await
                .expect("the connection is closed");
            assert!(!matches!(read, Some(Ok(_))), "{read:?}");
            serving.stopped_promptly().await;
        });
    }
    }

    /// The same at the shutdown: the server returns at the bound, not at
    /// the drain timeout (which `serve_with_shutdown` does not have).
    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_a_response_not_taken_only_until_the_bound() {
        let recording = Arc::new(Recording::default());
        let serving = Serving::new(recording.clone());
        let _framed = ask_and_read_nothing(&serving).await;
        tokio::time::timeout(PROMPT, async {
            while recording.tags().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the command is executed");

        serving.token.cancel();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(RESPONSE_TIMEOUT + PROMPT, serving.server)
            .await
            .expect("the server returns at the bound")
            .unwrap()
            .unwrap();
        let took = started.elapsed();
        assert!(took <= RESPONSE_TIMEOUT, "{took:?}");
        assert!(!serving.socket_path.exists(), "the socket file is removed");
    }

    /// A client that reads takes the whole of a response far larger than
    /// the socket holds, and the connection serves its next command.
    #[tokio::test]
    async fn a_client_that_reads_takes_a_large_response_whole() {
        let serving = Serving::new(Arc::new(crate::admin::audit::NoopAuditWriter));
        let stream = UnixStream::connect(&serving.socket_path).await.unwrap();
        let mut framed = Framed::new(stream, client_codec());
        for _ in 0..2 {
            framed.send(large_request()).await.unwrap();
            let frame = tokio::time::timeout(PROMPT, framed.next())
                .await
                .expect("answered")
                .expect("a frame, not the end")
                .expect("a whole frame");
            match serde_json::from_slice(&frame).unwrap() {
                AdminResponse::Err { error } => assert!(error.len() > 600_000, "{}", error.len()),
                AdminResponse::Ok { data } => panic!("{data}"),
            }
        }
        serving.stopped_promptly().await;
    }

    /// The error after a malformed frame is bounded as before: over a
    /// transport that holds 16 bytes, from a client that reads nothing, the
    /// handler returns at [`RESPONSE_TIMEOUT`], the frame error audited.
    #[tokio::test(start_paused = true)]
    async fn the_error_after_a_malformed_frame_is_bounded_too() {
        use tokio::io::AsyncWriteExt;
        let recording = Arc::new(Recording::default());
        let (context, _export, _log_guard) = AdminContext::for_test_with_audit(recording.clone());
        let (mut client, server) = tokio::io::duplex(16);
        client.write_all(&[0xFF; 4]).await.unwrap();
        let started = tokio::time::Instant::now();
        let shutdown = CancellationToken::new();
        let handled = tokio::time::timeout(
            RESPONSE_TIMEOUT + PROMPT,
            handle_connection(server, context, None, &shutdown),
        )
        .await
        .expect("the handler returns at the bound");
        assert!(handled.is_err(), "{handled:?}");
        let took = started.elapsed();
        assert!(took >= RESPONSE_TIMEOUT, "{took:?}");
        assert_eq!(recording.tags(), vec!["<frame-error>"]);
    }

    /// Poll `path` until at least `min_lines` non-empty lines are present.
    /// The `FileAuditWriter` drains on a `tokio::spawn` task we can't join,
    /// so the test observes the file. Bounded by a 2s ceiling so a wedged
    /// writer surfaces as a failure, not a hang.
    async fn wait_for_audit_lines(path: &std::path::Path, min_lines: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(contents) = tokio::fs::read_to_string(path).await {
                let lines: Vec<String> = contents
                    .lines()
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string())
                    .collect();
                if lines.len() >= min_lines {
                    return lines;
                }
            }
            if Instant::now() >= deadline {
                panic!(
                    "audit writer never produced {min_lines} lines at {}",
                    path.display()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
