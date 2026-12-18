//! Integration tests for Phase 8 graceful shutdown (issue #25).
//!
//! These exercise the admin server's cancellation + drain path end to end
//! over a real Unix socket, plus the whole-daemon drain-timeout helper:
//!
//! - `graceful_drain_closes_a_quiet_connection_and_removes_socket` proves that a
//!   connection quiet after its answer is closed at the cancel and does not
//!   hold the drain (polrstorage/arcticwolf#30), that new connections after
//!   shutdown are refused, that the socket file is unlinked once the drain
//!   finishes, and that the request answered reached the audit log.
//!
//! That the whole-daemon drain ceiling fires, and logs a `warn` carrying the
//! aggregate in-flight count, is `shutdown::tests::
//! drain_timeout_fires_and_warns_when_handler_is_stuck`: it installs a
//! subscriber, which only `src/test_tracing.rs` may do.
//!
//! Coverage gap (Fix 3): the daemon installs its signal handlers immediately
//! after tracing init — before the FSAL build, the port binds, and the
//! admin-socket bind — so a SIGTERM that lands *during* init triggers a clean
//! shutdown rather than the default kill. That early-init path is not
//! exercised here: it would require spawning the real `main()` (which reads
//! `/etc/arcticwolf/config.toml` and binds privileged ports 111/2049) under a
//! test harness and racing a SIGTERM into the init window. It is left to the
//! VM-based `make nfstest` suite rather than these in-process unit tests.

use std::sync::Arc;
use std::time::Duration;

use arcticwolf::admin::{
    self, AdminContext, AdminRequest, AdminResponse, AuditWriter, FileAuditWriter,
};
use arcticwolf::shutdown::InFlight;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::net::UnixStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;

/// Mirror the daemon's `LengthDelimitedCodec` configuration so the client's
/// frames are exactly what the server decodes.
fn client_codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_length(4)
        .max_frame_length(1024 * 1024)
        .new_codec()
}

/// Open a persistent framed admin connection. Persistence matters: the
/// graceful-drain test reuses the *same* connection across the cancel so it
/// can prove an accepted connection keeps being serviced after shutdown
/// begins (the per-call `admin::client` helpers open a fresh socket each
/// time, which wouldn't exercise the in-flight path).
async fn connect(path: &std::path::Path) -> Framed<UnixStream, LengthDelimitedCodec> {
    let stream = UnixStream::connect(path)
        .await
        .expect("connect to admin socket");
    Framed::new(stream, client_codec())
}

/// Send one request on an existing framed connection and await the reply.
async fn round_trip(
    framed: &mut Framed<UnixStream, LengthDelimitedCodec>,
    request: &AdminRequest,
) -> AdminResponse {
    let payload = serde_json::to_vec(request).expect("serialize request");
    framed
        .send(Bytes::from(payload))
        .await
        .expect("send request");
    let frame = tokio::time::timeout(Duration::from_secs(2), framed.next())
        .await
        .expect("server replied within 2s")
        .expect("server produced a frame")
        .expect("frame is well-formed");
    serde_json::from_slice(&frame).expect("response decodes")
}

#[tokio::test]
async fn graceful_drain_closes_a_quiet_connection_and_removes_socket() {
    let socket_dir = tempfile::tempdir().expect("socket tempdir");
    let socket_path = socket_dir.path().join("admin.sock");
    let audit_dir = tempfile::tempdir().expect("audit tempdir");
    let audit_path = audit_dir.path().join("audit.jsonl");

    // Concrete handle kept for the post-drain audit flush; the context gets
    // a `dyn` clone.
    let audit = Arc::new(FileAuditWriter::open(&audit_path).expect("open audit writer"));
    let audit_dyn: Arc<dyn AuditWriter> = audit.clone();
    let (context, _export_dir, _log_guard) = AdminContext::for_test_with_audit(audit_dyn);

    let listener =
        admin::server::bind_admin_socket(&socket_path, 0o600).expect("bind admin socket");
    let token = CancellationToken::new();
    let server = tokio::spawn(admin::serve_with_shutdown(
        listener,
        socket_path.clone(),
        context,
        token.clone(),
        Arc::new(InFlight::new()),
    ));

    // Open a connection and complete a request. Once the reply lands, the
    // connection has been accepted and its handler task is tracked in the
    // server's JoinSet — so the cancel below cannot abort it.
    let mut client = connect(&socket_path).await;
    match round_trip(&mut client, &AdminRequest::Status).await {
        AdminResponse::Ok { .. } => {}
        AdminResponse::Err { error } => panic!("first status must succeed; got: {error}"),
    }

    // Begin shutdown: the accept loop stops taking new connections, and the
    // connection, quiet since its answer, is closed without waiting for the
    // client (polrstorage/arcticwolf#30). A command in flight at the cancel
    // is still answered whole: `admin::server`'s
    // `a_command_in_flight_at_shutdown_is_answered_whole`.
    token.cancel();

    // The serve task drains and returns at once, with the client still
    // connected; assert it returned Ok rather than panicking or hanging.
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("serve must drain and return within 1s")
        .expect("serve task joins cleanly")
        .expect("serve returns Ok");

    // The client reads the end of the connection, no answer.
    let after = tokio::time::timeout(Duration::from_secs(1), client.next())
        .await
        .expect("the connection is closed");
    assert!(after.is_none(), "{after:?}");

    // The socket file is unlinked once the drain completes.
    assert!(
        !socket_path.exists(),
        "admin socket file must be removed after the drain completes",
    );

    // New connections after shutdown are refused (the path is gone).
    assert!(
        UnixStream::connect(&socket_path).await.is_err(),
        "a connection attempt after shutdown must be refused",
    );

    // Flush the audit writer and confirm the request was logged.
    audit.shutdown().await;
    let contents = std::fs::read_to_string(&audit_path).expect("read audit log");
    let status_lines = contents
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["command"] == "status")
        .count();
    assert_eq!(
        status_lines, 1,
        "audit log must contain the one status request; found {status_lines} in:\n{contents}",
    );
}
