//! `locks list` and `locks clear` over the admin socket, on lock books
//! with a state directory: what an operator is answered, and what the
//! audit log keeps of it.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use crate::admin::{self, AdminContext, AuditWriter, FileAuditWriter, client};
use crate::fsal::locks::memory::MemoryArbiter;
use crate::fsal::locks::{LockKey, LockObject, Mode, Range};
use crate::fsal::state::StateDir;
use crate::locks::offers::{CannotTell, Ticket};
use crate::locks::operator::LockAdmin;
use crate::locks::restart::{Restarted, restart};
use crate::locks::{
    Bounds, ClientName, Contact, Epoch, File, Outcome, Owner, Probe, Request, Uptime,
};
use crate::nlm::edge;
use crate::shutdown::InFlight;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// Every client answers.
struct Answers;

#[async_trait::async_trait]
impl Probe for Answers {
    async fn probe(&self, _: &ClientName, _: &Contact) -> Result<(), String> {
        Ok(())
    }
}

/// The books of a first start on the state directory `dir`.
fn started(dir: &Path) -> Restarted {
    restart(
        StateDir::open(dir).unwrap(),
        Bounds::default(),
        Arc::new(Uptime::starting()),
        edge::shown,
        Arc::new(Answers),
        Arc::new(CannotTell),
    )
}

/// A lock of all of file 42 of export 1, asked by process 9 of the host
/// `name`.
fn asked(object: &LockObject, name: &str) -> Request {
    let address: IpAddr = "192.0.2.10".parse().unwrap();
    let client = edge::client(address, name.as_bytes()).unwrap();
    Request {
        object: object.clone(),
        file: File {
            export: 1,
            fileid: 42,
        },
        owner: Owner::new(client, &9i32.to_be_bytes()).unwrap(),
        epoch: Epoch(1),
        range: Range::WHOLE,
        mode: Mode::Exclusive,
        blocking: true,
        reclaim: false,
        contact: Contact::empty(),
        ticket: Ticket::empty(),
    }
}

#[tokio::test]
#[expect(
    clippy::await_holding_lock,
    reason = "the guard keeps other tests out for the whole test"
)]
async fn an_operator_lists_the_locks_and_clears_one_client() {
    let dir = tempfile::tempdir().unwrap();
    let (state, socket) = (dir.path().join("state"), dir.path().join("admin.sock"));
    std::fs::create_dir(&state).unwrap();
    let Restarted { books, records, .. } = started(&state);
    let locks = Arc::new(LockAdmin::new(books.clone(), records));

    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(FileAuditWriter::open(&audit_path).unwrap());
    let (context, _export, _log_guard) = AdminContext::for_test_with_audit(audit.clone());
    let listener = admin::server::bind_admin_socket(&socket, 0o600).unwrap();
    let token = CancellationToken::new();
    let _server = tokio::spawn(admin::serve_with_shutdown(
        listener,
        socket.clone(),
        context.clone(),
        token.clone(),
        Arc::new(InFlight::new()),
    ));

    let off = client::fetch_locks_list(&socket).await.unwrap();
    assert_eq!(off["enabled"], false);
    assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());

    // Two hosts behind one address, the first with a name a shell would
    // run if it were shown as it is.
    let object = LockObject {
        key: LockKey::new("test", b"f"),
        arbiter: Arc::new(MemoryArbiter::default()),
    };
    assert_eq!(books.lock(asked(&object, "$(x)")).await, Outcome::Granted);
    assert_eq!(books.lock(asked(&object, "b")).await, Outcome::Queued);

    let list = client::fetch_locks_list(&socket).await.unwrap();
    let table = client::render_locks_list(&list, false).unwrap();
    let rows: Vec<Vec<&str>> = table
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let row = |client, state| {
        vec![
            client,
            "nlm",
            "/data",
            "42",
            "0-end",
            "exclusive",
            "9",
            state,
        ]
    };
    let holder = "192.0.2.10/%24%28x%29";
    assert_eq!(rows[1], row(holder, "held"), "{table}");
    assert_eq!(rows[2], row("192.0.2.10/b", "waiting"), "{table}");

    let one = client::locks_clear(&socket, "192.0.2.10", false).await;
    assert!(one.is_err(), "an address alone names no client");
    let dry = client::locks_clear(&socket, holder, true).await.unwrap();
    assert_eq!(dry["would_clear"]["held"], 1);
    assert_eq!(books.counts().locks, 1);
    let cleared = client::locks_clear(&socket, holder, false).await.unwrap();
    assert_eq!(
        (&cleared["held"], &cleared["waiting"]),
        (&1.into(), &0.into())
    );
    assert_eq!(cleared["record_kept"], Value::Null);
    assert_eq!(books.lock(asked(&object, "b")).await, Outcome::Granted);

    token.cancel();
    audit.shutdown().await;
    let log = std::fs::read_to_string(&audit_path).unwrap();
    let clears: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &Value| event["command"] == "locks-clear")
        .collect();
    assert_eq!(clears.len(), 3, "{log}");
    assert_eq!(clears[2]["request"]["client"], holder, "{log}");
    let results: Vec<&Value> = clears.iter().map(|event| &event["result"]).collect();
    assert_eq!(results, ["err", "ok", "ok"]);
}
