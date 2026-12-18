//! Which hosts may use an export, through the server's own routing: each
//! of nfsd's answers as a wire request (`crate::clients`, `route_rpc_call`,
//! `crate::fsal::multi_export::ForClient`).

use std::sync::Arc;

use bytes::Bytes;

use super::*;
use crate::clients::{Client, ClientList};
use crate::config::ExportConfig;
use crate::fsal::MultiExportFilesystem;
use crate::fsal::multi_export::{ExportChange, ExportSelector};
use crate::nfs::Procedure as Nfs;
use crate::protocol::v3::nfs::nfsstat3;

/// `/data` for 192.0.2.0/24 from reserved ports; `/other` for
/// 198.51.100.0/24, which makes that range a host some export lists.
struct Stage {
    _dirs: [tempfile::TempDir; 2],
    router: Arc<MultiExportFilesystem>,
    /// `/data`'s root, an empty directory.
    root: Vec<u8>,
    metrics: Metrics,
}

const LISTED: &str = "192.0.2.7";
const OTHER_EXPORTS: &str = "198.51.100.7";
const NO_EXPORT: &str = "203.0.113.7";

fn peer(address: &str, port: u16) -> Peer {
    Peer::new(std::net::SocketAddr::new(address.parse().unwrap(), port))
}

fn list(specs: &[&str]) -> ClientList {
    ClientList::try_from(specs.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
}

impl Stage {
    fn new() -> Self {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let exports = [
            ExportConfig {
                clients: Some(list(&["192.0.2.0/24"])),
                ..ExportConfig::local("/data", 1, dirs[0].path())
            },
            ExportConfig {
                clients: Some(list(&["198.51.100.0/24"])),
                ..ExportConfig::local("/other", 2, dirs[1].path())
            },
        ];
        let router =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .unwrap();
        let root = router
            .for_client(peer(LISTED, 700).into())
            .root_handle_for("/data")
            .unwrap();
        Self {
            _dirs: dirs,
            router: Arc::new(router),
            root,
            metrics: Metrics::new(),
        }
    }

    /// The words of the reply to `prog`'s `proc_` with `args`, from `from`.
    async fn words(&self, from: Peer, prog: u32, vers: u32, proc_: u32, args: &[u8]) -> Vec<u32> {
        let mut record: Vec<u8> = [9u32, 0, 2, prog, vers, proc_, 0, 0, 0, 0]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        record.extend_from_slice(args);
        let served: &dyn Served = self.router.as_ref();
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::handle_rpc_message(
                &Bytes::from(record),
                &Registry::new(),
                served,
                Offered::off(&[prog]),
                &self.metrics,
                from,
            ),
        )
        .await
        .expect("answered within the deadline")
        .unwrap()
        .unwrap();
        reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect()
    }

    /// The NFS status `procedure` is answered from `from`.
    async fn nfs_status(&self, from: Peer, procedure: Nfs) -> u32 {
        let words = self
            .words(
                from,
                100003,
                3,
                procedure as u32,
                &arguments(procedure, &self.root),
            )
            .await;
        assert_eq!(
            words[1..6],
            [1, 0, 0, 0, 0],
            "{procedure:?}: an accepted reply"
        );
        words[6]
    }
}

/// XDR, in wire order.
#[derive(Default)]
struct Wire(Vec<u8>);

impl Wire {
    fn opaque(mut self, bytes: &[u8]) -> Self {
        self.0
            .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }
    fn word(mut self, word: u32) -> Self {
        self.0.extend_from_slice(&word.to_be_bytes());
        self
    }
    fn long(self, long: u64) -> Self {
        self.word((long >> 32) as u32).word(long as u32)
    }
    /// An sattr3 that sets nothing.
    fn sattr(self) -> Self {
        self.word(0).word(0).word(0).word(0).word(0).word(0)
    }
}

/// Arguments of `procedure` that decode, with `fh` wherever it takes a
/// handle. No catch-all: a procedure added later is one this test does
/// not compile without, and so one whose refusals it holds.
fn arguments(procedure: Nfs, fh: &[u8]) -> Vec<u8> {
    let w = || Wire::default().opaque(fh);
    let wire = match procedure {
        Nfs::Null => Wire::default(),
        Nfs::Getattr | Nfs::Readlink | Nfs::Fsstat | Nfs::Fsinfo | Nfs::Pathconf => w(),
        Nfs::Setattr => w().sattr().word(0),
        Nfs::Lookup | Nfs::Remove | Nfs::Rmdir => w().opaque(b"f"),
        Nfs::Access => w().word(0x3f),
        Nfs::Read => w().long(0).word(1),
        Nfs::Write => w().long(0).word(1).word(2).opaque(b"x"),
        Nfs::Create => w().opaque(b"new").word(0).sattr(),
        Nfs::Mkdir => w().opaque(b"new").sattr(),
        Nfs::Symlink => w().opaque(b"new").sattr().opaque(b"f"),
        Nfs::Mknod => w().opaque(b"new").word(7).sattr(),
        Nfs::Rename => w().opaque(b"f").opaque(fh).opaque(b"g"),
        Nfs::Link => w().opaque(fh).opaque(b"g"),
        Nfs::Readdir => w().long(0).long(0).word(4096),
        Nfs::Readdirplus => w().long(0).long(0).word(4096).word(8192),
        Nfs::Commit => w().long(0).word(0),
    };
    wire.0
}

/// Every NFS procedure that takes a handle answers a handle of an export
/// that does not list the caller NFS3ERR_STALE, and one of an export that
/// takes reserved ports only, from port 1024 or above, NFS3ERR_PERM; from
/// a listed host on port 1023 it is neither. A procedure added later
/// fails this test until it is in `arguments`.
#[tokio::test]
async fn every_procedure_that_takes_a_handle_is_refused_by_the_export_rules() {
    let stage = Stage::new();
    let (stale, perm) = (
        nfsstat3::NFS3ERR_STALE as u32,
        nfsstat3::NFS3ERR_PERM as u32,
    );
    let refused = || stage.router.export_metrics()[0].refused;
    let mut wrong = Vec::new();
    for &procedure in Nfs::ALL.iter().filter(|p| **p != Nfs::Null) {
        let before = refused();
        let not_listed = stage.nfs_status(peer(OTHER_EXPORTS, 700), procedure).await;
        let high_port = stage.nfs_status(peer(LISTED, 1024), procedure).await;
        // Each refused call counted once with the export, whatever it
        // asked of the export first (its read-only flag, its squash
        // policy) and however many of its handles it sent.
        let counted = refused() - before;
        let reserved = stage.nfs_status(peer(LISTED, 1023), procedure).await;
        if not_listed != stale
            || high_port != perm
            || [stale, perm].contains(&reserved)
            || counted != 2
        {
            wrong.push(format!(
                "{procedure:?}: {not_listed} {high_port} {reserved}, counted {counted}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "not listed, high port, served, refusals counted: {wrong:?}"
    );
}

/// A host no export lists is refused every NFS and NLM call but NULL at
/// the RPC level, AUTH_BADCRED, before its version or procedure is looked
/// at; NULL is answered, and so are portmap and MOUNT's NULL.
#[tokio::test]
async fn a_host_no_export_lists_is_refused_every_call_but_null() {
    let stage = Stage::new();
    let from = peer(NO_EXPORT, 700);
    let denied = [9, 1, 1, 1, 1];
    for procedure in [Nfs::Getattr, Nfs::Write, Nfs::Fsinfo] {
        let args = arguments(procedure, &stage.root);
        let words = stage.words(from, 100003, 3, procedure as u32, &args).await;
        assert_eq!(words, denied, "{procedure:?}");
    }
    // An unknown procedure and an unserved version: BADCRED all the same.
    assert_eq!(stage.words(from, 100003, 3, 99, &[]).await, denied);
    assert_eq!(stage.words(from, 100003, 4, 1, &[]).await, denied);
    // NLM's LOCK too (no export lists the host); NLM's NULL is answered.
    assert_eq!(stage.words(from, 100021, 4, 2, &[]).await, denied);
    let null = [9, 1, 0, 0, 0, 0];
    assert_eq!(stage.words(from, 100021, 4, 0, &[]).await, null);
    assert_eq!(stage.words(from, 100003, 3, 0, &[]).await, null);
    assert_eq!(stage.words(from, 100005, 3, 0, &[]).await, null);
    assert_eq!(
        stage
            .metrics
            .server
            .calls_from_unlisted_hosts_total
            .load(std::sync::atomic::Ordering::Relaxed),
        6
    );
    // A host another export lists is past this check.
    let args = arguments(Nfs::Getattr, &stage.root);
    let words = stage
        .words(peer(OTHER_EXPORTS, 700), 100003, 3, 1, &args)
        .await;
    assert_eq!(words[6], nfsstat3::NFS3ERR_STALE as u32);
}

/// MNT: the handle to a listed host on a reserved port; MNT3ERR_ACCES to
/// a host the export does not list and to a port it does not take;
/// MNT3ERR_NOENT for a name no export has. EXPORT lists every export to
/// every caller, its clients as groups.
#[tokio::test]
async fn mnt_and_export_answer_as_mountd() {
    let stage = Stage::new();
    let mnt = |from: Peer, path: &str| {
        let args = Wire::default().opaque(path.as_bytes()).0;
        let stage = &stage;
        async move { stage.words(from, 100005, 3, 1, &args).await[6] }
    };
    assert_eq!(mnt(peer(LISTED, 1023), "/data").await, 0);
    assert_eq!(mnt(peer(OTHER_EXPORTS, 700), "/data").await, 13);
    assert_eq!(mnt(peer(NO_EXPORT, 700), "/data").await, 13);
    assert_eq!(mnt(peer(LISTED, 1024), "/data").await, 13);
    assert_eq!(mnt(peer(NO_EXPORT, 700), "/nope").await, 2);
    // `::ffff:192.0.2.7`, as a dual-stack listener reports the host, is it.
    let mapped = Peer::new("[::ffff:192.0.2.7]:700".parse().unwrap());
    assert_eq!(mnt(mapped, "/data").await, 0);

    let words = stage.words(peer(NO_EXPORT, 700), 100005, 3, 5, &[]).await;
    let bytes: Vec<u8> = words[6..].iter().flat_map(|w| w.to_be_bytes()).collect();
    let mut expected = Wire::default().word(1).opaque(b"/data");
    expected = expected.word(1).opaque(b"192.0.2.0/24").word(0);
    expected = expected.word(1).opaque(b"/other");
    expected = expected.word(1).opaque(b"198.51.100.0/24").word(0).word(0);
    assert_eq!(bytes, expected.0);
}

/// An update at run time holds from the caller's next call: a host taken
/// off the list is refused (no export lists it any more: AUTH_BADCRED),
/// one added is served, and the port rule changes with `insecure_ports`.
#[tokio::test]
async fn an_update_holds_from_the_next_call() {
    let stage = Stage::new();
    let (removed, added) = (peer(LISTED, 700), peer(OTHER_EXPORTS, 700));
    let ok = nfsstat3::NFS3_OK as u32;
    assert_eq!(stage.nfs_status(removed, Nfs::Getattr).await, ok);
    let data = ExportSelector::Name("/data".to_string());
    let change = |insecure_ports| ExportChange {
        clients: Some(list(&["198.51.100.0/24"])),
        insecure_ports: Some(insecure_ports),
        ..Default::default()
    };
    stage.router.update_export(&data, &change(false)).unwrap();
    let getattr = arguments(Nfs::Getattr, &stage.root);
    assert_eq!(
        stage.words(removed, 100003, 3, 1, &getattr).await,
        [9, 1, 1, 1, 1]
    );
    assert_eq!(stage.nfs_status(added, Nfs::Getattr).await, ok);
    let high = peer(OTHER_EXPORTS, 40000);
    let perm = nfsstat3::NFS3ERR_PERM as u32;
    assert_eq!(stage.nfs_status(high, Nfs::Getattr).await, perm);
    stage.router.update_export(&data, &change(true)).unwrap();
    assert_eq!(stage.nfs_status(high, Nfs::Getattr).await, ok);
}

/// A connection whose call is refused because no export lists its peer
/// is unproven from then on; one refused for its credential's flavor,
/// from a listed host, is not touched. Neither refusal proves a peer.
#[test]
fn a_host_no_export_lists_holds_no_proven_connection() {
    let stage = Stage::new();
    let serving = Serving {
        registry: Registry::new(),
        filesystem: stage.router.clone(),
        allowed_programs: vec![100003],
        metrics: Arc::new(Metrics::new()),
        locks: Locks::Off,
        replies: crate::rpc::reply_cache::ReplyCache::new(Arc::new(Metrics::new())),
    };
    let connection = |address: &str| {
        let budget = crate::rpc::connections::ConnectionBudget::new(4);
        crate::rpc::connections::Connection {
            reports: Arc::default(),
            close: tokio_util::sync::CancellationToken::new(),
            idle_timeout: crate::rpc::connections::IDLE_TIMEOUT,
            proven: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            permits: budget.permits(),
            most_in_flight: 16,
            in_flight: Arc::new(InFlight::new()),
            peer: peer(address, 700),
            refusal_logged: Arc::default(),
        }
    };
    let badcred: Vec<u8> = [9u32, 1, 1, 1, 1]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let getattr: Vec<u8> = [9u32, 0, 2, 100003, 3, 1]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    assert!(!crate::rpc::connections::shows_access(&getattr, &badcred));
    let proven = |c: &crate::rpc::connections::Connection| {
        c.proven.load(std::sync::atomic::Ordering::Relaxed)
    };
    let unlisted = connection(NO_EXPORT);
    note_refusal(&serving, &unlisted, &badcred);
    assert!(!proven(&unlisted));
    let listed = connection(LISTED);
    note_refusal(&serving, &listed, &badcred);
    assert!(proven(&listed));
    // Any other reply leaves it as it was.
    let other = connection(NO_EXPORT);
    note_refusal(&serving, &other, &[0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert!(proven(&other));
}

/// The client a call made in the process itself is asked as: listed only
/// where an export lists 127.0.0.1, and port 0 passes the port rule.
#[test]
fn in_process_is_asked_like_any_peer() {
    let stage = Stage::new();
    let view = stage.router.for_client(Client::IN_PROCESS);
    assert!(view.root_handle_for("/data").is_none());
    assert!(!stage.router.names(Peer::IN_PROCESS.address()));
}

/// A refused call is counted once with its export: one GETATTR, one
/// RENAME (two handles of the export, the read-only flag asked first).
#[tokio::test]
async fn a_refused_call_is_counted_once() {
    let stage = Stage::new();
    let refused = || stage.router.export_metrics()[0].refused;
    let from = peer(OTHER_EXPORTS, 700);
    stage.nfs_status(from, Nfs::Getattr).await;
    assert_eq!(refused(), 1);
    stage.nfs_status(from, Nfs::Rename).await;
    assert_eq!(refused(), 2);
    stage.nfs_status(peer(LISTED, 2049), Nfs::Rename).await;
    assert_eq!(refused(), 3);
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A connection refused because no export lists its peer is logged once,
/// at its first refusal, however many follow.
fn a_refused_connection_is_logged_once(alone) {
    use std::io::Write;
    use std::sync::Mutex;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Capture(buf.clone()))
        .with_ansi(false)
        .finish();
    alone.install(subscriber);

    let budget = crate::rpc::connections::ConnectionBudget::new(4);
    let connection = crate::rpc::connections::Connection {
        reports: Arc::default(),
        close: tokio_util::sync::CancellationToken::new(),
        idle_timeout: crate::rpc::connections::IDLE_TIMEOUT,
        proven: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        permits: budget.permits(),
        most_in_flight: 16,
        in_flight: Arc::new(InFlight::new()),
        peer: peer(NO_EXPORT, 700),
        refusal_logged: Arc::default(),
    };
    for _ in 0..3 {
        connection.unlisted();
    }
    let logged = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    let lines = logged
        .lines()
        .filter(|line| line.contains("no export lists the host"))
        .count();
    assert_eq!(lines, 1, "{logged}");
    assert!(logged.contains(NO_EXPORT), "{logged}");
}
}
