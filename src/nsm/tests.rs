//! The status monitor, on a stage of the lock manager's (`nlm::stage`).

use super::*;
use crate::clients::ClientList;
use crate::config::ExportConfig;
use crate::fsal::faulty::ArbiterCall;
use crate::fsal::{HandleKey, MultiExportFilesystem};
use crate::nlm::stage::*;
use crate::protocol::test_truncated::monitored;
use crate::protocol::v3::nlm::nlm4_stats::*;
use crate::protocol::v3::nsm::{SM_PROGRAM, sm_name};
use crate::rpc::datagram::tests::{asked, wire};

/// `export` for the hosts `clients` names, from any port.
pub(crate) fn exports(export: ExportConfig, clients: &[&str]) -> Arc<MultiExportFilesystem> {
    let clients: Vec<String> = clients.iter().map(|spec| spec.to_string()).collect();
    let export = ExportConfig {
        clients: Some(ClientList::try_from(clients).unwrap()),
        insecure_ports: true,
        ..export
    };
    Arc::new(MultiExportFilesystem::build_from_config(&[export], HandleKey::for_test()).unwrap())
}

/// The monitor of `stage`'s lock service, for the hosts `clients` names;
/// the server's state number is 65537.
pub(crate) fn monitor(stage: &Stage, clients: &[&str]) -> Arc<Monitor> {
    let exports = exports(
        ExportConfig::local("/data", 1, stage.export.path()),
        clients,
    );
    Arc::new(Monitor::new(
        stage.service(),
        exports,
        65537,
        Arc::default(),
    ))
}

/// A call of NSM procedure `procedure`, xid 9, AUTH_NONE.
fn call(procedure: Procedure, args: &[u8]) -> Vec<u8> {
    let header = [9, 0, 2, SM_PROGRAM, 1, procedure as u32, 0, 0, 0, 0];
    [&wire(&header)[..], args].concat()
}

/// The peer of a call from `address` and `port`.
fn at(address: &str, port: u16) -> Peer {
    Peer::new((address.parse::<std::net::IpAddr>().unwrap(), port).into())
}

/// What `from` is answered, telling `monitor` that `name` is in `state`.
async fn told(monitor: &Arc<Monitor>, from: Peer, name: &str, state: u32) -> Option<Vec<u32>> {
    let args = NsmMessage::serialize_notify(name.as_bytes(), state).unwrap();
    asked(monitor, SM_PROGRAM, from, &call(Procedure::Notify, &args)).await
}

/// [`told`] by the host `host` of itself, and answered void.
async fn says(monitor: &Arc<Monitor>, host: Host, state: u32) {
    let answer = told(monitor, at(host.address, 700), host.name, state).await;
    assert_eq!(answer, void(), "{} {state}", host.name);
}

fn void() -> Option<Vec<u32>> {
    Some(vec![9, 1, 0, 0, 0, 0])
}

/// The counters that are not 0, by their names.
fn counted(monitor: &Monitor) -> Vec<(String, u64)> {
    let all = monitor.metrics.nsm.to_json();
    let mut counted: Vec<_> = all.as_object().unwrap().iter().collect();
    counted.retain(|(_, count)| **count != 0);
    let named = |(kind, count): (&String, &serde_json::Value)| (kind.clone(), count.as_u64());
    let named = counted.into_iter().map(named);
    named.map(|(kind, count)| (kind, count.unwrap())).collect()
}

fn counts(expected: &[(&str, u64)]) -> Vec<(String, u64)> {
    expected.iter().map(|(k, n)| (k.to_string(), *n)).collect()
}

/// A write lock by a client in NSM state `state`.
fn in_state(state: i32) -> Asking {
    Asking { state, ..WRITE }
}

/// The 72 bytes nfs-utils 2.6.4's `sm-notify` sent from the host
/// `nsm1-host-a.example.test`, in its new state 5 (captured), release what
/// that host held in state 3; the 60 it sent next, with the short name,
/// find no client.
#[tokio::test]
async fn a_notice_as_sm_notify_builds_it() {
    let s = Stage::new();
    let monitor = monitor(&s, &["*"]);
    let host = Host {
        address: "192.0.2.10",
        name: "nsm1-host-a.example.test",
    };
    let f = s.file("f", 1000, 0o644).await;
    assert_eq!(s.lock(host.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
    let header = |xid| wire(&[xid, 0, 2, 0x186b8, 1, 6, 0, 0, 0, 0]);
    let long = [
        &header(0x6b2a_4483)[..],
        b"\0\0\0\x18nsm1-host-a.example.test\0\0\0\x05",
    ];
    let short = [
        &header(0x6b2a_4484)[..],
        b"\0\0\0\x0bnsm1-host-a\0\0\0\0\x05",
    ];
    for (notice, length, xid) in [(long, 72, 0x6b2a_4483), (short, 60, 0x6b2a_4484)] {
        let notice = notice.concat();
        assert_eq!(notice.len(), length);
        let answer = asked(&monitor, SM_PROGRAM, at(host.address, 700), &notice).await;
        assert_eq!(answer, Some(vec![xid, 1, 0, 0, 0, 0]));
    }
    assert_eq!(s.counts().locks, 0);
    assert_eq!(
        counted(&monitor),
        counts(&[("released", 1), ("unknown_client", 1)])
    );
}

/// The module's table, row by row, for a caller on another host; the
/// server's state number is 65537.
#[tokio::test]
async fn each_nsm_procedure_is_answered_as_statd_answers_a_stranger() {
    use xdr_codec::Pack;
    let monitor = monitor(&Stage::new(), &["*"]);
    let mut name = Vec::new();
    let asked_of = sm_name {
        mon_name: b"client-a".to_vec(),
    };
    asked_of.pack(&mut name).unwrap();
    let (mut mon, mut unmon, mut unmon_all) = (Vec::new(), Vec::new(), Vec::new());
    monitored().pack(&mut mon).unwrap();
    monitored().monitored.pack(&mut unmon).unwrap();
    monitored().monitored.caller.pack(&mut unmon_all).unwrap();
    let notice = NsmMessage::serialize_notify(b"client-a", 5).unwrap();
    let fail = 1;
    let rows: [(Procedure, Vec<u8>, &[u32]); 7] = [
        (Procedure::Null, vec![], &[]),
        (Procedure::Stat, name, &[fail, 65537]),
        (Procedure::Mon, mon, &[fail, u32::MAX]),
        (Procedure::Unmon, unmon, &[65537]),
        (Procedure::UnmonAll, unmon_all, &[65537]),
        (Procedure::SimuCrash, vec![], &[]),
        (Procedure::Notify, notice, &[]),
    ];
    assert_eq!(
        rows.each_ref().map(|row| row.0 as u32),
        [0, 1, 2, 3, 4, 5, 6]
    );
    for (procedure, args, result) in rows {
        let from = at(A.address, 700);
        let answer = asked(&monitor, SM_PROGRAM, from, &call(procedure, &args)).await;
        let expected = [&[9, 1, 0, 0, 0, 0], result].concat();
        assert_eq!(answer, Some(expected), "{procedure:?}");
        if let Some((_, short)) = args.split_last() {
            let answer = asked(&monitor, SM_PROGRAM, from, &call(procedure, short)).await;
            assert_eq!(answer, Some(vec![9, 1, 0, 0, 0, 4]), "{procedure:?} cut");
        }
    }
}

/// A notice of state 5 releases what the client took in state 3 and what
/// it reclaimed; what it then takes in state 5 stays when the notice comes
/// again, and at one of a lower state or of 0; another client's stays.
#[tokio::test]
async fn a_notice_releases_what_is_older_and_a_repeat_nothing() {
    let s = Stage::new();
    let monitor = monitor(&s, &["*"]);
    let (f, g) = (
        s.file("f", 1000, 0o644).await,
        s.file("g", 1000, 0o644).await,
    );
    let (a, b) = (A.process(0), B.process(0));
    s.in_grace(true);
    assert_eq!(s.lock(a, &f, (0, 1), RECLAIM).await, NLM4_GRANTED);
    s.in_grace(false);
    assert_eq!(s.lock(a, &f, (5, 1), in_state(3)).await, NLM4_GRANTED);
    assert_eq!(s.lock(b, &g, ALL, in_state(3)).await, NLM4_GRANTED);
    says(&monitor, A, 5).await;
    assert_eq!(s.counts().locks, 1, "b's");
    assert_eq!(
        monitor.metrics.snapshot_json(0, vec![])["nlm_locks"]["held"],
        1
    );
    assert_eq!(s.lock(a, &f, ALL, in_state(5)).await, NLM4_GRANTED);
    for state in [5, 3, 0] {
        says(&monitor, A, state).await;
    }
    assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_DENIED);
    assert_eq!(s.lock(a, &g, ALL, in_state(5)).await, NLM4_DENIED);
    assert_eq!(
        counted(&monitor),
        counts(&[("not_newer", 3), ("released", 1)])
    );
}

/// A client waiting for a lock a notice releases is granted it when it
/// next asks; the restarted client's own wait is over too.
#[tokio::test]
async fn a_waiter_behind_them_is_granted() {
    let s = Stage::new();
    let monitor = monitor(&s, &["*"]);
    let (f, g) = (
        s.file("f", 1000, 0o644).await,
        s.file("g", 1000, 0o644).await,
    );
    let (a, b) = (A.process(0), B.process(0));
    assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
    assert_eq!(s.lock(b, &g, ALL, WRITE).await, NLM4_GRANTED);
    assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
    assert_eq!(s.lock(A.process(1), &g, ALL, WAIT).await, NLM4_BLOCKED);
    says(&monitor, A, 5).await;
    assert_eq!(s.counts().waiters, 1, "b's");
    assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_GRANTED);
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A client whose record has no state (as every record of a build before
/// 0.1.0) keeps what it reclaimed at any notice: whether it is a late one
/// cannot be told. Each is counted, and one line says why.
fn a_notice_leaves_what_a_client_of_no_state_reclaimed(alone) {
    let logged = alone.capture();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let dir = tempfile::TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, ALL, in_state(0)).await, NLM4_GRANTED);
        s.restart();
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED);
        let monitor = monitor(&s, &["*"]);
        for (state, told) in [(5, 1), (7, 2)] {
            says(&monitor, A, state).await;
            assert_eq!(s.counts().locks, 1, "state {state}");
            assert_eq!(counted(&monitor), counts(&[("only_reclaims", told)]));
            let why = format!("(state {state}): it holds only locks it reclaimed");
            assert_eq!(logged.lines(&why).len(), 1, "{why}");
        }
    });
}
}

/// A client that takes a lock as it starts, in state 5, and reclaims it
/// from a restarted server before its notice of state 5 arrives keeps it:
/// the reclaim is of the state its record has. At a notice of 7 it has
/// started again, and the lock goes.
#[tokio::test]
async fn a_late_notice_leaves_what_the_client_reclaimed() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut s = Stage::on_state(dir.path());
    let f = s.file("f", 1000, 0o644).await;
    let a = A.process(0);
    assert_eq!(s.lock(a, &f, ALL, in_state(5)).await, NLM4_GRANTED);
    s.restart();
    assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED);
    let monitor = monitor(&s, &["*"]);
    for (state, kept) in [(5, 1), (7, 0)] {
        says(&monitor, A, state).await;
        assert_eq!(s.counts().locks, kept, "state {state}");
    }
    let expected = counts(&[("not_newer", 1), ("released", 1)]);
    assert_eq!(counted(&monitor), expected);
}

/// A release the arbiter fails is not answered, so that the client says
/// it again; then it is done, and answered.
#[tokio::test]
async fn a_release_that_failed_is_not_answered() {
    let s = Stage::new();
    let monitor = monitor(&s, &["*"]);
    let f = s.file("f", 1000, 0o644).await;
    assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
    s.backend.fail_arbiter(ArbiterCall::Release);
    assert_eq!(told(&monitor, at(A.address, 700), A.name, 5).await, None);
    s.backend.heal_arbiter(ArbiterCall::Release);
    says(&monitor, A, 5).await;
    assert_eq!(s.counts().locks, 0);
    assert_eq!(
        counted(&monitor),
        counts(&[("not_released", 1), ("released", 1)])
    );
}

/// From a host no export lists, and from a port of 1024 or more, a notice
/// is refused by its credential, counted, and releases nothing; NULL is
/// answered to anyone.
#[tokio::test]
async fn an_unlisted_host_and_an_unreserved_port_are_refused() {
    let s = Stage::new();
    let f = s.file("f", 1000, 0o644).await;
    assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
    let denied = |stat| Some(vec![9, 1, 1, 1, stat]);
    let (bad_credential, too_weak) = (denied(1), denied(5));
    for (clients, port, refusal, kind) in [
        ([B.address], 700, bad_credential, "unlisted_host"),
        ([A.address], 1024, too_weak, "unreserved_port"),
    ] {
        let monitor = monitor(&s, &clients);
        let from = at(A.address, port);
        assert_eq!(told(&monitor, from, A.name, 5).await, refusal);
        let null = call(Procedure::Null, &[]);
        assert_eq!(asked(&monitor, SM_PROGRAM, from, &null).await, void());
        assert_eq!(s.counts().locks, 1, "{kind}");
        assert_eq!(counted(&monitor), counts(&[(kind, 1)]));
    }
    let monitor = monitor(&s, &[A.address]);
    assert_eq!(told(&monitor, at(A.address, 1023), A.name, 5).await, void());
    assert_eq!(s.counts().locks, 0);
}

/// A notice with a name or from an address the books do not know, or with
/// a name longer than they hold, releases nothing; of two clients behind
/// one address, only the one named is released.
#[tokio::test]
async fn only_the_named_client_behind_one_address() {
    let s = Stage::new();
    let monitor = monitor(&s, &["*"]);
    let f = s.file("f", 1000, 0o644).await;
    let neighbour = Host {
        name: "client-c",
        ..A
    };
    for (host, offset) in [(A, 0), (neighbour, 1), (B, 2)] {
        let locked = s.lock(host.process(0), &f, (offset, 1), WRITE).await;
        assert_eq!(locked, NLM4_GRANTED);
    }
    let long = "n".repeat(1024);
    for (address, name) in [
        (A.address, "client"),
        (A.address, &long),
        (B.address, A.name),
        ("192.0.2.99", A.name),
    ] {
        assert_eq!(told(&monitor, at(address, 700), name, 5).await, void());
        assert_eq!(s.counts().locks, 3, "{address} {name}");
    }
    says(&monitor, A, 5).await;
    let free = s.lock(B.process(1), &f, (0, 1), WRITE).await;
    let held = s.lock(B.process(1), &f, (1, 1), WRITE).await;
    assert_eq!((free, held), (NLM4_GRANTED, NLM4_DENIED));
    assert_eq!(
        counted(&monitor),
        counts(&[("released", 1), ("unknown_client", 4)])
    );
}
