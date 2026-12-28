//! Locks at startup, on the test's own directories (a tmpfs: opened with
//! the tests' `StateDir::open`, but where a server's own open is asked)
//! and the runtime's paused time, with the stand-in status monitor of
//! `crate::nlm::reach::tests`. Every wait is bounded.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Mutex;

use tempfile::TempDir;

use super::*;
use crate::config::ExportConfig;
use crate::fsal::locks::{LockKey, LockObject, Mode, Range, memory::MemoryArbiter};
use crate::fsal::state::kubernetes::tests::FakeApi;
use crate::locks::frozen::double::Freezes;
use crate::locks::offers::Offers;
use crate::locks::{
    ClientName, ClientRecords, Contact, Epoch, File, Front, Outcome, Owner, Released, Request,
};
use crate::nlm::grant::Reached;
use crate::nlm::reach::Target;
use crate::nlm::reach::tests::{Monitor, Says};
use crate::protocol::v3::nlm::{lm_name, netobj, nlm4_lock};
use crate::protocol::v3::nsm::SM_NOTIFY;
use crate::rpc::outbound::CallError;
use crate::rpc::outbound::Owned;
use crate::rpc::peer::Peer;
use crate::test_waits::{WatchedUptime, within_an_hour};

/// The server address every client here reached.
const SERVER_AT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

/// A directory with an export and a state directory in it, and the
/// configuration naming them.
struct Setup {
    base: TempDir,
}

impl Setup {
    fn new() -> Self {
        let base = TempDir::new().unwrap();
        std::fs::create_dir(base.path().join("export")).unwrap();
        std::fs::create_dir(base.path().join("state")).unwrap();
        Self { base }
    }

    fn state(&self) -> PathBuf {
        self.base.path().join("state")
    }

    /// The configuration: the export, `state_dir` and `notify_name`.
    fn config(&self, state_dir: Option<PathBuf>, notify_name: Option<&str>) -> Config {
        let mut config = Config {
            exports: vec![ExportConfig::local(
                "/data",
                1,
                self.base.path().join("export"),
            )],
            ..Config::default()
        };
        config.server.state_dir = state_dir;
        config.locks.notify_name = notify_name.map(str::to_string);
        config
    }

    /// The locks of `config`, the stand-in `monitor` for the network.
    async fn locking(
        &self,
        config: &Config,
        monitor: &Arc<Monitor>,
        metrics: &Arc<Metrics>,
    ) -> Locking {
        let ways = Ways {
            open: StateDir::open,
            secret: Box::new(secret_in_pod),
            statd: monitor.clone(),
            lockd: Arc::new(Network::default()),
            clock: Arc::new(WatchedUptime::starting()),
        };
        let stop = CancellationToken::new();
        let locking = locking_with(config, metrics.clone(), &stop, ways);
        locking.await.unwrap()
    }
}

/// The locks of `config` as a server makes them.
async fn begun(config: &Config) -> Result<Locking> {
    locking(config, Arc::default(), &CancellationToken::new()).await
}

/// Client `n`, at 192.0.2.`n`, and the contact of its calls.
fn client(n: u8) -> (ClientName, Contact) {
    let lock = nlm4_lock {
        caller_name: lm_name(format!("host-{n}").into_bytes()),
        fh: netobj(vec![0; 8]),
        oh: netobj(b"1@host".to_vec()),
        svid: 1,
        l_offset: 0,
        l_len: 0,
    };
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
    let client = edge::owner(address, &lock).unwrap().client().clone();
    let peer = Peer::new(SocketAddr::new(address, 801)).reached_at(SERVER_AT);
    (client, edge::contact(peer))
}

/// A portmapper with the lock manager registered.
fn registered() -> Registry {
    let registry = Registry::new();
    registry.set(&mapping {
        prog: NLM_PROGRAM,
        vers: NLM_V4,
        prot: 6,
        port: 4045,
    });
    registry
}

fn on(locking: &Locking) -> &LocksOn {
    match locking {
        Locking::On(on) => on,
        Locking::Off => panic!("locks are off"),
    }
}

/// Bounded: `until` holds within 100 of the runtime's (paused) seconds, and
/// in real time (`crate::test_waits`).
async fn within(mut until: impl FnMut() -> bool) {
    within_an_hour("what the test waits for", async {
        for _ in 0..1000 {
            if until() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("not within 100 s");
    })
    .await;
}

/// No `state_dir`: locks are off, said in one line, though `tell_waiters`
/// left out would tell; the NLM listener gets no lock service, the budget
/// keeps nothing for one, and nothing is started: no client is called.
#[tokio::test(start_paused = true)]
async fn locks_off_without_state_dir() {
    let setup = Setup::new();
    let config = setup.config(None, None);
    config.validate().unwrap();
    assert!(config.locks.tells_waiters());
    let (monitor, lockd) = (Monitor::new(Says::Answers), Arc::new(Closed::default()));
    let ways = Ways {
        open: StateDir::open,
        secret: Box::new(secret_in_pod),
        statd: monitor.clone(),
        lockd: lockd.clone(),
        clock: Arc::new(WatchedUptime::starting()),
    };
    let stop = CancellationToken::new();
    let locking = locking_with(&config, Arc::default(), &stop, ways);
    let locking = locking.await.unwrap();
    assert!(matches!(locking, Locking::Off));
    assert_eq!(locking.said(), [OFF]);
    assert!(locking.service().is_none() && locking.admin().is_none());
    assert_eq!((locking.descriptors_to_come(3), locking.memory()), (3, 0));
    let running = locking.start(&Registry::new()).unwrap();
    assert!(running.tasks.is_empty());
    tokio::time::sleep(Duration::from_secs(120)).await;
    running.stop_after(async {}).await;
    assert!(monitor.asked().is_empty() && lockd.0.lock().unwrap().is_empty());
    assert_eq!(std::fs::read_dir(setup.state()).unwrap().count(), 0);
}

/// Only a server with locks on listens on UDP: for the portmapper.
#[tokio::test]
async fn locks_off_bind_no_udp() {
    let setup = Setup::new();
    for state_dir in [None, Some(setup.state())] {
        let on = state_dir.is_some();
        let config = setup.config(state_dir, None);
        let locking = setup
            .locking(&config, &Monitor::new(Says::Answers), &Arc::default())
            .await;
        let exports = crate::nsm::tests::exports(config.exports[0].clone(), &["*"]);
        let at = "127.0.0.1:0";
        let bound = locking.datagrams(at, at, &Registry::new(), exports).await;
        assert_eq!(bound.unwrap().is_some(), on);
    }
}

/// Through the server's own fronts: a client's LOCK over TCP, its notice
/// over UDP that it restarted, and then another client's LOCK, denied
/// before, is granted.
#[tokio::test]
async fn a_notice_over_udp_frees_a_lock_taken_over_tcp() {
    use crate::fsal::{ExportRegistry, Filesystem};
    use crate::protocol::v3::nlm::{nlm4_lockargs, nlm4_stats};
    use crate::rpc::datagram::tests::{received, reserved, wire};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xdr_codec::Pack;

    let setup = Setup::new();
    std::fs::write(setup.base.path().join("export/f"), b"").unwrap();
    let everyone = std::os::unix::fs::PermissionsExt::from_mode(0o666);
    std::fs::set_permissions(setup.base.path().join("export/f"), everyone).unwrap();
    let config = setup.config(Some(setup.state()), None);
    let exports = crate::nsm::tests::exports(config.exports[0].clone(), &["*"]);
    let backend = exports.for_client(crate::clients::Client::IN_PROCESS);
    let root = backend.root_handle_for("/data").unwrap();
    let f = crate::fsal::name::checked_lookup("f");
    let handle = backend.lookup(&root, &f).await.unwrap();

    let locking = setup
        .locking(&config, &Monitor::new(Says::Answers), &Arc::default())
        .await;
    let at = "127.0.0.1:0";
    let nlm = RpcServer::bind(
        at,
        registered(),
        exports.clone(),
        vec![NLM_PROGRAM],
        Arc::default(),
    );
    let nlm = locking.with_locks(nlm.await.unwrap());
    let registry = registered();
    let udp = locking.datagrams(at, at, &registry, exports.clone());
    let nsm = udp.await.unwrap().unwrap().nsm;
    let tcp = ("127.0.0.1", nlm.local_port().unwrap());
    let told_at = (IpAddr::V4(Ipv4Addr::LOCALHOST), nsm.local_port().unwrap());
    let stop = CancellationToken::new();
    let _stopped = stop.clone().drop_guard();
    tokio::spawn(nsm.serve(stop.clone(), Arc::default()));
    tokio::spawn(async move { nlm.serve(stop, Arc::default()).await });

    let lock = async |name: &str| {
        let args = nlm4_lockargs {
            cookie: netobj(vec![1, 2, 3, 4]),
            block: false,
            exclusive: true,
            alock: nlm4_lock {
                caller_name: lm_name(name.into()),
                fh: netobj(handle.clone()),
                oh: netobj(name.into()),
                svid: 1,
                l_offset: 0,
                l_len: 0,
            },
            reclaim: false,
            state: 3,
        };
        let mut call = wire(&[9, 0, 2, NLM_PROGRAM, NLM_V4, 2, 0, 0, 0, 0]);
        args.pack(&mut call).unwrap();
        let mark = 0x8000_0000 | u32::try_from(call.len()).unwrap();
        let mut stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
        stream.write_all(&wire(&[mark])).await.unwrap();
        stream.write_all(&call).await.unwrap();
        // The mark, six words of header, the cookie and the status.
        let mut reply = [0; 40];
        let read = stream.read_exact(&mut reply);
        let read = tokio::time::timeout(Duration::from_secs(10), read).await;
        read.expect("no reply in time").unwrap();
        u32::from_be_bytes(reply[36..].try_into().unwrap())
    };
    assert_eq!(lock("client-a").await, nlm4_stats::NLM4_GRANTED as u32);
    assert_eq!(lock("client-b").await, nlm4_stats::NLM4_DENIED as u32);
    let client = reserved().await;
    let header = wire(&[7, 0, 2, SM_PROGRAM, 1, SM_NOTIFY, 0, 0, 0, 0]);
    let notice = [&header[..], b"\0\0\0\x08client-a\0\0\0\x05"].concat();
    client.send_to(&notice, told_at).await.unwrap();
    assert_eq!(received(&client).await, wire(&[7, 1, 0, 0, 0, 0]));
    assert_eq!(lock("client-b").await, nlm4_stats::NLM4_GRANTED as u32);
}

/// A `state_dir` that does not exist is refused, and not made.
#[tokio::test]
async fn a_missing_state_dir_is_refused_never_made() {
    let setup = Setup::new();
    let missing = setup.base.path().join("missing");
    let config = setup.config(Some(missing.clone()), None);
    let refused = begun(&config).await.err().expect("taken");
    let said = format!("{refused:#}");
    assert!(said.contains("it must exist, and is never made"), "{said}");
    assert!(!missing.exists());
}

/// A `state_dir` that is inside an export, or holds one, once symbolic
/// links are resolved, is refused though it was not as written.
#[tokio::test]
async fn a_state_dir_inside_an_export_once_resolved_is_refused() {
    let setup = Setup::new();
    let inside = setup.base.path().join("export/state");
    std::fs::create_dir(&inside).unwrap();
    let link = setup.base.path().join("link");
    std::os::unix::fs::symlink(&inside, &link).unwrap();
    let config = setup.config(Some(link), None);
    config.validate().unwrap();
    let refused = format!("{:#}", begun(&config).await.err().expect("taken"));
    assert!(
        refused.contains("one inside the other once resolved"),
        "{refused}"
    );
    // An export reached through a link that holds the state directory.
    let holder = setup.base.path().join("holder");
    std::fs::create_dir_all(holder.join("state")).unwrap();
    let to_holder = setup.base.path().join("to-holder");
    std::os::unix::fs::symlink(&holder, &to_holder).unwrap();
    let mut config = setup.config(Some(holder.join("state")), None);
    config.exports = vec![ExportConfig::local("/h", 1, to_holder)];
    config.validate().unwrap();
    let refused = format!("{:#}", begun(&config).await.err().expect("taken"));
    assert!(
        refused.contains("one inside the other once resolved"),
        "{refused}"
    );
}

/// The server's own open refuses the test's directory, on a tmpfs, saying
/// so: a server's locks are never on a directory a restart loses.
#[tokio::test]
async fn a_servers_state_dir_on_tmpfs_is_refused() {
    let setup = Setup::new();
    let config = setup.config(Some(setup.state()), None);
    let refused = format!("{:#}", begun(&config).await.err().expect("taken"));
    assert!(refused.contains("it is on tmpfs"), "{refused}");
}

/// With locks on, the budget keeps the descriptors of the records being
/// written (8) and of the calls out (41), and the books' memory; and 16
/// more to tell waiting clients, unless `tell_waiters` is `false`.
#[tokio::test]
async fn the_budget_counts_the_calls_out_and_the_books() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let mut silent = setup.config(Some(setup.state()), None);
    silent.locks.tell_waiters = Some(false);
    let locking = setup.locking(&silent, &monitor, &Arc::default()).await;
    assert_eq!(locking.descriptors_to_come(3), 3 + 8 + 41);
    assert!(on(&locking).granter.is_none());
    assert!(locking.said()[0].ends_with("rpc.statd"));
    drop(locking);
    let config = setup.config(Some(setup.state()), None);
    let locking = setup.locking(&config, &monitor, &Arc::default()).await;
    assert_eq!(locking.descriptors_to_come(3), 3 + 8 + 41 + 16);
    assert!(locking.said()[0].ends_with("comes free, lock manager"));
    let books = super::super::lock_books_memory(&Bounds::default());
    assert_eq!(locking.memory(), books);
    assert!(books > 0);
    assert!(locking.service().is_some());
    let said = locking.said();
    assert!(
        said[0].starts_with("Locks: on, state directory "),
        "{said:?}"
    );
    assert!(
        said.iter().any(|line| line.contains("state number")),
        "{said:?}"
    );
}

/// After a restart with a client recorded: nothing is sent, and the start
/// refused, while the lock manager is not registered; once it is, the
/// client is told with this start's number and `notify_name` as
/// `mon_name`, from the address it reached.
#[tokio::test(start_paused = true)]
async fn no_notice_before_registered_and_notify_name_is_the_mon_name() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let metrics = Arc::new(Metrics::new());
    let config = setup.config(Some(setup.state()), Some("nfs.example"));
    let first = setup.locking(&config, &monitor, &metrics).await;
    let (a, contact) = client(7);
    let records = Arc::clone(&on(&first).restarted.records);
    drop(records.record(&a, &contact, Epoch(3)).await.unwrap());
    drop(records);
    drop(first);
    let again = setup.locking(&config, &monitor, &metrics).await;
    let number = on(&again).restarted.number.get();
    assert_eq!(on(&again).restarted.clients.len(), 1);
    monitor.asked.lock().unwrap().clear();
    let again = match again.start(&Registry::new()) {
        Err(refused) => {
            assert!(refused.to_string().contains("not registered"), "{refused}");
            setup.locking(&config, &monitor, &metrics).await
        }
        Ok(_) => panic!("started before the lock manager was registered"),
    };
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(monitor.asked().is_empty(), "{:?}", monitor.asked());
    let running = again.start(&registered()).unwrap();
    within(|| !monitor.asked().is_empty()).await;
    let target = Target {
        client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        from: SERVER_AT,
    };
    assert_eq!(
        monitor.asked(),
        [(target, SM_NOTIFY, b"nfs.example".to_vec(), number + 2)]
    );
    within(|| metrics.nlm_restart.count("notified") == 1).await;
    running.stop_after(async {}).await;
}

/// Pod `n`'s address, 10.42.0.`n`.
fn pod(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 42, 0, n))
}

/// Client 7's contact when its calls reach `server`.
fn reaching(server: IpAddr) -> Contact {
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 801);
    edge::contact(Peer::new(from).reached_at(server))
}

/// The contacts a start on `config`'s directory finds for its client.
async fn recalled(setup: &Setup, config: &Config, monitor: &Arc<Monitor>) -> Vec<Contact> {
    let locking = setup.locking(config, monitor, &Arc::default()).await;
    let first = on(&locking).restarted.clients.first();
    first.map(|r| r.contacts.clone()).unwrap_or_default()
}

/// Client 7 recorded at each of `servers` in turn, by a start on `config`:
/// whether each was.
async fn recorded_at(
    setup: &Setup,
    config: &Config,
    monitor: &Arc<Monitor>,
    servers: &[IpAddr],
) -> Vec<bool> {
    let locking = setup.locking(config, monitor, &Arc::default()).await;
    let records = &on(&locking).restarted.records;
    let mut done = Vec::new();
    for server in servers {
        let recorded = records
            .record(&client(7).0, &reaching(*server), Epoch(3))
            .await;
        done.push(recorded.is_ok());
    }
    done
}

/// A named server upgraded with a state directory whose record is full of
/// pod addresses it no longer has, started at ten more in turn: each
/// time the client's two reclaims are granted, it is probed once, from
/// the new address, and the record names that address alone.
#[tokio::test]
async fn a_named_server_reclaims_at_ten_pod_addresses_from_a_full_record() {
    use crate::fsal::locks::memory::MemoryArbiter;
    use crate::fsal::locks::{LockKey, LockObject, Mode, Range};
    use crate::locks::{Epoch, File, Outcome, Owner, Request};
    use crate::protocol::v3::nsm::SM_NULL;
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    for n in 1..=14 {
        monitor.own(pod(n), Owned::Gone);
    }
    let named = setup.config(Some(setup.state()), Some("10.43.0.1"));
    let older = setup.config(Some(setup.state()), None);
    let four = [pod(1), pod(2), pod(3), pod(4)];
    let done = recorded_at(&setup, &older, &monitor, &four).await;
    assert_eq!(done, [true; 4]);
    let a = client(7).0;
    for n in 5..=14 {
        let locking = setup.locking(&named, &monitor, &Arc::default()).await;
        let started = &on(&locking).restarted;
        monitor.asked.lock().unwrap().clear();
        let arbiter = Arc::new(MemoryArbiter::default());
        for file in [1, 2] {
            let request = Request {
                object: LockObject {
                    key: LockKey::new("test", &[file]),
                    arbiter: arbiter.clone(),
                },
                file: File {
                    export: 1,
                    fileid: u64::from(file),
                },
                owner: Owner::new(a.clone(), &[1]).unwrap(),
                epoch: Epoch(0),
                range: Range::WHOLE,
                mode: Mode::Exclusive,
                blocking: false,
                reclaim: true,
                contact: reaching(pod(n)),
                ticket: crate::locks::offers::Ticket::empty(),
            };
            let lock = started.books.lock(request);
            let outcome = tokio::time::timeout(Duration::from_secs(10), lock).await;
            assert_eq!(outcome.unwrap(), Outcome::Granted, "pod {n}, file {file}");
        }
        let target = Target {
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            from: pod(n),
        };
        assert_eq!(monitor.asked(), [(target, SM_NULL, vec![], 0)]);
        drop(locking);
        assert_eq!(recalled(&setup, &named, &monitor).await, [reaching(pod(n))]);
    }
}

/// A named server whose address stays: after a restart a lock at the
/// recorded address makes no probe and no write, though another address
/// of the record is gone meanwhile.
#[tokio::test]
async fn an_address_that_stays_is_neither_probed_nor_written() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let named = setup.config(Some(setup.state()), Some("nfs.example"));
    let both = [pod(1), SERVER_AT];
    let done = recorded_at(&setup, &named, &monitor, &both).await;
    assert_eq!(done, [true; 2]);
    monitor.own(pod(1), Owned::Gone);
    let locking = setup.locking(&named, &monitor, &Arc::default()).await;
    let records = &on(&locking).restarted.records;
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&writes);
    records.store().hook(Some(Box::new(move |_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    })));
    monitor.asked.lock().unwrap().clear();
    let (a, contact) = client(7);
    drop(records.record(&a, &contact, Epoch(3)).await.unwrap());
    assert!(monitor.asked().is_empty());
    assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 0);
    drop(locking);
    let kept: Vec<Contact> = both.iter().map(|at| reaching(*at)).collect();
    assert_eq!(recalled(&setup, &named, &monitor).await, kept);
}

/// A name set and two addresses that are still the server's: a lock at a
/// third, after a restart, leaves all three; a fifth of five still ours
/// is refused as without a name, and the four kept.
#[tokio::test]
async fn a_named_server_never_leaves_out_an_address_still_its_own() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let named = setup.config(Some(setup.state()), Some("nfs.example"));
    let ours = [pod(1), pod(2), pod(3), pod(4), pod(5)];
    let [first, second, third, ..] = ours;
    let done = recorded_at(&setup, &named, &monitor, &[first, second]).await;
    assert_eq!(done, [true; 2]);
    let done = recorded_at(&setup, &named, &monitor, &[third]).await;
    assert_eq!(done, [true]);
    let three: Vec<Contact> = ours[..3].iter().map(|at| reaching(*at)).collect();
    assert_eq!(recalled(&setup, &named, &monitor).await, three);
    let done = recorded_at(&setup, &named, &monitor, &ours[3..]).await;
    assert_eq!(done, [true, false]);
    let four: Vec<Contact> = ours[..4].iter().map(|at| reaching(*at)).collect();
    assert_eq!(recalled(&setup, &named, &monitor).await, four);
}

/// Without a name nothing is left out, whatever became of the addresses:
/// the fifth is refused and the four kept.
#[tokio::test]
async fn without_a_name_nothing_is_left_out() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let plain = setup.config(Some(setup.state()), None);
    let five = [pod(1), pod(2), pod(3), pod(4), pod(5)];
    for at in five {
        monitor.own(at, Owned::Gone);
    }
    let done = recorded_at(&setup, &plain, &monitor, &five[..4]).await;
    assert_eq!(done, [true; 4]);
    let done = recorded_at(&setup, &plain, &monitor, &five[4..]).await;
    assert_eq!(done, [false]);
    let four: Vec<Contact> = five[..4].iter().map(|at| reaching(*at)).collect();
    assert_eq!(recalled(&setup, &plain, &monitor).await, four);
}

/// The records of clients that hold nothing are swept every minute: one
/// recorded at the start and idle is forgotten once its 300 s are past,
/// its file gone.
#[tokio::test(start_paused = true)]
async fn the_sweep_runs_every_minute() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let config = setup.config(Some(setup.state()), None);
    let locking = setup.locking(&config, &monitor, &Arc::default()).await;
    let records = Arc::clone(&on(&locking).restarted.records);
    let (a, contact) = client(1);
    drop(records.record(&a, &contact, Epoch(3)).await.unwrap());
    let files = || {
        std::fs::read_dir(setup.state().join("clients"))
            .unwrap()
            .count()
    };
    assert_eq!((records.count(), files()), (1, 1));
    let running = locking.start(&registered()).unwrap();
    tokio::time::sleep(Duration::from_secs(290)).await;
    assert_eq!(records.count(), 1, "idle for less than 300 s");
    within(|| records.count() == 0).await;
    assert_eq!(files(), 0);
    running.stop_after(async {}).await;
}

/// No client's lock manager can be reached; whom it was asked for.
#[derive(Default)]
struct Closed(Mutex<Vec<Target>>);

#[async_trait::async_trait]
impl Lockd for Closed {
    async fn lock_manager(
        &self,
        target: Target,
        _: Instant,
    ) -> Result<Box<dyn Reached>, CallError> {
        self.0.lock().unwrap().push(target);
        Err(CallError::NotRegistered)
    }
}

/// From 35 s after the start until the stop, a client can be told that its
/// lock came free; an unlock in the books of the lock service then calls the
/// waiter's lock manager, from the address its LOCK reached. All of it with
/// `tell_waiters` left out. That lock manager is closed to the server: the
/// waiter has the lock at its own next ask.
#[tokio::test(start_paused = true)]
async fn waiting_clients_are_told_from_the_start_to_the_stop() {
    let setup = Setup::new();
    let metrics = Arc::new(Metrics::new());
    let config = setup.config(Some(setup.state()), None);
    let lockd = Arc::new(Closed::default());
    let ways = Ways {
        open: StateDir::open,
        secret: Box::new(secret_in_pod),
        statd: Monitor::new(Says::Answers),
        lockd: lockd.clone(),
        clock: Arc::new(WatchedUptime::starting()),
    };
    let stop = CancellationToken::new();
    let locking = locking_with(&config, metrics.clone(), &stop, ways);
    let locking = locking.await.unwrap();
    let (books, granter) = {
        let on = on(&locking);
        (Arc::clone(&on.restarted.books), on.granter.clone().unwrap())
    };
    let (other, waiter) = (client(3).0, client(2).0);
    assert!(!granter.can_tell(&other), "before the start");
    let running = locking.start(&registered()).unwrap();
    tokio::time::sleep(ASKS_WITHIN - Duration::from_secs(1)).await;
    assert!(!granter.can_tell(&other), "a wait from before the start");
    within(|| granter.can_tell(&other)).await;

    let object = LockObject {
        key: LockKey::new("test", b"f"),
        arbiter: Arc::new(MemoryArbiter::default()),
    };
    let peer = |n| {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        Peer::new(SocketAddr::new(address, 801)).reached_at(SERVER_AT)
    };
    let owner = |client: &ClientName| Owner::new(client.clone(), &[0, 0, 0, 1]).unwrap();
    let asked = |client: &ClientName, n| Request {
        object: object.clone(),
        file: File {
            export: 1,
            fileid: 1,
        },
        owner: owner(client),
        epoch: Epoch(1),
        range: Range::WHOLE,
        mode: Mode::Exclusive,
        blocking: true,
        reclaim: false,
        contact: edge::contact(peer(n)),
        ticket: edge::ticket(peer(n), &vec![7; 8]),
    };
    assert_eq!(books.lock(asked(&other, 3)).await, Outcome::Granted);
    assert_eq!(books.lock(asked(&waiter, 2)).await, Outcome::Queued);
    let freed = books.unlock(&object, &owner(&other), Range::WHOLE).await;
    assert_eq!(freed, Released::Done);
    within(|| metrics.nlm_grants.count("not_reached") == 1).await;
    let called = Target {
        client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        from: SERVER_AT,
    };
    assert_eq!(*lockd.0.lock().unwrap(), [called]);
    assert_eq!(books.lock(asked(&waiter, 2)).await, Outcome::Granted);

    assert!(granter.can_tell(&other));
    running.stop_after(async {}).await;
    assert!(!granter.can_tell(&other), "after the stop");
}

/// The state directory stays held (its `flock`: a second server is
/// refused) while the server runs, through the whole drain at shutdown
/// though no listener holds the lock service any more, and after it while
/// one still does; it is let go once that is gone too.
#[tokio::test(start_paused = true)]
async fn the_state_directory_is_held_through_the_drain() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let config = setup.config(Some(setup.state()), None);
    let held = |what: &str| {
        let second = StateDir::open(&setup.state());
        assert!(second.is_err(), "let go {what}");
        format!("{:#}", second.err().unwrap())
    };
    let locking = setup.locking(&config, &monitor, &Arc::default()).await;
    // The admin context has it to the end, and keeps nothing by it.
    let admin = locking.admin().unwrap();
    assert!(admin.upgrade().is_some());
    let running = locking.start(&registered()).unwrap();
    assert!(held("while serving").contains("held by another server"));
    tokio::time::sleep(Duration::from_secs(120)).await;
    held("after the sweep");
    let drain = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        held("in the drain");
        7
    };
    assert_eq!(running.stop_after(drain).await, 7);
    assert!(
        StateDir::open(&setup.state()).is_ok(),
        "held after the drain"
    );

    let locking = setup.locking(&config, &monitor, &Arc::default()).await;
    let listener = locking.service().unwrap();
    let running = locking.start(&registered()).unwrap();
    running.stop_after(async {}).await;
    held("while a listener still holds the lock service");
    drop(listener);
    assert!(StateDir::open(&setup.state()).is_ok());
}

/// The locks of `setup` with a state Secret in `api`; `stop` is cancelled
/// when this server is no longer its holder.
async fn on_secret(setup: &Setup, api: &Arc<FakeApi>, stop: &CancellationToken) -> Locking {
    let mut config = setup.config(None, None);
    config.server.state_secret = Some("state".into());
    config.server.state_namespace = Some("nfs".into());
    let api = Arc::clone(api);
    let ways = Ways {
        open: |_| panic!("no directory is configured"),
        secret: Box::new(move |name, namespace| {
            assert_eq!((name, namespace), ("state", Some("nfs")));
            Ok((Arc::clone(&api) as Arc<dyn SecretApi>, "nfs/state".into()))
        }),
        statd: Monitor::new(Says::Answers),
        lockd: Arc::new(Network::default()),
        clock: Arc::new(WatchedUptime::starting()),
    };
    let locking = locking_with(&config, Arc::default(), stop, ways);
    locking.await.unwrap()
}

/// With a state Secret locks are on: a client is recorded there and
/// recalled by the next start, which a clean stop lets begin at once. The
/// holder goes on reading through the drain, and the Secret is given back
/// only after it.
#[tokio::test(start_paused = true)]
async fn a_state_secret_keeps_the_records_and_is_given_back_after_the_drain() {
    let setup = Setup::new();
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    let said = locking.said();
    assert!(
        said[0].starts_with("Locks: on, Kubernetes Secret nfs/state: a client is recorded"),
        "{said:?}"
    );
    assert_eq!(locking.descriptors_to_come(3), 3 + 3 + 41 + 16);
    let (a, contact) = client(7);
    let records = Arc::clone(&on(&locking).restarted.records);
    drop(records.record(&a, &contact, Epoch(3)).await.unwrap());
    let running = locking.start(&registered()).unwrap();
    let drain = async {
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert!(!api.given_back());
    };
    running.stop_after(drain).await;
    assert!(api.given_back());
    assert!(!stop.is_cancelled(), "the holder all along");
    let before = tokio::time::Instant::now();
    let again = on_secret(&setup, &api, &stop).await;
    assert_eq!(before.elapsed(), Duration::ZERO);
    assert_eq!(on(&again).restarted.clients[0].client, a);
}

/// A listener that outlives the drain can still grant a lock: the Secret
/// is not given back, and the next server waits.
#[tokio::test(start_paused = true)]
async fn a_state_secret_is_not_given_back_while_a_listener_is_left() {
    let setup = Setup::new();
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    let listener = locking.service().unwrap();
    let running = locking.start(&registered()).unwrap();
    running.stop_after(async {}).await;
    assert!(!api.given_back());
    drop(listener);
}

/// An operator lists and clears a client's locks the same with a state
/// Secret: its record is out of the Secret, and the next start tells
/// nobody.
#[tokio::test(start_paused = true)]
async fn an_operator_clears_a_client_kept_in_a_state_secret() {
    use crate::locks::operator::Had;
    use crate::locks::records::Forgotten;
    let setup = Setup::new();
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    let admin = locking.admin().unwrap().upgrade().unwrap();
    let (a, contact) = client(7);
    let request = Request {
        object: LockObject {
            key: LockKey::new("test", b"f"),
            arbiter: Arc::new(MemoryArbiter::default()),
        },
        file: File {
            export: 1,
            fileid: 1,
        },
        owner: Owner::new(a.clone(), &[1]).unwrap(),
        epoch: Epoch(1),
        range: Range::WHOLE,
        mode: Mode::Exclusive,
        blocking: false,
        reclaim: false,
        contact,
        ticket: crate::locks::offers::Ticket::empty(),
    };
    let books = &on(&locking).restarted.books;
    assert_eq!(books.lock(request).await, Outcome::Granted);
    assert_eq!(api.keys("client-").len(), 1);
    let entries = admin.books().entries().await;
    assert_eq!((entries.len(), entries[0].owner.client()), (1, &a));

    let had = Had {
        held: 1,
        waiting: 0,
    };
    assert_eq!(admin.clear(&a).await, Ok((had, Forgotten::Gone)));
    assert!(api.keys("client-").is_empty());
    drop(admin);
    let running = locking.start(&registered()).unwrap();
    running.stop_after(async {}).await;
    assert!(api.given_back());
    let again = on_secret(&setup, &api, &stop).await;
    assert!(on(&again).restarted.clients.is_empty());
}

/// Without the API the server goes on, its locks frozen after 15 s: those
/// held stay, no other is granted (to a new client from the first), and no
/// idle client's record is forgotten. Once the API is there again a lock is granted within 5 s,
/// and nothing was lost.
#[tokio::test(start_paused = true)]
async fn a_server_without_the_api_is_frozen_and_thaws() {
    let setup = Setup::new();
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    let (books, records, clock, metrics) = {
        let on = on(&locking);
        (
            Arc::clone(&on.restarted.books),
            Arc::clone(&on.restarted.records),
            Arc::clone(&on.clock),
            Arc::clone(&on.metrics),
        )
    };
    let gauge = || metrics.snapshot_json(0, vec![])["nlm_locks"]["frozen"].clone();
    let arbiter = Arc::new(MemoryArbiter::default());
    let asked = |n: u8, file: &[u8]| {
        let (client, contact) = client(n);
        Request {
            object: LockObject {
                key: LockKey::new("test", file),
                arbiter: arbiter.clone(),
            },
            file: File {
                export: 1,
                fileid: 1,
            },
            owner: Owner::new(client, &[0, 0, 0, 1]).unwrap(),
            epoch: Epoch(1),
            range: Range::WHOLE,
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
            contact,
            ticket: crate::locks::offers::Ticket::empty(),
        }
    };
    let (idle, contact) = client(9);
    drop(records.record(&idle, &contact, Epoch(1)).await.unwrap());
    assert_eq!(books.lock(asked(1, b"f")).await, Outcome::Granted);
    api.down(true);
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert_eq!(books.lock(asked(1, b"g")).await, Outcome::Granted);
    // One that has to be recorded first waits from now on, not frozen yet.
    assert_eq!(books.lock(asked(2, b"h")).await, Outcome::Frozen);
    assert_eq!((books.frozen(), gauge()), (false, 0.into()));
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!((books.frozen(), gauge()), (true, 1.into()));
    let frozen_for = metrics.nlm_locks.frozen_for().unwrap().as_secs();
    assert!((398..=404).contains(&frozen_for), "{frozen_for}");
    for n in [1, 2] {
        assert_eq!(books.lock(asked(n, b"h")).await, Outcome::Frozen);
    }
    assert_eq!(records.sweep(clock.now()).await, 0);
    let recorded = api.keys("client-").len();
    assert_eq!((books.counts().locks, recorded), (2, 2));
    assert_eq!(records.count(), 3, "the one that waits too");
    assert!(!stop.is_cancelled());

    api.down(false);
    tokio::time::sleep(Duration::from_millis(5100)).await;
    assert_eq!((books.frozen(), gauge()), (false, 0.into()));
    assert_eq!(books.lock(asked(2, b"h")).await, Outcome::Granted);
    let denied = books.lock(asked(2, b"f")).await;
    assert!(matches!(denied, Outcome::Denied(_)), "{denied:?}");
    assert_eq!(records.sweep(clock.now()).await, 1, "the idle one");
    assert!(!stop.is_cancelled());
}

/// An operator lists and clears a client's locks in a freeze too: they are
/// nobody's until the thaw. The client's record stays, which is said, and
/// goes by the sweep after the thaw.
#[tokio::test(start_paused = true)]
async fn a_client_cleared_in_a_freeze_frees_its_locks_for_the_thaw() {
    use crate::locks::operator::{Had, Standing};
    use crate::locks::records::Forgotten;
    let setup = Setup::new();
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    let admin = locking.admin().unwrap().upgrade().unwrap();
    let on = on(&locking);
    let (books, records) = (&on.restarted.books, &on.restarted.records);
    let arbiter = Arc::new(MemoryArbiter::default());
    let asked = |n: u8, start| {
        let (client, contact) = client(n);
        Request {
            object: LockObject {
                key: LockKey::new("test", b"f"),
                arbiter: arbiter.clone(),
            },
            file: File {
                export: 1,
                fileid: 1,
            },
            owner: Owner::new(client, &[n]).unwrap(),
            epoch: Epoch(1),
            range: Range::from_offset(start, 1),
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
            contact,
            ticket: crate::locks::offers::Ticket::empty(),
        }
    };
    let (a, _) = client(1);
    assert_eq!(books.lock(asked(1, 0)).await, Outcome::Granted);
    assert_eq!(books.lock(asked(2, 1)).await, Outcome::Granted);
    api.down(true);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(books.frozen());

    let standing = |entries: Vec<_>| -> Vec<Standing> {
        let of = |entry: &crate::locks::operator::Entry| entry.standing;
        entries.iter().map(of).collect()
    };
    assert_eq!(standing(books.entries().await), [Standing::Held; 2]);
    let had = Had {
        held: 1,
        waiting: 0,
    };
    assert_eq!(admin.would_clear(&a).await, Ok(had));
    let cleared = admin.clear(&a).await;
    assert!(
        matches!(&cleared, Ok((one, Forgotten::Failed(_))) if *one == had),
        "{cleared:?}"
    );
    assert_eq!(standing(books.entries().await), [Standing::Held]);
    assert_eq!(books.lock(asked(2, 0)).await, Outcome::Frozen);

    api.down(false);
    tokio::time::sleep(Duration::from_millis(5100)).await;
    assert_eq!(books.lock(asked(2, 0)).await, Outcome::Granted);
    assert_eq!(api.keys("client-").len(), 2);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(records.sweep(on.clock.now()).await, 1);
    assert_eq!(api.keys("client-").len(), 1);
}

/// A server whose Secret another holds is shut down as by a signal: from
/// its start on, and not once it is let go.
#[tokio::test(start_paused = true)]
async fn a_server_that_loses_its_secret_is_shut_down() {
    let setup = Setup::new();
    let taken = |api: &FakeApi| {
        api.edit(|data| drop(data.insert("holder".into(), "aGVsZCB4Cg==".into())));
    };
    let (api, stop) = (FakeApi::new(), CancellationToken::new());
    let locking = on_secret(&setup, &api, &stop).await;
    taken(&api);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!stop.is_cancelled());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(stop.is_cancelled());
    drop(locking);

    let stop = CancellationToken::new();
    drop(on_secret(&setup, &api, &stop).await);
    taken(&api);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(!stop.is_cancelled(), "watched by nobody any more");
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// One line when the grace period ends, once it has: its end moves nearer
/// (the client told at 3 s), stands still for a freeze of 20 s, moves
/// further (a reclaim put off at 33 s) and nearer again (decided at 35 s,
/// so over at 40 s), and the line, with what the notices and reclaims came
/// to, follows it. A start with no grace period says nothing.
fn the_end_of_the_grace_period_is_said_once(alone) {
    let logged = alone.capture();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let clock: Arc<dyn Clock> = Arc::new(WatchedUptime::starting());
        let metrics = Arc::new(Metrics::new());
        metrics.nlm_restart.concluded(true);
        metrics.nlm_restart.reclaimed(&crate::locks::Outcome::Granted, false);
        let freezes = Freezes::on(clock.clone());
        let unfrozen = Unfrozen::new(clock.clone(), freezes.clone());
        let none = Arc::new(GraceClock::started(Kind::None, clock.now(), []));
        grace_ended(none, unfrozen.clone(), metrics.clone(), 0).await;
        let client = ClientName::new(Front::Nlm, b"client-a").unwrap();
        let recorded = [client.clone()];
        let grace = Arc::new(GraceClock::started(Kind::Notifiable, clock.now(), recorded));
        let ended = tokio::spawn(grace_ended(grace.clone(), unfrozen.clone(), metrics, 2));
        tokio::time::sleep(Duration::from_secs(3)).await;
        grace.told(&client, unfrozen.now());
        freezes.freeze(true);
        tokio::time::sleep(Duration::from_secs(20)).await;
        freezes.freeze(false);
        tokio::time::sleep(Duration::from_secs(10)).await;
        grace.put_off(&client, unfrozen.now());
        tokio::time::sleep(Duration::from_secs(2)).await;
        grace.decided(&client, unfrozen.now());
        let within = tokio::time::timeout(Duration::from_secs(60), ended).await;
        within.expect("ended within 60 s").unwrap();
        assert_eq!(clock.now().as_secs(), 40);
    });
    let said = logged.lines("the grace period is over");
    assert_eq!(
        said.len(),
        1,
        "{said:?}"
    );
    assert!(
        said[0].contains("1 of 2 recorded client(s) told, 1 reclaim(s) granted, 0 refused"),
        "{said:?}"
    );
}
}
