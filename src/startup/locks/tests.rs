//! Locks at startup, on the test's own directories (a tmpfs: opened with
//! the tests' `StateDir::open`, but where a server's own open is asked)
//! and the runtime's paused time, with the stand-in status monitor of
//! `crate::nlm::reach::tests`. Every wait is bounded.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tempfile::TempDir;

use super::*;
use crate::config::ExportConfig;
use crate::locks::{ClientName, ClientRecords, Contact};
use crate::nlm::reach::Target;
use crate::nlm::reach::tests::{Monitor, Says};
use crate::protocol::v3::nlm::{lm_name, netobj, nlm4_lock};
use crate::protocol::v3::nsm::SM_NOTIFY;
use crate::rpc::peer::Peer;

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
    fn locking(&self, config: &Config, monitor: &Arc<Monitor>, metrics: &Arc<Metrics>) -> Locking {
        let ways = Ways {
            open: StateDir::open,
            statd: monitor.clone(),
            clock: Arc::new(Uptime::starting()),
        };
        locking_with(config, metrics.clone(), ways).unwrap()
    }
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

/// Bounded: `until` holds within 100 of the runtime's (paused) seconds.
async fn within(mut until: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if until() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not within 100 s");
}

/// No `state_dir`: locks are off, said in one line; the NLM listener gets
/// no lock service, the budget keeps nothing for one, and nothing is
/// started.
#[tokio::test]
async fn locks_off_without_state_dir() {
    let setup = Setup::new();
    let metrics = Arc::new(Metrics::new());
    let locking = locking(&setup.config(None, None), metrics).unwrap();
    assert!(matches!(locking, Locking::Off));
    assert_eq!(locking.said(), [OFF]);
    assert!(locking.service().is_none());
    assert_eq!((locking.descriptors_to_come(3), locking.memory()), (3, 0));
    locking
        .start(&Registry::new())
        .unwrap()
        .stop_after(async {})
        .await;
    assert_eq!(std::fs::read_dir(setup.state()).unwrap().count(), 0);
}

/// A `state_dir` that does not exist is refused, and not made.
#[test]
fn a_missing_state_dir_is_refused_never_made() {
    let setup = Setup::new();
    let missing = setup.base.path().join("missing");
    let config = setup.config(Some(missing.clone()), None);
    let refused = locking(&config, Arc::default()).err().expect("taken");
    let said = format!("{refused:#}");
    assert!(said.contains("it must exist, and is never made"), "{said}");
    assert!(!missing.exists());
}

/// A `state_dir` that is inside an export, or holds one, once symbolic
/// links are resolved, is refused though it was not as written.
#[test]
fn a_state_dir_inside_an_export_once_resolved_is_refused() {
    let setup = Setup::new();
    let inside = setup.base.path().join("export/state");
    std::fs::create_dir(&inside).unwrap();
    let link = setup.base.path().join("link");
    std::os::unix::fs::symlink(&inside, &link).unwrap();
    let config = setup.config(Some(link), None);
    config.validate().unwrap();
    let refused = format!(
        "{:#}",
        locking(&config, Arc::default()).err().expect("taken")
    );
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
    let refused = format!(
        "{:#}",
        locking(&config, Arc::default()).err().expect("taken")
    );
    assert!(
        refused.contains("one inside the other once resolved"),
        "{refused}"
    );
}

/// The server's own open refuses the test's directory, on a tmpfs, saying
/// so: a server's locks are never on a directory a restart loses.
#[test]
fn a_servers_state_dir_on_tmpfs_is_refused() {
    let setup = Setup::new();
    let config = setup.config(Some(setup.state()), None);
    let refused = format!(
        "{:#}",
        locking(&config, Arc::default()).err().expect("taken")
    );
    assert!(refused.contains("it is on tmpfs"), "{refused}");
}

/// With locks on, the budget keeps the descriptors of the records being
/// written (8) and of the calls out (40), and the books' memory.
#[tokio::test]
async fn the_budget_counts_the_calls_out_and_the_books() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let config = setup.config(Some(setup.state()), None);
    let locking = setup.locking(&config, &monitor, &Arc::default());
    assert_eq!(locking.descriptors_to_come(3), 3 + 8 + 40);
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
    let first = setup.locking(&config, &monitor, &metrics);
    let (a, contact) = client(7);
    let records = Arc::clone(&on(&first).restarted.records);
    drop(records.record(&a, &contact).await.unwrap());
    drop(records);
    drop(first);
    let again = setup.locking(&config, &monitor, &metrics);
    let number = on(&again).restarted.number.get();
    assert_eq!(on(&again).restarted.clients.len(), 1);
    monitor.asked.lock().unwrap().clear();
    let again = match again.start(&Registry::new()) {
        Err(refused) => {
            assert!(refused.to_string().contains("not registered"), "{refused}");
            setup.locking(&config, &monitor, &metrics)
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

/// A named service keeps its client and NSM identity while each new Pod
/// has a different IP. Start with a full record from an older server.
#[tokio::test]
async fn a_named_service_reclaims_at_ten_successive_pod_addresses() {
    use crate::fsal::locks::memory::MemoryArbiter;
    use crate::fsal::locks::{LockKey, LockObject, Mode, Range};
    use crate::locks::{Epoch, Outcome, Owner, Request};
    use crate::protocol::v3::nsm::SM_NULL;

    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let direct = setup.config(Some(setup.state()), None);
    let named = setup.config(Some(setup.state()), Some("10.43.0.1"));
    let (a, _) = client(7);
    let address = edge::address_of(&a).unwrap();
    let peer = Peer::new(SocketAddr::new(address, 801));
    let pod = |n| IpAddr::V4(Ipv4Addr::new(10, 42, 0, n));
    let at = |n| edge::contact(peer.reached_at(pod(n)));
    let mut previous: Vec<_> = (1..=4).map(at).collect();
    let first = setup.locking(&direct, &monitor, &Arc::default());
    for contact in &previous {
        on(&first)
            .restarted
            .records
            .record(&a, contact)
            .await
            .unwrap();
    }
    drop(first);

    // Direct mounts still need every recorded address after restart.
    let direct = setup.locking(&direct, &monitor, &Arc::default());
    assert!(
        on(&direct)
            .restarted
            .records
            .record(&a, &at(5))
            .await
            .is_err()
    );
    drop(direct);

    // A failed probe must leave the old notification targets on disk.
    monitor.set(address, Says::Refuses);
    let failed = setup.locking(&named, &monitor, &Arc::default());
    assert!(
        on(&failed)
            .restarted
            .records
            .record(&a, &at(5))
            .await
            .is_err()
    );
    drop(failed);
    monitor.set(address, Says::Answers);

    for n in 5..=14 {
        let locking = setup.locking(&named, &monitor, &Arc::default());
        let started = &on(&locking).restarted;
        assert_eq!(started.clients.len(), 1);
        assert_eq!(started.clients[0].contacts, previous);
        monitor.asked.lock().unwrap().clear();
        let arbiter = Arc::new(MemoryArbiter::default());
        for file in [1, 2] {
            let request = Request {
                object: LockObject {
                    key: LockKey::new("test", &[file]),
                    arbiter: arbiter.clone(),
                },
                owner: Owner::new(a.clone(), &[1]).unwrap(),
                epoch: Epoch(0),
                range: Range::WHOLE,
                mode: Mode::Exclusive,
                blocking: false,
                reclaim: true,
                contact: at(n),
            };
            let outcome =
                tokio::time::timeout(Duration::from_secs(10), started.books.lock(request))
                    .await
                    .unwrap();
            assert_eq!(outcome, Outcome::Granted, "Pod {n}, file {file}");
        }
        let target = Target {
            client: address,
            from: pod(n),
        };
        assert_eq!(monitor.asked(), [(target, SM_NULL, vec![], 0)]);
        previous = vec![at(n)];
    }
    let last = setup.locking(&named, &monitor, &Arc::default());
    assert_eq!(on(&last).restarted.clients[0].contacts, previous);
}

/// The records of clients that hold nothing are swept every minute: one
/// recorded at the start and idle is forgotten once its 300 s are past,
/// its file gone.
#[tokio::test(start_paused = true)]
async fn the_sweep_runs_every_minute() {
    let setup = Setup::new();
    let monitor = Monitor::new(Says::Answers);
    let config = setup.config(Some(setup.state()), None);
    let locking = setup.locking(&config, &monitor, &Arc::default());
    let records = Arc::clone(&on(&locking).restarted.records);
    let (a, contact) = client(1);
    drop(records.record(&a, &contact).await.unwrap());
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
    let locking = setup.locking(&config, &monitor, &Arc::default());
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

    let locking = setup.locking(&config, &monitor, &Arc::default());
    let listener = locking.service().unwrap();
    let running = locking.start(&registered()).unwrap();
    running.stop_after(async {}).await;
    held("while a listener still holds the lock service");
    drop(listener);
    assert!(StateDir::open(&setup.state()).is_ok());
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// One line when the grace period ends, once it has: its end moved nearer
/// when every client is told (at 3 s, so over at 8 s), with what the
/// notices and reclaims came to. A start with no grace period says
/// nothing.
fn the_end_of_the_grace_period_is_said_once(alone) {
    let logged = alone.capture();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let clock: Arc<dyn Clock> = Arc::new(Uptime::starting());
        let metrics = Arc::new(Metrics::new());
        metrics.nlm_restart.concluded(true);
        metrics.nlm_restart.reclaimed(&crate::locks::Outcome::Granted, false);
        let none = Arc::new(GraceClock::started(Kind::None, clock.now()));
        grace_ended(none, clock.clone(), metrics.clone(), 0).await;
        let grace = Arc::new(GraceClock::started(Kind::Notifiable, clock.now()));
        let ended = tokio::spawn(grace_ended(grace.clone(), clock.clone(), metrics, 2));
        tokio::time::sleep(Duration::from_secs(3)).await;
        grace.all_notified(clock.now());
        let within = tokio::time::timeout(Duration::from_secs(60), ended).await;
        within.expect("ended within 60 s").unwrap();
        assert_eq!(clock.now().as_secs(), 8);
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
