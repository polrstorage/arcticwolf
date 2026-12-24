//! The notices on the test's clock: tokio's, paused, which moves only
//! when every task waits, and which the grace period's clock reads too.
//! The status monitors are the stand-in of `super::super::reach::tests`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::*;
use crate::locks::Contact;
use crate::locks::frozen::double::Freezes;
use crate::locks::grace::{AFTER_NOTIFIED, Kind, LONGEST};
use crate::nlm::edge;
use crate::nlm::reach::tests::{Monitor, Says};
use crate::protocol::v3::nlm::{lm_name, netobj, nlm4_lock};
use crate::protocol::v3::nsm::SM_NOTIFY;
use crate::rpc::peer::Peer;

/// The books' clock: tokio's, from the test's start.
struct Tokio(Instant);

impl Clock for Tokio {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

const NUMBER: u32 = 65_539;

/// The client at 10.0.<n / 256>.<n % 256>, named "host-<n>".
fn address(n: usize) -> IpAddr {
    let [_, _, high, low] = u32::try_from(n).unwrap().to_be_bytes();
    IpAddr::V4(Ipv4Addr::new(10, 0, high, low))
}

/// The server address the clients reached: 192.0.2.<n>.
fn server(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
}

/// Client `n`, recorded with a contact at each of `servers`.
fn recalled(n: usize, servers: &[u8]) -> Recalled {
    let lock = nlm4_lock {
        caller_name: lm_name(format!("host-{n}").into_bytes()),
        fh: netobj(vec![0; 8]),
        oh: netobj(b"1@x".to_vec()),
        svid: 1,
        l_offset: 0,
        l_len: 0,
    };
    let client = edge::owner(address(n), &lock).unwrap().client().clone();
    let contacts = servers
        .iter()
        .map(|at| {
            edge::contact(Peer::new(SocketAddr::new(address(n), 801)).reached_at(server(*at)))
        })
        .collect();
    Recalled {
        client,
        contacts,
        epoch: crate::locks::Epoch(3),
    }
}

/// What a test runs: the notices of `clients` to `monitor`, the grace
/// period started now, and the signal that the listeners serve.
struct Run {
    monitor: Arc<Monitor>,
    grace: Arc<GraceClock>,
    freezes: Arc<Freezes>,
    unfrozen: Unfrozen,
    metrics: Arc<Metrics>,
}

impl Run {
    fn new(monitor: Arc<Monitor>) -> Self {
        let clock = Arc::new(Tokio(Instant::now()));
        let grace = Arc::new(GraceClock::started(Kind::Notifiable, clock.now()));
        let freezes = Freezes::on(clock.clone());
        Self {
            monitor,
            grace,
            unfrozen: Unfrozen::new(clock, freezes.clone()),
            freezes,
            metrics: Arc::new(Metrics::new()),
        }
    }

    fn notices(&self, clients: Vec<Recalled>, notify_name: Option<&str>) -> Notices {
        Notices {
            clients,
            number: NUMBER,
            notify_name: notify_name.map(|name| name.as_bytes().to_vec()),
            grace: self.grace.clone(),
            unfrozen: self.unfrozen.clone(),
            statd: self.monitor.clone(),
            namer: edge::shown,
            metrics: self.metrics.clone(),
        }
    }

    /// The restart's counters of the notices: notified, given up, pending.
    fn counted(&self) -> (u64, u64, u64) {
        let restart = &self.metrics.nlm_restart;
        let count = |kind| restart.count(kind);
        (count("notified"), count("given_up"), count("pending"))
    }

    /// The notices of `clients`, the listeners serving at once.
    async fn told(&self, clients: Vec<Recalled>) -> Told {
        let (serving, served) = oneshot::channel();
        serving.send(()).unwrap();
        notify(self.notices(clients, None), served).await
    }

    /// When each call to `client` was made, in whole seconds from the
    /// start.
    fn tries_of(&self, client: IpAddr) -> Vec<u64> {
        self.monitor
            .at
            .lock()
            .unwrap()
            .iter()
            .filter(|(to, _)| *to == client)
            .map(|(_, at)| at.as_secs())
            .collect()
    }
}

/// Each client is told at each address it reached, from that address,
/// with the address as `mon_name` and this start's number; with a
/// `notify_name`, that name instead.
#[tokio::test(start_paused = true)]
async fn notifies_with_this_starts_number_from_each_address_reached() {
    let run = Run::new(Monitor::new(Says::Answers));
    let told = run
        .told(vec![recalled(1, &[1, 2]), recalled(2, &[1])])
        .await;
    assert_eq!(
        told,
        Told {
            told: 2,
            not_told: 0
        }
    );
    let mut asked: Vec<(IpAddr, IpAddr, Vec<u8>, u32, u32)> = run
        .monitor
        .asked()
        .into_iter()
        .map(|(target, procedure, name, state)| {
            (target.client, target.from, name, state, procedure)
        })
        .collect();
    asked.sort();
    let notice = |n: usize, at: u8| {
        (
            address(n),
            server(at),
            format!("192.0.2.{at}").into_bytes(),
            NUMBER,
            SM_NOTIFY,
        )
    };
    assert_eq!(asked, [notice(1, 1), notice(1, 2), notice(2, 1)]);

    let named = Run::new(Monitor::new(Says::Answers));
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    notify(
        named.notices(vec![recalled(1, &[1])], Some("nfs.example")),
        served,
    )
    .await;
    let asked = named.monitor.asked();
    assert_eq!(
        (asked[0].0.from, asked[0].2.as_slice()),
        (server(1), &b"nfs.example"[..])
    );
}

/// A client that keeps refusing is tried at 0 s, then after 2, 4, 8, ...
/// 120 s, 120 s, and given up on once the next try would be 15 minutes
/// after the start.
#[tokio::test(start_paused = true)]
async fn tries_at_sm_notifys_schedule_for_15_minutes() {
    let run = Run::new(Monitor::new(Says::Refuses));
    let told = run.told(vec![recalled(1, &[1])]).await;
    assert_eq!(
        told,
        Told {
            told: 0,
            not_told: 1
        }
    );
    assert_eq!(
        run.tries_of(address(1)),
        [0, 2, 6, 14, 30, 62, 126, 246, 366, 486, 606, 726, 846]
    );
    assert!(run.unfrozen.now() < NOTIFY_FOR);
}

/// A client that never answers is given 1.5 s at its first try and 5 s
/// at each later one, the waits between as before: tries at 0, 3.5,
/// 12.5 and 25.5 s.
#[tokio::test(start_paused = true)]
async fn a_silent_client_is_given_1_5_s_then_5_s_a_try() {
    let run = Run::new(Monitor::new(Says::Silent));
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let task = tokio::spawn(notify(run.notices(vec![recalled(1, &[1])], None), served));
    tokio::time::sleep(Duration::from_secs(26)).await;
    let at: Vec<u128> = run
        .monitor
        .at
        .lock()
        .unwrap()
        .iter()
        .map(|(_, at)| at.as_millis())
        .collect();
    assert_eq!(at, [0, 3500, 12_500, 25_500]);
    task.abort();
}

/// What the calls out may hold at once, for the connection budget: a
/// descriptor for each probe (8) and each notice (32) in flight, and one
/// for the question whether an address is still the server's.
#[test]
fn the_calls_out_hold_41_descriptors_at_most() {
    assert_eq!(crate::nlm::reach::DESCRIPTORS, 41);
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// What is logged: a client's first failure once, not each try; the try
/// that told it; and, once, a client whose record names no address.
fn the_log_says_a_first_failure_once_and_the_try_that_told(alone) {
    let logged = alone.capture();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let run = Run::new(Monitor::new(Says::Answers));
        run.monitor.set(address(2), Says::Refuses);
        let (serving, served) = oneshot::channel();
        serving.send(()).unwrap();
        let clients = vec![recalled(1, &[1]), recalled(2, &[1]), recalled(3, &[])];
        let task = tokio::spawn(notify(run.notices(clients, None), served));
        // Tries at 0, 2 and 6 s are refused; the fourth, at 14 s, answered.
        tokio::time::sleep(Duration::from_secs(7)).await;
        run.monitor.set(address(2), Says::Answers);
        task.await.unwrap();
    });
    assert_eq!(logged.lines("not told of the restart").len(), 1);
    let told = |n: usize, tries: u32| {
        format!("\"host-{n}\": told of the restart at 192.0.2.1 (state {NUMBER}), at try {tries}")
    };
    assert_eq!(logged.lines(&told(1, 1)).len(), 1);
    assert_eq!(logged.lines(&told(2, 4)).len(), 1);
    assert_eq!(logged.lines("names no address").len(), 1);
    assert_eq!(logged.lines("\"host-3\": its record names no address").len(), 1);
}
}

/// Every client told: the grace period ends 5 s after the last of them,
/// here told at its second try, 2 s after the start.
#[tokio::test(start_paused = true)]
async fn grace_ends_5_s_after_the_last_notice() {
    let run = Run::new(Monitor::new(Says::Answers));
    run.monitor.set(address(2), Says::Refuses);
    let monitor = run.monitor.clone();
    let clients = vec![recalled(1, &[1]), recalled(2, &[1])];
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let notices = run.notices(clients, None);
    let task = tokio::spawn(notify(notices, served));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(run.grace.end(), LONGEST, "one client is not told yet");
    monitor.set(address(2), Says::Answers);
    let told = task.await.unwrap();
    assert_eq!(
        told,
        Told {
            told: 2,
            not_told: 0
        }
    );
    assert_eq!(run.tries_of(address(2)), [0, 2]);
    assert_eq!(run.grace.end(), Duration::from_secs(2) + AFTER_NOTIFIED);
}

/// Frozen from the start to 100 s, and again before the second try: no
/// client is told meanwhile, and the grace period is no shorter for it. One
/// that keeps refusing is tried as often as without a freeze, though the
/// second is longer than 15 minutes.
#[tokio::test(start_paused = true)]
async fn nobody_is_told_while_the_books_are_frozen() {
    let run = Run::new(Monitor::new(Says::Refuses));
    run.told(vec![recalled(1, &[1])]).await;
    let usual = run.tries_of(address(1)).len();

    let run = Run::new(Monitor::new(Says::Answers));
    run.monitor.set(address(2), Says::Refuses);
    run.freezes.freeze(true);
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let clients = vec![recalled(1, &[1]), recalled(2, &[1])];
    let task = tokio::spawn(notify(run.notices(clients, None), served));
    tokio::time::sleep(Duration::from_millis(99_500)).await;
    assert!(run.monitor.asked().is_empty());
    run.freezes.freeze(false);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(run.tries_of(address(1)), [100]);
    run.freezes.freeze(true);
    tokio::time::sleep(Duration::from_secs(1000)).await;
    run.freezes.freeze(false);
    assert_eq!(run.unfrozen.now().as_secs(), 1);
    assert_eq!(run.grace.end(), LONGEST);
    task.await.unwrap();
    let tries = run.tries_of(address(2));
    assert_eq!((&tries[..2], tries.len()), (&[100, 1101][..], usual));
}

/// A freeze that begins while a first try waits for its place holds it
/// back too: 32 of 40 silent clients are tried before it, the others once
/// it is over.
#[tokio::test(start_paused = true)]
async fn a_try_that_waited_for_its_place_is_held_back_too() {
    let run = Run::new(Monitor::new(Says::Silent));
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let clients = (1..=40).map(|n| recalled(n, &[1])).collect();
    let task = tokio::spawn(notify(run.notices(clients, None), served));
    tokio::time::sleep(Duration::from_secs(1)).await;
    run.freezes.freeze(true);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(run.monitor.asked().len(), AT_ONCE);
    run.freezes.freeze(false);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!((1..=40).all(|n| !run.tries_of(address(n)).is_empty()));
    task.abort();
}

/// Each client is counted once as it ends: told at every address it
/// reached, or given up on (one address refusing for 15 minutes, or a
/// record with no address); `pending` counts those still being tried.
#[tokio::test(start_paused = true)]
async fn each_client_is_counted_once_told_or_given_up() {
    let run = Run::new(Monitor::new(Says::Answers));
    run.monitor.set(address(2), Says::Refuses);
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let clients = vec![recalled(1, &[1, 2]), recalled(2, &[1]), recalled(3, &[])];
    let task = tokio::spawn(notify(run.notices(clients, None), served));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(run.counted(), (1, 1, 1), "1 told, 3 given up, 2 pending");
    assert_eq!(
        task.await.unwrap(),
        Told {
            told: 1,
            not_told: 2
        }
    );
    assert_eq!(run.counted(), (1, 2, 0));
}

/// One client silent: the grace period runs its 45 s, the others told.
#[tokio::test(start_paused = true)]
async fn grace_ends_at_45_s_with_one_client_silent() {
    let run = Run::new(Monitor::new(Says::Answers));
    run.monitor.set(address(3), Says::Silent);
    let clients = vec![recalled(1, &[1]), recalled(2, &[1]), recalled(3, &[1])];
    let told = run.told(clients).await;
    assert_eq!(
        told,
        Told {
            told: 2,
            not_told: 1
        }
    );
    assert_eq!(run.grace.end(), LONGEST);
}

/// A client whose record names no address it can be told at is never
/// told: the grace period runs its length.
#[tokio::test(start_paused = true)]
async fn a_client_with_no_address_holds_the_grace() {
    let run = Run::new(Monitor::new(Says::Answers));
    let nowhere = recalled(2, &[]);
    let mut torn = recalled(3, &[1]);
    torn.contacts = vec![Contact::new(b"x").unwrap()];
    let told = run.told(vec![recalled(1, &[1]), nowhere, torn]).await;
    assert_eq!(
        told,
        Told {
            told: 1,
            not_told: 2
        }
    );
    assert_eq!(run.grace.end(), LONGEST);
}

/// Change B: 256 clients, each reached at one address, every one silent:
/// the last client's first try starts within 15 s of the notifier's
/// start (10.5 s, whatever order the first tries go in: the module's
/// doc).
#[tokio::test(start_paused = true)]
async fn the_last_client_is_tried_within_15_s_with_all_others_silent() {
    let run = Run::new(Monitor::new(Says::Silent));
    let clients: Vec<Recalled> = (0..256).map(|n| recalled(n, &[1])).collect();
    let (serving, served) = oneshot::channel();
    serving.send(()).unwrap();
    let task = tokio::spawn(notify(run.notices(clients, None), served));
    tokio::time::sleep(Duration::from_secs(16)).await;
    let at = run.monitor.at.lock().unwrap().clone();
    let first = |n: usize| {
        at.iter()
            .filter(|(to, _)| *to == address(n))
            .map(|(_, at)| *at)
            .min()
    };
    let last = (0..256)
        .map(|n| first(n).unwrap_or_else(|| panic!("client {n} not tried in 16 s")))
        .max()
        .unwrap();
    assert!(last <= Duration::from_millis(10_500), "{last:?}");
    task.abort();
}

/// Nothing is sent before the listeners serve; then every notice goes. A
/// server that stops first tells nobody.
#[tokio::test(start_paused = true)]
async fn no_notice_before_the_listeners_serve() {
    let run = Run::new(Monitor::new(Says::Answers));
    let (serving, served) = oneshot::channel();
    let task = tokio::spawn(notify(run.notices(vec![recalled(1, &[1])], None), served));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(run.monitor.asked().is_empty());
    serving.send(()).unwrap();
    assert_eq!(
        task.await.unwrap(),
        Told {
            told: 1,
            not_told: 0
        }
    );
    assert_eq!(run.monitor.asked().len(), 1);
    let (stopped, never) = oneshot::channel::<()>();
    drop(stopped);
    let told = notify(run.notices(vec![recalled(1, &[1])], None), never).await;
    assert_eq!(told, Told::default());
    assert_eq!(run.monitor.asked().len(), 1);
}
