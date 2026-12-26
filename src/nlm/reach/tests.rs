//! The probe and the calls to a client's status monitor: over the
//! loopback against the outbound client's stand-ins, and with a stand-in
//! status monitor whose answers the test sets, on the test's clocks
//! (tokio's, paused, for deadlines; the books' for what is remembered).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use tempfile::TempDir;

use super::*;
use crate::locks::Front;
use crate::nlm::stage::*;
use crate::protocol::v3::nlm::nlm4_stats::*;
use crate::protocol::v3::nlm::{lm_name, netobj, nlm4_lock, nlm4_stats, nlm4_testrply};
use crate::rpc::outbound::tests::{Answer, Stand, portmapper, wire};
use crate::rpc::peer::Peer;

/// What a stand-in status monitor does with a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    Answers,
    Refuses,
    /// Never answers: the call waits for its deadline.
    Silent,
}

/// A status monitor that answers as told, and remembers what it was
/// asked: `(target, procedure, mon_name, state)`.
pub(crate) struct Monitor {
    pub says: Mutex<HashMap<IpAddr, Says>>,
    pub otherwise: Mutex<Says>,
    pub asked: Mutex<Vec<(Target, u32, Vec<u8>, u32)>>,
    /// When each call was made, on tokio's clock, from `epoch`.
    pub at: Mutex<Vec<(IpAddr, Duration)>>,
    pub epoch: Instant,
    /// What [`Statd::ours`] answers of an address: ours unless set.
    pub owned: Mutex<HashMap<IpAddr, Owned>>,
    /// What [`Statd::addresses`] answers: one address unless set.
    pub addresses: Mutex<Result<Vec<IpAddr>, String>>,
    /// What the server's own lock manager says by that name: it answers
    /// unless set; and when it was asked, from `epoch`.
    itself: Mutex<Says>,
    /// What it says before that, one for each call.
    itself_first: Mutex<VecDeque<Says>>,
    itself_asked: Mutex<Vec<Duration>>,
}

impl Monitor {
    pub fn new(otherwise: Says) -> Arc<Self> {
        Arc::new(Self {
            says: Mutex::default(),
            otherwise: Mutex::new(otherwise),
            asked: Mutex::default(),
            at: Mutex::default(),
            epoch: Instant::now(),
            owned: Mutex::default(),
            addresses: Mutex::new(Ok(vec![SERVER_AT])),
            itself: Mutex::new(Says::Answers),
            itself_first: Mutex::default(),
            itself_asked: Mutex::default(),
        })
    }

    pub fn itself(&self, says: Says) {
        *self.itself.lock().unwrap() = says;
    }

    pub fn itself_first(&self, says: impl IntoIterator<Item = Says>) {
        self.itself_first.lock().unwrap().extend(says);
    }

    pub fn itself_asked(&self) -> Vec<Duration> {
        self.itself_asked.lock().unwrap().clone()
    }

    pub fn set(&self, client: IpAddr, says: Says) {
        self.says.lock().unwrap().insert(client, says);
    }

    pub fn own(&self, address: IpAddr, owned: Owned) {
        self.owned.lock().unwrap().insert(address, owned);
    }

    pub fn asked(&self) -> Vec<(Target, u32, Vec<u8>, u32)> {
        self.asked.lock().unwrap().clone()
    }

    async fn answer(&self, target: Target, deadline: Instant) -> Result<(), String> {
        self.at
            .lock()
            .unwrap()
            .push((target.client, self.epoch.elapsed()));
        let says = self
            .says
            .lock()
            .unwrap()
            .get(&target.client)
            .copied()
            .unwrap_or(*self.otherwise.lock().unwrap());
        says.said(deadline).await
    }
}

impl Says {
    async fn said(self, deadline: Instant) -> Result<(), String> {
        match self {
            Says::Answers => Ok(()),
            Says::Refuses => Err("refused".into()),
            Says::Silent => {
                tokio::time::sleep_until(deadline).await;
                Err("silent".into())
            }
        }
    }
}

#[async_trait]
impl Statd for Monitor {
    async fn null(&self, target: Target, deadline: Instant) -> Result<(), String> {
        self.asked
            .lock()
            .unwrap()
            .push((target, SM_NULL, Vec::new(), 0));
        self.answer(target, deadline).await
    }

    async fn notify(
        &self,
        target: Target,
        mon_name: &[u8],
        state: u32,
        deadline: Instant,
    ) -> Result<(), String> {
        self.asked
            .lock()
            .unwrap()
            .push((target, SM_NOTIFY, mon_name.to_vec(), state));
        self.answer(target, deadline).await
    }

    fn ours(&self, address: IpAddr) -> Owned {
        let owned = self.owned.lock().unwrap().get(&address).copied();
        owned.unwrap_or(Owned::Ours)
    }

    async fn addresses(&self, _name: &[u8]) -> Result<Vec<IpAddr>, String> {
        self.addresses.lock().unwrap().clone()
    }

    async fn lock_manager_at(&self, address: IpAddr, deadline: Instant) -> Result<(), String> {
        let asked = self.epoch.elapsed();
        self.itself_asked.lock().unwrap().push(asked);
        let says = if address == SERVER_AT {
            let first = self.itself_first.lock().unwrap().pop_front();
            first.unwrap_or(*self.itself.lock().unwrap())
        } else {
            self.says.lock().unwrap()[&address]
        };
        says.said(deadline).await
    }
}

/// The books' clock, in seconds the test sets.
#[derive(Default)]
struct Seconds(AtomicU64);

impl Clock for Seconds {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

fn shown(client: &ClientName) -> String {
    edge::shown(client)
}

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const SERVER_AT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// The books' client of a lock from `CLIENT` naming itself `caller_name`.
fn client_named(caller_name: &str) -> ClientName {
    let lock = nlm4_lock {
        caller_name: lm_name(caller_name.as_bytes().to_vec()),
        fh: netobj(vec![0; 8]),
        oh: netobj(b"1@x".to_vec()),
        svid: 1,
        l_offset: 0,
        l_len: 0,
    };
    edge::owner(CLIENT, &lock).unwrap().client().clone()
}

fn contact() -> Contact {
    edge::contact(Peer::new(SocketAddr::new(CLIENT, 801)).reached_at(SERVER_AT))
}

/// NULL and SM_NOTIFY go to the client's status monitor at the port its
/// portmapper answers, from the server address given, with the notice's
/// name and number as the wire has them.
#[tokio::test]
async fn the_network_calls_the_monitor_from_the_address_reached() {
    let statd = Stand::new(|_| Answer::Results(Vec::new())).await;
    let pmap = portmapper(statd.port).await;
    let network = Network {
        portmapper: Some(pmap.port),
    };
    let target = Target {
        client: IpAddr::V4(Ipv4Addr::LOCALHOST),
        from: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    network.null(target, deadline).await.unwrap();
    network
        .notify(target, b"192.0.2.1", 0x1_0003, deadline)
        .await
        .unwrap();
    let asked = statd.received();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].called, (100_024, 1, 0));
    assert_eq!(asked[1].called, (100_024, 1, 6));
    assert_eq!(
        asked[1].args,
        NsmMessage::serialize_notify(b"192.0.2.1", 0x1_0003).unwrap()
    );
    assert!(asked.iter().all(|call| call.from == target.from));
    // GETPORT of (100024, 1, TCP) each time.
    let getports = pmap.received();
    assert_eq!(getports.len(), 2);
    assert!(
        getports
            .iter()
            .all(|call| call.args[..12] == [0, 1, 0x86, 0xb8, 0, 0, 0, 1, 0, 0, 0, 6])
    );
}

/// The server's own lock manager by its name: the name's addresses (an
/// address is its own), then NULL of NLM at the port the portmapper there
/// answers. A name that is none, a program not registered and nobody
/// listening are each said.
#[tokio::test]
async fn the_network_reaches_its_own_lock_manager_by_name() {
    let lockd = Stand::new(|_| Answer::Results(Vec::new())).await;
    let pmap = portmapper(lockd.port).await;
    let at = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let by = |port| Network {
        portmapper: Some(port),
    };
    let network = by(pmap.port);
    assert_eq!(network.addresses(b"127.0.0.1").await, Ok(vec![at]));
    let none = network.addresses(b"no such name").await.unwrap_err();
    assert!(none.contains("could not be resolved"), "{none}");
    let deadline = Instant::now() + Duration::from_secs(10);
    assert_eq!(network.lock_manager_at(at, deadline).await, Ok(()));
    let asked = lockd.received();
    assert_eq!((asked.len(), asked[0].called), (1, (100_021, 4, 0)));
    let unregistered = by(portmapper(0).await.port);
    let said = unregistered.lock_manager_at(at, deadline).await;
    assert!(said.unwrap_err().contains("has no port"));
    let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let nobody = by(closed.local_addr().unwrap().port());
    drop(closed);
    let said = nobody.lock_manager_at(at, deadline).await;
    assert!(said.unwrap_err().contains("could not connect"));
}

/// What a client's lock manager replies to GRANTED: its status is what it
/// says; that its RPC layer did not execute the call is a refusal; and what
/// leaves open whether it did (SYSTEM_ERR, a result that is none) says as
/// little as silence.
#[tokio::test]
async fn a_lock_managers_reply_is_told_from_a_refusal_and_from_none() {
    use crate::nlm::grant::Answer as Got;
    let results: [(&[u32], Option<nlm4_stats>); 2] = [(&[0, 1], Some(NLM4_DENIED)), (&[0], None)];
    let accept_stats = [(3, true), (5, false)];
    let deadline = || Instant::now() + Duration::from_secs(10);
    let called = async |reply: fn(u32, &[u32]) -> Answer, words: &[u32]| {
        let words = words.to_vec();
        let service = Stand::new(move |call| reply(call.xid, &words)).await;
        let pmap = portmapper(service.port).await;
        let network = Network {
            portmapper: Some(pmap.port),
        };
        let at = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let target = Target {
            client: at,
            from: at,
        };
        let reached = network.lock_manager(target, deadline()).await;
        reached.ok().unwrap().granted(b"", deadline()).await
    };
    for (words, said) in results {
        let got = called(|_, words| Answer::Results(wire(words)), words).await;
        match said {
            Some(status) => assert_eq!(got, Got::Said(status)),
            None => assert!(matches!(got, Got::Silent(_)), "{got:?}"),
        }
    }
    for (stat, refused) in accept_stats {
        let body = |xid, stat: &[u32]| Answer::Body(wire(&[xid, 1, 0, 0, 0, stat[0]]));
        let got = called(body, &[stat]).await;
        assert_eq!(matches!(got, Got::Rejected(_)), refused, "{got:?}");
        assert_eq!(matches!(got, Got::Silent(_)), !refused, "{got:?}");
    }
}

/// A client whose monitor does not answer is refused, and refused again
/// without a probe for 60 s on the books' clock; at 60 s it is probed
/// again, and once it answers it passes.
#[tokio::test]
async fn an_unreachable_client_is_refused_and_remembered_for_60_s() {
    let monitor = Monitor::new(Says::Refuses);
    let clock = Arc::new(Seconds::default());
    let prober = Prober::new(monitor.clone(), clock.clone(), shown, Arc::default());
    let client = client_named("host-a");
    assert!(prober.probe(&client, &contact()).await.is_err());
    clock.0.store(59, Ordering::SeqCst);
    let again = prober.probe(&client, &contact()).await;
    assert!(again.unwrap_err().contains("a moment ago"));
    assert_eq!(monitor.asked().len(), 1, "remembered, not probed");
    clock.0.store(60, Ordering::SeqCst);
    assert!(prober.probe(&client, &contact()).await.is_err());
    assert_eq!(monitor.asked().len(), 2);
    monitor.set(CLIENT, Says::Answers);
    clock.0.store(120, Ordering::SeqCst);
    assert_eq!(prober.probe(&client, &contact()).await, Ok(()));
    assert!(prober.remembered().is_empty());
}

/// Which recorded contacts may be left out: with a name, only those the
/// kernel says are not the server's; one it says nothing certain of, one
/// still ours, and a contact that is no address are kept. Without a
/// name, none, whatever became of them. The question makes no call.
#[test]
fn only_a_named_server_leaves_out_an_address_the_kernel_says_is_gone() {
    let monitor = Monitor::new(Says::Answers);
    let at = |n: u8| {
        let reached = IpAddr::V4(Ipv4Addr::new(10, 42, 0, n));
        edge::contact(Peer::new(SocketAddr::new(CLIENT, 801)).reached_at(reached))
    };
    monitor.own(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), Owned::Gone);
    monitor.own(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2)), Owned::Unknown);
    let recorded = [at(1), at(2), at(3), Contact::new(b"s").unwrap()];
    let clock = Arc::new(Seconds::default());
    let prober =
        |named| Prober::new(monitor.clone(), clock.clone(), shown, Arc::default()).naming(named);
    assert_eq!(prober(true).gone(&recorded), [true, false, false, false]);
    assert_eq!(prober(false).gone(&recorded), [false; 4]);
    assert!(monitor.asked().is_empty());
}

/// What is remembered of unreachable clients: one remembered later does
/// not drop one still within its 60 s; one whose 60 s are over is dropped
/// at the next; never more than `MOST_REMEMBERED`.
#[test]
fn remembered_clients_stay_their_60_s_and_are_bounded() {
    let prober = Prober::new(
        Monitor::new(Says::Answers),
        Arc::new(Seconds::default()),
        shown,
        Arc::default(),
    );
    let at = |n: u32| Target {
        client: IpAddr::V4(Ipv4Addr::from(n)),
        from: SERVER_AT,
    };
    prober.remember(at(1), Duration::ZERO);
    prober.remember(at(2), Duration::from_secs(10));
    assert!(prober.remembered().contains_key(&at(1)), "within its 60 s");
    prober.remember(at(3), Duration::from_secs(60));
    assert!(
        !prober.remembered().contains_key(&at(1)),
        "its 60 s are over"
    );
    assert!(prober.remembered().contains_key(&at(2)));
    let most = u32::try_from(MOST_REMEMBERED).unwrap();
    for n in 4..most + 10 {
        prober.remember(at(n), Duration::from_secs(60));
    }
    assert_eq!(prober.remembered().len(), MOST_REMEMBERED);
}

/// The probe calls the address the client's calls came from, from the
/// server address they reached: never the address a `caller_name` names.
#[tokio::test]
async fn a_caller_name_address_is_never_called() {
    let monitor = Monitor::new(Says::Answers);
    let prober = Prober::new(
        monitor.clone(),
        Arc::new(Seconds::default()),
        shown,
        Arc::default(),
    );
    let client = client_named("198.51.100.7");
    prober.probe(&client, &contact()).await.unwrap();
    let target = Target {
        client: CLIENT,
        from: SERVER_AT,
    };
    assert_eq!(monitor.asked(), [(target, SM_NULL, Vec::new(), 0)]);
    let other = ClientName::new(Front::Nfs4, b"id").unwrap();
    assert!(prober.probe(&other, &contact()).await.is_err());
    assert!(prober.probe(&client, &Contact::empty()).await.is_err());
    assert_eq!(monitor.asked().len(), 1);
}

/// A monitor that never answers costs the probe 5 s, never more.
#[tokio::test(start_paused = true)]
async fn the_probe_ends_within_5_s() {
    let monitor = Monitor::new(Says::Silent);
    let prober = Prober::new(
        monitor.clone(),
        Arc::new(Seconds::default()),
        shown,
        Arc::default(),
    );
    let started = Instant::now();
    let refused = prober.probe(&client_named("a"), &contact()).await;
    assert!(refused.is_err());
    assert_eq!(started.elapsed(), PROBE_WITHIN);
}

/// With every place taken, a probe waits its 5 s for one, is refused, and
/// nothing is remembered of the client.
#[tokio::test(start_paused = true)]
async fn a_busy_server_refuses_and_remembers_nothing() {
    let monitor = Monitor::new(Says::Answers);
    let prober = Prober::new(
        monitor.clone(),
        Arc::new(Seconds::default()),
        shown,
        Arc::default(),
    );
    let held = prober
        .places
        .acquire_many(PROBES_AT_ONCE as u32)
        .await
        .unwrap();
    let started = Instant::now();
    let refused = prober.probe(&client_named("a"), &contact()).await;
    assert!(refused.unwrap_err().contains("probing others"));
    assert_eq!(started.elapsed(), PROBE_WITHIN);
    assert!(monitor.asked().is_empty() && prober.remembered().is_empty());
    drop(held);
    assert_eq!(prober.probe(&client_named("a"), &contact()).await, Ok(()));
}

/// Through the dispatcher, on a state directory: a client whose monitor
/// does not answer gets NLM4_DENIED_NOLOCKS at its LOCK and no record;
/// TEST, UNLOCK and CANCEL probe nothing; once it answers, its lock is
/// granted and recorded.
#[tokio::test]
async fn an_unreachable_client_gets_nolocks_and_no_record() {
    let dir = TempDir::new().unwrap();
    let monitor = Monitor::new(Says::Refuses);
    let clock = Arc::new(Seconds::default());
    let metrics = Arc::new(Metrics::new());
    let prober = Arc::new(Prober::new(
        monitor.clone(),
        clock.clone(),
        shown,
        metrics.clone(),
    ));
    let s = Stage::probed_by(dir.path(), prober);
    let f = s.file("f", 1000, 0o644).await;
    let a = A.process(1);
    assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_NOLOCKS);
    assert_eq!(s.records_on_disk(), 0);
    assert_eq!(s.test(a, &f, ALL, true).await, nlm4_testrply::NLM4_GRANTED);
    assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
    assert_eq!(s.cancel(a, &f, ALL, true).await, NLM4_GRANTED);
    assert_eq!(monitor.asked().len(), 1, "only the LOCK probed");
    assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_NOLOCKS);
    let refused = || metrics.nlm_restart.count("probes_refused");
    assert_eq!(refused(), 2, "each LOCK refused, probed or remembered");
    monitor.set(A.address.parse().unwrap(), Says::Answers);
    clock.0.store(60, Ordering::SeqCst);
    assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
    assert_eq!(s.records_on_disk(), 1);
    assert_eq!(refused(), 2);
    let target = monitor.asked()[1].0;
    assert_eq!(target.from, SERVER.parse::<IpAddr>().unwrap());
}
