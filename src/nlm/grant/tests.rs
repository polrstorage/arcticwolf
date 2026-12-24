//! Offers told to clients, from an UNLOCK through the dispatcher to what
//! the books hold after the client's answer: with a stand-in lock manager
//! whose answers the test sets, on tokio's paused time, and over the
//! loopback for the wire. Every wait is bounded.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::OnceLock;

use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::*;
use crate::config::Squash;
use crate::fsal::FileHandle;
use crate::locks::Bounds;
use crate::nlm::reach::Network;
use crate::nlm::stage::*;
use crate::protocol::v3::nlm::nlm4_stats::*;
use crate::protocol::v3::nlm::nlm4_testrply;
use crate::rpc::outbound::tests::{Answer as Reply, Stand, portmapper, wire};

const GRACE: nlm4_stats = NLM4_DENIED_GRACE_PERIOD;

/// What a stand-in lock manager does with a call.
#[derive(Clone, Copy, Debug)]
enum Says {
    Status(nlm4_stats),
    Rejects,
    /// Never replies.
    Silent,
    /// Refuses the connection; never lets one be made.
    Closed,
    Deaf,
    /// This host has no port for the call.
    NoPort,
}

/// The clients' lock managers: each call answered by the next of its
/// client's script, or GRANTED once that is over.
#[derive(Default)]
struct Phone {
    script: Mutex<HashMap<IpAddr, VecDeque<Says>>>,
    /// Each call written: whom, its arguments, and when.
    calls: Mutex<Vec<(Target, nlm4_testargs, Duration)>>,
    /// The world's start.
    began: OnceLock<Instant>,
    /// Connections, and replies, wait for `go` while set.
    hold_connect: Mutex<bool>,
    hold_reply: Mutex<bool>,
    go: Notify,
    /// How long each connection, and each reply, takes.
    slow: Mutex<Duration>,
    /// The calls in flight, by client, and the most there were: in all,
    /// and to one.
    open: Mutex<HashMap<IpAddr, usize>>,
    most: Mutex<(usize, usize)>,
}

impl Phone {
    fn began(&self) -> Instant {
        *self.began.get_or_init(Instant::now)
    }

    fn next(&self, target: Target) -> Says {
        let mut script = self.script.lock().unwrap();
        let next = script.get_mut(&target.client).and_then(VecDeque::pop_front);
        next.unwrap_or(Says::Status(NLM4_GRANTED))
    }

    fn say(&self, host: Host, says: &[Says]) {
        let address = host.address.parse().unwrap();
        let script = says.iter().copied().collect();
        self.script.lock().unwrap().insert(address, script);
    }

    /// The `svid`s called, in turn.
    fn called(&self) -> Vec<i32> {
        let calls = self.calls.lock().unwrap();
        calls.iter().map(|(_, args, _)| args.alock.svid).collect()
    }

    fn in_flight(&self) -> usize {
        self.open.lock().unwrap().values().sum()
    }
}

struct Line {
    phone: Arc<Phone>,
    target: Target,
    says: Says,
}

impl Drop for Line {
    fn drop(&mut self) {
        let mut open = self.phone.open.lock().unwrap();
        *open.entry(self.target.client).or_default() -= 1;
    }
}

struct Phones(Arc<Phone>);

#[async_trait]
impl Lockd for Phones {
    async fn lock_manager(
        &self,
        target: Target,
        _: Instant,
    ) -> Result<Box<dyn Reached>, CallError> {
        let phone = &self.0;
        let line = {
            let mut open = phone.open.lock().unwrap();
            *open.entry(target.client).or_default() += 1;
            let mut most = phone.most.lock().unwrap();
            most.0 = most.0.max(open.values().sum());
            most.1 = most.1.max(*open.values().max().unwrap());
            Line {
                phone: phone.clone(),
                target,
                says: phone.next(target),
            }
        };
        let slow = *phone.slow.lock().unwrap();
        sleep(slow).await;
        if *phone.hold_connect.lock().unwrap() {
            phone.go.notified().await;
        }
        match line.says {
            Says::Closed => Err(CallError::NotRegistered),
            Says::NoPort => Err(CallError::Own(std::io::ErrorKind::AddrNotAvailable.into())),
            Says::Deaf => std::future::pending().await,
            _ => Ok(Box::new(line)),
        }
    }
}

#[async_trait]
impl Reached for Line {
    async fn granted(self: Box<Self>, args: &[u8], _: Instant) -> Answer {
        let phone = &self.phone;
        let args = NlmMessage::deserialize_testargs(args).unwrap();
        let call = (self.target, args, phone.began().elapsed());
        phone.calls.lock().unwrap().push(call);
        if *phone.hold_reply.lock().unwrap() {
            phone.go.notified().await;
        }
        match self.says {
            Says::Status(status) => Answer::Said(status),
            Says::Rejects => Answer::Rejected("PROG_UNAVAIL".into()),
            _ => std::future::pending().await,
        }
    }
}

/// A shared lock, waited for.
const READS: Asking = Asking {
    block: true,
    ..READ
};

const C: Host = Host {
    address: "192.0.2.12",
    name: "client-c",
};

/// A stage whose offers are told through a stand-in, and a file whose
/// lock `A` holds.
struct World {
    s: Stage,
    f: FileHandle,
    granter: Arc<Granter>,
    phone: Arc<Phone>,
    task: JoinHandle<()>,
}

impl World {
    async fn new() -> Self {
        let phone = Arc::<Phone>::default();
        phone.began();
        Self::through(Arc::new(Phones(phone.clone())), phone).await
    }

    async fn through(lockd: Arc<dyn Lockd>, phone: Arc<Phone>) -> Self {
        let granter = Arc::new(Granter::new(b"server".to_vec(), Arc::default()));
        let s = Stage::telling(false, Squash::None, Bounds::default(), granter.clone());
        let f = s.file("f", 1000, 0o644).await;
        assert!(!granter.can_tell(&client(B)), "nothing tells them yet");
        let task = tokio::spawn(granter.clone().run(s.books.clone(), lockd, Instant::now()));
        let w = Self {
            s,
            f,
            granter,
            phone,
            task,
        };
        w.until(|| w.granter.can_tell(&client(B))).await;
        assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
        w
    }

    async fn lock(&self, who: Who, asking: Asking) -> nlm4_stats {
        self.s.lock(who, &self.f, ALL, asking).await
    }

    async fn waits(&self, who: Who) {
        assert_eq!(self.lock(who, WAIT).await, NLM4_BLOCKED);
    }

    async fn unlock(&self, who: Who) {
        assert_eq!(self.s.unlock(who, &self.f, ALL).await, NLM4_GRANTED);
    }

    /// Who holds the file's lock: the `oh` a stranger's TEST names. An
    /// offer past its time is withdrawn by it.
    async fn holder(&self) -> Option<String> {
        match self.s.test(A.process(99), &self.f, ALL, true).await {
            nlm4_testrply::NLM4_DENIED(by) => Some(String::from_utf8(by.oh.0).unwrap()),
            nlm4_testrply::NLM4_GRANTED => None,
            other => panic!("{other:?}"),
        }
    }

    /// An offer of this file to `host`'s process 2, given back as `host`
    /// could not be reached, and forgotten; `A` holds the lock again.
    async fn given_back(&self, host: Host) -> Offered {
        self.phone.say(host, &[Says::Closed]);
        self.waits(host.process(2)).await;
        self.unlock(A.process(1)).await;
        self.told().await;
        assert_eq!(self.lock(A.process(1), WRITE).await, NLM4_GRANTED);
        self.granter.may_wait_now().pop().unwrap().0
    }

    /// `holds` within 200 s of the paused time, and 20 s of the real.
    async fn until(&self, holds: impl Fn() -> bool) {
        let began = std::time::Instant::now();
        for _ in 0..200_000 {
            if holds() {
                return;
            }
            assert!(began.elapsed() < Duration::from_secs(20), "not in 20 s");
            sleep(Duration::from_millis(1)).await;
        }
        panic!("not within 200 s");
    }

    /// Every offer told, or given up on.
    async fn told(&self) {
        self.until(|| self.granter.being_told.load(Ordering::SeqCst) == 0)
            .await;
    }

    fn count(&self, kind: &str) -> u64 {
        self.granter.metrics.nlm_grants.count(kind)
    }

    /// Until how many seconds from the world's start `host` is left out.
    fn left_out(&self, host: Host) -> Option<u64> {
        let until = unpoisoned(&self.granter.left_out)
            .get(&client(host))
            .copied();
        until.map(|until| (until - self.phone.began()).as_secs())
    }
}

fn client(host: Host) -> ClientName {
    let lock = host.process(0).alock(&vec![0; 8], 0, 0);
    let owner = edge::owner(host.address.parse().unwrap(), &lock).unwrap();
    owner.client().clone()
}

/// GRANTED's arguments word by word, for a lock in the middle of the file
/// and one to its end, of a client reached over IPv4 and over IPv6: the
/// waiter's own `svid`, `oh`, handle and range, this host's name, and four
/// bytes of cookie. On the wire it is NLM version 4's procedure 5, sent
/// from the address the LOCK reached.
#[tokio::test]
async fn a_granted_call_is_byte_for_byte_v4_and_v6() {
    let service = Stand::new(|call| {
        // The cookie back, and NLM4_GRANTED.
        Reply::Results([&call.args[..8], &wire(&[0])[..]].concat())
    })
    .await;
    let pmap = portmapper(service.port).await;
    let network = Arc::new(Network {
        portmapper: Some(pmap.port),
    });
    let quiet = World::new().await.phone.clone();
    let w = World::through(network, quiet).await;
    *w.s.server.lock().unwrap() = "127.0.0.3".parse().unwrap();
    let near = Host {
        address: "127.0.0.1",
        name: "near",
    };
    let expected = |cookie: u32, range: [u32; 4]| {
        let mut words = wire(&[4, cookie, 1, 6]);
        words.extend_from_slice(b"server\0\0");
        words.extend_from_slice(&wire(&[w.f.len() as u32]));
        words.extend_from_slice(&w.f);
        words.resize(words.len().next_multiple_of(4), 0);
        words.extend_from_slice(&wire(&[6]));
        words.extend_from_slice(b"7@near\0\0");
        words.extend_from_slice(&wire(&[7]));
        words.extend_from_slice(&wire(&range));
        words
    };
    let ranges = [((3, 5), [0, 3, 0, 5]), ((1 << 32, 0), [1, 0, 0, 0])];
    for (nth, (range, on_wire)) in (0..).zip(ranges) {
        let ask = w.s.lock(near.process(7), &w.f, range, WAIT).await;
        assert_eq!(ask, NLM4_BLOCKED);
        w.unlock(A.process(1)).await;
        w.told().await;
        assert_eq!(w.count("granted"), nth + 1);
        let call = service.received().pop().unwrap();
        assert_eq!(call.called, (100_021, 4, 5));
        assert_eq!(call.from, "127.0.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(call.args, expected(nth as u32 + 1, on_wire));
        w.unlock(near.process(7)).await;
        assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
    }
    let asked = &pmap.received()[0];
    assert_eq!(asked.args, wire(&[100_021, 4, 6, 0]));

    let w = World::new().await;
    *w.s.server.lock().unwrap() = "2001:db8::1".parse().unwrap();
    let far = Host {
        address: "2001:db8::2",
        name: "far",
    };
    w.waits(far.process(7)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    let (target, args, _) = w.phone.calls.lock().unwrap()[0].clone();
    let to = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(
        (target.client, target.from),
        (to("2001:db8::2"), to("2001:db8::1"))
    );
    assert_eq!((args.alock.fh.0, args.alock.l_len), (w.f.clone(), 0));
}

/// Each answer of the module's table: how many calls are made and when,
/// who holds the lock afterwards (`B`, or the next waiter, `C`), for how
/// long `B` is left out, and what is counted. What `B` keeps is never
/// withdrawn, however long it does not ask.
#[tokio::test(start_paused = true)]
async fn each_answer_leaves_the_books_as_it_says() {
    use Says::*;
    let grace = Status(NLM4_DENIED_GRACE_PERIOD);
    let (tens, grace_once) = ([0, 10, 20, 30, 40, 50, 60], [grace, Status(NLM4_GRANTED)]);
    let table: [(&[Says], &[u64], bool, Option<u64>, &str); 9] = [
        (&[Status(NLM4_GRANTED)], &[0], true, None, "granted"),
        (&[Status(NLM4_FAILED)], &[0], true, None, "other_status"),
        (&[Status(NLM4_DENIED)], &[0], false, Some(60), "denied"),
        (&[Rejects], &[0], false, Some(300), "rejected"),
        (&[Closed], &[], false, Some(300), "not_reached"),
        (&[Deaf], &[], false, Some(302), "not_reached"),
        (&[Silent; 4], &[0, 15, 40, 85], true, Some(150), "no_reply"),
        (&[grace; 7], &tens, false, None, "grace_period"),
        (&grace_once, &[0, 10], true, None, "granted"),
    ];
    for (says, at, kept, left_out, counted) in table {
        let w = World::new().await;
        w.phone.say(B, says);
        w.waits(B.process(2)).await;
        w.waits(C.process(3)).await;
        w.unlock(A.process(1)).await;
        w.told().await;
        let shown = format!("{says:?}");
        let calls = w.phone.calls.lock().unwrap().clone();
        let to_b = calls.iter().filter(|(_, args, _)| args.alock.svid == 2);
        let times: Vec<u64> = to_b.map(|(_, _, at)| at.as_secs()).collect();
        assert_eq!(times, at, "{shown}");
        w.s.at(10_000);
        let holder = if kept { "2@client-b" } else { "3@client-c" };
        if !kept {
            assert_eq!(w.phone.called().last(), Some(&3), "{shown}: C is told");
        }
        assert_eq!(w.holder().await.as_deref(), Some(holder), "{shown}");
        assert_eq!(w.left_out(B), left_out, "{shown}");
        let times = says.iter().filter(|s| matches!(s, Status(NLM4_GRANTED)));
        let expected = match counted {
            "granted" => times.count(),
            _ => says.len(),
        };
        let also = usize::from(!kept && counted == "granted");
        assert_eq!(w.count(counted), (expected + also) as u64, "{shown}");
        assert_eq!(w.count("offers"), if kept { 1 } else { 2 }, "{shown}");
    }
}

/// Once a call was written and not answered, the client may hold the
/// lock: "denied" to the next one, no connection for it, a refusal of its
/// RPC layer, and "grace period" to the last, each release nothing and end
/// the calls; "granted" is still granted.
#[tokio::test(start_paused = true)]
async fn a_denial_after_an_unanswered_call_releases_nothing() {
    use Says::*;
    let mut in_grace = vec![Silent];
    in_grace.extend([Status(NLM4_DENIED_GRACE_PERIOD); 7]);
    for (says, attempts) in [
        (vec![Silent, Status(NLM4_DENIED)], 2),
        (vec![Silent, Closed], 1),
        (vec![Silent, Rejects], 2),
        (vec![Silent, Status(NLM4_GRANTED)], 2),
        (in_grace, 8),
    ] {
        let w = World::new().await;
        w.phone.say(B, &says);
        w.waits(B.process(2)).await;
        w.waits(C.process(3)).await;
        w.unlock(A.process(1)).await;
        w.told().await;
        sleep(Duration::from_secs(200)).await;
        assert_eq!(w.phone.called(), vec![2; attempts], "{says:?}");
        w.s.at(10_000);
        assert_eq!(w.holder().await.as_deref(), Some("2@client-b"), "{says:?}");
        w.unlock(B.process(2)).await;
        assert_eq!(w.holder().await, None, "C's wait expired");
    }
}

/// The client's own LOCK takes the offer while its call is in flight: the
/// call's answer, whichever it is, changes nothing, and the client is not
/// left out. Taken before the call is written, no call is made. A CANCEL
/// and its UNLOCK that cross the call leave the lock to the next.
#[tokio::test(start_paused = true)]
async fn the_clients_own_lock_takes_the_offer_in_flight() {
    for answer in [NLM4_GRANTED, NLM4_DENIED] {
        let w = World::new().await;
        w.phone.say(B, &[Says::Status(answer)]);
        *w.phone.hold_reply.lock().unwrap() = true;
        w.waits(B.process(2)).await;
        w.unlock(A.process(1)).await;
        w.until(|| w.phone.called() == [2]).await;
        assert_eq!(w.lock(B.process(2), WAIT).await, NLM4_GRANTED);
        w.phone.go.notify_one();
        w.told().await;
        assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
        assert_eq!(w.left_out(B), None, "{answer:?}");
    }
    let w = World::new().await;
    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    assert_eq!(w.lock(B.process(2), WAIT).await, NLM4_GRANTED);
    w.phone.go.notify_one();
    w.told().await;
    let counted = (w.phone.called().len(), w.count("taken_before_told"));
    assert_eq!(counted, (0, 1));

    let w = World::new().await;
    w.phone.say(B, &[Says::Status(NLM4_DENIED)]);
    *w.phone.hold_reply.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.waits(C.process(3)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.called() == [2]).await;
    let cancelled = w.s.cancel(B.process(2), &w.f, ALL, true).await;
    assert_eq!(cancelled, NLM4_DENIED, "so that it sends UNLOCK");
    w.unlock(B.process(2)).await;
    *w.phone.hold_reply.lock().unwrap() = false;
    w.phone.go.notify_waiters();
    w.told().await;
    assert_eq!(w.holder().await.as_deref(), Some("3@client-c"));
    assert_eq!(w.left_out(B), None);
}

/// A client that refused is not offered to for its while: the lock lies
/// free, and its waiters are granted at their own ask; after it, it is
/// told again.
#[tokio::test(start_paused = true)]
async fn a_refusing_client_is_left_alone_for_the_while() {
    let w = World::new().await;
    w.phone.say(B, &[Says::Status(NLM4_DENIED)]);
    w.waits(B.process(2)).await;
    w.waits(B.process(3)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!(w.count("offers"), 1, "its next waiter is not offered to");
    assert_eq!((w.s.counts().locks, w.s.counts().waiters), (0, 1));
    assert_eq!(w.lock(B.process(3), WAIT).await, NLM4_GRANTED);
    w.waits(B.process(2)).await;
    sleep(NOT_MINE_FOR - Duration::from_secs(1)).await;
    assert!(!w.granter.can_tell(&client(B)) && w.granter.can_tell(&client(C)));
    sleep(Duration::from_secs(1)).await;
    w.unlock(B.process(3)).await;
    w.told().await;
    assert_eq!(w.phone.called(), [2, 2]);
    assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
}

/// A call that this host could not send is held against nobody: the offer
/// is given back, and the client told of the next lock that comes free.
#[tokio::test(start_paused = true)]
async fn a_failure_of_our_own_leaves_no_client_out() {
    let w = World::new().await;
    w.phone.say(B, &[Says::NoPort]);
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!((w.count("not_sent"), w.count("not_reached")), (1, 0));
    assert_eq!((w.holder().await, w.left_out(B)), (None, None));
    assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
    w.waits(B.process(3)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!(w.holder().await.as_deref(), Some("3@client-b"));
}

/// A client that no call reaches, for whatever reason, loses no lock by it
/// and is refused none: it waits as ever and has the lock at its own ask,
/// again and again, though the server calls it no more for a while.
#[tokio::test(start_paused = true)]
async fn a_client_that_cannot_be_reached_is_granted_at_its_own_ask() {
    for says in [Says::Closed, Says::Deaf, Says::Rejects, Says::NoPort] {
        let w = World::new().await;
        w.phone.say(B, &[says; 3]);
        for turn in 0..3 {
            w.waits(B.process(2)).await;
            w.unlock(A.process(1)).await;
            w.told().await;
            assert_eq!(w.holder().await, None, "{says:?} {turn}");
            assert_eq!(w.lock(B.process(2), WAIT).await, NLM4_GRANTED, "{says:?}");
            w.unlock(B.process(2)).await;
            assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
        }
        let tried = if matches!(says, Says::NoPort) { 3 } else { 1 };
        assert_eq!(w.count("offers"), tried, "{says:?}");
    }
}

/// Host `n` of many.
fn host(n: usize) -> Host {
    let leaked = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Host {
        address: leaked(format!("198.51.{}.{}", n / 256, n % 256)),
        name: leaked(format!("host-{n}")),
    }
}

/// Thirty shared locks that come free at once, five to each of six
/// clients: every one is told, once, never more than [`AT_ONCE`] calls in
/// flight nor [`PER_CLIENT`] to one client.
#[tokio::test(start_paused = true)]
async fn more_offers_than_places_lose_none() {
    let w = World::new().await;
    *w.phone.slow.lock().unwrap() = Duration::from_millis(100);
    for n in 0..30 {
        let who = host(n / 5).process(n as i32);
        assert_eq!(w.lock(who, READS).await, NLM4_BLOCKED);
    }
    w.unlock(A.process(1)).await;
    w.told().await;
    let mut called = w.phone.called();
    called.sort();
    assert_eq!(called, (0..30).collect::<Vec<_>>());
    assert_eq!(*w.phone.most.lock().unwrap(), (AT_ONCE, PER_CLIENT));
    assert_eq!((w.s.counts().locks, w.count("granted")), (30, 30));
    assert!(unpoisoned(&w.granter.of_client).len() <= 6);
    drop(w.granter.place(&client(B)).await);
    let kept = unpoisoned(&w.granter.of_client).len();
    assert_eq!(kept, 1, "those with no call are forgotten");
}

/// With every place taken by calls nobody answers, an offer waits its 2 s
/// and is given back, and its client is not left out: the server was
/// busy. One of a client left out while it waited is given back at once.
#[tokio::test(start_paused = true)]
async fn an_offer_with_no_place_is_given_back_unmarked() {
    let w = World::new().await;
    for n in 0..AT_ONCE {
        w.phone.say(host(n / 4), &[Says::Silent; 4]);
        let who = host(n / 4).process(n as i32);
        assert_eq!(w.lock(who, READS).await, NLM4_BLOCKED);
    }
    assert_eq!(w.lock(B.process(50), READS).await, NLM4_BLOCKED);
    w.unlock(A.process(1)).await;
    w.until(|| w.count("not_told") == 1).await;
    assert_eq!(w.phone.began().elapsed().as_secs(), REACH_WITHIN.as_secs());
    w.until(|| w.s.counts().locks == AT_ONCE).await;
    assert_eq!(w.left_out(B), None);
    assert!(!w.phone.called().contains(&50));

    let w = World::new().await;
    *w.phone.slow.lock().unwrap() = Duration::from_millis(500);
    w.phone.say(B, &[Says::Closed; 5]);
    for n in 0..5 {
        assert_eq!(w.lock(B.process(n), READS).await, NLM4_BLOCKED);
    }
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!((w.count("not_reached"), w.count("not_told")), (4, 1));
    assert_eq!(w.phone.began().elapsed().as_millis() / 100, 5);
    assert_eq!(w.s.counts().locks, 0);
}

/// Two clients at one address (a NAT host and its container) are not
/// told while both are in the books: the one lock manager there could take
/// one's lock for the other's. A second that comes while the call is on
/// its way stops it, and the first is not left out.
#[tokio::test(start_paused = true)]
async fn two_names_at_one_address_are_not_told() {
    let w = World::new().await;
    let inside = Host {
        name: "container",
        ..B
    };
    let g = w.s.file("g", 1000, 0o644).await;
    let locked = w.s.lock(inside.process(2), &g, ALL, WRITE).await;
    assert_eq!(locked, NLM4_GRANTED);
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    assert_eq!((w.count("offers"), w.s.counts().waiters), (0, 1));
    assert_eq!(w.lock(B.process(2), WAIT).await, NLM4_GRANTED);
    w.s.unlock(inside.process(2), &g, ALL).await;
    assert!(w.granter.can_tell(&client(B)));

    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(4)).await;
    w.unlock(B.process(2)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    let locked = w.s.lock(inside.process(2), &g, ALL, WRITE).await;
    assert_eq!(locked, NLM4_GRANTED);
    w.phone.go.notify_one();
    w.told().await;
    assert_eq!((w.phone.called().len(), w.count("not_told")), (0, 1));
    assert_eq!((w.holder().await, w.left_out(B)), (None, None));
}

/// Of clients that wait for one range under one `svid`, which one GRANTED
/// could wake together, the first is told and the others ask, each in its
/// turn, never told and never answered BLOCKED. Under another range or
/// `svid` one is told, and behind the asking ones too.
#[tokio::test(start_paused = true)]
async fn of_two_that_one_call_would_wake_one_is_told_and_one_asks() {
    let w = World::new().await;
    w.waits(B.process(2)).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    assert_eq!(w.lock(host(1).process(2), WAIT).await, GRACE);
    assert_eq!((w.count("queued_behind"), w.count("crossed")), (2, 0));
    let part = w.s.lock(host(2).process(2), &w.f, (0, 5), WAIT).await;
    assert_eq!(part, NLM4_BLOCKED, "another range");
    w.s.cancel(host(2).process(2), &w.f, (0, 5), true).await;
    w.waits(C.process(3)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!((w.phone.called(), w.count("granted")), (vec![2], 1));
    w.unlock(B.process(2)).await;
    assert_eq!(w.holder().await, None, "kept for C, untold");
    assert_eq!(w.lock(host(1).process(2), WAIT).await, GRACE);
    assert_eq!(w.lock(B.process(2), WAIT).await, NLM4_BLOCKED);
    assert_eq!(w.lock(C.process(2), WAIT).await, NLM4_GRANTED);
    w.unlock(C.process(2)).await;
    assert_eq!(w.lock(host(1).process(2), WAIT).await, NLM4_GRANTED);
    w.unlock(host(1).process(2)).await;
    w.told().await;
    assert_eq!(w.phone.called(), [2, 3]);
    assert_eq!((w.count("offers"), w.count("guarded")), (2, 0));

    let w = World::new().await;
    w.waits(B.process(2)).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    w.s.at(20);
    w.waits(B.process(2)).await;
    assert_eq!((w.count("lapsed"), w.s.counts().waiters), (1, 1));
}

/// So does one that comes while the call to the first is being made: the
/// first is told all the same.
#[tokio::test(start_paused = true)]
async fn one_that_comes_during_the_call_asks_and_does_not_stop_it() {
    let w = World::new().await;
    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    w.phone.go.notify_one();
    w.told().await;
    assert_eq!((w.phone.called(), w.count("not_told")), (vec![2], 0));
    assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
}

/// A LOCK of another client within 20 s of a GRANTED under its range and
/// `svid` asks (`crossed`), however long it waits; one that comes later,
/// or from the client told, is told. An UNLOCK takes its place, and that it
/// is never answered BLOCKED is remembered.
#[tokio::test(start_paused = true)]
async fn a_lock_just_behind_a_granted_is_never_answered_blocked() {
    let w = World::new().await;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    assert_eq!((w.count("crossed"), w.s.counts().waiters), (1, 1));
    sleep(window::WOKEN_WITHIN).await;
    for _ in 0..3 {
        sleep(Duration::from_secs(50)).await;
        assert_eq!(w.lock(C.process(2), WAIT).await, GRACE, "still");
    }
    w.unlock(C.process(2)).await;
    assert_eq!(w.s.counts().waiters, 0);
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE, "remembered");
    w.waits(host(1).process(2)).await;
    assert_eq!(w.count("crossed"), 1, "once a wait");
    w.unlock(B.process(2)).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, NLM4_GRANTED);
}

/// What ends it besides the grant: a CANCEL, and 75 s without an ask. One
/// more than there is room for is answered "no locks available", and
/// counted.
#[tokio::test(start_paused = true)]
async fn a_lock_never_blocked_is_forgotten_and_bounded() {
    let w = World::new().await;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    for name in 0..window::MOST_ASKING {
        assert_eq!(w.lock(host(name).process(2), WAIT).await, GRACE);
        // Remembered past its place in the queue.
        w.unlock(host(name).process(2)).await;
    }
    assert_eq!(w.lock(C.process(2), WAIT).await, NLM4_DENIED_NOLOCKS);
    assert_eq!(w.count("asking_no_room"), 1);
    w.s.cancel(host(0).process(2), &w.f, ALL, true).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    w.s.cancel(C.process(2), &w.f, ALL, true).await;
    sleep(crate::locks::WAITER_EXPIRY).await;
    w.waits(C.process(2)).await;
}

/// A client whose offer was given back may wait still, and one who comes
/// to wait as it does asks, until it must have asked again; one that said
/// it waits for no such lock is in nobody's way. With as many remembered
/// as may be, nobody is told.
#[tokio::test(start_paused = true)]
async fn a_wait_the_books_do_not_have_counts_until_it_must_have_asked() {
    for (says, told) in [
        (Says::Closed, false),
        (Says::Rejects, false),
        (Says::Status(NLM4_DENIED), true),
    ] {
        let w = World::new().await;
        w.phone.say(B, &[says]);
        w.waits(B.process(2)).await;
        w.unlock(A.process(1)).await;
        w.told().await;
        let remembered = w.granter.may_wait_now().first().cloned();
        if let Some(offer) = remembered {
            *w.granter.may_wait_now() = vec![offer.clone(); MOST_REMEMBERED];
            assert!(!w.granter.can_tell(&client(C)));
            *w.granter.may_wait_now() = vec![offer];
        }
        assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
        sleep(window::WOKEN_WITHIN).await;
        let answer = if told { NLM4_BLOCKED } else { GRACE };
        assert_eq!(w.lock(C.process(2), WAIT).await, answer, "{says:?}");
        assert_eq!(w.count("queued_behind"), u64::from(!told));
        sleep(ASKS_WITHIN).await;
        if !told {
            w.waits(host(1).process(2)).await;
        }
        assert!(w.granter.may_wait_now().is_empty(), "{says:?}");
    }
}

/// The check before the call: with another whose wait it could wake after
/// all, the client is not told, which is counted (`guarded`), and is not
/// taken for told by who comes next.
#[tokio::test(start_paused = true)]
async fn a_call_that_could_wake_two_is_not_made() {
    let w = World::new().await;
    let other = w.given_back(C).await;
    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    let until = Instant::now() + ASKS_WITHIN;
    w.granter.may_wait_now().push((other, until));
    w.phone.go.notify_one();
    w.told().await;
    assert_eq!((w.phone.called(), w.count("not_told")), (vec![], 1));
    assert_eq!((w.count("guarded"), w.holder().await), (1, None));
    assert_eq!(w.lock(A.process(1), WRITE).await, NLM4_GRANTED);
    assert_eq!(w.lock(host(1).process(2), WAIT).await, GRACE);
    assert_eq!((w.count("queued_behind"), w.count("crossed")), (1, 0));
}

/// The times and the bound of what [`Window`] keeps, to the instant: each
/// client told under one range and `svid` counts for its own 20 s, one
/// never answered BLOCKED for 75 s from its last ask; with as many told
/// lately as may be, one more is refused until they are 20 s old. So is an
/// offer given back kept for its 35 s.
#[tokio::test(start_paused = true)]
async fn what_was_told_counts_for_its_time_to_the_instant() {
    use tokio::time::advance;
    let w = World::new().await;
    let (b, c) = (w.given_back(B).await, w.given_back(C).await);
    let kept = Window::default();
    let waits = |of: &Offered| kept.waits(&of.key, of.range, &of.owner, false);
    assert!(kept.telling(&b));
    advance(Duration::from_secs(5)).await;
    assert!(kept.telling(&c));
    assert_eq!(waits(&c), (Wait::Asking, Some("crossed")), "B was told");
    kept.waits_no_more(&c.key, c.range, &c.owner);
    advance(window::WOKEN_WITHIN - Duration::from_secs(5)).await;
    assert_eq!(waits(&c), (Wait::Told, None));
    assert_eq!(waits(&b), (Wait::Asking, Some("crossed")), "C, 5 s later");
    advance(crate::locks::WAITER_EXPIRY - Duration::from_millis(1)).await;
    assert_eq!(waits(&b), (Wait::Asking, None));
    advance(crate::locks::WAITER_EXPIRY).await;
    assert_eq!(waits(&b), (Wait::Told, None));

    let on = |n: usize| Offered {
        key: LockKey::new("told", &n.to_be_bytes()),
        ..b.clone()
    };
    let full = Window::default();
    for n in 0..window::MOST_TOLD_LATELY {
        assert!(full.telling(&on(n)));
    }
    assert!(!full.telling(&c) && full.telling(&on(0)));
    advance(window::WOKEN_WITHIN - Duration::from_millis(1)).await;
    assert!(!full.telling(&c));
    advance(Duration::from_millis(1)).await;
    assert!(full.telling(&c));

    let until = Instant::now() + ASKS_WITHIN;
    w.granter.may_wait_now().push((b, until));
    advance(ASKS_WITHIN - Duration::from_millis(1)).await;
    assert_eq!(w.granter.may_wait_now().len(), 1);
    advance(Duration::from_millis(1)).await;
    assert_eq!(w.granter.may_wait_now().len(), 0);
}

/// No client is told while the books are frozen, neither where the freeze
/// is there before an attempt (here the second, after "grace period"), nor
/// where it comes while the client is being connected to: the offer is
/// kept, and its client told within a second or so of the thaw.
#[tokio::test(start_paused = true)]
async fn nobody_is_told_while_the_books_are_frozen() {
    for connecting in [false, true] {
        let w = World::new().await;
        *w.phone.hold_connect.lock().unwrap() = connecting;
        if !connecting {
            w.phone.say(B, &[Says::Status(GRACE)]);
        }
        w.waits(B.process(2)).await;
        w.unlock(A.process(1)).await;
        w.until(|| w.phone.in_flight() == usize::from(connecting))
            .await;
        w.until(|| connecting || w.count("grace_period") == 1).await;
        let before = w.phone.called();
        w.s.frozen(true);
        *w.phone.hold_connect.lock().unwrap() = false;
        w.phone.go.notify_waiters();
        sleep(Duration::from_secs(300)).await;
        assert_eq!(w.phone.called(), before, "{connecting}");
        assert_eq!((w.phone.in_flight(), w.count("not_told")), (0, 0));
        assert_eq!(w.s.counts().locks, 1, "B's still");
        w.s.frozen(false);
        let thawed = Instant::now();
        w.told().await;
        assert!(thawed.elapsed() <= Duration::from_secs(2));
        assert_eq!(w.phone.called().len(), before.len() + 1);
        assert_eq!(w.count("granted"), 1);
        assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
    }
}

/// A freeze that begins while a client is connected to takes none of the
/// calls a client that answers "grace period" is given: the last of them
/// still comes, and is taken.
#[tokio::test(start_paused = true)]
async fn a_freeze_takes_no_call_of_a_client_in_its_grace_period() {
    let w = World::new().await;
    // The first connection's is never said: the freeze comes before.
    let mut says = vec![Says::Status(NLM4_GRANTED)];
    says.extend([Says::Status(GRACE); GRACE_TRIES]);
    w.phone.say(B, &says);
    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    w.s.frozen(true);
    *w.phone.hold_connect.lock().unwrap() = false;
    w.phone.go.notify_waiters();
    w.until(|| w.phone.in_flight() == 0).await;
    assert!(w.phone.called().is_empty());
    w.s.frozen(false);
    w.told().await;
    assert_eq!(w.phone.called(), [2; GRACE_TRIES + 1]);
    let grace = w.count("grace_period");
    assert_eq!((grace, w.count("granted")), (GRACE_TRIES as u64, 1));
    assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
}

/// A client that was not told for the freeze has woken nobody: another
/// that waits under the same `svid` meanwhile is behind it in the queue,
/// not `crossed`.
#[tokio::test(start_paused = true)]
async fn one_not_told_for_the_freeze_has_woken_nobody() {
    let w = World::new().await;
    *w.phone.hold_connect.lock().unwrap() = true;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.until(|| w.phone.in_flight() == 1).await;
    w.s.frozen(true);
    w.phone.go.notify_one();
    w.until(|| w.phone.in_flight() == 0).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    assert_eq!((w.count("crossed"), w.count("queued_behind")), (0, 1));
}

/// The same `svid`, range and file, waited for in a freeze by a client
/// whose wait a GRANTED just before it may have woken: its LOCKs are
/// answered "grace period" in the freeze, and after it too, for however
/// long it was. Answered BLOCKED, it would take the other's lock for its
/// own.
#[tokio::test(start_paused = true)]
async fn a_lock_woken_just_before_a_long_freeze_is_never_answered_blocked() {
    let w = World::new().await;
    w.waits(B.process(2)).await;
    w.unlock(A.process(1)).await;
    w.told().await;
    assert_eq!(w.phone.called(), [2]);
    w.s.frozen(true);
    for _ in 0..30 {
        assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
        sleep(Duration::from_secs(5)).await;
    }
    assert_eq!((w.count("crossed"), w.s.counts().waiters), (1, 0));
    w.s.frozen(false);
    assert_eq!(w.lock(C.process(2), WAIT).await, GRACE);
    assert_eq!(w.s.counts().waiters, 1);
    w.unlock(B.process(2)).await;
    assert_eq!(w.lock(C.process(2), WAIT).await, NLM4_GRANTED);
}

/// The server's stop, with one call in flight and one offer waiting to be
/// told again: both end with the task, and no client can be told after.
#[tokio::test(start_paused = true)]
async fn stop_ends_calls_in_flight() {
    let w = World::new().await;
    w.phone.say(B, &[Says::Status(NLM4_DENIED_GRACE_PERIOD)]);
    w.phone.say(C, &[Says::Silent]);
    for who in [B.process(2), C.process(3)] {
        assert_eq!(w.lock(who, READS).await, NLM4_BLOCKED);
    }
    w.unlock(A.process(1)).await;
    w.until(|| w.count("grace_period") == 1 && w.phone.in_flight() == 1)
        .await;
    w.task.abort();
    let started = Instant::now();
    w.until(|| w.task.is_finished() && w.phone.in_flight() == 0)
        .await;
    w.told().await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!w.granter.can_tell(&client(host(1))));
}

/// The bounds of what is kept: at [`MOST_TOLD`] offers being told nobody
/// can be told; past [`MOST_REMEMBERED`] clients left out one more is not
/// remembered, one already there may be left out for longer, never for
/// less, and those whose while is over make room.
#[tokio::test(start_paused = true)]
async fn what_is_remembered_is_bounded() {
    let g = World::new().await.granter;
    let attempt = Attempt::NotReached("x".into());
    let left_out = |n: usize| g.is_left_out(&client(host(n)));
    for n in 0..MOST_REMEMBERED + 1 {
        g.leave_out(&client(host(n)), NOT_MINE_FOR, &attempt);
    }
    assert!(left_out(0) && left_out(MOST_REMEMBERED - 1));
    assert!(!left_out(MOST_REMEMBERED));
    g.leave_out(&client(host(0)), UNREACHED_FOR, &attempt);
    g.leave_out(&client(host(0)), NOT_MINE_FOR, &attempt);
    sleep(NOT_MINE_FOR).await;
    assert!(left_out(0) && !left_out(1), "300 s and 60 s");
    g.leave_out(&client(host(MOST_REMEMBERED)), NOT_MINE_FOR, &attempt);
    assert!(left_out(MOST_REMEMBERED));

    let w = World::new().await;
    w.granter.being_told.store(MOST_TOLD - 1, Ordering::SeqCst);
    assert!(w.granter.can_tell(&client(B)));
    w.granter.being_told.store(MOST_TOLD, Ordering::SeqCst);
    assert!(!w.granter.can_tell(&client(B)));
}

/// An operator clears the client that holds the lock: the one that waits
/// for it holds it and is told, as after an UNLOCK, and what the cleared
/// client unlocks later takes nothing of it.
#[tokio::test(start_paused = true)]
async fn a_lock_an_operator_clears_is_granted_to_its_waiter() {
    use crate::fsal::state::StateDir;
    use crate::locks::operator::{Had, LockAdmin};
    use crate::locks::records::{DurableRecords, Forgotten};

    let w = World::new().await;
    let state = tempfile::TempDir::new().unwrap();
    let records = Arc::new(DurableRecords::new(
        Box::new(StateDir::open(state.path()).unwrap().store),
        &[],
        w.s.clock.clone(),
        edge::shown,
        1,
        Arc::new(crate::locks::Reachable),
    ));
    records.serve(&w.s.books);
    let admin = LockAdmin::new(w.s.books.clone(), records);
    w.waits(B.process(2)).await;
    let had = Had {
        held: 1,
        waiting: 0,
    };
    let cleared = admin.clear(&client(A)).await;
    assert_eq!(cleared, Ok((had, Forgotten::Gone)));
    w.told().await;
    assert_eq!(w.phone.called(), [2]);
    w.unlock(A.process(1)).await;
    assert_eq!(w.holder().await.as_deref(), Some("2@client-b"));
}
