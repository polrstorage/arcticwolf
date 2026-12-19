//! The outbound client against stand-ins in the process: a portmapper and
//! a service, each a listener on the loopback that answers as the test
//! says. Every call has a deadline the test sets; every wait of the
//! test's own has one too.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::*;
use crate::protocol::v3::rpc::{RpcMessage, success_header};

/// Far longer than any call here takes.
const DEADLINE: Duration = Duration::from_secs(10);

/// What a stand-in does with a call.
#[derive(Clone)]
pub(crate) enum Answer {
    /// SUCCESS, with these results.
    Results(Vec<u8>),
    /// This record body, as it is (the xid is the test's to get right).
    Body(Vec<u8>),
    /// These bytes on the connection, then nothing more (kept open).
    Raw(Vec<u8>),
    /// Nothing, the connection kept open.
    Silent,
}

/// A call a stand-in received: the program, version and procedure, its
/// arguments, and the address it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Received {
    pub xid: u32,
    pub called: (u32, u32, u32),
    pub args: Vec<u8>,
    pub from: IpAddr,
}

/// A listener on the loopback that answers each call by `answer`.
pub(crate) struct Stand {
    pub port: u16,
    pub received: Arc<Mutex<Vec<Received>>>,
}

impl Stand {
    pub async fn new(answer: impl Fn(&Received) -> Answer + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let (seen, answer) = (Arc::clone(&received), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((mut stream, from)) = listener.accept().await {
                let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
                tokio::spawn(async move {
                    let mark = stream.read_u32().await.unwrap();
                    let mut body = vec![0; (mark & 0x7fff_ffff) as usize];
                    stream.read_exact(&mut body).await.unwrap();
                    let call = RpcMessage::deserialize_call(&body).unwrap();
                    let received = Received {
                        xid: call.xid,
                        called: (call.prog, call.vers, call.proc_),
                        args: body[40..].to_vec(),
                        from: from.ip(),
                    };
                    seen.lock().unwrap().push(received.clone());
                    let reply = match answer(&received) {
                        Answer::Results(results) => {
                            let mut body = success_header(call.xid).to_vec();
                            body.extend_from_slice(&results);
                            record(&body)
                        }
                        Answer::Body(body) => record(&body),
                        Answer::Raw(raw) => raw,
                        Answer::Silent => Vec::new(),
                    };
                    stream.write_all(&reply).await.unwrap();
                    // Kept open until the caller goes.
                    let _ = stream.read_u8().await;
                });
            }
        });
        Self { port, received }
    }

    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// `body` as one record.
pub(crate) fn record(body: &[u8]) -> Vec<u8> {
    let mut record = (0x8000_0000 | body.len() as u32).to_be_bytes().to_vec();
    record.extend_from_slice(body);
    record
}

/// The words of `words`, as bytes.
pub(crate) fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// A portmapper that answers every GETPORT `port`.
pub(crate) async fn portmapper(port: u16) -> Stand {
    Stand::new(move |_| Answer::Results(wire(&[u32::from(port)]))).await
}

/// The loopback host, its portmapper `pmap`, called from `from`.
fn callee(pmap: &Stand, from: IpAddr) -> Callee {
    Callee::new(IpAddr::V4(Ipv4Addr::LOCALHOST), from).with_portmapper(pmap.port)
}

const STATD: (u32, u32, u32) = (100_024, 1, 6);

fn soon() -> Instant {
    Instant::now() + DEADLINE
}

/// GETPORT asks the portmapper for the program over TCP, and the call
/// goes to the port it answers, on the same host, from the address given:
/// its results come back.
#[tokio::test]
async fn answers_a_call() {
    let service = Stand::new(|_| Answer::Results(vec![0, 0, 0, 7])).await;
    let pmap = portmapper(service.port).await;
    let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let results = call_registered(&callee(&pmap, from), STATD, b"args", soon()).await;
    assert_eq!(results.unwrap(), [0, 0, 0, 7]);
    let asked = pmap.received();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].called, (100_000, 2, 3));
    assert_eq!(asked[0].args, wire(&[100_024, 1, 6, 0]));
    let served = service.received();
    assert_eq!(served.len(), 1);
    assert_eq!(
        (served[0].called, served[0].args.as_slice(), served[0].from),
        (STATD, &b"args"[..], from)
    );
    assert_eq!(asked[0].from, from);
}

/// A source address that is not the server's cannot be bound: the call
/// goes out from the one the kernel picks.
#[tokio::test]
async fn a_source_that_is_gone_is_not_bound() {
    let service = Stand::new(|_| Answer::Results(Vec::new())).await;
    let pmap = portmapper(service.port).await;
    let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let results = call_registered(&callee(&pmap, gone), STATD, &[], soon()).await;
    assert!(results.is_ok(), "{results:?}");
    assert_eq!(service.received()[0].from, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let unspecified = Callee::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Ipv4Addr::UNSPECIFIED.into(),
    );
    assert_eq!(unspecified.from, None);
    let other_family = Callee::new(IpAddr::V4(Ipv4Addr::LOCALHOST), "::1".parse().unwrap());
    assert_eq!(other_family.from, None);
}

/// The question against the kernel: the loopback is this machine's,
/// 192.0.2.1 (RFC 5737) is not; a link-local IPv6 address with no scope
/// cannot be asked of (EINVAL, or no IPv6 at all), so nothing is said.
#[tokio::test]
async fn an_address_of_this_machine_is_ours_and_another_is_gone() {
    assert_eq!(owned(IpAddr::V4(Ipv4Addr::LOCALHOST)), Owned::Ours);
    assert_eq!(owned(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), Owned::Gone);
    assert_eq!(owned("fe80::1".parse().unwrap()), Owned::Unknown);
}

/// Only "not this machine's" is gone: no descriptor, or any other error,
/// says nothing, and the address is kept.
#[test]
fn only_an_address_not_available_is_gone() {
    use io::ErrorKind::{AddrInUse, AddrNotAvailable, InvalidInput, Other, Unsupported};
    assert_eq!(owned_of(Ok(())), Owned::Ours);
    assert_eq!(owned_of(Err(AddrNotAvailable.into())), Owned::Gone);
    for other in [Other, InvalidInput, Unsupported, AddrInUse] {
        assert_eq!(owned_of(Err(other.into())), Owned::Unknown, "{other:?}");
    }
}

/// GETPORT answering 0: nothing registered, and nothing else called.
#[tokio::test]
async fn port_zero_is_not_registered() {
    let pmap = portmapper(0).await;
    let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let result = call_registered(&callee(&pmap, from), STATD, &[], soon()).await;
    assert!(
        matches!(result, Err(CallError::NotRegistered)),
        "{result:?}"
    );
}

/// A port nobody listens on is unreachable, at once.
#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let callee = Callee::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv4Addr::LOCALHOST.into())
        .with_portmapper(port);
    let started = Instant::now();
    let result = call_registered(&callee, STATD, &[], soon()).await;
    assert!(
        matches!(result, Err(CallError::Unreachable(_))),
        "{result:?}"
    );
    assert!(started.elapsed() < DEADLINE);
}

/// A host that never answers is given up at the deadline, not later.
#[tokio::test]
async fn silence_ends_at_the_deadline() {
    let service = Stand::new(|_| Answer::Silent).await;
    let pmap = portmapper(service.port).await;
    let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let started = Instant::now();
    let deadline = started + Duration::from_millis(300);
    // The test's own deadline, should the call's not hold.
    let callee = callee(&pmap, from);
    let call = call_registered(&callee, STATD, &[], deadline);
    let result = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("past the test's deadline");
    assert!(matches!(result, Err(CallError::Timeout)), "{result:?}");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(3),
        "{took:?}"
    );
}

/// A reply that says it is longer than the bound is refused once its
/// length is read: the stand-in sends its mark and ten bytes and keeps
/// the rest, so a caller that read on would wait for its deadline.
#[tokio::test]
async fn a_reply_past_the_bound_is_not_read_whole() {
    for length in [MOST_REPLY_BYTES as u32 + 1, 0x7fff_ffff] {
        let mut raw = (0x8000_0000 | length).to_be_bytes().to_vec();
        raw.extend_from_slice(&[0; 10]);
        let service = Stand::new(move |_| Answer::Raw(raw.clone())).await;
        let pmap = portmapper(service.port).await;
        let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let result = call_registered(&callee(&pmap, from), STATD, &[], soon()).await;
        match result {
            Err(CallError::Refused(why)) => assert!(why.contains("more than 1024"), "{why}"),
            other => panic!("{length}: {other:?}"),
        }
    }
    // At the bound, in two fragments: joined, and taken.
    let joined = Stand::new(|asked| {
        let mut body = success_header(asked.xid).to_vec();
        body.resize(MOST_REPLY_BYTES, 0);
        let (first, last) = body.split_at(100);
        let mut raw = (first.len() as u32).to_be_bytes().to_vec();
        raw.extend_from_slice(first);
        raw.extend_from_slice(&record(last));
        Answer::Raw(raw)
    })
    .await;
    let pmap = portmapper(joined.port).await;
    let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let result = call_registered(&callee(&pmap, from), STATD, &[], soon()).await;
    assert_eq!(result.unwrap(), vec![0; MOST_REPLY_BYTES - 24]);
}

/// A reply to another xid, a denied call, an accepted one that is not
/// SUCCESS, and one that does not decode are refused.
#[tokio::test]
async fn a_reply_that_is_not_the_answer_is_refused() {
    let from = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let answers: [(fn(u32) -> Vec<u32>, &str); 4] = [
        (|xid| vec![xid.wrapping_add(1), 1, 0, 0, 0, 0], "where"),
        (|xid| vec![xid, 1, 1, 1, 5], "denied"),
        (|xid| vec![xid, 1, 0, 0, 0, 1], "PROG_UNAVAIL"),
        (|xid| vec![xid, 1, 0], "do not decode"),
    ];
    for (words, said) in answers {
        let service = Stand::new(move |asked| Answer::Body(wire(&words(asked.xid)))).await;
        let pmap = portmapper(service.port).await;
        let result = call_registered(&callee(&pmap, from), STATD, &[], soon()).await;
        match result {
            Err(CallError::Refused(why)) => assert!(why.contains(said), "{said}: {why}"),
            other => panic!("{said}: {other:?}"),
        }
    }
}

/// What a failed call says, which the probe's and the notices' log lines
/// carry.
#[test]
fn a_failed_call_says_why() {
    let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(
        CallError::Unreachable(refused)
            .to_string()
            .starts_with("could not connect: ")
    );
    assert_eq!(CallError::Timeout.to_string(), "no answer in time");
    assert_eq!(
        CallError::NotRegistered.to_string(),
        "its portmapper has no port for the program"
    );
    assert_eq!(CallError::Refused("why".into()).to_string(), "why");
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A source address that cannot be bound is said once, however many
/// calls go out from it.
fn a_source_that_is_gone_is_said_once(alone) {
    let logged = alone.capture();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let service = Stand::new(|_| Answer::Results(Vec::new())).await;
        let pmap = portmapper(service.port).await;
        let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let callee = callee(&pmap, gone);
        for _ in 0..3 {
            let called = call_registered(&callee, STATD, &[], soon());
            tokio::time::timeout(DEADLINE, called).await.unwrap().unwrap();
        }
    });
    assert_eq!(logged.lines("could not go out from 192.0.2.99").len(), 1);
}
}
