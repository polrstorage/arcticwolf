//! Calls over UDP: on sockets of the loopback address, or given to
//! [`Serving::reply`] as received. Every wait has a deadline.

use super::*;
use crate::portmap::PORTMAP_PROGRAM;
use crate::protocol::v3::portmap::mapping;

const DEADLINE: Duration = Duration::from_secs(10);

/// `words` as they are on the wire.
pub(crate) fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

fn words(bytes: &[u8]) -> Vec<u32> {
    let word = |chunk: &[u8]| u32::from_be_bytes(chunk.try_into().unwrap());
    bytes.chunks_exact(4).map(word).collect()
}

/// A registry with NFS on TCP, port 2049.
fn registry() -> Registry {
    let registry = Registry::new();
    registry.set(&mapping {
        prog: 100003,
        vers: 3,
        prot: 6,
        port: 2049,
    });
    registry
}

fn serving(program: u32) -> Serving {
    Serving {
        program,
        registry: registry(),
        metrics: Arc::default(),
    }
}

/// `serving` on a port of the loopback address until dropped, and
/// a client's socket.
async fn served(serving: Serving) -> (tokio_util::sync::DropGuard, SocketAddr, UdpSocket) {
    let at = "127.0.0.1:0";
    let Serving {
        program,
        registry,
        metrics,
    } = serving;
    let server = DatagramServer::bind(at, program, registry, metrics)
        .await
        .unwrap();
    let port = server.local_port().unwrap();
    let stop = CancellationToken::new();
    tokio::spawn(server.serve(stop.clone()));
    let client = UdpSocket::bind(at).await.unwrap();
    (stop.drop_guard(), ([127, 0, 0, 1], port).into(), client)
}

/// The next datagram `client` receives.
pub(crate) async fn received(client: &UdpSocket) -> Vec<u8> {
    let mut buffer = vec![0; 4096];
    let received = tokio::time::timeout(DEADLINE, client.recv(&mut buffer));
    let length = received.await.expect("no reply in time").unwrap();
    buffer.truncate(length);
    buffer
}

/// NULL and GETPORT, GETPORT as `sm-notify` 2.6.4 sent it (captured) but
/// for the program and protocol asked for: NFS over TCP is at 2049, and
/// the status monitor over UDP, not registered here, at 0.
#[tokio::test]
async fn getport_and_null_over_udp() {
    let (_served, server, client) = served(serving(PORTMAP_PROGRAM)).await;
    let null = wire(&[7, 0, 2, 100000, 2, 0, 0, 0, 0, 0]);
    client.send_to(&null, server).await.unwrap();
    assert_eq!(words(&received(&client).await), [7, 1, 0, 0, 0, 0]);
    for (asked, port) in [([100003, 3, 6], 2049), ([0x186b8, 1, 0x11], 0)] {
        let xid = 0x6b2a_4482;
        let mut getport = vec![xid, 0, 2, 0x186a0, 2, 3, 0, 0, 0, 0];
        getport.extend(asked);
        getport.push(0);
        client.send_to(&wire(&getport), server).await.unwrap();
        assert_eq!(words(&received(&client).await), [xid, 1, 0, 0, 0, 0, port]);
    }
}

/// The longest datagram taken is answered; one a byte longer is dropped,
/// and the next is answered.
#[tokio::test]
async fn a_datagram_longer_than_any_call_is_dropped() {
    let (_served, server, client) = served(serving(PORTMAP_PROGRAM)).await;
    for (xid, length) in [(1, MOST_BYTES), (2, MOST_BYTES + 1), (3, 40)] {
        let mut null = wire(&[xid, 0, 2, 100000, 2, 0, 0, 0, 0, 0]);
        null.resize(length, 0);
        client.send_to(&null, server).await.unwrap();
    }
    assert_eq!(words(&received(&client).await)[0], 1);
    assert_eq!(words(&received(&client).await)[0], 3);
}

/// Each datagram that is no call of a procedure served, in Linux's order
/// (the module's doc): what it is answered, and whether it is counted as
/// one that does not decode, a request, and an error.
#[test]
fn a_datagram_that_is_no_call_of_ours() {
    let call = [9, 0, 2, 100000, 2, 0, 0, 0, 0, 0];
    let with = |changes: &[(usize, u32)]| {
        let mut call = call.to_vec();
        for (at, word) in changes {
            call[*at] = *word;
        }
        wire(&call)
    };
    let reply = |rest: &[u32]| Some([&[9, 1], rest].concat());
    let cut = |length: usize| wire(&call)[..length].to_vec();
    let bad_flavor = with(&[(6, 3)]);
    let two_faults = with(&[(6, 3), (3, 100003)]);
    type Row = (&'static str, Vec<u8>, Option<Vec<u32>>, [u64; 3]);
    let rows: [Row; 13] = [
        ("empty", vec![], None, [1, 0, 0]),
        ("7 bytes", cut(7), None, [1, 0, 0]),
        ("a reply", with(&[(1, 1)]), None, [1, 0, 0]),
        ("23 bytes", cut(23), None, [1, 0, 0]),
        ("no credential", cut(24), reply(&[0, 0, 0, 4]), [1, 0, 0]),
        ("RPC 3", with(&[(2, 3)]), reply(&[1, 0, 2, 2]), [1, 0, 0]),
        ("AUTH_DH", bad_flavor, reply(&[1, 1, 1]), [0, 1, 1]),
        ("credential first", two_faults, reply(&[1, 1, 1]), [0, 1, 1]),
        ("NFS", with(&[(3, 100003)]), reply(&[0, 0, 0, 1]), [0, 1, 1]),
        ("v3", with(&[(4, 3)]), reply(&[0, 0, 0, 2, 2, 2]), [0, 1, 1]),
        ("SET", with(&[(5, 1)]), reply(&[0, 0, 0, 3]), [0, 1, 1]),
        ("DUMP", with(&[(5, 4)]), reply(&[0, 0, 0, 3]), [0, 1, 1]),
        ("no args", with(&[(5, 3)]), reply(&[0, 0, 0, 4]), [0, 1, 1]),
    ];
    for (what, record, answer, counts) in rows {
        let serving = serving(PORTMAP_PROGRAM);
        let replied = serving.reply(&record, Peer::IN_PROCESS);
        assert_eq!(replied.map(|reply| words(&reply)), answer, "{what}");
        let server = &serving.metrics.server;
        let counted = [
            server.rpc_decode_errors_total.load(Relaxed),
            server.rpc_requests_total.load(Relaxed),
            server.rpc_errors_total.load(Relaxed),
        ];
        assert_eq!(counted, counts, "{what}");
    }
}

/// Over every program and procedure number served on UDP and the ones
/// around them, and requests of random words and lengths, no reply is
/// longer than its request; and one that would be cannot be sent.
#[tokio::test]
async fn no_reply_is_longer_than_its_request() {
    // xorshift64: the same requests in every run.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut answered = 0;
    for (program, version) in [(PORTMAP_PROGRAM, 2)] {
        let serving = serving(program);
        for _ in 0..20_000 {
            let call = [9, 0, 2, program, version, random(8) as u32, 0, 0, 0, 0];
            let mut record = wire(&call);
            for _ in 0..random(8) {
                record.extend((random(24) as u32).to_be_bytes());
            }
            if random(2) == 0 {
                record[4 * random(10) as usize + 3] = random(5) as u8;
            }
            record.truncate(record.len() - random(24) as usize);
            if let Some(reply) = serving.reply(&record, Peer::IN_PROCESS) {
                answered += 1;
                assert!(reply.len() <= record.len(), "{record:?}: {reply:?}");
            }
        }
    }
    assert!(answered > 10_000, "{answered} answered");

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let datagram = || Datagram {
        socket: Arc::new(
            std::net::UdpSocket::bind("127.0.0.1:0")
                .map(as_tokio)
                .unwrap(),
        ),
        from: client.local_addr().unwrap(),
        bytes: vec![0; 8],
    };
    datagram().answer(&[1; 9]).await;
    datagram().answer(&[2; 8]).await;
    assert_eq!(received(&client).await, [2; 8], "the longer one was sent");
}

fn as_tokio(socket: std::net::UdpSocket) -> UdpSocket {
    socket.set_nonblocking(true).unwrap();
    UdpSocket::from_std(socket).unwrap()
}
