// The canary of an upgrade of tokio (`Cargo.toml`): the daemon's runtime
// (`crate::fsal::local::daemon_runtime`), with every place of the door of
// the read-only calls held by a call that does not return, still answers
// another call and another connection. Here, above the backend, because it
// serves requests over TCP with the server's own RPC layer.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::fsal::local::daemons_runtime_for_test;
use crate::fsal::{FileHandle, LocalFilesystem};

/// How long the test waits for anything before it fails.
const DEADLINE: Duration = Duration::from_secs(10);

/// An empty export, and the backend serving it.
fn export() -> (tempfile::TempDir, Arc<LocalFilesystem>) {
    let dir = tempfile::TempDir::new().unwrap();
    let fs = LocalFilesystem::new(dir.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
    (dir, Arc::new(fs))
}

/// What holds the calls that reach a worker until it is let go: each
/// waits there, its place held, for `DEADLINE` at most.
struct Holding {
    held: AtomicUsize,
    let_go: Mutex<bool>,
    told: Condvar,
}

impl Holding {
    /// Every call on a worker of `places`'s runtime is held from now on.
    fn calls_of(places: &crate::fsal::local::Places) -> Arc<Self> {
        let holding = Arc::new(Self {
            held: AtomicUsize::new(0),
            let_go: Mutex::new(false),
            told: Condvar::new(),
        });
        let hold = Arc::clone(&holding);
        places.before_each(move || hold.hold());
        holding
    }

    fn hold(&self) {
        self.held.fetch_add(1, Ordering::SeqCst);
        let gone = self.let_go.lock().unwrap();
        let _ = self.told.wait_timeout_while(gone, DEADLINE, |gone| !*gone);
    }

    fn let_go(&self) {
        *self.let_go.lock().unwrap() = true;
        self.told.notify_all();
    }

    /// Until `count` calls are held, within the deadline.
    async fn until_held(&self, count: usize) {
        let since = Instant::now();
        while self.held.load(Ordering::SeqCst) < count {
            assert!(since.elapsed() < DEADLINE, "{count} calls never held");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// A call of NFSv3 procedure `procedure`, `xid`, AUTH_NONE, with
/// `arguments`, as one record.
fn record(xid: u32, procedure: u32, arguments: &[u8]) -> Vec<u8> {
    let words = [xid, 0, 2, 100003, 3, procedure, 0, 0, 0, 0];
    let mut body: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    body.extend_from_slice(arguments);
    let mark = 0x8000_0000u32 | body.len() as u32;
    let mut record = mark.to_be_bytes().to_vec();
    record.extend(body);
    record
}

/// A handle as XDR arguments: its length, its bytes, the padding.
fn handle_argument(handle: &FileHandle) -> Vec<u8> {
    let mut argument = (handle.len() as u32).to_be_bytes().to_vec();
    argument.extend_from_slice(handle);
    argument.resize(argument.len().next_multiple_of(4), 0);
    argument
}

/// A new connection to `port`, with the call `record` sent on it.
async fn sent(port: u16, record: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(record).await.unwrap();
    stream
}

/// The reply that comes on `stream`, whole, within the deadline.
async fn reply(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let reply = async {
        let mut mark = [0; 4];
        stream.read_exact(&mut mark).await.ok()?;
        let length = u32::from_be_bytes(mark) & 0x7fff_ffff;
        let mut body = vec![0; length as usize];
        stream.read_exact(&mut body).await.ok()?;
        Some(body)
    };
    tokio::time::timeout(DEADLINE, reply).await.ok().flatten()
}

/// The xid of the reply that comes on `stream`, within the deadline.
async fn answered(stream: &mut TcpStream) -> Option<u32> {
    let body = reply(stream).await?;
    let xid: [u8; 4] = body.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(xid))
}

/// A server of `fs` on 127.0.0.1, serving until `shutdown`: its port, and
/// its task.
async fn serving(
    fs: &Arc<LocalFilesystem>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> (u16, tokio::task::JoinHandle<anyhow::Result<()>>) {
    let backend: Arc<dyn crate::fsal::multi_export::Served> =
        Arc::new(crate::fsal::multi_export::Everyone(Arc::clone(fs)));
    let server = crate::rpc::server::RpcServer::bind(
        "127.0.0.1:0",
        crate::portmap::Registry::new(),
        backend,
        vec![100003],
        Arc::new(crate::metrics::Metrics::new()),
    )
    .await
    .unwrap();
    let port = server.local_port().unwrap();
    let in_flight = Arc::new(crate::shutdown::InFlight::new());
    let shutdown = shutdown.clone();
    let task = tokio::spawn(async move { server.serve(shutdown, in_flight).await });
    (port, task)
}

/// A panic in a read-only call's work on a worker is answered as one on
/// the blocking pool is: NFS3ERR_IO, and the connection stays open (the
/// next call on it is answered); the place is given back. Let through the
/// request's task, it would close the connection, and a hard mount would
/// send the call again into the same panic.
#[test]
fn a_panic_on_a_worker_is_answered_and_the_connection_stays() {
    use std::sync::atomic::AtomicBool;
    let (_dir, fs) = export();
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let once = AtomicBool::new(true);
    places.before_each(move || {
        if once.swap(false, Ordering::SeqCst) {
            panic!("in a read-only call's work");
        }
    });
    let root = fs.root_file_handle();
    runtime.block_on(async {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let (port, task) = serving(&fs, &shutdown).await;
        let mut stream = sent(port, &record(1, 1, &handle_argument(&root))).await;
        let body = reply(&mut stream).await.expect("an answer to the GETATTR");
        // xid, REPLY, MSG_ACCEPTED, a null verifier, SUCCESS, then the
        // status: NFS3ERR_IO (5).
        assert_eq!(body.get(..4), Some(&1u32.to_be_bytes()[..]));
        assert_eq!(body.get(24..28), Some(&5u32.to_be_bytes()[..]), "{body:?}");
        stream.write_all(&record(2, 0, &[])).await.unwrap();
        assert_eq!(answered(&mut stream).await, Some(2));
        stream
            .write_all(&record(3, 1, &handle_argument(&root)))
            .await
            .unwrap();
        let body = reply(&mut stream)
            .await
            .expect("an answer to the next GETATTR");
        assert_eq!(body.get(24..28), Some(&0u32.to_be_bytes()[..]), "NFS3_OK");
        assert_eq!(places.taken(), 0);
        shutdown.cancel();
        task.await.unwrap().unwrap();
    });
}

/// The canary of an upgrade of tokio (`Cargo.toml`): on a runtime made as
/// the daemon's, with every place held by a call that does not return,
/// a further call takes the pool and is answered, and so is a request on
/// a new connection. A runtime whose workers stopped handing the watch of
/// the sockets over would leave both unanswered (the design's row b2:
/// none in 9 s, a new connection not answered).
#[test]
fn a_place_free_or_not_another_connection_is_answered() {
    let (_dir, fs) = export();
    let (runtime, places) = daemons_runtime_for_test(4, 3);
    let holding = Holding::calls_of(&places);
    let root = fs.root_file_handle();
    runtime.block_on(async {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let (port, serving) = serving(&fs, &shutdown).await;
        let getattr = |xid| record(xid, 1, &handle_argument(&root));

        // Three GETATTRs, each on a connection of its own, each held on
        // a worker in its place: every place taken.
        let mut held = Vec::new();
        for xid in 1..=3 {
            held.push((xid, sent(port, &getattr(xid)).await));
            holding.until_held(xid as usize).await;
        }
        assert_eq!(places.taken(), 3);

        // A fourth, on a new connection: no place, so the pool; answered.
        let mut fourth = sent(port, &getattr(4)).await;
        assert_eq!(answered(&mut fourth).await, Some(4));
        let counted = places.counted();
        assert!(counted.no_place_total.load(Ordering::SeqCst) >= 1);
        // A NULL on another new connection: answered.
        let mut null = sent(port, &record(5, 0, &[])).await;
        assert_eq!(answered(&mut null).await, Some(5));
        assert_eq!(places.taken(), 3, "the held calls still hold their places");

        holding.let_go();
        for (xid, mut stream) in held {
            assert_eq!(answered(&mut stream).await, Some(xid));
        }
        assert_eq!(places.taken(), 0);
        assert_eq!(counted.on_worker_total.load(Ordering::SeqCst), 3);
        shutdown.cancel();
        serving.await.unwrap().unwrap();
    });
}
