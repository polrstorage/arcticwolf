//! The client against a server in the test, over TLS as in a cluster: the
//! client speaks nothing else. Every wait has a deadline.
//!
//! The certificates in `tls/` are the tests' own, made with openssl and
//! good for a hundred years: `ca.pem`, which signed `server.pem` for
//! 127.0.0.1 and ::1, and `other.pem`, which signed nothing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::pki_types::PrivateKeyDer;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

const CA: &[u8] = include_bytes!("tls/ca.pem");
const OTHER_CA: &[u8] = include_bytes!("tls/other.pem");
const DEADLINE_OF_TESTS: Duration = Duration::from_secs(30);

/// What the server does with one request.
enum Does {
    Answers(String),
    /// Reads it, and says nothing.
    Hangs,
    /// Closes the connection.
    Closes,
    /// Sends this much of an answer, and closes the connection.
    BreaksOff(&'static str),
}

/// `status`, the lines `headers` and `body` as an answer.
fn answer(status: &str, headers: &str, body: &str) -> Does {
    Does::Answers(format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\n{headers}\r\n{body}",
        body.len()
    ))
}

fn secret(version: &str) -> Value {
    json!({"metadata": {"resourceVersion": version}, "data": {"k": "aGk="}})
}

fn found(version: &str) -> Does {
    answer("200 OK", "", &secret(version).to_string())
}

/// A server that does `does`, one for each request, and what it was asked.
struct Server {
    at: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

impl Server {
    async fn at(address: &str, does: Vec<Does>) -> Self {
        let chain = CertificateDer::from_pem_slice(include_bytes!("tls/server.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("tls/server.key")).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![chain], key)
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(address).await.unwrap();
        let at = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let does = Arc::new(Mutex::new(std::collections::VecDeque::from(does)));
        let server = Self {
            at,
            asked: asked.clone(),
            connections: connections.clone(),
        };
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                let (tls, asked, does) = (tls.clone(), asked.clone(), does.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = tls.accept(tcp).await else {
                        return;
                    };
                    while let Some(request) = request(&mut stream).await {
                        asked.lock().unwrap().push(request);
                        let next = does.lock().unwrap().pop_front();
                        match next.expect("asked more often than told") {
                            Does::Answers(answer) => {
                                // The client may have stopped reading.
                                let _ = stream.write_all(answer.as_bytes()).await;
                                let _ = stream.flush().await;
                            }
                            Does::Hangs => std::future::pending().await,
                            Does::Closes => return,
                            Does::BreaksOff(half) => {
                                let _ = stream.write_all(half.as_bytes()).await;
                                let _ = stream.shutdown().await;
                                return;
                            }
                        }
                    }
                });
            }
        });
        server
    }

    async fn new(does: Vec<Does>) -> Self {
        Self::at("127.0.0.1:0", does).await
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// One request read whole; `None` when the connection is closed.
async fn request(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<String> {
    let mut read = Vec::new();
    loop {
        let text = String::from_utf8_lossy(&read).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |length| length.parse().unwrap());
            if body.len() >= length {
                return Some(text);
            }
        }
        let mut more = [0; 4096];
        match stream.read(&mut more).await {
            Ok(n) if n > 0 => read.extend_from_slice(&more[..n]),
            _ => return None,
        }
    }
}

/// A service account's files.
fn account() -> TempDir {
    let account = TempDir::new().unwrap();
    write(&account, "token", b"token-1\n");
    write(&account, "ca.crt", CA);
    write(&account, "namespace", b"pods-own\n");
    account
}

fn write(account: &TempDir, file: &str, bytes: &[u8]) {
    std::fs::write(account.path().join(file), bytes).unwrap();
}

/// A client of `server`, for the Secret `state` of the pod's namespace,
/// with `deadline`.
fn client(server: &Server, account: &TempDir, deadline: Duration) -> Client {
    let host = server.at.ip().to_string();
    let port = server.at.port().to_string();
    let mut client = Client::at(&host, &port, account.path(), "state", None).unwrap();
    client.deadline = deadline;
    client
}

/// `asking`, within the tests' deadline.
async fn within<T>(asking: impl Future<Output = T>) -> T {
    let ended = tokio::time::timeout(DEADLINE_OF_TESTS, asking).await;
    ended.expect("no end in time")
}

async fn got(client: &Client) -> Result<Object, Failure> {
    within(client.get()).await
}

/// The version of an object, as a PUT of it says.
fn version(object: &Object) -> Value {
    let body: Value = serde_json::from_slice(&object.body()).unwrap();
    body["metadata"]["resourceVersion"].clone()
}

/// What a failed read says.
async fn failure(client: &Client) -> Failure {
    got(client).await.err().expect("a Secret")
}

/// A read and a write, as they are on the wire: the request line, who
/// asks, and the body with its version; one connection for both. The token
/// is read again for each.
#[tokio::test]
async fn a_get_and_a_put_on_the_wire() {
    let server = Server::new(vec![found("41"), found("42")]).await;
    let account = account();
    let client = client(&server, &account, DEADLINE);
    assert_eq!(client.shown(), "pods-own/state");
    let object = got(&client).await.ok().unwrap();
    assert_eq!(object.data().collect::<Vec<_>>(), [("k", "aGk=")]);
    write(&account, "token", b"token-2");
    let written = within(client.put(&object)).await.ok().unwrap();
    assert_eq!(version(&written), "42");
    let asked = server.asked();
    let [get, put] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    let line = "/api/v1/namespaces/pods-own/secrets/state HTTP/1.1\r\n";
    assert!(get.starts_with(&format!("GET {line}")), "{get}");
    assert!(
        get.contains("\r\nauthorization: Bearer token-1\r\n"),
        "{get}"
    );
    assert!(
        get.contains(&format!("\r\nhost: {}\r\n", server.at)),
        "{get}"
    );
    assert!(get.contains("\r\naccept: application/json\r\n"), "{get}");
    assert!(put.starts_with(&format!("PUT {line}")), "{put}");
    assert!(
        put.contains("\r\nauthorization: Bearer token-2\r\n"),
        "{put}"
    );
    assert!(
        put.contains("\r\ncontent-type: application/json\r\n"),
        "{put}"
    );
    let (_, body) = put.split_once("\r\n\r\n").unwrap();
    assert_eq!(serde_json::from_str::<Value>(body).unwrap(), secret("41"));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

/// The API at an IPv6 address, its certificate checked against it.
#[tokio::test]
async fn an_ipv6_address_is_one_too() {
    let server = Server::at("[::1]:0", vec![found("1")]).await;
    let account = account();
    assert!(got(&client(&server, &account, DEADLINE)).await.is_ok());
}

/// Only the pod's CA is trusted, as it is now: a bundle changed is taken
/// up at the next request, and one that is none is said to be so.
#[tokio::test]
async fn only_the_bundle_as_it_is_now_is_trusted() {
    let server = Server::new(vec![found("1"), found("2")]).await;
    let account = account();
    let client = client(&server, &account, Duration::from_millis(500));
    assert!(got(&client).await.is_ok());
    for (bundle, why) in [
        (OTHER_CA, "certificate"),
        (b"", "holds no certificate"),
        (b"-----BEGIN CERTIFICATE-----\n?", "it is no PEM"),
    ] {
        write(&account, "ca.crt", bundle);
        let said = failure(&client).await.to_string();
        assert!(said.contains(why), "{said}");
        assert_eq!(server.asked().len(), 1);
    }
    write(&account, "ca.crt", &[OTHER_CA, CA].concat());
    assert!(got(&client).await.is_ok());
}

/// A certificate for another address than the one asked is refused.
#[tokio::test]
async fn a_certificate_of_another_address_is_refused() {
    let mut server = Server::at("127.0.0.2:0", vec![]).await;
    server.at.set_ip("127.0.0.2".parse().unwrap());
    let account = account();
    let client = client(&server, &account, Duration::from_millis(500));
    let said = failure(&client).await.to_string();
    assert!(said.contains("not valid for name"), "{said}");
    assert!(server.asked().is_empty());
}

/// Each status that ends a request, and what it says: the Role for 401
/// and 403, the Secret to make for 404; never the API's message.
#[tokio::test]
async fn each_status_says_what_to_do() {
    let body = |reason: &str| json!({"reason": reason, "message": "c2VjcmV0"}).to_string();
    let server = Server::new(vec![
        answer("401 Unauthorized", "", &body("Unauthorized")),
        answer("403 Forbidden", "", &body("Forbidden")),
        answer("404 Not Found", "", &body("NotFound")),
        answer("422 Unprocessable Entity", "", &body("a c2VjcmV0")),
        answer("400 Bad Request", "", "c2VjcmV0"),
        answer("200 OK", "", "c2VjcmV0"),
        answer("302 Found", "location: https://127.0.0.1:1/\r\n", ""),
        answer("409 Conflict", "", &body("Conflict")),
    ])
    .await;
    let account = account();
    let client = client(&server, &account, DEADLINE);
    for said in [
        [
            "the API answered 401 Unauthorized: ",
            "allows get and update on the Secret state",
        ],
        [
            "the API answered 403 Forbidden: ",
            "a Role in the namespace pods-own",
        ],
        [
            "the API answered 404 NotFound: there is no Secret state",
            "kubectl -n pods-own create secret generic state",
        ],
        ["the API answered 422", ""],
        ["the API answered 400", ""],
        ["the API's answer is no Secret: ", ""],
        ["the API answered 302", ""],
    ] {
        let Failure::Refused(why) = failure(&client).await else {
            panic!("{said:?}");
        };
        assert!(said.iter().all(|said| why.contains(said)), "{why}");
        assert!(
            !why.contains("c2VjcmV0") && !why.contains("token-1"),
            "{why}"
        );
    }
    assert_eq!(failure(&client).await, Failure::Conflict);
}

/// A reason is one word of at most 64 letters and digits.
#[test]
fn a_reason_is_one_word() {
    let of = |reason: &str| reason_of(&json!({ "reason": reason }));
    fn reason_of(status: &Value) -> String {
        reason(status.to_string().as_bytes())
    }
    assert_eq!(of("Invalid"), " Invalid");
    assert_eq!(of(&"a".repeat(64)), format!(" {}", "a".repeat(64)));
    for none in [&"a".repeat(65), "two words", "new\nline"] {
        assert_eq!(of(none), "");
    }
    assert_eq!(reason_of(&json!({"reason": 5})), "");
}

/// What may change is asked again inside the deadline: 429 and 5xx, after
/// the time the API names, and a connection that ends without an answer or
/// in the middle of one.
#[tokio::test]
async fn what_may_change_is_asked_again() {
    let server = Server::new(vec![
        answer("503 Service Unavailable", "", ""),
        Does::Closes,
        Does::BreaksOff("HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n{"),
        answer("500 Internal Server Error", "", ""),
        found("1"),
        answer("429 Too Many Requests", "retry-after: 1\r\n", ""),
        found("2"),
    ])
    .await;
    let account = account();
    let client = client(&server, &account, Duration::from_secs(20));
    assert!(got(&client).await.is_ok());
    assert_eq!(server.asked().len(), 5);
    let start = std::time::Instant::now();
    assert_eq!(version(&got(&client).await.ok().unwrap()), "2");
    assert!(start.elapsed() >= Duration::from_secs(1), "asked at once");
}

/// The pauses between the retries double, so that a failing API is asked
/// a few times in a deadline and not all the time.
#[tokio::test]
async fn the_pauses_grow() {
    let later = || answer("503 Service Unavailable", "", "");
    let server = Server::new((0..50).map(|_| later()).collect()).await;
    let account = account();
    let client = client(&server, &account, Duration::from_millis(1200));
    let said = failure(&client).await;
    assert_eq!(
        said,
        Failure::Unavailable(
            "the Kubernetes API did not serve the request within 1.2 s: the API answered 503"
                .into()
        )
    );
    // At 0, 100, 300 and 700 ms, if the machine is not slower still.
    let asked = server.asked().len();
    assert!((2..=4).contains(&asked), "asked {asked} times");
}

/// The deadline is for all of a request: a server that says nothing, and
/// one that is not there.
#[tokio::test]
async fn a_request_ends_at_its_deadline() {
    let account = account();
    let deadline = Duration::from_millis(300);
    let hangs = Server::new(vec![Does::Hangs]).await;
    let half = Does::Answers("HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n{".into());
    let stops_midway = Server::new(vec![half]).await;
    for server in [&hangs, &stops_midway] {
        let start = std::time::Instant::now();
        let said = failure(&client(server, &account, deadline)).await;
        assert!(matches!(said, Failure::Unavailable(_)), "{said}");
        assert!(start.elapsed() >= deadline);
    }
    let nobody = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut server = Server::new(vec![]).await;
        server.at = listener.local_addr().unwrap();
        server
    };
    let said = failure(&client(&nobody, &account, deadline)).await;
    assert!(said.to_string().contains("refused"), "{said}");
}

/// An answer past the bound is not read to its end, and one within it,
/// larger than any Secret, is.
#[tokio::test]
async fn an_answer_is_read_up_to_a_bound() {
    let filled = |bytes: usize| {
        let mut secret = secret("1");
        secret["data"]["k"] = json!("A".repeat(bytes));
        answer("200 OK", "", &secret.to_string())
    };
    let server = Server::new(vec![filled(1_900_000), filled(2 * 1024 * 1024)]).await;
    let account = account();
    let client = client(&server, &account, Duration::from_secs(20));
    assert!(got(&client).await.is_ok());
    let said = failure(&client).await;
    assert!(
        matches!(&said, Failure::Refused(why) if why.contains("more than 2097152 bytes")),
        "{said}"
    );
}

/// A token or a bundle that cannot be read is said, by its name, and not
/// what it holds.
#[tokio::test]
async fn a_service_account_file_that_fails_is_named() {
    let server = Server::new(vec![]).await;
    let account = account();
    let client = client(&server, &account, Duration::from_millis(50));
    write(&account, "token", b"two\nlines");
    let said = failure(&client).await.to_string();
    assert!(said.contains("token is not one line"), "{said}");
    assert!(!said.contains("two"), "{said}");
    std::fs::remove_file(account.path().join("token")).unwrap();
    let said = failure(&client).await.to_string();
    assert!(said.contains("the service account's token: "), "{said}");
}

/// Where the Secret is: the namespace given, or the pod's own; each file
/// that is not there, and an address or a name that is none, is refused
/// before anything is asked.
#[test]
fn a_client_is_made_of_a_whole_service_account() {
    let account = account();
    let at = |host: &str, port: &str, name: &str, namespace| {
        Client::at(host, port, account.path(), name, namespace)
            .map(|client| client.uri.to_string())
            .map_err(|error| format!("{error:#}"))
    };
    assert_eq!(
        at("fd00::1", "443", "a.b", Some("other")).unwrap(),
        "https://[fd00::1]:443/api/v1/namespaces/other/secrets/a.b"
    );
    assert_eq!(
        at("10.43.0.1", "6443", "s", None).unwrap(),
        "https://10.43.0.1:6443/api/v1/namespaces/pods-own/secrets/s"
    );
    assert!(at("a b", "443", "s", None).unwrap_err().contains("address"));
    for (name, namespace) in [("S", None), ("s", Some("a.b"))] {
        let said = at("::1", "443", name, namespace).unwrap_err();
        assert!(said.contains("not names Kubernetes gives"), "{said}");
    }
    for file in ["namespace", "ca.crt", "token"] {
        std::fs::remove_file(account.path().join(file)).unwrap();
        let namespace = (file != "namespace").then_some("other");
        let said = at("::1", "443", "s", namespace).unwrap_err();
        assert!(said.contains(&format!("account's {file}, ")), "{said}");
    }
}
