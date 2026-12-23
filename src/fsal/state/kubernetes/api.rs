//! One Secret read and replaced through the Kubernetes API, from inside a
//! pod: the only requests this server makes of it are `GET` and `PUT` of
//! `/api/v1/namespaces/<namespace>/secrets/<name>`.
//!
//! # Where the API is, and who asks
//!
//! As Kubernetes' "Accessing the Kubernetes API from a Pod" says: the
//! address in `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` (an
//! IPv4 or IPv6 address; "the control plane is expected to present a valid
//! certificate for the hostname or IP address that
//! `$KUBERNETES_SERVICE_HOST` represents"), and under [`SERVICE_ACCOUNT`]
//! the `token`, the `ca.crt` "used to verify the serving certificate of
//! the API server" and the `namespace`.
//!
//! - The token is read again for each request: "The application is
//!   responsible for reloading the token when it rotates" ("Configure
//!   Service Accounts for Pods").
//! - The CA bundle is read again for each request too, and a changed one
//!   replaces the client and its connection. Only it is trusted, and only
//!   https is spoken.
//! - Both are read on the thread that asks, not on the pool for blocking
//!   calls: they are on a tmpfs, a few KiB, and a pool whose threads all
//!   wait for a disk must not keep the server from proving itself the
//!   holder (the module above).
//!
//! # How
//!
//! HTTP/1.1, one connection kept between requests. A request has
//! [`DEADLINE`] for all of it: connecting, TLS, the answer, and the
//! retries of what may be asked again (no answer, 429, 5xx), after the
//! `Retry-After` the API names or a short pause. Asking again is safe: a
//! read changes nothing, and a second `PUT` of one version is refused
//! (409) when the first was taken, which the caller tells apart by
//! reading. An answer of more than [`MOST_BODY`] is not read to its end.
//!
//! An error says the status and the API's one-word reason, never its
//! message nor any part of a Secret, and never the token.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER, USER_AGENT};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use super::object::Object;
use super::{is_namespace, is_secret_name};

/// Where a pod finds its service account's files.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// How long a request may take, its retries included. Less than the 5 s
/// between two reads of the holder (`super::READ_EVERY`), so that one that
/// hangs delays no other, and two may fail before the 15 s are over; far
/// more than a request takes (measured on k3s: 185 ms at most, of a
/// 700 KiB object).
pub const DEADLINE: Duration = Duration::from_secs(4);

/// The pause before the first retry, doubled for each after it.
const FIRST_PAUSE: Duration = Duration::from_millis(100);

/// The most bytes of an answer read: a Secret's values are 1 MiB at most
/// (`MaxSecretSize`), 1.4 MiB in base64, and beside them are its
/// annotations (256 KiB at most) and its other metadata.
const MOST_BODY: usize = 2 * 1024 * 1024;

/// Descriptors the client holds at most: the connection in use, one just
/// given up and not closed yet, and the service account's file being read.
pub const DESCRIPTORS: usize = 3;

/// Why a request came to nothing.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// 409: the Secret is no longer at the version the `PUT` was made
    /// from.
    #[error("the Secret was changed by another writer meanwhile (409)")]
    Conflict,
    /// The API's answer, which asking again does not change.
    #[error("{0}")]
    Refused(String),
    /// No answer in time, or only ones that say "later". Whether a `PUT`
    /// was taken is not known.
    #[error("{0}")]
    Unavailable(String),
}

/// One Secret, read and replaced whole.
#[async_trait]
pub trait SecretApi: Send + Sync {
    /// The Secret as it is now: a read that names no version is
    /// "consistent (equivalent to serving from etcd via a quorum read)"
    /// (Kubernetes, "API concepts", "Resource versions").
    async fn get(&self) -> Result<Object, Failure>;

    /// `object` in place of the Secret, if that is still at the version
    /// `object` was made from: the Secret as it is after.
    async fn put(&self, object: &Object) -> Result<Object, Failure>;
}

type Http = legacy::Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The client, and the CA bundle it was made with.
struct Trusting {
    bundle: Vec<u8>,
    http: Http,
}

/// The API, asked for one Secret as the pod's service account.
pub struct Client {
    account: PathBuf,
    uri: Uri,
    namespace: String,
    name: String,
    deadline: Duration,
    trusting: Mutex<Option<Trusting>>,
}

/// An answer that asking again may change: why, and after how long the
/// API says to.
struct Later {
    why: String,
    after: Option<Duration>,
}

impl Later {
    fn new(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            after: None,
        }
    }
}

/// `error` and what caused it, on one line.
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        said.push_str(&format!(": {error}"));
        cause = error.source();
    }
    said
}

/// The cryptography TLS is made with: ring's.
#[expect(
    deprecated,
    reason = "rustls 0.23.48 deprecates it for having no post-quantum key exchange, not for a \
              weakness; its other provider, aws-lc-rs, builds a much larger C library"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A client that trusts the certificates of `bundle` (PEM) alone.
fn trusting(bundle: &[u8]) -> Result<Http, String> {
    let certificates: Vec<CertificateDer<'_>> = CertificateDer::pem_slice_iter(bundle)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("it is no PEM: {error}"))?;
    let mut roots = rustls::RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certificates);
    if added == 0 {
        return Err("it holds no certificate".into());
    }
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only()
        .enable_http1()
        .build();
    Ok(legacy::Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(1)
        .build(connector))
}

/// The one-word `reason` of the API's error `body` (its `Status`), if it
/// is one word; its `message` is not for the log.
fn reason(body: &[u8]) -> String {
    let status: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    status
        .as_ref()
        .and_then(|status| status.get("reason")?.as_str())
        .filter(|reason| reason.len() <= 64 && reason.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(|reason| format!(" {reason}"))
        .unwrap_or_default()
}

impl Client {
    /// The API as this pod reaches it, for the Secret `name` of
    /// `namespace`, or of the pod's own. Fails, in words, outside a pod
    /// and in one with no service account mounted.
    pub fn in_pod(name: &str, namespace: Option<&str>) -> anyhow::Result<Self> {
        let of = |variable: &str| {
            std::env::var(variable).with_context(|| {
                format!(
                    "[server] state_secret is reached from inside a Kubernetes pod, and the \
                     environment variable {variable} it is told the API's address in is not \
                     there"
                )
            })
        };
        let host = of("KUBERNETES_SERVICE_HOST")?;
        let port = of("KUBERNETES_SERVICE_PORT")?;
        Self::at(&host, &port, Path::new(SERVICE_ACCOUNT), name, namespace)
    }

    /// The API at `host` and `port`, asked as the service account whose
    /// files are in `account`.
    fn at(
        host: &str,
        port: &str,
        account: &Path,
        name: &str,
        namespace: Option<&str>,
    ) -> anyhow::Result<Self> {
        let read = |file: &str| {
            std::fs::read(account.join(file)).with_context(|| {
                format!(
                    "the service account's {file}, {}: [server] state_secret needs a service \
                     account in the pod (automountServiceAccountToken)",
                    account.join(file).display()
                )
            })
        };
        let namespace = match namespace {
            Some(namespace) => namespace.to_string(),
            // A namespace is ASCII (`is_namespace`, asked below).
            None => read("namespace")?
                .trim_ascii()
                .iter()
                .map(|byte| char::from(*byte))
                .collect(),
        };
        anyhow::ensure!(
            is_namespace(&namespace) && is_secret_name(name),
            "the Secret {name:?} of the namespace {namespace:?}: not names Kubernetes gives"
        );
        read("token")?;
        read("ca.crt")?;
        let host = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => host.to_string(),
        };
        let uri = format!("https://{host}:{port}/api/v1/namespaces/{namespace}/secrets/{name}");
        Ok(Self {
            account: account.to_path_buf(),
            uri: uri
                .parse()
                .with_context(|| format!("the API's address, {host} port {port}"))?,
            namespace,
            name: name.to_string(),
            deadline: DEADLINE,
            trusting: Mutex::new(None),
        })
    }

    /// The Secret, as a message names it.
    pub fn shown(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }

    /// One of the service account's files, as it is now.
    fn account_file(&self, file: &str) -> Result<Vec<u8>, Later> {
        std::fs::read(self.account.join(file))
            .map_err(|error| Later::new(format!("the service account's {file}: {error}")))
    }

    /// The client that trusts the CA bundle as it is now: the last one,
    /// its connection with it, while the bundle is the same.
    fn http(&self) -> Result<Http, Later> {
        let bundle = self.account_file("ca.crt")?;
        let mut kept = self.trusting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = kept.as_ref().filter(|kept| kept.bundle == bundle) {
            return Ok(kept.http.clone());
        }
        let http = trusting(&bundle)
            .map_err(|why| Later::new(format!("the service account's ca.crt: {why}")))?;
        *kept = Some(Trusting {
            bundle,
            http: http.clone(),
        });
        Ok(http)
    }

    /// The header that says who asks, of the token as it is now.
    fn authorization(&self) -> Result<HeaderValue, Later> {
        let token = self.account_file("token")?;
        let bearer = [b"Bearer ", token.trim_ascii()].concat();
        let mut value = HeaderValue::from_bytes(&bearer)
            .map_err(|_| Later::new("the service account's token is not one line of text"))?;
        value.set_sensitive(true);
        Ok(value)
    }

    /// `method` once, with `body`.
    async fn once(&self, method: &Method, body: &Bytes) -> Result<Result<Object, Failure>, Later> {
        let request = Request::builder()
            .method(method)
            .uri(self.uri.clone())
            .header(AUTHORIZATION, self.authorization()?)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, "arcticwolf")
            .body(Full::new(body.clone()))
            .map_err(|error| Later::new(error.to_string()))?;
        let answer = self
            .http()?
            .request(request)
            .await
            .map_err(|error| Later::new(with_causes(&error)))?;
        let status = answer.status();
        let seconds = answer.headers().get(RETRY_AFTER).and_then(|after| {
            let digits = after.as_bytes().iter().map(|byte| char::from(*byte));
            digits.collect::<String>().parse().ok()
        });
        let body = match Limited::new(answer.into_body(), MOST_BODY).collect().await {
            Ok(body) => body.to_bytes(),
            Err(error) if error.is::<http_body_util::LengthLimitError>() => {
                return Ok(Err(Failure::Refused(format!(
                    "an answer of more than {MOST_BODY} bytes (HTTP {status})"
                ))));
            }
            Err(error) => return Err(Later::new(with_causes(error.as_ref()))),
        };
        self.answered(status, &body).map_err(|why| Later {
            why,
            after: seconds.map(Duration::from_secs),
        })
    }

    /// What the API's answer comes to: the Secret or why not, or, for one
    /// that asking again may change, what it says.
    fn answered(&self, status: StatusCode, body: &[u8]) -> Result<Result<Object, Failure>, String> {
        let (namespace, name) = (&self.namespace, &self.name);
        let said = format!("the API answered {}{}", status.as_u16(), reason(body));
        let refused = |why: String| Ok(Err(Failure::Refused(why)));
        match status {
            StatusCode::OK => Ok(Object::read(body)
                .map_err(|why| Failure::Refused(format!("the API's answer is no Secret: {why}")))),
            StatusCode::CONFLICT => Ok(Err(Failure::Conflict)),
            StatusCode::NOT_FOUND => refused(format!(
                "{said}: there is no Secret {name} in the namespace {namespace}. It must \
                 exist, and is never made by the server (a mistyped name would be taken for \
                 a first start): kubectl -n {namespace} create secret generic {name}"
            )),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => refused(format!(
                "{said}: the pod's service account needs a Role in the namespace {namespace} \
                 that allows get and update on the Secret {name} (resources: secrets, \
                 resourceNames: {name}), and a RoleBinding to it"
            )),
            StatusCode::TOO_MANY_REQUESTS => Err(said),
            status if status.is_server_error() => Err(said),
            _ => refused(said),
        }
    }

    /// `method` with `body`, asked again while the answer may change and
    /// the deadline is not past.
    async fn asked(&self, method: Method, body: Vec<u8>) -> Result<Object, Failure> {
        let body = Bytes::from(body);
        let mut last = "no answer".to_string();
        let asking = async {
            let mut pause = FIRST_PAUSE;
            loop {
                let later = match self.once(&method, &body).await {
                    Ok(answer) => return answer,
                    Err(later) => later,
                };
                last = later.why;
                tokio::time::sleep(later.after.unwrap_or(pause)).await;
                pause = pause.saturating_mul(2);
            }
        };
        match tokio::time::timeout(self.deadline, asking).await {
            Ok(answer) => answer,
            Err(_) => Err(Failure::Unavailable(format!(
                "the Kubernetes API did not serve the request within {} s: {last}",
                self.deadline.as_secs_f32()
            ))),
        }
    }
}

#[async_trait]
impl SecretApi for Client {
    async fn get(&self) -> Result<Object, Failure> {
        self.asked(Method::GET, Vec::new()).await
    }

    async fn put(&self, object: &Object) -> Result<Object, Failure> {
        self.asked(Method::PUT, object.body()).await
    }
}

#[cfg(test)]
mod tests;
