//! The server's state in one Kubernetes Secret, for a server in a pod
//! that has no volume of its own for it: the [`RecordStore`] beside
//! [`StateDir`](super::StateDir), read and replaced whole through the API
//! ([`api`]). The Secret must exist: the server never makes it, as it
//! never makes a state directory.
//!
//! # What is in it
//!
//! In its `data`, each value in the state directory's own format:
//!
//! - `state`: the server's state number, new at each start.
//! - `client-<32 hex>`: one record for each client that may hold a lock,
//!   named as its file is ([`Record::file_name`]).
//! - `damaged-<hex>`: records that did not read back, set aside at a
//!   start under a drawn name and never read again: a person's to delete.
//! - `holder`: `held <32 hex>` or `given back <32 hex>`, the hex drawn at
//!   each start (128 bits: it does not come twice).
//!
//! Everything else in the Secret is somebody else's and goes back as it
//! came. A Secret with no `state` is a first start.
//!
//! # Every write is conditional
//!
//! A `PUT` names the version it was made from ([`object::Object`]: no
//! other can be written) and is refused, 409, when the Secret has changed
//! since. A server that starts writes its claim first, so from then on
//! every write of the server before it is refused.
//!
//! # One server at a time
//!
//! A directory is held under a `flock`; here the holder proves itself by
//! reading.
//!
//! - It reads every [`READ_EVERY`]. It is the holder until [`VALID_FOR`]
//!   after the start of its last read or write that showed it so
//!   ([`Proof`], the one thing that is asked). Past that the API is away,
//!   and the server's locks are frozen ([`RecordStore::is_ours`],
//!   `crate::locks::frozen`): it grants none, writes nothing, and goes on
//!   reading. A read that shows it the holder thaws them: nobody has
//!   claimed the Secret since, so nobody has granted what it holds. On
//!   seeing another holder it stops ([`SecretStore::watch`]).
//! - A server that finds a holder that did not give the Secret back
//!   writes its claim, and waits [`WAIT`] before [`SecretStore::open`]
//!   returns: every read the other began after the claim shows it the new
//!   holder, so it has stopped, or is frozen by its own clock, before this
//!   one serves.
//! - A clean stop gives the Secret back ([`RecordStore::give_back`]), and
//!   the next start does not wait. While the API is away it cannot be
//!   given back: after a stop then, the next start waits.
//!
//! What this rests on, and where it ends:
//!
//! - A read that names no version is "consistent (equivalent to serving
//!   from etcd via a quorum read)" (Kubernetes, "API concepts", "Resource
//!   versions").
//! - The two servers' clocks run at about the same rate: 15 s of one are
//!   less than 20 s of the other. What time they show does not matter.
//! - A process frozen whole (`SIGSTOP`, a suspended machine, whose
//!   `CLOCK_MONOTONIC` stands still too) and thawed past its 15 s can
//!   answer what it was about to send before it notices. NLM has no token
//!   by which a client could refuse such a server, so nothing closes this;
//!   the `flock` of a directory on one volume has no such hole.
//! - Nobody puts an old copy of the Secret back by hand: a frozen server
//!   that finds its own name there again takes itself for the holder.
//! - A server that stops serves no new connection, and drains the
//!   requests in its hands, none of which is granted a lock any more
//!   ([`RecordStore::is_ours`]).
//!
//! # Somebody else's hand
//!
//! What this server wrote is in memory too. A read, or a refused write,
//! that shows it still the holder and its keys not as it wrote them (an
//! edit, a deployment tool) is answered with its own, once each time, and
//! a warning.
//!
//! So is one that names no holder (only `holder` deleted, or the Secret
//! wiped, which a new server would take for a first start), but only
//! while this server is the holder still: it does not prove it one.
//! Another may have claimed the Secret before it was wiped. Within this
//! server's 15 s that one still waits its [`WAIT`], and its last read
//! shows it this server, or nobody: it gives up. A claim that lands before
//! the write refuses it (409), and one after it finds a holder to wait
//! for. Past the 15 s the other may serve already: nothing is written, and
//! the server stops as if it had seen it.
//!
//! A server that starts and finds no holder, but a number or records,
//! waits as for one that did not give the Secret back: the server that
//! wrote them may run. One wiped whole cannot be told from a new one, and
//! is not waited for: a server that starts on it before the last holder
//! has read it again serves beside that one until it does (5 s; 15 s if
//! it cannot reach the API).
//!
//! NFSv4 uses it as it stands: records of kind 2, and the number as its
//! boot epoch.

pub mod api;
pub mod object;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use self::api::{Failure, SecretApi};
use self::object::Object;
use super::{
    NotRecorded, Number, Opened, Record, RecordStore, drawn_u64, number_after, state_encoded,
};

/// How often the holder reads the Secret. Three reads fall in
/// [`VALID_FOR`], so one or two may fail; and one small read each 5 s is
/// what an idle server costs the API (a kubelet writes its node's Lease
/// every 10 s).
pub const READ_EVERY: Duration = Duration::from_secs(5);

/// How long a read or a write that showed this server the holder counts,
/// from its start: a client-go leader's lease (`LeaseDuration`, 15 s by
/// default).
pub const VALID_FOR: Duration = Duration::from_secs(15);

/// How long a server waits after its claim when the last holder did not
/// give the Secret back: [`VALID_FOR`], and a third of it more for clocks
/// that run at different rates and a holder slow to stop.
pub const WAIT: Duration = Duration::from_secs(20);

/// The pause after a start's first request that came to nothing, doubled
/// for each after it up to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(8);

/// The most bytes of keys and values with which a record is still
/// written. The API takes 1 MiB of values (`MaxSecretSize`,
/// `ValidateSecret`); 64 KiB of it are kept free, so that what must always
/// be written still fits: the next start's claim, `given back`, and what a
/// person adds. 256 clients (`crate::locks::Bounds`) of the longest record
/// (2.1 KiB) are 540 KiB.
const MOST_BYTES: usize = 1024 * 1024 - 64 * 1024;

const STATE: &str = "state";
const HOLDER: &str = "holder";
const CLIENT: &str = "client-";
const DAMAGED: &str = "damaged-";

/// The time the books are given (`crate::locks::Clock`), as a call.
pub type Now = Arc<dyn Fn() -> Duration + Send + Sync>;

/// Whether `name` may be a Secret's (`ValidateSecretName`: an RFC 1123
/// DNS subdomain).
pub fn is_secret_name(name: &str) -> bool {
    name.len() <= 253 && name.split('.').all(is_label)
}

/// Whether `name` may be a namespace's (`ValidateNamespaceName`: an RFC
/// 1123 DNS label).
pub fn is_namespace(name: &str) -> bool {
    name.len() <= 63 && is_label(name)
}

/// Lower case letters, digits and `-`, a letter or a digit at each end.
fn is_label(label: &str) -> bool {
    let inside = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    !label.is_empty()
        && label.bytes().all(inside)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// This server's keys and their values, in base64.
type Keys = BTreeMap<String, String>;

/// Whether `key` is written by the server that holds the Secret. A
/// `damaged-` one is not: it is put there once, for a person.
fn is_ours(key: &str) -> bool {
    key == STATE || key == HOLDER || key.starts_with(CLIENT)
}

/// The holder's keys in `object`.
fn ours(object: &Object) -> Keys {
    let ours = object.data().filter(|(key, _)| is_ours(key));
    ours.map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// `object` with `keys` in place of the holder's own.
fn with_ours(object: &Object, keys: &Keys) -> Object {
    let others = object.data().filter(|(key, _)| !is_ours(key));
    let all = others.chain(
        keys.iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    );
    object.with_data(all.map(|(key, value)| (key.to_string(), value.to_string())))
}

/// The bytes of `object`'s keys and values.
fn bytes_of(object: &Object) -> usize {
    let sizes = object
        .data()
        .map(|(key, value)| key.len() + base64::decoded_len_estimate(value.len()));
    sizes.sum()
}

/// Who holds a Secret.
#[derive(Debug, PartialEq, Eq)]
enum Holder {
    /// Nobody is named.
    Nobody,
    /// A server that gave it back.
    GivenBack,
    /// The server of this identity; an empty one for a value this server
    /// does not read, which is not taken for given back.
    Held(String),
}

/// The value of `holder` for the server `id`, given back or not.
fn holder_value(id: &str, given_back: bool) -> String {
    let word = if given_back { "given back" } else { "held" };
    STANDARD.encode(format!("{word} {id}\n"))
}

/// The holder `object` names.
fn holder_of(object: &Object) -> Holder {
    let Some((_, value)) = object.data().find(|(key, _)| *key == HOLDER) else {
        return Holder::Nobody;
    };
    let value = STANDARD.decode(value).unwrap_or_default();
    if value.starts_with(b"given back ") {
        return Holder::GivenBack;
    }
    let id = value.strip_prefix(b"held ").unwrap_or_default();
    Holder::Held(id.trim_ascii().iter().copied().map(char::from).collect())
}

/// Until when this server may take itself for the holder: the one thing
/// that says so.
struct Proof {
    now: Now,
    shown: Mutex<Shown>,
    /// Told each time it is shown to be the holder, for the thaw.
    renewed: Notify,
    /// Another holder was seen, or may be there: it is over for good,
    /// whatever the time, and why.
    over: CancellationToken,
    lost: OnceLock<Lost>,
}

#[derive(Clone, Copy)]
struct Shown {
    until: Duration,
    /// How long nothing showed it, before that.
    lapsed: Duration,
}

impl Proof {
    fn last(&self) -> MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What began at `started` showed this server the holder. An answer
    /// that took longer than it counts for shows nothing.
    fn shown(&self, started: Duration) {
        let (now, until) = ((self.now)(), started.saturating_add(VALID_FOR));
        if until <= now {
            return;
        }
        let mut last = self.last();
        let lapsed = last.lapsed + now.saturating_sub(last.until);
        *last = Shown { until, lapsed };
        self.renewed.notify_one();
    }

    /// For how long nothing has shown it, in all.
    fn lapsed(&self) -> Duration {
        let last = *self.last();
        last.lapsed + (self.now)().saturating_sub(last.until)
    }

    /// It is over for good, for `lost`.
    fn ends(&self, lost: Lost) -> io::Error {
        let error = io::Error::other(lost.to_string());
        let _first = self.lost.set(lost);
        self.over.cancel();
        error
    }

    /// How long it still holds; zero while nothing shows it, and once it
    /// is over.
    fn left(&self) -> Duration {
        if self.over.is_cancelled() {
            return Duration::ZERO;
        }
        let until = self.last().until;
        until.saturating_sub((self.now)())
    }
}

/// Why a server is the holder no more, and has to stop
/// ([`SecretStore::watch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// Another server claimed the Secret.
    Superseded,
    /// Nothing had shown this server the holder for [`VALID_FOR`], and the
    /// Secret then named nobody ("Somebody else's hand").
    Unnamed,
}

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lost::Superseded => write!(f, "another server has taken the Secret over"),
            Lost::Unnamed => write!(
                f,
                "the Secret names no holder, after {} s or more without the Kubernetes API \
                 in which another server may have taken it over",
                VALID_FOR.as_secs()
            ),
        }
    }
}

/// What the holder knows of the Secret.
struct Held {
    /// The Secret as it was last read or written: what a write is made
    /// from.
    last: Object,
    /// This server's keys as they are to be.
    keys: Keys,
    /// A write's outcome is not known, or one was given up: the Secret may
    /// differ from `keys` by this server's own doing.
    unsure: bool,
    /// Given back: nothing is written any more.
    given_back: bool,
}

struct Inner {
    api: Arc<dyn SecretApi>,
    id: String,
    proof: Proof,
    held: tokio::sync::Mutex<Held>,
}

/// The state in a Secret, open. See the top of this file.
#[derive(Clone)]
pub struct SecretStore {
    inner: Arc<Inner>,
}

/// A start's claim: the Secret with this server its holder, and what it
/// held before.
struct Claim {
    object: Object,
    keys: Keys,
    number: super::StateNumber,
    found: Number,
    records: Vec<Record>,
    damaged: Vec<String>,
}

impl Claim {
    /// The claim of server `id` on the Secret as it is in `last`.
    fn on(last: &Object, id: &str) -> io::Result<Self> {
        let (mut records, mut damaged) = (Vec::new(), Vec::new());
        let mut keys = Keys::new();
        // What is not the holder's stays, and the damaged join it.
        let mut others = Keys::new();
        let (mut found, mut number) = (Number::Absent, super::StateNumber::drawn()?);
        for (key, value) in last.data() {
            if key == STATE {
                (found, number) = number_after(&STANDARD.decode(value).unwrap_or_default())?;
                continue;
            }
            let Some(name) = key.strip_prefix(CLIENT) else {
                if !is_ours(key) {
                    others.insert(key.to_string(), value.to_string());
                }
                continue;
            };
            let read = STANDARD.decode(value).map_err(|error| error.to_string());
            let why = match read.and_then(|bytes| Record::decoded(&bytes)) {
                Ok(record) if record.file_name() == name => {
                    records.push(record);
                    keys.insert(key.to_string(), value.to_string());
                    continue;
                }
                Ok(_) => "not the name of what it holds".to_string(),
                Err(why) => why,
            };
            let aside = format!("{DAMAGED}{:016x}", drawn_u64()?);
            damaged.push(format!("{key} (now {aside}): {why}"));
            others.insert(aside, value.to_string());
        }
        keys.insert(STATE.into(), STANDARD.encode(state_encoded(number)));
        keys.insert(HOLDER.into(), holder_value(id, false));
        Ok(Self {
            object: with_ours(&last.with_data(others), &keys),
            keys,
            number,
            found,
            records,
            damaged,
        })
    }
}

/// The pauses of a start whose requests come to nothing.
struct Pauses(Duration);

impl Pauses {
    /// After `failure`: an error when asking again changes nothing;
    /// otherwise said, and waited for.
    async fn after(&mut self, failure: Failure) -> anyhow::Result<()> {
        if matches!(failure, Failure::Refused(_)) {
            bail!("{failure}");
        }
        let pause = self.0;
        warn!(
            "The server's state cannot be had yet, and it does not start without: {failure}; \
             asked again in {} s",
            pause.as_secs()
        );
        tokio::time::sleep(pause).await;
        self.0 = pause.saturating_mul(2).min(LONGEST_PAUSE);
        Ok(())
    }
}

impl SecretStore {
    /// Claim the Secret `api` reaches, on the clock `now`: its records
    /// read, a new number and this server's identity written. Returns once
    /// no other server can still take itself for the holder: at once, or
    /// after [`WAIT`] (the top of this file). While the API cannot be had
    /// it asks again, and says why; what the API refuses is an error, for
    /// the server not to start.
    ///
    /// Given up while it waits (a shutdown), it does not give the Secret
    /// back: the holder before it may still be there, and the next start
    /// has to wait too.
    pub async fn open(api: Arc<dyn SecretApi>, now: Now) -> anyhow::Result<Opened<Self>> {
        let id = format!("{:016x}{:016x}", drawn_u64()?, drawn_u64()?);
        let me = Holder::Held(id.clone());
        let mut pauses = Pauses(FIRST_PAUSE);
        // A claim sent whose answer did not come.
        let mut sent: Option<Claim> = None;
        let mut unreturned = false;
        let (claim, mut last, mut shown) = loop {
            let started = now();
            let read = match api.get().await {
                Ok(read) => read,
                Err(failure) => {
                    pauses.after(failure).await?;
                    continue;
                }
            };
            let holder = holder_of(&read);
            if holder == me
                && let Some(claim) = sent.take()
            {
                break (claim, read, started);
            }
            unreturned |= match holder {
                Holder::Held(_) => true,
                Holder::GivenBack => false,
                Holder::Nobody => !ours(&read).is_empty(),
            };
            let claim = Claim::on(&read, &id).context("claiming the server's state")?;
            let started = now();
            match api.put(&claim.object).await {
                Ok(written) => break (claim, written, started),
                Err(failure) => {
                    sent = Some(claim);
                    pauses.after(failure).await?;
                }
            }
        };
        if unreturned {
            warn!(
                "The server before this one did not give the state back: this one waits {} s \
                 before it serves, in which the other, if it still runs, stops",
                WAIT.as_secs()
            );
            tokio::time::sleep(WAIT).await;
            (last, shown) = loop {
                let started = now();
                match api.get().await {
                    Ok(read) if holder_of(&read) == me => break (read, started),
                    Ok(_) => bail!("another server claimed the state while this one waited"),
                    Err(failure) => pauses.after(failure).await?,
                }
            };
        }
        let proof = Proof {
            now,
            shown: Mutex::new(Shown {
                until: shown.saturating_add(VALID_FOR),
                lapsed: Duration::ZERO,
            }),
            renewed: Notify::new(),
            over: CancellationToken::new(),
            lost: OnceLock::new(),
        };
        let held = Held {
            last,
            keys: claim.keys,
            unsure: false,
            given_back: false,
        };
        Ok(Opened {
            store: Self {
                inner: Arc::new(Inner {
                    api,
                    id,
                    proof,
                    held: tokio::sync::Mutex::new(held),
                }),
            },
            number: claim.number,
            found: claim.found,
            records: claim.records,
            damaged: claim.damaged,
            warnings: Vec::new(),
        })
    }

    /// Read the Secret every [`READ_EVERY`], for as long as nobody else is
    /// its holder: returns why this server is it no more. Each freeze and
    /// each thaw between is logged, once, and `frozen` told of it; what is
    /// granted does not wait for that ([`RecordStore::is_ours`]).
    pub async fn watch(&self, frozen: impl Fn(bool)) -> Lost {
        let proof = &self.inner.proof;
        let last = Mutex::new("no read ended".to_string());
        let reading = async {
            loop {
                tokio::time::sleep(READ_EVERY).await;
                if let Err(error) = self.inner.read().await {
                    if proof.left().is_zero() {
                        debug!("The server's state still cannot be read: {error}");
                    } else {
                        warn!("The server's state could not be read again: {error}");
                    }
                    *last.lock().unwrap_or_else(PoisonError::into_inner) = error.to_string();
                }
            }
        };
        let telling = async {
            loop {
                loop {
                    let left = proof.left();
                    if left.is_zero() {
                        break;
                    }
                    tokio::time::sleep(left).await;
                }
                frozen(true);
                warn!(
                    "Locks: frozen: for {} s the Kubernetes API has not shown this server to \
                     be the holder of its state ({}). No lock is granted until it does; locks \
                     held stay, and files are served",
                    VALID_FOR.as_secs(),
                    last.lock().unwrap_or_else(PoisonError::into_inner)
                );
                while proof.left().is_zero() {
                    proof.renewed.notified().await;
                }
                frozen(false);
                info!("Locks: granted again: this server is the holder of its state still");
            }
        };
        // In this order: a server that has to stop does not say first that
        // its locks are frozen.
        tokio::select! {
            biased;
            () = proof.over.cancelled() => proof.lost.get().copied().unwrap_or(Lost::Superseded),
            never = telling => never,
            never = reading => never,
        }
    }
}

impl Inner {
    /// Whether this server is the holder still, by `read`, begun at
    /// `started`: one that names it shows it so anew, one that names nobody
    /// leaves the proof as it is, or ends it when there is none left
    /// ("Somebody else's hand"), and another holder ends it.
    fn judged(&self, read: &Object, started: Duration) -> io::Result<()> {
        match holder_of(read) {
            Holder::Held(id) if id == self.id => {
                self.proof.shown(started);
                Ok(())
            }
            Holder::Nobody if !self.proof.left().is_zero() => Ok(()),
            Holder::Nobody => Err(self.proof.ends(Lost::Unnamed)),
            _ => Err(self.proof.ends(Lost::Superseded)),
        }
    }

    /// `keys` written over the Secret as it was last seen: whether they
    /// were taken, `false` when it had changed since.
    async fn put(&self, held: &mut Held, keys: &Keys) -> io::Result<bool> {
        let started = (self.proof.now)();
        match self.api.put(&with_ours(&held.last, keys)).await {
            Ok(written) => {
                self.proof.shown(started);
                held.last = written;
                held.keys.clone_from(keys);
                held.unsure = false;
                Ok(true)
            }
            Err(Failure::Conflict) => Ok(false),
            Err(failure) => Err(io::Error::other(failure)),
        }
    }

    /// `keys` in the Secret and in memory. When it had changed since it
    /// was last seen it is read, and, this server still being its holder,
    /// written once more. After an error memory is as it was, and the
    /// Secret may hold either.
    async fn write(&self, held: &mut Held, keys: &Keys) -> io::Result<()> {
        // Until an answer says otherwise, and if this is given up midway.
        let unsure = std::mem::replace(&mut held.unsure, true);
        if self.put(held, keys).await? {
            return Ok(());
        }
        let started = (self.proof.now)();
        let read = self.api.get().await.map_err(io::Error::other)?;
        if ours(&read) == *keys {
            // Taken after all, its answer lost: nobody else has these keys,
            // the holder's identity among them.
            self.proof.shown(started);
            held.last = read;
            held.keys.clone_from(keys);
            held.unsure = false;
            return Ok(());
        }
        self.judged(&read, started)?;
        edited(unsure);
        held.last = read;
        if self.put(held, keys).await? {
            return Ok(());
        }
        Err(io::Error::other(Failure::Conflict))
    }

    /// The Secret read once more, as [`SecretStore::watch`] does, and this
    /// server's keys written again if they are not there as it wrote them.
    async fn read(&self) -> io::Result<()> {
        let mut held = self.held.lock().await;
        let started = (self.proof.now)();
        let read = self.api.get().await.map_err(io::Error::other)?;
        self.judged(&read, started)?;
        held.last = read;
        if ours(&held.last) == held.keys {
            held.unsure = false;
            return Ok(());
        }
        edited(held.unsure);
        let keys = held.keys.clone();
        self.write(&mut held, &keys).await
    }

    /// The Secret held for a write, unless nothing shows this server to be
    /// its holder now.
    async fn writing(&self) -> io::Result<tokio::sync::MutexGuard<'_, Held>> {
        let held = self.held.lock().await;
        if held.given_back || self.proof.left().is_zero() {
            return Err(io::Error::other(Failure::Unavailable(
                "nothing shows this server to be the holder of its state now".into(),
            )));
        }
        Ok(held)
    }
}

/// Says that the Secret does not hold what this server wrote: by its own
/// doing if it was `unsure` of a write, by another's if not.
fn edited(unsure: bool) {
    if unsure {
        debug!("The server's state is written again, after a write that did not end");
    } else {
        warn!(
            "The Secret with the server's state was changed by something else than this \
             server: its own keys are written again"
        );
    }
}

/// `error` of a write: the API not there, or what it, or this server,
/// refuses.
fn not_recorded(error: io::Error) -> NotRecorded {
    let failure = error.get_ref().and_then(|error| error.downcast_ref());
    match failure {
        Some(Failure::Unavailable(_)) => NotRecorded::Later(error),
        _ => error.into(),
    }
}

/// The key of `record`.
fn key_of(record: &Record) -> String {
    format!("{CLIENT}{}", record.file_name())
}

#[async_trait]
impl RecordStore for SecretStore {
    /// One conditional write of the Secret (the top of this file), one at a
    /// time. After an error memory keeps the old record, and a write that
    /// was taken all the same is undone by the next read.
    async fn record(&self, record: &Record) -> Result<(), NotRecorded> {
        let bytes = record
            .encoded()
            .ok_or_else(|| io::Error::other("a record longer than a record may be"))?;
        let mut held = self.inner.writing().await.map_err(not_recorded)?;
        let mut keys = held.keys.clone();
        keys.insert(key_of(record), STANDARD.encode(bytes));
        let size = bytes_of(&with_ours(&held.last, &keys));
        if size > MOST_BYTES {
            return Err(io::Error::other(format!(
                "the Secret is full: it would hold {size} bytes, of {MOST_BYTES} at most"
            ))
            .into());
        }
        let written = self.inner.write(&mut held, &keys).await;
        written.map_err(not_recorded)
    }

    /// Out of memory first: a removal that fails goes out with the next
    /// write, or after the next read, so that memory never counts on a
    /// record that may be gone.
    async fn forget(&self, record: &Record) -> io::Result<()> {
        let mut held = self.inner.writing().await?;
        if held.keys.remove(&key_of(record)).is_none() {
            return Ok(());
        }
        let keys = held.keys.clone();
        if let Err(error) = self.inner.write(&mut held, &keys).await {
            info!("A record could not be removed now, and is with the next write: {error}");
        }
        Ok(())
    }

    /// By this server's own clock ([`Proof`]), whatever ran since the last
    /// read.
    fn is_ours(&self) -> bool {
        !self.inner.proof.left().is_zero()
    }

    fn not_ours_for(&self) -> Duration {
        self.inner.proof.lapsed()
    }

    /// `given back` written, unless another server is the holder. While
    /// this server is frozen too: a write is refused if anybody wrote since
    /// it last read.
    async fn give_back(&self) -> io::Result<()> {
        let mut held = self.inner.held.lock().await;
        held.given_back = true;
        if self.inner.proof.over.is_cancelled() {
            return Ok(());
        }
        let mut keys = held.keys.clone();
        keys.insert(HOLDER.into(), holder_value(&self.inner.id, true));
        self.inner.write(&mut held, &keys).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
