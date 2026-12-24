//! Locks turned on, or not, at startup: what `main` does with `[server]
//! state_dir` or `state_secret` and `[locks]`, here in the library where
//! tests see it.
//!
//! # Off
//!
//! With neither a state directory nor a state Secret, [`locking`] is
//! [`Locking::Off`]: every listener answers each lock call "no locks
//! available" as before (`crate::nlm::arbiter`), and startup says so in
//! one line ([`OFF`]).
//! "No half NLM": a server that grants locks and forgets them at a restart
//! without telling anyone is worse than one that refuses.
//!
//! # On, in `main`'s order
//!
//! 1. [`locking`]: the state directory resolved, compared with every
//!    export's path (`Config::validate` did it as written), opened
//!    (`StateDir::open_kept`: its `flock`, what it stands on, the server's
//!    number synced) and the books made from it
//!    (`crate::locks::restart`), with D1's probe (`crate::nlm::reach`):
//!    before any listener is bound. With a state Secret in its place
//!    (`crate::fsal::state::kubernetes`), the Secret claimed, which may
//!    take 20 s after a server that did not stop cleanly, or for as long
//!    as the Kubernetes API cannot be had; a shutdown meanwhile ends it
//!    (`main`). From then on it is read every 5 s. While the API has not
//!    shown this server its holder for 15 s the locks are frozen
//!    (`crate::locks::frozen`), said in the log and in the metrics
//!    (`nlm_locks.frozen`); when another server is the holder, or may have
//!    been, the daemon is shut down as by a signal, saying why.
//! 2. The NLM listener given the lock service ([`Locking::with_locks`]),
//!    and the UDP sockets a client that restarted asks at and says so at
//!    bound ([`Locking::datagrams`]); a server with locks off binds none.
//! 3. Registration with the portmapper.
//! 4. The connection budget, which keeps the descriptors the lock service
//!    opens later ([`Locking::descriptors_to_come`]: the records being
//!    written and the calls out) and the memory of the books
//!    ([`Locking::memory`]).
//! 5. The accept loops, then [`Locking::start`]: the restart's notices
//!    (`crate::nlm::notify`), which it refuses to send before the lock
//!    manager is registered (a client told of the restart reclaims at
//!    once, design 1.3, and must find it); the calls that tell a client
//!    its lock came free (`crate::nlm::grant`), unless `[locks]
//!    tell_waiters` is `false`; the sweep of idle records every
//!    [`SWEEP_EVERY`]; one line when the grace period ends.
//! 6. At shutdown, [`Running::stop_after`] the drain: the notices, those
//!    calls and the sweep end, and the state is given back: a directory's
//!    `flock` let go once the last listener holding the lock service has
//!    ended too, a Secret marked so if every one has, and the API is there.
//!
//! # NFSv4
//!
//! The state directory and the state Secret, their number and records, the
//! grace period and the sweep are NFSv4's as they stand; the notices, the
//! probe and `notify_name` are NLM's alone.

use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{BackendConfig, Config, nested};
use crate::fsal::multi_export::Served;
use crate::fsal::state::kubernetes::api::{self, Client, SecretApi};
use crate::fsal::state::kubernetes::{self, SecretStore};
use crate::fsal::state::{Opened, RecordStore, StateDir};
use crate::locks::frozen::Unfrozen;
use crate::locks::grace::{GraceClock, Kind};
use crate::locks::offers::{CannotTell, Offers};
use crate::locks::operator::LockAdmin;
use crate::locks::restart::{Restarted, restart};
use crate::locks::{Bounds, Clock, Grace, Uptime};
use crate::metrics::Metrics;
use crate::nlm::grant::{self, ASKS_WITHIN, Granter, Lockd};
use crate::nlm::notify::{Notices, notify};
use crate::nlm::reach::{self, Network, Prober, Statd};
use crate::nlm::service::LockService;
use crate::nlm::{NLM_PROGRAM, NLM_V4, edge};
use crate::nsm::Monitor;
use crate::portmap::{PORTMAP_PROGRAM, Registry};
use crate::protocol::v3::nsm::SM_PROGRAM;
use crate::protocol::v3::portmap::mapping;
use crate::rpc::datagram::DatagramServer;
use crate::rpc::server::RpcServer;

/// What a server with locks off says at startup.
pub const OFF: &str = "Locks: off (no [server] state_dir or state_secret): every lock \
                       request is answered \"no locks available\" (ENOLCK at once); \
                       clients mount with nolock to lock for themselves";

/// How often the records of clients that hold nothing are swept
/// (`crate::locks::records`, `DurableRecords::sweep`).
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Whether a server serves locks, and with what.
pub enum Locking {
    Off,
    On(Box<LocksOn>),
}

/// A server's lock service on its kept state, made before anything is
/// served.
pub struct LocksOn {
    restarted: Restarted,
    service: Arc<LockService>,
    admin: Arc<LockAdmin>,
    kept: Kept,
    notify_name: Option<Vec<u8>>,
    statd: Arc<dyn Statd>,
    lockd: Arc<dyn Lockd>,
    /// Unless `[locks] tell_waiters` is `false`.
    granter: Option<Arc<Granter>>,
    clock: Arc<dyn Clock>,
    metrics: Arc<Metrics>,
}

/// Where a server's state is kept.
struct Kept {
    /// As startup names it.
    shown: String,
    /// The descriptors its store opens later than startup counts them.
    descriptors_to_come: usize,
    /// For a Secret, the task that proves this server its holder.
    _watching: Option<Watching>,
}

/// A task that ends when this is dropped.
struct Watching(JoinHandle<()>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How the API of a state Secret is reached, given the Secret's name and
/// its namespace: the API, and the Secret as startup names it.
type ReachSecret =
    Box<dyn Fn(&str, Option<&str>) -> Result<(Arc<dyn SecretApi>, String)> + Send + Sync>;

/// [`ReachSecret`] in a server: from inside its pod.
fn secret_in_pod(name: &str, namespace: Option<&str>) -> Result<(Arc<dyn SecretApi>, String)> {
    let client = Client::in_pod(name, namespace)?;
    let shown = client.shown();
    Ok((Arc::new(client), shown))
}

/// What a server's locks are made with, besides its configuration: the
/// network and the runtime's clock in a server ([`locking`]), stand-ins in
/// tests.
pub(crate) struct Ways {
    /// How the state directory is opened: `StateDir::open_kept`, or the
    /// tests' `open` on their tmpfs.
    pub(crate) open: fn(&Path) -> Result<Opened<StateDir>>,
    pub(crate) secret: ReachSecret,
    pub(crate) statd: Arc<dyn Statd>,
    pub(crate) lockd: Arc<dyn Lockd>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// The locks of `config` (the module's doc), counted in `metrics`.
/// Fails, in words, on a state directory that does not exist, holds or
/// is inside an export once resolved, is on a filesystem a restart loses,
/// or is held by another server; and on a state Secret the API refuses.
/// `shutdown` is cancelled when another server is the holder of its
/// Secret, or may have been.
pub async fn locking(
    config: &Config,
    metrics: Arc<Metrics>,
    shutdown: &CancellationToken,
) -> Result<Locking> {
    locking_with(
        config,
        metrics,
        shutdown,
        Ways {
            open: StateDir::open_kept,
            secret: Box::new(secret_in_pod),
            statd: Arc::new(Network::default()),
            lockd: Arc::new(Network::default()),
            clock: Arc::new(Uptime::starting()),
        },
    )
    .await
}

/// [`locking`] made with `ways`.
pub(crate) async fn locking_with(
    config: &Config,
    metrics: Arc<Metrics>,
    shutdown: &CancellationToken,
    ways: Ways,
) -> Result<Locking> {
    let server = &config.server;
    let on = if let Some(state_dir) = &server.state_dir {
        let (opened, kept) = directory(config, state_dir, ways.open)?;
        locks_on(config, metrics, ways, opened, kept)
    } else if let Some(name) = &server.state_secret {
        let (api, shown) = (ways.secret)(name, server.state_namespace.as_deref())?;
        let clock = Arc::clone(&ways.clock);
        let (opened, kept) = secret(api, shown, clock, shutdown, &metrics).await?;
        locks_on(config, metrics, ways, opened, kept)
    } else {
        return Ok(Locking::Off);
    };
    Ok(Locking::On(Box::new(on)))
}

/// The state Secret `shown`, reached through `api`: claimed, and watched
/// from here on, a freeze shown in `metrics`.
async fn secret(
    api: Arc<dyn SecretApi>,
    shown: String,
    clock: Arc<dyn Clock>,
    shutdown: &CancellationToken,
    metrics: &Arc<Metrics>,
) -> Result<(Opened<SecretStore>, Kept)> {
    let shown = format!("Kubernetes Secret {shown}");
    let now: kubernetes::Now = Arc::new(move || clock.now());
    let opened = SecretStore::open(api, now)
        .await
        .with_context(|| format!("the server's state in the {shown}"))?;
    let (store, shutdown) = (opened.store.clone(), shutdown.clone());
    let metrics = Arc::clone(metrics);
    let watching = tokio::spawn(async move {
        let frozen = |on| metrics.nlm_locks.freeze(on);
        let lost = store.watch(frozen).await;
        error!("Locks: {lost}: this server stops");
        shutdown.cancel();
    });
    let kept = Kept {
        shown,
        descriptors_to_come: api::DESCRIPTORS,
        _watching: Some(Watching(watching)),
    };
    Ok((opened, kept))
}

/// The state directory `state_dir` of `config`, opened with `open`.
fn directory(
    config: &Config,
    state_dir: &Path,
    open: fn(&Path) -> Result<Opened<StateDir>>,
) -> Result<(Opened<StateDir>, Kept)> {
    let shown = state_dir.display();
    let dir = state_dir.canonicalize().with_context(|| {
        format!(
            "[server] state_dir {shown}: it must exist, and is never made (a mistyped path \
             would be taken for a first start)"
        )
    })?;
    for export in &config.exports {
        let BackendConfig::Local { path, .. } = &export.backend;
        let resolved = path
            .canonicalize()
            .with_context(|| format!("the path {} of export {}", path.display(), export.name))?;
        if nested(&dir, &resolved) {
            bail!(
                "[server] state_dir {shown} is {} and export {} is {}: one inside the other \
                 once resolved; the state directory is the server's own, and no client may \
                 reach it",
                dir.display(),
                export.name,
                resolved.display()
            );
        }
    }
    let kept = Kept {
        shown: format!("state directory {}", dir.display()),
        descriptors_to_come: StateDir::DESCRIPTORS_TO_COME,
        _watching: None,
    };
    Ok((open(&dir)?, kept))
}

/// The lock service on what `opened` holds, `kept` there.
fn locks_on<S: RecordStore>(
    config: &Config,
    metrics: Arc<Metrics>,
    ways: Ways,
    opened: Opened<S>,
    kept: Kept,
) -> LocksOn {
    let prober = Prober::new(
        Arc::clone(&ways.statd),
        Arc::clone(&ways.clock),
        edge::shown,
        Arc::clone(&metrics),
    )
    .naming(config.locks.notify_name.is_some());
    let granter = config.locks.tells_waiters().then(|| {
        let host_name = rustix::system::uname().nodename().to_bytes().to_vec();
        Arc::new(Granter::new(host_name, Arc::clone(&metrics)))
    });
    let offers: Arc<dyn Offers> = match &granter {
        Some(granter) => granter.clone(),
        None => Arc::new(CannotTell),
    };
    let restarted = restart(
        opened,
        Bounds::default(),
        Arc::clone(&ways.clock),
        edge::shown,
        Arc::new(prober),
        offers,
    );
    let service = Arc::new(LockService::new(Arc::clone(&restarted.books)));
    let (books, records) = (&restarted.books, &restarted.records);
    let admin = Arc::new(LockAdmin::new(Arc::clone(books), Arc::clone(records)));
    LocksOn {
        restarted,
        service,
        admin,
        kept,
        notify_name: config.locks.notify_name.clone().map(String::into_bytes),
        statd: ways.statd,
        lockd: ways.lockd,
        granter,
        clock: ways.clock,
        metrics,
    }
}

impl Locking {
    /// What startup says of the locks, one line each.
    pub fn said(&self) -> Vec<String> {
        match self {
            Locking::Off => vec![OFF.to_string()],
            Locking::On(on) => {
                let mut said = vec![format!(
                    "Locks: on, {}: a client is recorded there before its \
                     first lock, and told of a restart{}; the server calls each client's \
                     rpcbind (TCP 111), rpc.statd{}",
                    on.kept.shown,
                    match &on.notify_name {
                        Some(name) => format!(" as {}", String::from_utf8_lossy(name)),
                        None => String::new(),
                    },
                    match on.granter {
                        Some(_) => " and, when a lock it waits for comes free, lock manager",
                        None => "",
                    }
                )];
                said.extend(on.restarted.said.iter().cloned());
                said
            }
        }
    }

    /// The lock service the NLM listener decides lock calls with; `None`
    /// with locks off.
    pub fn service(&self) -> Option<Arc<LockService>> {
        match self {
            Locking::Off => None,
            Locking::On(on) => Some(Arc::clone(&on.service)),
        }
    }

    /// The locks as the admin socket lists and clears them; `None` with
    /// locks off. Weak, so that the admin context, which lives until the
    /// process ends, does not keep a state directory's `flock`.
    pub fn admin(&self) -> Option<Weak<LockAdmin>> {
        match self {
            Locking::Off => None,
            Locking::On(on) => Some(Arc::downgrade(&on.admin)),
        }
    }

    /// `server`, the NLM listener, given the lock service when locks are
    /// on; as it is (locks off) otherwise.
    pub fn with_locks(&self, server: RpcServer) -> RpcServer {
        match self.service() {
            Some(service) => server.with_locks(service),
            None => server,
        }
    }

    /// The server's UDP listeners, for the `sm-notify` of a client that
    /// restarted: the portmapper's at `portmap_at`, where it asks for the
    /// status monitor, and the monitor's at `nsm_at` (`crate::nsm`), for
    /// the hosts `exports` lists; none with locks off, where nobody has a
    /// lock such a client could have left.
    pub async fn datagrams(
        &self,
        portmap_at: &str,
        nsm_at: &str,
        registry: &Registry,
        exports: Arc<dyn Served>,
    ) -> Result<Option<Datagrams>> {
        let Locking::On(on) = self else {
            return Ok(None);
        };
        let monitor = Arc::new(Monitor::new(
            Arc::clone(&on.service),
            exports,
            on.restarted.number.nsm(),
            Arc::clone(&on.metrics),
        ));
        let listen = async |at, program, whose| {
            let (monitor, metrics) = (Arc::clone(&monitor), Arc::clone(&on.metrics));
            DatagramServer::bind(at, program, registry.clone(), monitor, metrics)
                .await
                .with_context(|| format!("{whose}, {at} over UDP, could not be listened on"))
        };
        let portmap = listen(portmap_at, PORTMAP_PROGRAM, "the portmapper's port").await?;
        let nsm = listen(nsm_at, SM_PROGRAM, "[server] nsm_port").await?;
        Ok(Some(Datagrams { portmap, nsm }))
    }

    /// The descriptors the lock service opens after startup has counted
    /// what is open, for the connection budget: a record being written,
    /// at most `StateDir::DESCRIPTORS_TO_COME`, or the requests about a
    /// Secret (`kubernetes::api::DESCRIPTORS`), and a socket for each call
    /// out, at most `reach::DESCRIPTORS`, and `grant::AT_ONCE` where
    /// waiting clients are told; none with locks off. Added to
    /// `exports`, the exports' own still to come
    /// (`MultiExportFilesystem::descriptors_to_come`): what
    /// `super::connection_budget` is given.
    pub fn descriptors_to_come(&self, exports: usize) -> usize {
        let locks = match self {
            Locking::Off => 0,
            Locking::On(on) => {
                let grants = on.granter.as_ref().map_or(0, |_| grant::AT_ONCE);
                on.kept.descriptors_to_come + reach::DESCRIPTORS + grants
            }
        };
        exports.saturating_add(locks)
    }

    /// The memory the books may hold at most, for the connection budget
    /// to keep (`super::lock_books_memory`); none with locks off.
    pub fn memory(&self) -> u64 {
        match self {
            Locking::Off => 0,
            Locking::On(_) => super::lock_books_memory(&Bounds::default()),
        }
    }

    /// The restart's notices, the calls to clients whose locks come free
    /// (`crate::nlm::grant`), the sweep and the line at the grace
    /// period's end, once the lock manager is registered in `registry`
    /// (the module's doc); with locks off, nothing. Refused, and nothing
    /// sent, before it is registered.
    pub fn start(self, registry: &Registry) -> Result<Running> {
        let Locking::On(on) = self else {
            return Ok(Running::default());
        };
        let registered = registry.getport(&mapping {
            prog: NLM_PROGRAM,
            vers: NLM_V4,
            prot: 6,
            port: 0,
        });
        if registered == 0 {
            bail!(
                "the lock manager is not registered with the portmapper: a client told of \
                 the restart now would find no lock manager to reclaim its locks at"
            );
        }
        let stop = CancellationToken::new();
        let restarted = &on.restarted;
        let (serving, served) = oneshot::channel();
        let notices = Notices {
            clients: restarted.clients.clone(),
            number: restarted.number.get(),
            notify_name: on.notify_name.clone(),
            grace: Arc::clone(&restarted.grace),
            unfrozen: restarted.books.unfrozen(),
            statd: Arc::clone(&on.statd),
            namer: edge::shown,
            metrics: Arc::clone(&on.metrics),
        };
        // Registered, and the listeners serving: the notices may go.
        let _sent = serving.send(());
        let notifier = tokio::spawn(async move {
            notify(notices, served).await;
        });
        let sweep = {
            let (records, clock, stop) = (
                Arc::clone(&restarted.records),
                Arc::clone(&on.clock),
                stop.clone(),
            );
            tokio::spawn(async move {
                let mut every = tokio::time::interval(SWEEP_EVERY);
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        _ = every.tick() => {}
                    }
                    records.sweep(clock.now()).await;
                }
            })
        };
        let grants = on.granter.clone().map(|granter| {
            // A client that waits since before the start has asked by then.
            let begin = Instant::now() + ASKS_WITHIN;
            let (books, lockd) = (Arc::clone(&restarted.books), Arc::clone(&on.lockd));
            tokio::spawn(granter.run(books, lockd, begin))
        });
        let ended = tokio::spawn(grace_ended(
            Arc::clone(&restarted.grace),
            restarted.books.unfrozen(),
            Arc::clone(&on.metrics),
            restarted.clients.len(),
        ));
        Ok(Running {
            tasks: [notifier, sweep, ended].into_iter().chain(grants).collect(),
            stop,
            kept: Some(on),
        })
    }
}

/// One line when the grace period of a start with one ends: how many of
/// the `recorded` clients were told, and what their reclaims came to
/// (checkpoint item 3).
async fn grace_ended(
    grace: Arc<GraceClock>,
    unfrozen: Unfrozen,
    metrics: Arc<Metrics>,
    recorded: usize,
) {
    if grace.kind() == Kind::None {
        return;
    }
    // The end moves, and the time to it stands still in a freeze: looked at
    // again each second at most.
    loop {
        let now = unfrozen.now();
        if !grace.in_grace(now) {
            break;
        }
        let left = grace.end().saturating_sub(now);
        tokio::time::sleep(left.min(Duration::from_secs(1))).await;
    }
    let restart = &metrics.nlm_restart;
    info!(
        "Locks: the grace period is over: {} of {recorded} recorded client(s) told, {} \
         reclaim(s) granted, {} refused",
        restart.count("notified"),
        restart.count("reclaims_granted"),
        restart.count("reclaims_refused")
    );
}

/// The UDP listeners of a server with locks on ([`Locking::datagrams`]).
pub struct Datagrams {
    pub portmap: DatagramServer,
    pub nsm: DatagramServer,
}

/// What [`Locking::start`] set going, until [`Running::stop_after`].
#[derive(Default)]
pub struct Running {
    tasks: Vec<JoinHandle<()>>,
    stop: CancellationToken,
    /// The lock service and its state, given back at `stop`.
    kept: Option<Box<LocksOn>>,
}

impl Running {
    /// `drain`, the listeners' drain at shutdown, awaited first; then the
    /// notices, the grants, the sweep and the line ended, and the lock
    /// service and the state given back (the module's doc). What `drain`
    /// came to.
    ///
    /// A listener that outlived the drain can still grant a lock: the
    /// state is then not given back, and what held it is let go when the
    /// process ends.
    pub async fn stop_after<F: std::future::Future>(mut self, drain: F) -> F::Output {
        let drained = drain.await;
        self.stop.cancel();
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks.drain(..) {
            let _ended = task.await;
        }
        if let Some(on) = self.kept.take() {
            let LocksOn {
                restarted,
                service,
                kept,
                ..
            } = *on;
            // The holder's reads go on until here, through the drain.
            drop(kept);
            if Arc::into_inner(service).is_none() {
                warn!(
                    "Locks: requests outlived the drain, and the server's state is not given \
                     back: the next server may wait before it serves"
                );
            } else if let Err(error) = restarted.records.give_back().await {
                warn!(
                    "Locks: the server's state could not be given back, and the next server \
                     may wait before it serves: {error}"
                );
            }
        }
        drained
    }
}

#[cfg(test)]
mod tests;
