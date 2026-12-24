#[cfg(not(target_os = "linux"))]
compile_error!("Arctic Wolf NFS server only supports Linux");

use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use arcticwolf::admin;
use arcticwolf::config::{self, Config};
use arcticwolf::fsal;
use arcticwolf::logging::{EXIT_WAIT, Log};
use arcticwolf::metrics::Metrics;
use arcticwolf::portmap;
use arcticwolf::protocol::v3::nsm::{SM_PROGRAM, SM_VERSION};
use arcticwolf::protocol::v3::portmap::mapping;
use arcticwolf::rpc;
use arcticwolf::shutdown::{self, Signal};
use arcticwolf::startup::locks::Datagrams;

/// Portmapper port is fixed at 111 per RFC 1833
const PORTMAP_PORT: u16 = arcticwolf::config::PORTMAP_PORT;

/// Register all RPC services in the portmapper registry
///
/// This makes services discoverable via PMAPPROC_GETPORT queries.
fn register_services(
    registry: &portmap::Registry,
    portmap_port: u32,
    mount_port: u32,
    nfs_port: u32,
    nlm_port: u32,
    nsm_port: Option<u16>,
) {
    const IPPROTO_TCP: u32 = 6;
    const IPPROTO_UDP: u32 = 17;

    println!("Registering services:");

    // Register Portmapper itself (program 100000)
    let portmap_tcp = mapping {
        prog: 100000, // PORTMAP
        vers: 2,      // Version 2
        prot: IPPROTO_TCP,
        port: portmap_port,
    };
    registry.set(&portmap_tcp);
    println!("  Portmapper v2 (TCP) on port {}", portmap_port);

    // Register MOUNT protocol (program 100005)
    let mount_tcp = mapping {
        prog: 100005, // MOUNT
        vers: 3,      // MOUNTv3
        prot: IPPROTO_TCP,
        port: mount_port,
    };
    registry.set(&mount_tcp);
    println!("  MOUNT v3 (TCP) on port {}", mount_port);

    // Register NFS protocol (program 100003)
    let nfs_tcp = mapping {
        prog: 100003, // NFS
        vers: 3,      // NFSv3
        prot: IPPROTO_TCP,
        port: nfs_port,
    };
    registry.set(&nfs_tcp);
    println!("  NFS v3 (TCP) on port {}", nfs_port);

    // NLM (program 100021), version 4: locks between clients with a
    // state directory (`arcticwolf::startup::locks`); without one, every
    // request for a lock is answered "no locks available"
    // (`arcticwolf::nlm`), which a client turns into ENOLCK at once.
    let nlm_tcp = mapping {
        prog: arcticwolf::nlm::NLM_PROGRAM,
        vers: arcticwolf::nlm::NLM_V4,
        prot: IPPROTO_TCP,
        port: nlm_port,
    };
    registry.set(&nlm_tcp);
    // Whether it grants locks is said once, with the locks' own lines.
    println!("  NLM v4 (TCP) on port {nlm_port}");
    // NSM (program 100024), over UDP and with locks on alone: where a
    // client that restarted says so (`arcticwolf::nsm`).
    if let Some(port) = nsm_port {
        registry.set(&mapping {
            prog: SM_PROGRAM,
            vers: SM_VERSION,
            prot: IPPROTO_UDP,
            port: port.into(),
        });
        println!("  NSM v1 (UDP) on port {port}");
    }

    println!();
}

/// Build the admin server future based on `[admin]` config.
///
/// When `enabled = false`, returns a future that simply waits for the
/// shutdown token and then resolves `Ok(())`. (A `pending()` here would
/// never resolve, forcing the whole-daemon drain to always hit its timeout
/// when admin is disabled.) When enabled, binds the socket eagerly so any
/// setup failure (missing parent dir, EACCES, stale non-socket at the path)
/// returns from `main()` with a clear error instead of being deferred, then
/// serves until the token is cancelled.
///
/// The future is boxed `+ Send` so the caller can `tokio::spawn` it
/// alongside the RPC server tasks.
fn build_admin_future(
    admin: &config::AdminConfig,
    context: Arc<admin::AdminContext>,
    shutdown: CancellationToken,
    in_flight: Arc<shutdown::InFlight>,
) -> Result<std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>> {
    if !admin.enabled {
        return Ok(Box::pin(async move {
            shutdown.cancelled().await;
            Ok(())
        }));
    }

    println!("Admin server:");
    println!("  Socket: {}", admin.socket_path.display());
    println!("  Mode: {:o}", admin.socket_mode);
    println!();

    let listener = admin::server::bind_admin_socket(&admin.socket_path, admin.socket_mode)?;
    let socket_path = admin.socket_path.clone();
    Ok(Box::pin(admin::serve_with_shutdown(
        listener,
        socket_path,
        context,
        shutdown,
        in_flight,
    )))
}

/// What the configuration sets of the connection budget.
fn configured(config: &Config) -> arcticwolf::startup::Configured {
    arcticwolf::startup::Configured {
        connections: config.server.max_connections,
        shared: config.server.max_shared_requests,
    }
}

fn main() -> Result<()> {
    // No umask, before anything is created or served, and never set again:
    // see `startup::clear_umask`.
    arcticwolf::startup::clear_umask();

    // The allocator told its arenas now, rather than ask for them with a
    // file while requests are served: see `startup::settle_arenas`.
    if let Some(warning) = arcticwolf::startup::settle_arenas() {
        eprintln!("Warning: {warning}");
    }

    // Capture the process start instant up front so the admin `status`
    // command can report an accurate uptime.
    let process_start_instant = std::time::Instant::now();

    // Load configuration first (before tracing init). Wrapped in an `Arc`
    // so it can be shared with the admin context without a deep copy.
    let config = Arc::new(Config::load()?);

    // The single in-memory metrics registry, made before the runtime,
    // which counts the backend's calls on its workers in it, and shared
    // (by `Arc` clone) with every RPC server and the admin context.
    // Per-export counters live on each `ExportEntry` inside the filesystem
    // router, so they are not threaded through here.
    let metrics = Arc::new(Metrics::new());

    // The log, which nothing that logs waits for (`logging`). As `main`
    // ends, with an error or without, its last lines are waited for once
    // the runtime is gone.
    let (log, _flushed) = Log::to_stdout(Arc::clone(&metrics.log_lines_lost_total))
        .context("starting the log's thread")?;

    // The runtime, made in one place (`fsal::local::daemon_runtime`): as
    // `#[tokio::main]` makes it, with the door of the backend's read-only
    // calls open on its workers and the watch of the sockets handed over
    // before a worker runs one; workers and places from the CPUs this
    // process may use; and for the threads it may have for blocking calls
    // a thread for every request the budget can permit
    // (`startup::blocking_threads`), in place of tokio's 512 whatever the
    // budget.
    let threads = arcticwolf::startup::blocking_threads_at_most(configured(&config));
    let cpus = match std::thread::available_parallelism() {
        Ok(cpus) => cpus.get(),
        Err(error) => {
            eprintln!(
                "Warning: the CPUs this process may use could not be read ({error}); \
                 the runtime is made as for one"
            );
            1
        }
    };
    let worker_calls = Arc::clone(&metrics.worker_calls);
    fsal::local::daemon_runtime(cpus, threads, worker_calls)
        .context("starting the runtime")?
        .block_on(serve(config, process_start_instant, metrics, log))
}

/// Everything the daemon does once its configuration is loaded and its
/// runtime runs: startup, serving, and the drain at shutdown.
async fn serve(
    config: Arc<Config>,
    process_start_instant: std::time::Instant,
    metrics: Arc<Metrics>,
    log: Arc<Log>,
) -> Result<()> {
    // Every object made through NFS is made as the caller that asked for
    // it, and an owner a client sets is set with chown(2): both take root
    // (CAP_SETUID and CAP_SETGID for the first, CAP_CHOWN for the second).
    // Say so up front: a server that cannot act as its clients serves no
    // export, and is told why when its exports are built.
    let euid = nix::unistd::geteuid().as_raw();
    if euid != 0 {
        eprintln!(
            "Warning: running as uid {euid}, not root: the server makes each new object as \
             the client that asked for it and sets the owners clients ask for, which takes root"
        );
    }

    // Initialize tracing with the configured log filter.
    // Priority: config file -> RUST_LOG env -> "info".
    //
    // The filter is an `EnvFilter` wrapped in a `reload::Layer` so the admin
    // `log-level` commands can swap it at runtime; `log_filter`, the only
    // thing that can reload it, is threaded into the `AdminContext` below.
    // The `EnvFilter` layer filters globally for the registry, so the `fmt`
    // layer only sees events that pass it.
    //
    // One race is left, in `tracing` itself: a callsite reached for the
    // first time computes its cached interest from the filter it reads, and
    // stores it after; a `log-level set` that swaps the filter and
    // recomputes every callsite in between is overwritten by the older
    // answer, and that callsite stays as the old filter had it until the
    // next `set` (tracing-core `DefaultCallsite::register` against
    // `rebuild_interest_cache`). A callsite is only reached, and its stale
    // answer only matters, while the level every event is first held
    // against admits its level, and a `set` moves that level after its
    // recomputation. So it takes a thread preempted between reading the
    // filter and storing, and per-target directives in the old or the new
    // filter: the old one admitting the callsite's level for some target
    // (`info,arcticwolf::nfs=debug`, then `debug`: a debug callsite
    // elsewhere stays "never", fewer lines than asked), or the new one
    // keeping that level admitted (`debug`, then `info,arcticwolf::nfs=
    // debug`: a debug callsite elsewhere stays "always", more). Our filter
    // can have such directives: `logging.level`, `RUST_LOG` and `log-level
    // set` all take `target=level`. It would be closed by a top layer whose
    // `register_callsite` answers `Interest::sometimes()`, which makes the
    // stack cache nothing (`Layered::pick_interest`) and asks the filter's
    // `enabled` on every event instead.
    let log_filter_str = config.logging.effective_level();
    let env_filter = match EnvFilter::try_new(&log_filter_str) {
        Ok(filter) => filter,
        Err(err) => {
            eprintln!(
                "Warning: invalid log filter '{log_filter_str}': {err}; falling back to 'info'"
            );
            EnvFilter::new("info")
        }
    };
    // The directive that actually took effect — captured here because
    // `env_filter` is moved into the reload layer on the next line. The
    // startup banner surfaces it to operators; the admin `status` command
    // reads the live value through `log_filter` instead.
    let effective_log_filter = env_filter.to_string();
    let (filter_layer, log_filter) = admin::LogFilter::layer(env_filter);
    tracing_subscriber::registry()
        .with(filter_layer)
        .with(tracing_subscriber::fmt::layer().with_writer(Arc::clone(&log)))
        .init();

    // === Graceful shutdown wiring (issue #25 Phase 8) ===
    //
    // Install the signal handlers as early as possible — immediately after
    // tracing init (so the watch task's `tracing::info!` isn't dropped, per
    // the logging-order rule) and *before* any side-effecting init (FSAL
    // build, port binds, audit-file open, admin-socket bind). A SIGTERM that
    // arrives during init must be caught and turned into a clean shutdown
    // rather than killing the process with the default action — which would
    // leave half-bound listeners and possibly an orphaned admin socket file
    // behind. (Fix 3)
    //
    // We deliberately do *not* try to abort init when a signal lands mid-init
    // (but for the claim of the server's state, below, which may wait): init
    // runs to completion, the five server tasks are spawned as usual, and
    // each one observes the already-cancelled token on its first select! and
    // breaks out of its accept loop before taking a single connection. The
    // drain then joins them immediately (0 in-flight), and the normal
    // audit-flush + socket-cleanup tail runs. Because that tail only runs after
    // init has finished, `audit` always exists by the time we touch it — there
    // is no early-exit path that could reach cleanup before `audit` is built,
    // so no guarding is required.
    //
    // A single `CancellationToken` fans the signal out to all five accept
    // loops. We chose `tokio_util::sync::CancellationToken` over a
    // `tokio::sync::watch`: it is already on the dependency tree, its
    // `cancelled()` future is exactly the shape each accept loop's
    // `tokio::select!` arm wants, and `cancel()` is idempotent and broadcast
    // to every clone — no `*borrow()`/`changed()` dance.
    //
    // Flow: the first SIGTERM/SIGINT cancels the token, so every server stops
    // accepting and drains its in-flight tasks (bounded by `[shutdown]
    // drain_timeout_seconds`); then the audit writer is flushed and the admin
    // socket file removed; finally the process exits 0. A *second* signal while
    // draining escalates to an immediate `std::process::exit` with the
    // conventional `128 + signum` code (130 for SIGINT, 143 for SIGTERM).
    let shutdown_token = CancellationToken::new();

    // Install the signal handlers up front so a `signal()` failure is a clear
    // startup error (propagated via `?`) rather than a silent drop inside a
    // spawned task.
    let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("install SIGINT handler")?;
    {
        let shutdown_token = shutdown_token.clone();
        tokio::spawn(async move {
            // First signal: begin graceful shutdown.
            tokio::select! {
                _ = sigterm.recv() => tracing::info!("received SIGTERM, beginning graceful shutdown"),
                _ = sigint.recv() => tracing::info!("received SIGINT, beginning graceful shutdown"),
            }
            shutdown_token.cancel();
            // Second signal: abandon the drain and exit immediately, but
            // for the log's last lines (`EXIT_WAIT` at the most), which
            // `process::exit` would not wait for. This
            // `process::exit` is why the escalation path can't be unit-tested
            // in-process (see `arcticwolf::shutdown` tests, which cover the
            // pure exit-code mapping instead).
            tokio::select! {
                _ = sigterm.recv() => {
                    tracing::warn!("second signal (SIGTERM) during drain, exiting immediately");
                    log.flush(EXIT_WAIT);
                    std::process::exit(Signal::Terminate.escalation_exit_code());
                }
                _ = sigint.recv() => {
                    tracing::warn!("second signal (SIGINT) during drain, exiting immediately");
                    log.flush(EXIT_WAIT);
                    std::process::exit(Signal::Interrupt.escalation_exit_code());
                }
            }
        });
    }

    // Process-wide in-flight handler counter, shared by all five servers so
    // the drain-timeout warn can report the aggregate still-running count.
    // (Fix 9)
    let in_flight = Arc::new(shutdown::InFlight::new());

    println!("Arctic Wolf NFS Server");
    println!("======================");
    println!("Configuration:");
    println!("  Bind address: {}", config.server.bind_address);
    println!("  Portmap port: {}", PORTMAP_PORT);
    println!(
        "  Mount port: {}",
        if config.server.mount_port == 0 {
            "dynamic".to_string()
        } else {
            config.server.mount_port.to_string()
        }
    );
    println!("  NFS port: {}", config.server.nfs_port);
    println!(
        "  NLM port: {}",
        if config.server.nlm_port == 0 {
            "dynamic".to_string()
        } else {
            config.server.nlm_port.to_string()
        }
    );
    println!("  Log level: {}", effective_log_filter);
    println!();

    // Initialize FSAL (File System Abstraction Layer).
    //
    // MultiExportFilesystem owns one backend per configured export and
    // routes operations by the uid prefix in each file handle. MOUNT MNT
    // resolves the client-supplied dirpath against `ExportRegistry`; NFS
    // still consumes the wrapper as `&dyn Filesystem`.
    println!("Initializing FSAL:");

    // The concrete `MultiExportFilesystem` is shared with both the RPC
    // servers (as `Arc<dyn NfsBackend>`) and the admin context (as the
    // concrete type, so admin handlers can call the inherent mutators).
    // The handle key is read, and every export built, in the library
    // (`arcticwolf::startup`), which says what to print of them.
    let started = arcticwolf::startup::exports(&config)?;
    let multi_export = started.filesystem;
    let filesystem: Arc<dyn fsal::multi_export::Served> = multi_export.clone();

    for line in &started.said {
        println!("{line}");
    }
    for warning in &started.warnings {
        eprintln!("{warning}");
    }
    println!();

    // The locks, before any listener is bound: with `[server] state_dir`,
    // the state directory opened (its `flock` taken, the server's number
    // synced) and the books made from it; with `state_secret`, the Secret
    // claimed; without either, locks off. Said here, one line each
    // (`startup::locks`). The one step of init that may wait long (for the
    // Kubernetes API, or for the server before this one to stop), so the
    // one a signal ends: nothing is bound yet, and nothing is there to
    // clean up.
    let locking = arcticwolf::startup::locks::locking(&config, metrics.clone(), &shutdown_token);
    let Some(locking) = shutdown_token.run_until_cancelled(locking).await else {
        tracing::info!("shutdown before anything was served");
        return Ok(());
    };
    let locking = locking?;
    for line in locking.said() {
        println!("{line}");
    }
    println!();

    // Create portmapper registry
    let registry = portmap::Registry::new();

    // Bind each service to its own port
    let portmap_server = rpc::server::RpcServer::bind(
        &config.bind_addr_for(PORTMAP_PORT),
        registry.clone(),
        filesystem.clone(),
        vec![100000], // PORTMAP only
        metrics.clone(),
    )
    .await
    .with_context(|| format!("the portmapper's port, {PORTMAP_PORT}, could not be listened on"))?;

    let mount_server = rpc::server::RpcServer::bind(
        &config.bind_addr_for(config.server.mount_port),
        registry.clone(),
        filesystem.clone(),
        vec![100005], // MOUNT only
        metrics.clone(),
    )
    .await
    .with_context(|| {
        format!(
            "[server] mount_port = {} could not be listened on",
            config.server.mount_port
        )
    })?;

    // Get the actual mount port (may be dynamically assigned)
    let actual_mount_port = mount_server.local_port()? as u32;

    let nfs_server = rpc::server::RpcServer::bind(
        &config.bind_addr_for(config.server.nfs_port),
        registry.clone(),
        filesystem.clone(),
        vec![100003], // NFS only
        metrics.clone(),
    )
    .await
    .with_context(|| {
        format!(
            "[server] nfs_port = {} could not be listened on",
            config.server.nfs_port
        )
    })?;

    // The lock manager, on a listener of its own: its connections are
    // served one request at a time, in order (the design, section 3), its
    // lock calls decided by the lock service when locks are on.
    let nlm_server = rpc::server::RpcServer::bind(
        &config.bind_addr_for(config.server.nlm_port),
        registry.clone(),
        filesystem.clone(),
        vec![arcticwolf::nlm::NLM_PROGRAM], // NLM only
        metrics.clone(),
    )
    .await
    .with_context(|| {
        format!(
            "[server] nlm_port = {} could not be listened on",
            config.server.nlm_port
        )
    })?;
    let nlm_server = locking.with_locks(nlm_server);
    let actual_nlm_port = nlm_server.local_port()? as u32;

    // The UDP listeners of a server with locks on: a client that
    // restarted asks the portmapper for the status monitor, and tells it.
    let datagrams = locking
        .datagrams(
            &config.bind_addr_for(PORTMAP_PORT),
            &config.bind_addr_for(config.server.nsm_port()),
            &registry,
            filesystem.clone(),
        )
        .await?;
    let nsm_port = datagrams.as_ref().map(|d| d.nsm.local_port()).transpose()?;

    // Register services with their actual ports
    register_services(
        &registry,
        PORTMAP_PORT as u32,
        actual_mount_port,
        config.server.nfs_port as u32,
        actual_nlm_port,
        nsm_port,
    );

    // Admin Unix-domain-socket server (issue #25).
    //
    // When `[admin] enabled = false` (the default) we deliberately do not
    // bind a socket or spawn any task — `admin_future` becomes a
    // never-resolving sentinel so it's selectable with the other servers
    // but never wakes the select!.
    //
    // The admin `status` command reports the *actual* listening ports, so
    // they are read back from the bound listeners here — a configured port
    // of 0 means the OS picked one.
    let server_metadata = Arc::new(admin::ServerMetadata {
        nfs_port: nfs_server.local_port()?,
        mount_port: mount_server.local_port()?,
        portmap_port: portmap_server.local_port()?,
    });

    // Phase 6: build the audit writer based on `[audit]` config. When
    // disabled (the default) we get a `NoopAuditWriter` so the dispatch
    // path can `record(event)` without branching on whether audit is on.
    // When enabled, opening the file fails fast — the daemon refuses to
    // start with audit configured but unwritable.
    let audit_writer: Arc<dyn admin::AuditWriter> = if config.audit.enabled {
        let path = config
            .audit
            .path
            .as_ref()
            .context("audit.enabled is true but audit.path is not set")?;
        println!("Audit log:");
        println!("  Path: {}", path.display());
        println!();
        Arc::new(admin::FileAuditWriter::open(path)?)
    } else {
        Arc::new(admin::NoopAuditWriter)
    };
    // Keep a clone for the shutdown flush. The other clone is moved into the
    // admin context below; on shutdown `shutdown()` closes the channel and
    // joins the writer task regardless of how many `Arc` clones remain (see
    // `FileAuditWriter::shutdown`).
    let audit_for_shutdown = audit_writer.clone();

    // The admin context shares the daemon's single `MultiExportFilesystem`
    // instance with the RPC servers, so the admin `status` command and the
    // NFS path always observe the same set of exports.
    let admin_context = admin::AdminContext::shared(
        process_start_instant,
        server_metadata,
        log_filter,
        multi_export.clone(),
        config.clone(),
        audit_writer,
        metrics.clone(),
    );

    if let Some(locks) = locking.admin()
        && admin_context.locks.set(locks).is_err()
    {
        anyhow::bail!("the admin context's locks were set twice");
    }

    // The admin socket is bound here, before the connection budget counts
    // what startup has opened.
    let admin_future = build_admin_future(
        &config.admin,
        admin_context.clone(),
        shutdown_token.clone(),
        in_flight.clone(),
    )?;

    // What clients write and never commit, and files nobody uses any
    // more, are seen to by a sweep of the files kept open, until shutdown.
    {
        let (exports, shutdown) = (multi_export.clone(), shutdown_token.clone());
        tokio::spawn(async move {
            exports
                .keep_open_files_swept(async move { shutdown.cancelled().await })
                .await;
        });
    }

    // How many connections the four listeners may hold together, and how
    // many requests they may have in flight beyond one each: the smaller
    // of what the descriptor limit (raised to its hard value) leaves
    // beside what the backend needs and what the memory the process may
    // use allows, or `[server] max_connections` and
    // `max_shared_requests`; worked out now that everything startup opens
    // is open (listeners, exports, audit log, admin socket, the state
    // directory), with what the lock service opens later (its records
    // being written, its calls out) and the memory of its books kept.
    // Too few stops the server here, saying why.
    let (budget, warnings) = arcticwolf::startup::connection_budget(
        configured(&config),
        locking.descriptors_to_come(multi_export.descriptors_to_come()),
        multi_export.open_files(),
        locking.memory(),
    )?;
    for warning in warnings {
        eprintln!("Warning: {warning}");
    }
    println!("Connections: {budget}");
    println!("Reply cache: {}", arcticwolf::startup::reply_cache());
    // What the kernel may hold in the connections' socket buffers is not
    // in the budget: said beside it, and warned of when the two together
    // are more than the memory (`startup::Budget::sockets_warning`).
    let socket_buffers = arcticwolf::startup::socket_buffers();
    println!("Socket buffers: {}", budget.sockets(socket_buffers));
    if let Some(warning) = budget.sockets_warning(socket_buffers) {
        eprintln!("Warning: {warning}");
    }
    let connections = Arc::new(rpc::connections::ConnectionBudget::with_shared(
        budget.connections,
        budget.shared,
    ));
    // An export added at run time holds its descriptors more
    // (`fsal::local::DESCRIPTORS_PER_EXPORT`), one removed as many fewer:
    // the admin commands work the budget out again.
    let exports_at_start = config.exports.len();
    let plan =
        arcticwolf::startup::ConnectionPlan::new(budget, exports_at_start, connections.clone());
    if admin_context.connection_plan.set(plan).is_err() {
        anyhow::bail!("the connection plan was set twice");
    }
    let budget = connections;

    // Every RPC listener is given the one budget and spawned here, from
    // this one list: a listener bound above and left out of it is not
    // served at all (CI's `rpcinfo -t` and lock checks then fail), so none
    // can be served outside the budget. Each holds a clone of the
    // shutdown token (set up early, above) and the shared in-flight
    // counter. If a signal already fired during init the token is
    // cancelled, so each server breaks out of its accept loop on the
    // first select! without taking a connection.
    let rpc_servers = [
        ("portmap", portmap_server),
        ("mount", mount_server),
        ("nfs", nfs_server),
        ("nlm", nlm_server),
    ];
    let mut handles: Vec<(&str, tokio::task::JoinHandle<Result<()>>)> = rpc_servers
        .into_iter()
        .map(|(label, server)| {
            let server = server.with_budget(budget.clone());
            let token = shutdown_token.clone();
            let in_flight = in_flight.clone();
            let serving = tokio::spawn(async move { server.serve(token, in_flight).await });
            (label, serving)
        })
        .collect();
    // A datagram is no connection: the budget has nothing to count.
    if let Some(Datagrams { portmap, nsm }) = datagrams {
        for (label, server) in [("portmap over UDP", portmap), ("nsm", nsm)] {
            let serving = server.serve(shutdown_token.clone(), in_flight.clone());
            handles.push((label, tokio::spawn(serving)));
        }
    }
    handles.push(("admin", tokio::spawn(admin_future)));

    // The listeners serve and the lock manager is registered: the
    // restart's notices may go (a client reclaims at once), and the idle
    // records are swept every minute (`startup::locks::Locking::start`).
    let locks_running = locking.start(&registry)?;

    // Block until the shutdown signal fires (the signal task cancels the
    // token), or this server is no longer the holder of its state Secret
    // (`startup::locks` cancels it, having said why). Until then every
    // server is busy in its own task.
    shutdown_token.cancelled().await;
    let drain_start_instant = Instant::now();
    tracing::info!("shutting down, draining in-flight requests");

    // Drain every server, bounded by the configured timeout. The wait
    // collects each server's exit status; errors are logged (not
    // propagated) because we're already shutting down and want the other
    // servers to finish regardless. If the timeout fires, `drain` is dropped
    // — detaching (not aborting) the still-running tasks — and the daemon
    // exits anyway with status 0.
    let drain_timeout = Duration::from_secs(config.shutdown.drain_timeout_seconds);
    let drain = async {
        // The tasks run side by side; they are only waited for in turn.
        for (label, handle) in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(
                        server = label,
                        "server exited with error during shutdown: {err:#}"
                    )
                }
                Err(join_err) => {
                    tracing::warn!(
                        server = label,
                        "server task panicked during shutdown: {join_err}"
                    )
                }
            }
        }
    };
    // Once the drain is over and no lock call is decided any more, the
    // notices and the sweep end and the state is given back: a directory's
    // `flock` let go once no listener's task holds the lock service, a
    // Secret marked given back.
    let drain = shutdown::drain_with_timeout(drain, drain_timeout, &in_flight);
    let _ = locks_running.stop_after(drain).await;

    // What clients wrote UNSTABLE and have not committed is synced, in
    // what is left of the drain's time. Nothing a client was told depends
    // on it: the server answers another write verifier when it starts
    // again, and its clients write again what they had not committed.
    let left = drain_timeout.saturating_sub(drain_start_instant.elapsed());
    match tokio::time::timeout(left, multi_export.sync_open_files()).await {
        Ok(Ok(0)) => {}
        Ok(Ok(failed)) => tracing::warn!("{failed} files with unsynced data could not be synced"),
        Ok(Err(error)) => tracing::warn!("files with unsynced data were not synced: {error:#}"),
        Err(_) => {
            tracing::warn!("files with unsynced data were not all synced within the drain timeout")
        }
    }

    // Flush the audit writer: closes its channel and joins the writer task so
    // every queued event reaches disk. A no-op for the `NoopAuditWriter`.
    audit_for_shutdown.shutdown().await;

    // Fallback admin-socket cleanup. `serve_with_shutdown` already removes
    // the socket on a clean drain; this covers the timeout path where that
    // task may not have returned. Best-effort — the file is usually gone.
    if config.admin.enabled {
        let _ = std::fs::remove_file(&config.admin.socket_path);
    }

    tracing::info!(
        total_ms = drain_start_instant.elapsed().as_millis(),
        "shutdown complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every listener is registered with the portmapper, at the port it
    /// was given, over TCP: a client finds the lock manager (100021,
    /// version 4) where it listens, as it finds NFS and MOUNT. The status
    /// monitor (100024) is there over UDP alone, with locks on alone: a
    /// GETPORT for it is answered 0 otherwise.
    #[test]
    fn every_listener_is_registered_with_the_portmapper() {
        let registry = portmap::Registry::new();
        register_services(&registry, 111, 20048, 2049, 4045, None);
        let over = |prot, prog, vers| {
            registry.getport(&mapping {
                prog,
                vers,
                prot,
                port: 0,
            })
        };
        let port = |prog, vers| over(6, prog, vers);
        assert_eq!(port(100000, 2), 111);
        assert_eq!(port(100005, 3), 20048);
        assert_eq!(port(100003, 3), 2049);
        assert_eq!(port(100021, 4), 4045);
        assert_eq!((port(100024, 1), over(17, 100024, 1)), (0, 0));
        register_services(&registry, 111, 20048, 2049, 4045, Some(4046));
        assert_eq!((port(100024, 1), over(17, 100024, 1)), (0, 4046));
    }
}
