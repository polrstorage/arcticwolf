//! Shared state for admin request handlers.
//!
//! Handlers read the daemon start instant (for `uptime`), the resolved
//! listening ports, the live tracing reload handle (for `log-level`), the
//! filesystem backend (for `export_count`), and the original configuration.
//! Later phases extend this struct further (Phase 6 adds the audit-log
//! writer).
//!
//! `Clone` and `Default` are deliberately *not* derived: there is no
//! meaningful `Default` for the filesystem backend or the reload handle,
//! and the context is shared by reference rather than copied. Consumers
//! share it via `Arc<AdminContext>` (see [`AdminContext::shared`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

use crate::admin::audit::AuditWriter;
#[cfg(any(test, feature = "test-util"))]
use crate::admin::audit::NoopAuditWriter;
use crate::config::Config;
use crate::fsal::MultiExportFilesystem;
use crate::metrics::Metrics;

/// Held by every [`LogFilter::set`] in the process, from the swap of the
/// filter to the end of the recomputation it triggers.
///
/// What a reload recomputes is the process's, not the filter's (see
/// [`LogFilter`]), so one lock serves every `LogFilter` there is: the
/// daemon has one, a test binary several.
static RELOADING: Mutex<()> = Mutex::new(());

/// The daemon's live tracing filter, swapped one `set` at a time.
///
/// A reload does more than swap the filter: it recomputes, from the
/// installed subscriber, state the whole process shares (the level every
/// event is first held against, and the interest cached in each callsite;
/// `tracing_core::callsite::rebuild_interest_cache`). A recomputation
/// reads the filter's level first and sets the process's last, so two
/// reloads at once, from two admin connections, could finish in the other
/// order than they swapped: the one that read the old filter put the old
/// level back last, and the daemon dropped every event the new filter
/// admits above it until the next `set`. So the reload handle is held
/// here, and [`LogFilter::set`], the only way to reload it, does so under
/// [`RELOADING`].
#[derive(Clone)]
pub struct LogFilter {
    handle: reload::Handle<EnvFilter, Registry>,
}

impl LogFilter {
    /// A filter layer starting at `filter`, an `EnvFilter` on a
    /// `Registry` as `main.rs` assembles it, to install in the subscriber,
    /// and the `LogFilter` that alone can reload it: the layer is returned
    /// as a bare `Layer`, which hands out no reload handle.
    pub fn layer(filter: EnvFilter) -> (impl Layer<Registry> + Send + Sync + 'static, Self) {
        let (layer, handle) = reload::Layer::new(filter);
        (layer, Self { handle })
    }

    /// The directive of the filter in effect.
    pub fn current(&self) -> Result<String, reload::Error> {
        self.handle.with_current(|filter| filter.to_string())
    }

    /// Puts `filter` in effect, after any `set` already under way.
    pub fn set(&self, filter: EnvFilter) -> Result<(), reload::Error> {
        // The lock guards no data, so a panic under it leaves nothing
        // half done for the next holder to see.
        let _one_at_a_time = RELOADING.lock().unwrap_or_else(PoisonError::into_inner);
        self.handle.reload(filter)
    }
}

/// Actual TCP ports the RPC services ended up listening on.
///
/// Resolved *after* `bind(2)` so that a configured port of `0` ("ask the OS
/// for any free port") is reported as the concrete port the daemon is
/// actually reachable on, not the literal `0` from the config file.
#[derive(Debug, Clone, Copy)]
pub struct ServerMetadata {
    /// Port the NFS (program 100003) service is listening on.
    pub nfs_port: u16,
    /// Port the MOUNT (program 100005) service is listening on.
    pub mount_port: u16,
    /// Port the PORTMAP (program 100000) service is listening on.
    pub portmap_port: u16,
}

/// Shared, read-only state handed to every admin command handler.
#[non_exhaustive]
pub struct AdminContext {
    /// Daemon process start instant. Used to compute `uptime_seconds`.
    pub start_time: Instant,
    /// Actual listening ports, resolved after bind.
    pub server_metadata: Arc<ServerMetadata>,
    /// The live tracing `EnvFilter`. `log-level get` reads the directive
    /// currently in effect; `log-level set` swaps it, retuning daemon
    /// verbosity without a restart. `status` also reads it so the
    /// reported `log_level` always reflects the live filter.
    pub log_filter: LogFilter,
    /// Filesystem backend. Phase 2 uses it for `export_count`; Phase 5
    /// also calls the inherent admin mutation methods
    /// (`add_export`/`remove_export`/`update_export`) on it, so the
    /// context stores the concrete `MultiExportFilesystem` rather than
    /// `Arc<dyn NfsBackend>`.
    pub filesystem: Arc<MultiExportFilesystem>,
    /// Original daemon configuration (e.g. for `bind_address`).
    pub config: Arc<Config>,
    /// Phase 6: structured audit-log destination. The admin server
    /// fire-and-forgets one event per accepted request. Wired to a
    /// `FileAuditWriter` when `[audit] enabled = true`, otherwise to the
    /// inert `NoopAuditWriter` so the dispatch path can call
    /// `context.audit.record(event)` unconditionally.
    pub audit: Arc<dyn AuditWriter>,
    /// Phase 7: operational counters shared with the RPC servers and the
    /// filesystem router. The `metrics` admin command snapshots this; the
    /// admin server also bumps the per-command counters here on every
    /// accepted request.
    pub metrics: Arc<Metrics>,
    /// The connection budget as exports are added and removed: set by
    /// `main.rs` once the budget is worked out, after the admin socket is
    /// bound (it counts that descriptor). Unset, as in tests that do not
    /// set it, exports are added and removed with no budget to keep.
    pub connection_plan: std::sync::OnceLock<crate::startup::ConnectionPlan>,
}

impl AdminContext {
    /// Assemble the context from the daemon's already-resolved startup
    /// state. `main.rs` shares the result across per-connection tasks
    /// behind the returned `Arc` (see the type-level note on why `Clone`
    /// is deliberately not derived).
    pub fn shared(
        start_time: Instant,
        server_metadata: Arc<ServerMetadata>,
        log_filter: LogFilter,
        filesystem: Arc<MultiExportFilesystem>,
        config: Arc<Config>,
        audit: Arc<dyn AuditWriter>,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            start_time,
            server_metadata,
            log_filter,
            filesystem,
            config,
            audit,
            metrics,
            connection_plan: std::sync::OnceLock::new(),
        })
    }
}

/// Per-process filter used by [`AdminContext::for_test`].
///
/// Its layer is leaked exactly once via `OnceLock` so the filter remains
/// usable for the lifetime of the test process without piling up one
/// leaked layer per `for_test` call.
#[cfg(any(test, feature = "test-util"))]
static SHARED_TEST_LOG_FILTER: std::sync::OnceLock<LogFilter> = std::sync::OnceLock::new();

/// Serializes access to the shared test filter.
///
/// `for_test` returns a guard against this mutex so tests in the same
/// binary that observe or mutate the filter state (e.g. `handle_get`
/// after `handle_set`, or `status` asserting `log_level == "info"`)
/// don't race on the shared `OnceLock` filter. Tests in different test
/// binaries get separate copies of this mutex and are isolated by
/// construction.
#[cfg(any(test, feature = "test-util"))]
static TEST_LOG_FILTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Guard returned by [`AdminContext::for_test`] that serializes test
/// access to the shared tracing filter.
///
/// Keep it alive for the entire test body — dropping it releases the
/// lock and lets another test mutate the shared filter state.
#[cfg(any(test, feature = "test-util"))]
pub type TestLogFilterGuard = std::sync::MutexGuard<'static, ()>;

#[cfg(any(test, feature = "test-util"))]
impl AdminContext {
    /// Construct a minimal `AdminContext` suitable for tests: one
    /// tempdir-backed export, fixed ports, `info` log level, and an inert
    /// [`NoopAuditWriter`]. The returned [`tempfile::TempDir`] and
    /// [`TestLogFilterGuard`] must both be kept alive for as long as the
    /// context is used — the tempdir backs the export, and the guard
    /// serializes access to the shared tracing filter (see
    /// `TEST_LOG_FILTER_LOCK`).
    ///
    /// The filter itself is shared across all `for_test` callers
    /// via a process-wide `OnceLock`; the underlying layer is leaked once
    /// per test process. The filter is reset to `info` on every call so
    /// each test sees a known starting state.
    ///
    /// Available under `#[cfg(test)]` for in-crate unit tests, or via the
    /// `test-util` feature for integration tests under `tests/`. Never
    /// shipped in release builds.
    ///
    /// Tests that need to inspect the audit stream (the Phase 6 integration
    /// suite) call [`AdminContext::for_test_with_audit`] instead so they
    /// can plug in a `FileAuditWriter` over a tempfile.
    pub fn for_test() -> (Arc<Self>, tempfile::TempDir, TestLogFilterGuard) {
        Self::for_test_with_audit(Arc::new(NoopAuditWriter))
    }

    /// Variant of [`for_test`] that lets the caller supply the audit
    /// writer. Used by Phase 6's `tests/test_admin_audit.rs` to point the
    /// context at a `FileAuditWriter` backed by a tempfile; all other
    /// callers should keep using `for_test`, which threads in a
    /// `NoopAuditWriter`.
    pub fn for_test_with_audit(
        audit: Arc<dyn AuditWriter>,
    ) -> (Arc<Self>, tempfile::TempDir, TestLogFilterGuard) {
        use crate::config::{BackendConfig, Config, ExportConfig};

        let tmp = tempfile::tempdir().expect("create tempdir for admin test context");
        let config = Config {
            exports: vec![ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: false,
                squash: Default::default(),
                anonuid: crate::config::DEFAULT_ANON_ID,
                anongid: crate::config::DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: tmp.path().to_path_buf(),
                    handles: crate::config::Handles::Kernel,
                },
            }],
            ..Config::default()
        };
        let filesystem: Arc<MultiExportFilesystem> = Arc::new(
            MultiExportFilesystem::build_from_config(
                &config.exports,
                crate::fsal::HandleKey::for_test(),
            )
            .expect("build test filesystem"),
        );
        let metadata = Arc::new(ServerMetadata {
            nfs_port: 2049,
            mount_port: 20048,
            portmap_port: 111,
        });

        // Acquire the shared-filter lock for the duration of the test.
        // Recover from poisoning so a panic in an earlier test doesn't
        // also poison every subsequent test in the same binary.
        let guard = TEST_LOG_FILTER_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        // A filter starting at `info`, attached to no subscriber. Its
        // handle only stays usable while its layer is alive; in the daemon
        // that layer lives inside the subscriber `main.rs` installs. Here
        // the layer is leaked *once per test process* via `OnceLock` to
        // give it the same process-lifetime backing. Reloading it still
        // touches process-wide tracing state: every `set` recomputes the
        // interest cache and the maximum level from whatever subscriber
        // the reloading thread sees (see `crate::test_tracing`), which is
        // why a test that installs a subscriber runs alone. Subsequent
        // `for_test` callers receive a clone of the same filter.
        let log_filter = SHARED_TEST_LOG_FILTER
            .get_or_init(|| {
                let (filter_layer, filter) = LogFilter::layer(EnvFilter::new("info"));
                std::mem::forget(filter_layer);
                filter
            })
            .clone();

        // Reset the filter to `info` so each test sees a known starting
        // state regardless of what a previous test left behind. The
        // returned guard then keeps the next `for_test` caller out until
        // this test drops its tuple.
        log_filter
            .set(EnvFilter::new("info"))
            .expect("reset shared test filter");

        let context = Self::shared(
            Instant::now(),
            metadata,
            log_filter,
            filesystem,
            Arc::new(config),
            audit,
            Arc::new(Metrics::new()),
        );
        (context, tmp, guard)
    }
}
