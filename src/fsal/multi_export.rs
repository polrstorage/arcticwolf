// Multi-export filesystem router
//
// Owns one `LocalFilesystem` per configured export and routes every
// `Filesystem` operation to the inner backend identified by the export uid
// embedded in the file handle prefix (see `fsal::handle`).
//
// MOUNT consumes this type via `ExportRegistry`; the NFS dispatcher consumes
// it via the `NfsBackend` super-trait, which combines `Filesystem` and
// `ExportRegistry` (see #26).
//
// Live state lives behind `ArcSwap<ExportsSnapshot>` so the admin path
// (add/remove/update_export, wired up by issue #25 Phase 5) can replace the
// snapshot atomically while NFS RPCs are in flight. The contract every trait
// method below upholds is: `load()` the snapshot, clone the inner
// `Arc<LocalFilesystem>` out, drop the snapshot guard, and only then
// `.await`. No `Guard` ever crosses an await point.

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use crate::clients::{Access, Client, ClientList, Refusal};
use crate::config::{BackendConfig as ConfigBackend, ExportConfig, Handles};
use crate::metrics::{ExportMetrics, ExportMetricsSnapshot};

use super::handle::{FileHandle, FileHandleExt, HandleError};
use super::local::{HandleKey, LocalFilesystem, Shared};
use super::locks::{LockObject, Locking};
use super::name::{EntryName, LinkText, LookupName};
use tracing::debug;

use super::{
    Around, Changed, Checked, CreateHow, DirCookie, DirSink, Durable, ExportInfo, ExportRegistry,
    FileAttributes, FileType, Filesystem, FsStats, Gate, Linked, Listing, Made, ReadRange,
    RenameEnd, Renamed, SetAttributes, SquashPolicy, Stopped, StoppedAt, Subject, Unmountable,
    Verifier, WriteAt, Written, by_parts,
};

/// Normalize and validate an export name.
///
/// Shared by [`MultiExportFilesystem::add_export`] and
/// [`crate::config::Config::validate`] so admin input and config-file input
/// are held to the exact same rules. Both call sites previously only checked
/// `starts_with('/')`, which let `..`/`//`/trailing-slash forms through —
/// harmless in the static config case but dangerous on the admin path, where
/// the input is more hostile.
///
/// Rules:
/// - empty is rejected
/// - must start with `/`
/// - rejects `..` as a path component (anywhere)
/// - rejects `//` (repeated slashes)
/// - rejects trailing `/` unless the name is exactly `/`
pub(crate) fn validate_export_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("invalid export name '': must not be empty");
    }
    if !name.starts_with('/') {
        bail!("invalid export name '{name}': must start with '/' (e.g. '/data')");
    }
    if name.contains("//") {
        bail!("invalid export name '{name}': must not contain '//'");
    }
    if name.len() > 1 && name.ends_with('/') {
        bail!("invalid export name '{name}': must not end with '/'");
    }
    for component in name.split('/') {
        if component == ".." {
            bail!("invalid export name '{name}': must not contain '..'");
        }
    }
    Ok(())
}

/// Validate the input-only invariants both `add_export` and `dry_run_add`
/// enforce *before* consulting the live snapshot: name shape, non-zero
/// uid, backend-specific path rules. Snapshot-relative checks (duplicate
/// name/uid, retired uid) live in the callers because they need the
/// already-loaded snapshot.
fn validate_input_invariants(config: &ExportConfig) -> Result<()> {
    validate_export_name(&config.name)?;
    config.access()?;
    if config.uid == 0 {
        bail!(
            "Export '{}' has uid 0; uid must be a non-zero u32",
            config.name
        );
    }
    match &config.backend {
        ConfigBackend::Local { path, .. } => {
            if !path.is_absolute() {
                bail!(
                    "Export '{}' local backend path '{}' must be absolute",
                    config.name,
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// Construct the backend `LocalFilesystem` for `config`. Used by both
/// `add_export` (which stores the result in the new snapshot) and
/// `dry_run_add` (which drops it immediately) so both paths agree on
/// whether a given input *can* initialize a backend.
///
/// Building one runs the startup check of its handles (the export root
/// named by its kernel handle and opened again by it), so the dry-run
/// catches what a real `add` would fail at: a path that does not exist or
/// is no directory, a filesystem that cannot decode handles, a daemon
/// without the capability. Its handles are signed with `key`, the
/// server's one setting.
fn build_backend(
    config: &ExportConfig,
    key: &HandleKey,
    shared: &Shared,
) -> Result<LocalFilesystem> {
    match &config.backend {
        ConfigBackend::Local {
            path,
            handles: Handles::Kernel,
        } => LocalFilesystem::sharing(path, config.uid, key.clone(), shared).with_context(|| {
            format!(
                "Failed to initialize local backend for export '{}' at {:?}",
                config.name, path
            )
        }),
    }
}

/// That the export `name`, served by `fs`, reports no `fsid` another
/// export of `others` (each by its name) reports for another space of
/// inode numbers ([`LocalFilesystem::one_fsid_for_two`]): a volume and its
/// block-level copy, which a client would take for one filesystem. The
/// one place this is decided: refused, at startup and when an export is
/// added, with both exports named and the remedy.
fn refuse_one_fsid<'a>(
    name: &str,
    fs: &LocalFilesystem,
    others: impl IntoIterator<Item = (&'a str, &'a LocalFilesystem)>,
) -> Result<()> {
    for (other, other_fs) in others {
        if let Some(fsid) = fs.one_fsid_for_two(other_fs) {
            bail!(
                "The exports '{other}' and '{name}' cannot both be served: they are on two \
                 filesystems with one identity, so both would report the fsid \
                 {:016x}:{:016x} and a client would take the files of one for the other's. \
                 One is a block-level copy of the other (a disk snapshot, dd), which keeps \
                 its UUID. Give the copy a UUID of its own, unmounted: `tune2fs -U random \
                 <device>` for ext4, `xfs_admin -U generate <device>` for XFS",
                fsid.major,
                fsid.minor
            );
        }
    }
    Ok(())
}

/// Internal record for one configured export.
///
/// `Clone` so `add_export`/`remove_export`/`update_export` can build a fresh
/// snapshot from the current one with `HashMap::clone()` (which moves each
/// entry through `Clone`); cloning an `ExportEntry` only clones the inner
/// `Arc<LocalFilesystem>` and `Arc<ExportMetrics>` (cheap refcount bumps), it
/// does not duplicate the backend's handle scheme state. The
/// `Arc<ExportMetrics>` being shared rather than deep-copied is load-bearing:
/// it is why per-export counters survive an `update_export` rebuild (the same
/// allocation is carried into the new snapshot) yet reset on `remove_export`
/// (the entry, and its last `Arc`, are dropped — see [`crate::metrics`]).
#[derive(Clone)]
struct ExportEntry {
    name: String,
    read_only: bool,
    squash: SquashPolicy,
    /// Which hosts may use the export, from which ports
    /// (`crate::clients`).
    access: Access,
    /// Short discriminator for the active backend variant (`"local"`).
    /// Reported in the `exports list` admin response so operators can see
    /// which FSAL each export is using without consulting the config.
    fsal: &'static str,
    /// Concrete backend so the wrapper can call the inherent
    /// `LocalFilesystem::root_file_handle()` without going through an
    /// `async fn` trait dispatch.
    fs: Arc<LocalFilesystem>,
    /// Per-export operational counters (Phase 7). Behind an `Arc` so a
    /// snapshot rebuild that doesn't touch this export carries the same
    /// counters forward (see the `Clone` note above).
    metrics: Arc<ExportMetrics>,
}

/// Immutable snapshot of the live export set.
///
/// `ArcSwap<ExportsSnapshot>` owns the live snapshot; admin mutations build
/// a new `ExportsSnapshot` and `store` it. Indexes inside the snapshot are
/// never mutated in place — every change is copy-on-write at the snapshot
/// granularity, so readers that have already `load()`ed a snapshot continue
/// to see a consistent view for the duration of their request.
struct ExportsSnapshot {
    /// uid → entry, used to dispatch handle-based operations.
    by_uid: HashMap<u32, ExportEntry>,
    /// name → uid, used by MOUNT MNT to resolve a path to its root handle.
    by_name: HashMap<String, u32>,
    /// Export uids that were live and then removed during this daemon's
    /// lifetime. `add_export` refuses to reuse one, because client handles
    /// encoded with the old uid would re-route to the new backend if the
    /// slot were recycled. Not kept across a restart: handles do outlive a
    /// restart (they are the kernel's), so what protects them then is the
    /// signature, which covers the export's root as well as its uid: a
    /// uid given to another directory refuses the old export's signed
    /// handles (see `local::handles::kernel`).
    retired_uids: HashSet<u32>,
}

impl ExportsSnapshot {
    /// Look up the entry that owns `handle`, decoding the uid prefix.
    ///
    /// Linux nfsd's order (`nfsd_set_fh_dentry`, nfsfh.c:164-201): first
    /// what needs no key and no export, the handle's format by its version
    /// byte and length ([`Format::of`](super::Format::of)), malformed
    /// ([`Unusable::Malformed`](super::Unusable::Malformed), nfsd's
    /// `nfserr_badhandle`) whatever uid it carries; then the uid, not ours
    /// ([`Unusable::NotOurs`](super::Unusable::NotOurs)) when it names no
    /// export, as nfsd answers an export it cannot find (`-ENOENT` from
    /// `rqst_exp_find`, `nfserr_stale`). So the answer to a malformed
    /// handle says nothing of which uids are exports. The key, and what
    /// else the export's scheme asks, come after, in the export.
    ///
    /// Then the export's rules on `client` (`crate::clients`), in nfsd's
    /// order: an export that does not list it is one it does not have,
    /// not ours (`rqst_exp_find` finds none for its domain:
    /// NFS3ERR_STALE); one it may not call from its port, after that
    /// (`nfsd_setuser_and_check_port`: NFS3ERR_PERM). This is the one way
    /// from a handle to an export, and every handle a caller sends goes
    /// through it with the caller; `tests/test_architecture.rs` holds that
    /// nothing else reads `by_uid` but the admin calls.
    ///
    /// A refusal is counted with the export (`ExportMetrics::refused`)
    /// once a call: `refused`, the call's own, is set by the first; a
    /// handler that asks again (READDIR judges its directory, then lists
    /// it) is not counted twice.
    fn entry_for_handle(
        &self,
        handle: &FileHandle,
        client: Client,
        refused: &AtomicBool,
    ) -> Result<(u32, &ExportEntry), HandleError> {
        self.judged(handle, client, Some(refused))
    }

    /// [`entry_for_handle`](Self::entry_for_handle), for what a call asks
    /// of an export besides its operation (its read-only flag, its squash
    /// policy, whether two handles are of it): the same answer, and a
    /// refusal not counted, as the operation that follows counts it.
    fn peek_for_handle(
        &self,
        handle: &FileHandle,
        client: Client,
    ) -> Result<(u32, &ExportEntry), HandleError> {
        self.judged(handle, client, None)
    }

    fn judged(
        &self,
        handle: &FileHandle,
        client: Client,
        refused: Option<&AtomicBool>,
    ) -> Result<(u32, &ExportEntry), HandleError> {
        super::Format::of(handle)?;
        // Never refused after `Format::of`, which needs the version byte
        // after the uid; kept because reading the uid with no refusal
        // would take an unwrap or an index, which shipping code does not.
        let uid = handle.as_slice().export_uid().ok_or_else(|| {
            HandleError::malformed("Invalid handle: too short to carry an export uid")
        })?;
        let entry = self.by_uid.get(&uid).ok_or_else(|| {
            HandleError::not_ours(format!(
                "Invalid handle: stale export uid {uid} (no such export)"
            ))
        })?;
        match entry.access.admits(client) {
            Ok(()) => Ok((uid, entry)),
            Err(refusal) => {
                if refused.is_some_and(|refused| {
                    !refused.swap(true, std::sync::atomic::Ordering::Relaxed)
                }) {
                    entry
                        .metrics
                        .refused
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    debug!("export uid {uid} refuses {client}: {refusal:?}");
                }
                Err(match refusal {
                    Refusal::NotListed => HandleError::not_ours(format!(
                        "Invalid handle: export uid {uid} does not list the client"
                    )),
                    Refusal::PortNotReserved => HandleError::port_not_reserved(format!(
                        "export uid {uid} takes calls from reserved ports only"
                    )),
                })
            }
        }
    }

    /// The export `name` names, as `client` may mount it; a refusal
    /// counted with the export (an MNT asks once).
    fn entry_for_name(&self, name: &str, client: Client) -> Result<&ExportEntry, Unmountable> {
        let entry = self
            .by_name
            .get(name)
            .and_then(|uid| self.by_uid.get(uid))
            .ok_or(Unmountable::NotExported)?;
        entry.access.admits(client).map_err(|refusal| {
            entry
                .metrics
                .refused
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Unmountable::Refused(refusal)
        })?;
        Ok(entry)
    }
}

/// Result of a successful [`MultiExportFilesystem::remove_export`].
///
/// Both fields are read off the same locked snapshot that performs the
/// swap, so the (uid, name) pair always reflects the exact entry that was
/// retired — there is no second `load()` that another mutation could
/// invalidate between the lookup and the swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedExport {
    pub uid: u32,
    pub name: String,
}

/// Result of a successful [`MultiExportFilesystem::update_export`].
///
/// Carries the before/after `read_only` pair so callers can render a
/// `from → to` diff without re-loading the snapshot (where another
/// mutation could have flipped the bit again). v1 only mutates
/// `read_only`; when more fields land, mirror them here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatedExport {
    pub uid: u32,
    pub name: String,
    pub prev_read_only: bool,
    pub new_read_only: bool,
    /// The export's `clients` before and after, as written.
    pub prev_clients: Vec<String>,
    pub new_clients: Vec<String>,
    pub prev_insecure_ports: bool,
    pub new_insecure_ports: bool,
}

/// What an update of an export changes: each field given, and nothing
/// else. A change of `clients` or `insecure_ports` holds from each
/// client's next call, as `exportfs -r` (which flushes the kernel's caches
/// of both, utils/exportfs/exportfs.c `cache_flush`): every call reads
/// the export set afresh.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<ClientList>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_ports: Option<bool>,
}

impl ExportChange {
    /// `entry` as changed.
    fn applied_to(&self, entry: &ExportEntry) -> ExportEntry {
        let mut changed = entry.clone();
        if let Some(read_only) = self.read_only {
            changed.read_only = read_only;
        }
        if let Some(clients) = &self.clients {
            changed.access.clients = clients.clone();
        }
        if let Some(insecure_ports) = self.insecure_ports {
            changed.access.insecure_ports = insecure_ports;
        }
        changed
    }

    /// What `uid`'s `entry` becomes, said for the response.
    fn described(&self, uid: u32, entry: &ExportEntry) -> UpdatedExport {
        let after = self.applied_to(entry);
        UpdatedExport {
            uid,
            name: entry.name.clone(),
            prev_read_only: entry.read_only,
            new_read_only: after.read_only,
            prev_clients: entry.access.clients.specs(),
            new_clients: after.access.clients.specs(),
            prev_insecure_ports: entry.access.insecure_ports,
            new_insecure_ports: after.access.insecure_ports,
        }
    }
}

/// Selector used by admin mutations to identify an existing export.
///
/// V1 ships only by-name and by-uid; the public admin CLI surfaces the
/// by-name form (`arcticwolfctl export remove /data`), while the by-uid
/// form is used by tests and by future audit-log replay flows that have
/// the uid but not necessarily the name.
///
/// Serialized externally-tagged so the admin wire form is `{"name": "/data"}`
/// or `{"uid": 5}`, matching the CLI's `--name`/`--uid` flag pair.
///
/// `#[non_exhaustive]` marks this as a forward-compatibility lever: a
/// future selector variant (e.g. by-path or by-handle-prefix) can land
/// without breaking out-of-crate consumers that match on it. Same-crate
/// code (this file's tests, the admin handlers) is unaffected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ExportSelector {
    Name(String),
    Uid(u32),
}

/// Routes NFS operations to the right backend based on the export uid
/// prefix carried in every file handle.
pub struct MultiExportFilesystem {
    /// Atomic-swap snapshot of the live export set.
    ///
    /// Read path (NFS RPC) calls `load()`, clones the inner
    /// `Arc<LocalFilesystem>` out, drops the snapshot guard, and only then
    /// `.await`s the inner operation — no `Guard` is ever held across an
    /// await point, so the writer's `store(Arc::new(_))` cannot stall on a
    /// long-running RPC.
    ///
    /// Write path (`add_export`/`remove_export`/`update_export`) builds a
    /// new `ExportsSnapshot` from the current one (cloning the two HashMaps
    /// and the `HashSet`) and swaps it in atomically.
    state: ArcSwap<ExportsSnapshot>,
    /// Serializes admin mutations against each other.
    ///
    /// Each of `add_export`/`remove_export`/`update_export` follows a
    /// `load → check → build → store` sequence; without a writer-side lock,
    /// two concurrent mutations can both pass duplicate-checks against the
    /// same `load()`ed snapshot and one's `store` silently overwrites the
    /// other. Readers (the `Filesystem` and `ExportRegistry` impls) never
    /// touch this lock — they go straight to `state.load()`, so contention
    /// is bounded by concurrent admin calls only.
    ///
    /// `std::sync::Mutex`, not `tokio::sync::Mutex`: the critical section is
    /// fully synchronous (snapshot clone + `LocalFilesystem::new`, both sync)
    /// and never crosses an `.await`.
    write_lock: Mutex<()>,
    /// The key the handles of every export are signed with: the server's
    /// one key, for the exports added later too.
    key: HandleKey,
    /// What the exports share, those added later too: the write verifiers
    /// of their filesystems, and the files they keep open.
    shared: Shared,
}

/// The router as one caller sees it: every way from a handle or a name to
/// an export goes through `ExportsSnapshot::entry_for_handle` or
/// `entry_for_name` with that caller, which ask the export's rules. The
/// only type that serves NFS, MOUNT and NLM calls: the router itself
/// implements no backend trait, so a handler cannot be given it unbound.
/// `R` is the router: borrowed for a request ([`Served::for_client`]), or
/// owned by a test ([`MultiExportFilesystem::serving`]).
pub struct ForClient<R> {
    router: R,
    client: Client,
    /// Set once a call through the view was refused by an export's rules
    /// and counted (`ExportsSnapshot::entry_for_handle`).
    refused: AtomicBool,
}

impl<R: AsRef<MultiExportFilesystem>> ForClient<R> {
    /// The router underneath, for what is no caller's: the admin calls.
    pub fn router(&self) -> &MultiExportFilesystem {
        self.router.as_ref()
    }
}

/// In tests only, the view reaches the router's own calls (`add_export`
/// and the others) as the router does: no handler holds a concrete view,
/// and shipping code reaches the router by [`ForClient::router`] alone.
#[cfg(test)]
impl<R: AsRef<MultiExportFilesystem>> std::ops::Deref for ForClient<R> {
    type Target = MultiExportFilesystem;

    fn deref(&self) -> &MultiExportFilesystem {
        self.router.as_ref()
    }
}

impl AsRef<MultiExportFilesystem> for MultiExportFilesystem {
    fn as_ref(&self) -> &MultiExportFilesystem {
        self
    }
}

/// What the RPC server serves: exports a caller reaches only through a
/// view bound to it (`crate::rpc::server`, `route_rpc_call`).
pub trait Served: Send + Sync {
    /// Whether any export lists `address`: a host none lists is refused
    /// every NFS and NLM call but NULL (nfsd: `svcauth_unix_set_client`,
    /// net/sunrpc/svcauth_unix.c, AUTH_BADCRED).
    fn names(&self, address: std::net::IpAddr) -> bool;
    /// The exports as `client` may use them.
    fn for_client(&self, client: Client) -> Bound<'_>;
}

/// A backend bound to one caller, for one request.
pub enum Bound<'a> {
    Router(ForClient<&'a MultiExportFilesystem>),
    /// A test's backend, served to every caller ([`Everyone`]).
    #[cfg(test)]
    Unchecked(&'a dyn super::NfsBackend),
}

impl Bound<'_> {
    pub fn backend(&self) -> &dyn super::NfsBackend {
        match self {
            Self::Router(view) => view,
            #[cfg(test)]
            Self::Unchecked(backend) => *backend,
        }
    }
}

impl Served for MultiExportFilesystem {
    fn names(&self, address: std::net::IpAddr) -> bool {
        let snapshot = self.state.load();
        snapshot
            .by_uid
            .values()
            .any(|entry| entry.access.clients.names(address))
    }

    fn for_client(&self, client: Client) -> Bound<'_> {
        Bound::Router(self.for_client(client))
    }
}

/// A test's backend served as it is, to every caller: what a test of a
/// handler, not of the rules on callers, gives the server.
#[cfg(test)]
pub struct Everyone<B>(pub B);

#[cfg(test)]
impl<B> Served for Everyone<B>
where
    B: std::ops::Deref + Send + Sync,
    B::Target: super::NfsBackend + Sized,
{
    fn names(&self, _address: std::net::IpAddr) -> bool {
        true
    }

    fn for_client(&self, _client: Client) -> Bound<'_> {
        Bound::Unchecked(&*self.0)
    }
}

/// The router as a call made in the process itself sees it
/// ([`Client::IN_PROCESS`], [`MultiExportFilesystem::serving`]): what the
/// tests of a handler hold.
pub type InProcess = ForClient<MultiExportFilesystem>;

impl MultiExportFilesystem {
    /// The router as `client` sees it.
    pub fn for_client(&self, client: Client) -> ForClient<&Self> {
        ForClient {
            router: self,
            client,
            refused: AtomicBool::new(false),
        }
    }

    /// The router as `client` sees it, for good: what a test that calls
    /// the backend directly holds.
    pub fn serving(self, client: Client) -> ForClient<Self> {
        ForClient {
            router: self,
            client,
            refused: AtomicBool::new(false),
        }
    }
}

impl MultiExportFilesystem {
    /// The most files the exports keep open, all together: descriptors
    /// the connection budget counts as taken (`crate::startup`).
    pub fn open_files(&self) -> usize {
        self.shared.open_files()
    }

    /// Sweep the files the exports keep open, until `until` is done
    /// ([`Shared::keep_swept`]): the server runs it as a task.
    pub async fn keep_open_files_swept(&self, until: impl Future<Output = ()>) {
        self.shared.keep_swept(until).await;
    }

    /// Sync every file the exports keep open that has unsynced data (what
    /// clients wrote UNSTABLE and have not committed), as the server shuts
    /// down: how many could not be synced.
    pub async fn sync_open_files(&self) -> Result<usize> {
        self.shared.sync_open_files().await
    }

    /// Build the router from a validated list of exports.
    ///
    /// Assumes `Config::validate()` has already enforced uniqueness of
    /// `uid`/`name` and rejected `uid == 0`; this method only constructs
    /// the per-export `LocalFilesystem` instances and asserts the
    /// invariants defensively.
    /// The identity of the filesystem the export `uid` is on (see
    /// [`LocalFilesystem::volume`]), if there is such an export.
    pub fn volume_of(&self, uid: u32) -> Option<String> {
        let snapshot = self.state.load();
        snapshot.by_uid.get(&uid).map(|entry| entry.fs.volume())
    }

    /// What to warn of at startup about the identity of the export `uid`
    /// (see [`LocalFilesystem::volume_warning`]).
    pub fn volume_warning_of(&self, uid: u32) -> Option<String> {
        let snapshot = self.state.load();
        snapshot
            .by_uid
            .get(&uid)
            .and_then(|entry| entry.fs.volume_warning())
    }

    /// The descriptors the exports will hold that they do not hold yet
    /// (see [`LocalFilesystem::descriptors_to_come`]).
    ///
    /// The files kept open are not among them: the connection budget
    /// counts those by themselves ([`open_files`](Self::open_files)).
    pub fn descriptors_to_come(&self) -> usize {
        let snapshot = self.state.load();
        snapshot
            .by_uid
            .values()
            .map(|entry| entry.fs.descriptors_to_come())
            .sum()
    }

    pub fn build_from_config(exports: &[ExportConfig], key: HandleKey) -> Result<Self> {
        Self::build_sharing(exports, key, Shared::default())
    }

    /// [`build_from_config`](Self::build_from_config), its exports sharing
    /// `shared`.
    pub fn build_sharing(exports: &[ExportConfig], key: HandleKey, shared: Shared) -> Result<Self> {
        if exports.is_empty() {
            return Err(anyhow!(
                "MultiExportFilesystem requires at least one export"
            ));
        }

        let mut by_uid: HashMap<u32, ExportEntry> = HashMap::with_capacity(exports.len());
        let mut by_name: HashMap<String, u32> = HashMap::with_capacity(exports.len());

        for export in exports {
            if export.uid == 0 {
                return Err(anyhow!(
                    "Export '{}' has uid 0; uid must be non-zero",
                    export.name
                ));
            }

            let fs = build_backend(export, &key, &shared)?;
            refuse_one_fsid(
                &export.name,
                &fs,
                by_uid
                    .values()
                    .map(|entry| (entry.name.as_str(), entry.fs.as_ref())),
            )?;

            let entry = ExportEntry {
                name: export.name.clone(),
                read_only: export.read_only,
                squash: export.squash_policy(),
                access: export.access()?,
                fsal: export.backend.name(),
                fs: Arc::new(fs),
                metrics: Arc::new(ExportMetrics::default()),
            };

            if by_uid.insert(export.uid, entry).is_some() {
                return Err(anyhow!(
                    "Duplicate export uid {} for '{}' (Config::validate should have caught this)",
                    export.uid,
                    export.name
                ));
            }
            if by_name.insert(export.name.clone(), export.uid).is_some() {
                return Err(anyhow!(
                    "Duplicate export name '{}' (Config::validate should have caught this)",
                    export.name
                ));
            }
        }

        let snapshot = ExportsSnapshot {
            by_uid,
            by_name,
            retired_uids: HashSet::new(),
        };
        Ok(Self {
            state: ArcSwap::new(Arc::new(snapshot)),
            write_lock: Mutex::new(()),
            key,
            shared,
        })
    }

    /// Resolve `selector` to the matching live export and its uid.
    ///
    /// Reads the supplied snapshot rather than re-`load()`ing so admin
    /// mutations can do the uid lookup and the consistency checks against
    /// the same snapshot they're about to derive a successor from.
    fn resolve_selector<'a>(
        snapshot: &'a ExportsSnapshot,
        selector: &ExportSelector,
    ) -> Result<(u32, &'a ExportEntry)> {
        let uid = match selector {
            ExportSelector::Name(name) => *snapshot
                .by_name
                .get(name.as_str())
                .ok_or_else(|| anyhow!("No export named {:?}", name))?,
            ExportSelector::Uid(uid) => *uid,
        };
        let entry = snapshot
            .by_uid
            .get(&uid)
            .ok_or_else(|| anyhow!("No export with uid {}", uid))?;
        Ok((uid, entry))
    }

    /// Add a new export to the live snapshot.
    ///
    /// Validates the same invariants `Config::validate()` enforces at
    /// startup (uid != 0, name starts with `/`, backend-specific path
    /// rules) and additionally rejects uids that were retired earlier in
    /// this daemon's lifetime — see `ExportsSnapshot::retired_uids` for why.
    ///
    /// Rebuilds the snapshot copy-on-write and `store`s it in a single
    /// atomic swap; on `Err` the live snapshot is untouched.
    ///
    /// Serialized against other admin mutations via `write_lock`; readers
    /// (NFS RPC handlers) are unaffected.
    pub fn add_export(&self, config: &ExportConfig) -> Result<()> {
        // Name normalization runs before the write lock so cheap input
        // rejections don't serialize behind a slower mutation.
        validate_input_invariants(config)?;

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.state.load();
        if current.by_uid.contains_key(&config.uid) {
            bail!("Export uid {} is already in use", config.uid);
        }
        if current.retired_uids.contains(&config.uid) {
            bail!(
                "Export uid {} was retired this run and cannot be reused until daemon restart",
                config.uid
            );
        }
        if current.by_name.contains_key(&config.name) {
            bail!("Export name {:?} is already in use", config.name);
        }

        // Build the backend before mutating any indexes so a backend
        // initialization failure (path doesn't exist, not a directory, etc.)
        // surfaces with the operator's input still rejected and the live
        // snapshot unchanged.
        let fs = build_backend(config, &self.key, &self.shared)?;
        refuse_one_fsid(
            &config.name,
            &fs,
            current
                .by_uid
                .values()
                .map(|entry| (entry.name.as_str(), entry.fs.as_ref())),
        )?;

        let entry = ExportEntry {
            name: config.name.clone(),
            read_only: config.read_only,
            squash: config.squash_policy(),
            access: config.access()?,
            fsal: config.backend.name(),
            fs: Arc::new(fs),
            // A freshly-added export starts with zeroed counters; a uid
            // retired earlier this run can never be re-added (see
            // `retired_uids`), so this never silently revives stale metrics.
            metrics: Arc::new(ExportMetrics::default()),
        };

        let mut by_uid = current.by_uid.clone();
        let mut by_name = current.by_name.clone();
        by_uid.insert(config.uid, entry);
        by_name.insert(config.name.clone(), config.uid);

        let new_snapshot = ExportsSnapshot {
            by_uid,
            by_name,
            retired_uids: current.retired_uids.clone(),
        };
        // Drop the read guard before the store so we don't hold it across
        // the allocation in `Arc::new` (harmless but tidier).
        drop(current);
        self.state.store(Arc::new(new_snapshot));
        Ok(())
    }

    /// Remove an export by name or uid. Returns the (uid, name) that were
    /// retired; errors if no live export matches.
    ///
    /// Both fields are sourced from the snapshot loaded *under the write
    /// lock*, so the response is guaranteed to describe the exact entry
    /// that was swapped out — no second `load()` that another concurrent
    /// mutation could race against.
    ///
    /// Serialized against other admin mutations via `write_lock`; readers
    /// (NFS RPC handlers) are unaffected.
    pub fn remove_export(&self, selector: &ExportSelector) -> Result<RemovedExport> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.state.load();
        let (uid, entry) = Self::resolve_selector(&current, selector)?;
        let name = entry.name.clone();
        let removed = Arc::clone(&entry.fs);

        let mut by_uid = current.by_uid.clone();
        let mut by_name = current.by_name.clone();
        let mut retired_uids = current.retired_uids.clone();
        by_uid.remove(&uid);
        by_name.remove(&name);
        retired_uids.insert(uid);

        let new_snapshot = ExportsSnapshot {
            by_uid,
            by_name,
            retired_uids,
        };
        drop(current);
        self.state.store(Arc::new(new_snapshot));
        // None of its files is kept open from here on: once the requests
        // it is still serving are done, nothing of the server holds its
        // filesystem, which can then be unmounted.
        removed.retire();
        Ok(RemovedExport { uid, name })
    }

    /// Dry-run counterpart to [`add_export`]: applies the same input and
    /// snapshot-consistency checks but neither acquires the write lock nor
    /// mutates state. Returns `Ok(())` if a real `add_export` with this
    /// config *would likely succeed* against the snapshot loaded right now.
    ///
    /// "Likely" because there is an intentional TOCTOU window: another
    /// admin mutation could land between this check and a subsequent
    /// `add_export` call. Phase 5 accepts this — dry-run is a pre-flight
    /// "does this look sane" check, not a transactional reservation.
    ///
    /// Backend initialization (path exists, is a directory) is exercised
    /// the same way `add_export` does it: by constructing the backend and
    /// discarding it. The handle scheme allocation is cheap; the goal is
    /// that `dry_run_add` cannot return `Ok` for an input that would fail
    /// `add_export`.
    pub fn dry_run_add(&self, config: &ExportConfig) -> Result<()> {
        validate_input_invariants(config)?;
        let current = self.state.load();
        if current.by_uid.contains_key(&config.uid) {
            bail!("Export uid {} is already in use", config.uid);
        }
        if current.retired_uids.contains(&config.uid) {
            bail!(
                "Export uid {} was retired this run and cannot be reused until daemon restart",
                config.uid
            );
        }
        if current.by_name.contains_key(&config.name) {
            bail!("Export name {:?} is already in use", config.name);
        }
        // Exercise the same backend-init path `add_export` will take. The
        // returned `LocalFilesystem` is dropped immediately; only the
        // existence/dir checks inside `LocalFilesystem::new` matter here,
        // and that it reports no other export's fsid.
        let fs = build_backend(config, &self.key, &self.shared)?;
        refuse_one_fsid(
            &config.name,
            &fs,
            current
                .by_uid
                .values()
                .map(|entry| (entry.name.as_str(), entry.fs.as_ref())),
        )
    }

    /// Dry-run counterpart to [`remove_export`]. Same TOCTOU caveat as
    /// [`dry_run_add`]. Returns `(uid, name)` of the export that would be
    /// removed if the selector resolves; errors otherwise.
    pub fn dry_run_remove(&self, selector: &ExportSelector) -> Result<(u32, String)> {
        let current = self.state.load();
        let (uid, entry) = Self::resolve_selector(&current, selector)?;
        Ok((uid, entry.name.clone()))
    }

    /// Dry-run counterpart to [`update_export`]: what the update would
    /// make of the matched export, which is left as it is.
    pub fn dry_run_update(
        &self,
        selector: &ExportSelector,
        change: &ExportChange,
    ) -> Result<UpdatedExport> {
        if change == &ExportChange::default() {
            bail!("update_export called with no fields to mutate");
        }
        let current = self.state.load();
        let (uid, entry) = Self::resolve_selector(&current, selector)?;
        Ok(change.described(uid, entry))
    }

    /// Update mutable fields on an existing export.
    ///
    /// `read_only`, `clients` and `insecure_ports` ([`ExportChange`]). Renaming an export or moving
    /// its backing path requires more care (handles already issued to
    /// clients embed the uid, not the name, so a rename is observable
    /// without invalidating handles, but a path change would silently
    /// re-route them) and is deferred to a future phase per the issue plan.
    ///
    /// Returns what each field was and became, all sourced from the snapshot loaded *under the write lock* so
    /// the response cannot disagree with the snapshot that was just stored.
    ///
    /// Serialized against other admin mutations via `write_lock`; readers
    /// (NFS RPC handlers) are unaffected.
    pub fn update_export(
        &self,
        selector: &ExportSelector,
        change: &ExportChange,
    ) -> Result<UpdatedExport> {
        if change == &ExportChange::default() {
            bail!("update_export called with no fields to mutate");
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.state.load();
        let (uid, entry) = Self::resolve_selector(&current, selector)?;
        let updated = change.described(uid, entry);
        let mut by_uid = current.by_uid.clone();
        by_uid.insert(uid, change.applied_to(entry));

        let new_snapshot = ExportsSnapshot {
            by_uid,
            by_name: current.by_name.clone(),
            retired_uids: current.retired_uids.clone(),
        };
        drop(current);
        self.state.store(Arc::new(new_snapshot));
        Ok(updated)
    }

    /// Every export, sorted by uid for stable output: the admin `exports
    /// list`, and EXPORT (`ExportRegistry::list_exports`).
    pub fn list_exports(&self) -> Vec<ExportInfo> {
        let snapshot = self.state.load();
        let mut entries: Vec<(u32, &ExportEntry)> =
            snapshot.by_uid.iter().map(|(uid, e)| (*uid, e)).collect();
        entries.sort_unstable_by_key(|(uid, _)| *uid);
        entries
            .into_iter()
            .map(|(uid, entry)| ExportInfo {
                name: entry.name.clone(),
                uid,
                read_only: entry.read_only,
                squash: entry.squash.squash,
                anonuid: entry.squash.anonuid,
                anongid: entry.squash.anongid,
                fsal: entry.fsal.to_string(),
                clients: entry.access.clients.specs(),
                insecure_ports: entry.access.insecure_ports,
            })
            .collect()
    }

    /// The uids removed this run, ascending.
    pub fn retired_uids(&self) -> Vec<u32> {
        let snapshot = self.state.load();
        let mut uids: Vec<u32> = snapshot.retired_uids.iter().copied().collect();
        uids.sort_unstable();
        uids
    }

    /// Snapshot per-export operational counters, one entry per live export,
    /// sorted by uid for deterministic output. Backs the `exports` array of
    /// the admin `metrics` command.
    ///
    /// Each counter is loaded with `Relaxed`; the result is not atomic
    /// across exports or against the rest of the metrics snapshot (see
    /// [`crate::metrics`]). Retired/removed exports are intentionally
    /// absent — v1 keeps no historical metrics for them.
    pub fn export_metrics(&self) -> Vec<ExportMetricsSnapshot> {
        use std::sync::atomic::Ordering::Relaxed;
        let snapshot = self.state.load();
        let mut entries: Vec<(u32, &ExportEntry)> =
            snapshot.by_uid.iter().map(|(uid, e)| (*uid, e)).collect();
        entries.sort_unstable_by_key(|(uid, _)| *uid);
        entries
            .into_iter()
            .map(|(uid, entry)| {
                let m = &entry.metrics;
                ExportMetricsSnapshot {
                    uid,
                    name: entry.name.clone(),
                    requests: m.requests.load(Relaxed),
                    bytes_read: m.bytes_read.load(Relaxed),
                    bytes_written: m.bytes_written.load(Relaxed),
                    errors: m.errors.load(Relaxed),
                    listing_looks_failed: m.listing_looks_failed.load(Relaxed),
                    refused: m.refused.load(Relaxed),
                }
            })
            .collect()
    }
}

/// The export the handle is of answers, by its uid as every call is
/// routed, if the client may use it. Not counted as a request of the
/// export: the front end that asks counts its own calls.
impl<R: AsRef<MultiExportFilesystem> + Send + Sync> Locking for ForClient<R> {
    fn lock_object(&self, handle: &FileHandle) -> Result<LockObject> {
        let snapshot = self.router.as_ref().state.load();
        let (_, entry) = snapshot.entry_for_handle(handle, self.client, &self.refused)?;
        entry.fs.lock_object(handle)
    }
}

impl<R: AsRef<MultiExportFilesystem> + Send + Sync> ExportRegistry for ForClient<R> {
    fn root_handle_for(&self, name: &str) -> Option<FileHandle> {
        self.mount(name).ok()
    }

    fn mount(&self, name: &str) -> Result<FileHandle, Unmountable> {
        // Synchronous — no `.await` follows, so holding the guard is safe.
        let snapshot = self.router.as_ref().state.load();
        let entry = snapshot.entry_for_name(name, self.client)?;
        Ok(entry.fs.root_file_handle())
    }

    /// Every export, to every caller, as mountd's EXPORT lists them
    /// (`get_exportlist`, nfs-utils utils/mountd/mountd.c: no filter by
    /// the caller).
    fn list_exports(&self) -> Vec<ExportInfo> {
        self.router.as_ref().list_exports()
    }

    fn retired_uids(&self) -> Vec<u32> {
        self.router.as_ref().retired_uids()
    }

    /// Of an export the client may use; `false` for any other handle,
    /// which the call that follows refuses.
    fn is_read_only(&self, handle: &FileHandle) -> bool {
        let snapshot = self.router.as_ref().state.load();
        snapshot
            .peek_for_handle(handle, self.client)
            .is_ok_and(|(_, entry)| entry.read_only)
    }

    /// Of an export the client may use; the conservative default for any
    /// other handle, which the call that follows refuses.
    fn squash_policy(&self, handle: &FileHandle) -> SquashPolicy {
        let snapshot = self.router.as_ref().state.load();
        snapshot
            .peek_for_handle(handle, self.client)
            .map(|(_, entry)| entry.squash)
            .unwrap_or_default()
    }

    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32> {
        handle.as_slice().export_uid()
    }
}

#[async_trait]
impl<R: AsRef<MultiExportFilesystem> + Send + Sync> Filesystem for ForClient<R> {
    // Each method resolves the handle to `(inner backend, per-export
    // metrics)` via `inner_for_handle`/`inner_for_same_export_pair` — which
    // bump the per-export `requests` counter before the op runs — then tags
    // the export's `errors` counter on an `Err` return. `read`/`write`
    // additionally credit `bytes_read`/`bytes_written` by the actual byte
    // count on success.
    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.lookup(dir_handle, name).await;
        metrics.record_result(&r);
        r
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let r = inner.getattr(handle).await;
        metrics.record_result(&r);
        r
    }

    async fn look(&self, handle: &FileHandle, gate: &Gate) -> Result<(FileAttributes, Subject)> {
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let r = inner.look(handle, gate).await;
        metrics.record_result(&r);
        r
    }

    async fn read(
        &self,
        handle: &FileHandle,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<(Vec<u8>, FileAttributes)> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let held = into.len();
        match inner.read(handle, range, into).await {
            Ok((data, after)) => {
                let read = data.len().saturating_sub(held);
                metrics.bytes_read.fetch_add(read as u64, Relaxed);
                Ok((data, after))
            }
            Err(err) => {
                metrics.errors.fetch_add(1, Relaxed);
                Err(err)
            }
        }
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        from: DirCookie,
        sink: Box<dyn DirSink>,
    ) -> Result<Listing> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.readdir(dir_handle, from, sink).await;
        metrics.record_result(&r);
        // A listing whose looks failed is no error of its own: counted
        // apart, or nothing would show a READDIRPLUS gone names only.
        if let Ok(listing) = &r {
            let failed = listing.looks_failed as u64;
            metrics.listing_looks_failed.fetch_add(failed, Relaxed);
        }
        r
    }

    async fn write(&self, handle: &FileHandle, at: WriteAt) -> Result<Written> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(handle)?;
        match inner.write(handle, at).await {
            Ok(written) => {
                metrics
                    .bytes_written
                    .fetch_add(u64::from(written.count()), Relaxed);
                Ok(written)
            }
            Err(err) => {
                metrics.errors.fetch_add(1, Relaxed);
                Err(err)
            }
        }
    }

    async fn setattr(&self, handle: &FileHandle, attrs: &SetAttributes) -> Result<Durable<()>> {
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let r = inner.setattr(handle, attrs).await;
        metrics.record_result(&r);
        r
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &super::Caller,
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.create(dir_handle, name, mode, made_as).await;
        metrics.record_result(&r);
        r
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        made_as: &super::Caller,
        verifier: [u8; 8],
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner
            .create_exclusive(dir_handle, name, made_as, verifier)
            .await;
        metrics.record_result(&r);
        r
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.remove(dir_handle, name).await;
        metrics.record_result(&r);
        r
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &super::Caller,
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.mkdir(dir_handle, name, mode, made_as).await;
        metrics.record_result(&r);
        r
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.rmdir(dir_handle, name).await;
        metrics.record_result(&r);
        r
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<Durable<()>> {
        let (inner, metrics) = self.inner_for_same_export_pair(
            from_dir_handle,
            to_dir_handle,
            "rename",
            "source",
            "target",
        )?;
        let r = inner
            .rename(from_dir_handle, from_name, to_dir_handle, to_name)
            .await;
        metrics.record_result(&r);
        r
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &LinkText,
        made_as: &super::Caller,
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner.symlink(dir_handle, name, target, made_as).await;
        metrics.record_result(&r);
        r
    }

    // A checked call, counted as those below.
    async fn readlink(
        &self,
        handle: &FileHandle,
        gate: Gate,
    ) -> Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(handle).map_err(Stopped::Failed)?;
        let answer = inner.readlink(handle, gate).await;
        if matches!(&answer, Err(Stopped::Failed(_)))
            || answer.as_ref().is_ok_and(|read| read.done.is_err())
        {
            metrics.errors.fetch_add(1, Relaxed);
        }
        answer
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) =
            self.inner_for_same_export_pair(file_handle, dir_handle, "link", "file", "dir")?;
        let r = inner.link(file_handle, dir_handle, name).await;
        metrics.record_result(&r);
        r
    }

    async fn commit(
        &self,
        handle: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<Durable<Verifier>> {
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let r = inner.commit(handle, offset, count).await;
        metrics.record_result(&r);
        r
    }

    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        made_as: &super::Caller,
    ) -> Result<Durable<FileHandle>> {
        let (inner, metrics) = self.inner_for_handle(dir_handle)?;
        let r = inner
            .mknod(dir_handle, name, file_type, mode, rdev, made_as)
            .await;
        metrics.record_result(&r);
        r
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        let (inner, metrics) = self.inner_for_handle(handle)?;
        let r = inner.fs_stats(handle).await;
        metrics.record_result(&r);
        r
    }

    // The checked calls count as one request of the export each, an error
    // when the object could not be had or the operation failed; a gate's
    // refusal is no error of the export, as a GETATTR that let a handler
    // refuse was none.

    async fn read_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(handle).map_err(Stopped::Failed)?;
        let held = into.len();
        let answer = inner.read_checked(handle, gate, range, into).await;
        match &answer {
            Ok(Ok((data, _))) => {
                let read = data.len().saturating_sub(held);
                metrics.bytes_read.fetch_add(read as u64, Relaxed);
            }
            Ok(Err(_)) | Err(Stopped::Failed(_)) => {
                metrics.errors.fetch_add(1, Relaxed);
            }
            Err(Stopped::Refused { .. }) => {}
        }
        answer
    }

    async fn write_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        at: WriteAt,
    ) -> Result<Result<Written>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(handle, gate);
        let answer = inner.write_checked(handle, gate, at).await;
        count_written(&metrics, &answer);
        answer
    }

    async fn commit_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        offset: u64,
        count: u32,
    ) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(handle).map_err(Stopped::Failed)?;
        let answer = inner.commit_checked(handle, gate, offset, count).await;
        if matches!(&answer, Err(Stopped::Failed(_)))
            || answer.as_ref().is_ok_and(|c| c.done.is_err())
        {
            metrics.errors.fetch_add(1, Relaxed);
        }
        answer
    }

    async fn lookup_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &LookupName,
    ) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
        use std::sync::atomic::Ordering::Relaxed;
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let answer = inner.lookup_checked(dir_handle, gate, name).await;
        if matches!(&answer, Err(Stopped::Failed(_)))
            || answer.as_ref().is_ok_and(|c| c.done.is_err())
        {
            metrics.errors.fetch_add(1, Relaxed);
        }
        answer
    }

    async fn setattr_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        wanted: SetAttributes,
        guard: Option<super::FileTime>,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(handle, gate);
        let answer = inner.setattr_checked(handle, gate, wanted, guard).await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn remove_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner.remove_checked(dir_handle, gate, name).await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn rmdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner.rmdir_checked(dir_handle, gate, name).await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn create_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        how: CreateHow,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner.create_checked(dir_handle, gate, name, how).await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn mkdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner.mkdir_checked(dir_handle, gate, name, sent).await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn symlink_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        target: &LinkText,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner
            .symlink_checked(dir_handle, gate, name, target, sent)
            .await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn mknod_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        node: (FileType, (u32, u32)),
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let (inner, metrics) = self.inner_for_handle(dir_handle).map_err(Stopped::Failed)?;
        let gate = self.refusing_on_read_only(dir_handle, gate);
        let answer = inner
            .mknod_checked(dir_handle, gate, name, node, sent)
            .await;
        count_changed(&metrics, &answer);
        answer
    }

    async fn rename_checked(
        &self,
        from: RenameEnd<'_>,
        to: RenameEnd<'_>,
    ) -> Result<Renamed<Durable<()>>, StoppedAt> {
        let from = RenameEnd {
            gate: self.refusing_on_read_only(from.dir, from.gate),
            ..from
        };
        let to = RenameEnd {
            gate: self.refusing_on_read_only(to.dir, to.gate),
            ..to
        };
        if let Some((inner, metrics)) = self.one_export(from.dir, to.dir) {
            let answer = inner.rename_checked(from, to).await;
            if answer.as_ref().is_ok_and(|renamed| failed(&renamed.done))
                || matches!(
                    &answer,
                    Err(StoppedAt {
                        stopped: Stopped::Failed(_),
                        ..
                    })
                )
            {
                metrics
                    .errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return answer;
        }
        let (from_attrs, to_attrs) = self
            .across((from.dir, &from.gate), (to.dir, &to.gate))
            .await?;
        let after = |attrs| Around {
            before: None,
            after: Some(attrs),
        };
        Ok(Renamed {
            from: after(from_attrs),
            to: after(to_attrs),
            done: Err(crosses("rename")),
        })
    }

    async fn link_checked(
        &self,
        file: &FileHandle,
        file_gate: Gate,
        dir: &FileHandle,
        dir_gate: Gate,
        name: &EntryName,
    ) -> Result<Linked<Durable<()>>, StoppedAt> {
        let file_gate = self.refusing_on_read_only(file, file_gate);
        let dir_gate = self.refusing_on_read_only(dir, dir_gate);
        if let Some((inner, metrics)) = self.one_export(dir, file) {
            let answer = inner
                .link_checked(file, file_gate, dir, dir_gate, name)
                .await;
            if answer.as_ref().is_ok_and(|linked| failed(&linked.done))
                || matches!(
                    &answer,
                    Err(StoppedAt {
                        stopped: Stopped::Failed(_),
                        ..
                    })
                )
            {
                metrics
                    .errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return answer;
        }
        let (dir_attrs, file_attrs) = self.across((dir, &dir_gate), (file, &file_gate)).await?;
        Ok(Linked {
            file: Some(file_attrs),
            dir: Around {
                before: None,
                after: Some(dir_attrs),
            },
            done: Err(crosses("link")),
        })
    }
}

/// What RENAME and LINK of two objects of two exports come to once both
/// gates let them through: the error of kind `CrossesDevices`, the kind of
/// rename(2)'s and link(2)'s own `EXDEV`, which NFSv3 answers
/// NFS3ERR_XDEV (RFC 1813 3.3.14, 3.3.15). Nothing is attempted.
fn crosses(op: &str) -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::CrossesDevices))
        .context(format!("cross-device {op} not supported: two exports"))
}

/// Whether a changing call's operation failed, as an export's error: a
/// refusal (`Refused` in it: a rule's, or the kernel's of a call made as
/// the caller, as the local backend gives RENAME's, the four makings'
/// and the WRITE of a set-id file's) is none.
fn failed<T>(done: &Result<T>) -> bool {
    done.as_ref().is_err_and(|error| {
        !error
            .chain()
            .any(|cause| cause.downcast_ref::<super::Refused>().is_some())
    })
}

impl<R: AsRef<MultiExportFilesystem> + Send + Sync> ForClient<R> {
    /// Resolve `handle` against the live snapshot and return clones of the
    /// owning backend's `Arc<LocalFilesystem>` and its `Arc<ExportMetrics>`.
    ///
    /// This is the single chokepoint every single-handle async trait method
    /// funnels through: the snapshot `Guard` is dropped when this function
    /// returns, so the caller awaits on a plain `Arc<LocalFilesystem>` and
    /// never holds a guard across an await point.
    ///
    /// The per-export `requests` counter is bumped here, *after* the handle
    /// resolves to a live export but *before* the caller awaits the backend
    /// op — so a stale/unknown handle (which errors out above) is not
    /// counted against any export, and every dispatched op is.
    fn inner_for_handle(
        &self,
        handle: &FileHandle,
    ) -> Result<(Arc<LocalFilesystem>, Arc<ExportMetrics>)> {
        let snapshot = self.router.as_ref().state.load();
        let (_, entry) = snapshot.entry_for_handle(handle, self.client, &self.refused)?;
        entry
            .metrics
            .requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok((entry.fs.clone(), entry.metrics.clone()))
    }

    /// Resolve a pair of handles for an inherently single-export operation
    /// (`rename`, `link`) and return the shared backend.
    ///
    /// Both handles must decode to the same export uid; cross-export pairs
    /// produce an error of kind `CrossesDevices`, the kind of rename(2)'s
    /// and link(2)'s own `EXDEV`, with a message containing
    /// `"cross-device"`, so the NFS handlers can map it to `NFS3ERR_XDEV`
    /// (RFC 1813 §3.3.14 for RENAME, §3.3.15 for LINK) by the kind or, where
    /// they still go by the message, by that. The shared backend is cloned out before
    /// the snapshot guard is dropped, preserving the "no guard across
    /// `.await`" invariant the trait methods rely on.
    fn inner_for_same_export_pair(
        &self,
        a: &FileHandle,
        b: &FileHandle,
        op: &str,
        a_label: &str,
        b_label: &str,
    ) -> Result<(Arc<LocalFilesystem>, Arc<ExportMetrics>)> {
        // Each handle is judged by what needs no kernel, `a` before `b`,
        // before the two exports are compared: as nfsd verifies both
        // handles before it answers `nfserr_xdev` (`nfsd_rename`, vfs.c:
        // 1816-1819, the from directory first; `nfsd_link`, vfs.c:
        // 1719-1722, the directory first, then the file). A handle that is
        // malformed or not ours is that, whatever export the other one is
        // of. LINK passes the file as `a`, where nfsd verifies the
        // directory first; a client never sees the difference, because the
        // LINK handler has its gates verify the directory and then the
        // file through the backend before it calls `link`, so a request
        // with a handle refused here has been answered already, in nfsd's
        // order. The same holds for a handle whose object is gone: the
        // gates meet it first and answer STALE, so XDEV is answered only
        // for two handles of two exports that both reached their objects
        // at the gates (one removed between the gates and this call is
        // XDEV here, where nfsd, verifying under the call, says STALE).
        let snapshot = self.router.as_ref().state.load();
        let judged = |handle: &FileHandle| {
            let (uid, entry) = snapshot.entry_for_handle(handle, self.client, &self.refused)?;
            entry.fs.check(handle)?;
            Ok::<_, HandleError>((uid, entry))
        };
        let (a_uid, entry) = judged(a)?;
        let (b_uid, _) = judged(b)?;
        if a_uid != b_uid {
            return Err(std::io::Error::from(std::io::ErrorKind::CrossesDevices)).context(format!(
                "cross-device {} not supported ({} export uid {}, {} export uid {})",
                op, a_label, a_uid, b_label, b_uid
            ));
        }
        entry
            .metrics
            .requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok((entry.fs.clone(), entry.metrics.clone()))
    }

    /// `gate`, refusing the change on a read-only export: the router adds
    /// the read-only flag of the export `handle` names to the gate a
    /// changing checked call is handed (WRITE, REMOVE, RMDIR), so that a
    /// front end that forgot to ask [`ExportRegistry::is_read_only`] still
    /// cannot change a read-only export. Never taken away: a gate that
    /// already refuses keeps refusing. Not for READ and LOOKUP, which
    /// change nothing, nor for COMMIT, which a read-only export serves
    /// (`crate::nfs::dispatcher` says why).
    fn refusing_on_read_only(&self, handle: &FileHandle, mut gate: Gate) -> Gate {
        gate.read_only |= self.is_read_only(handle);
        gate
    }

    /// The export that does the whole of a call of two objects (RENAME's
    /// directories, LINK's directory and file), told by the handles alone:
    /// the one both are of, counted one request. `None` when they are of
    /// two exports, or either is of none: then each is judged through its
    /// own export ([`across`](Self::across)).
    fn one_export(
        &self,
        first: &FileHandle,
        second: &FileHandle,
    ) -> Option<(Arc<LocalFilesystem>, Arc<ExportMetrics>)> {
        let snapshot = self.router.as_ref().state.load();
        match (
            snapshot.peek_for_handle(first, self.client),
            snapshot.peek_for_handle(second, self.client),
        ) {
            (Ok((a, _)), Ok((b, _))) if a == b => self.inner_for_handle(first).ok(),
            _ => None,
        }
    }

    /// A call of two objects that are not of one export: each judged by its
    /// gate through its own export, the first first
    /// (`by_parts::two_exports`), as nfsd answers NFS3ERR_XDEV only once
    /// both handles are verified (`nfsd_rename`, fs/nfsd/vfs.c); their
    /// attributes as judged, or what stopped it.
    ///
    /// Counted as main counted the two GATTRs its handler's gates made
    /// before it answered XDEV itself: a request of each export reached
    /// (the second's only once the first let the request through, and
    /// none for a handle of no export), an error of the export whose object
    /// could not be had; neither a refusal nor XDEV is an error.
    async fn across(
        &self,
        (first, first_gate): (&FileHandle, &Gate),
        (second, second_gate): (&FileHandle, &Gate),
    ) -> Result<(FileAttributes, FileAttributes), StoppedAt> {
        let had = self.inner_for_handle(first);
        let first_metrics = had.as_ref().ok().map(|(_, metrics)| Arc::clone(metrics));
        let second_metrics = std::sync::OnceLock::new();
        let reach_second = || {
            let had = self.inner_for_handle(second);
            if let Ok((_, metrics)) = &had {
                let _ = second_metrics.set(Arc::clone(metrics));
            }
            had.map(|(inner, _)| inner)
        };
        let answer = by_parts::two_exports(
            (had.map(|(inner, _)| inner), first, first_gate),
            (reach_second, second, second_gate),
        )
        .await;
        if let Err(StoppedAt {
            at,
            stopped: Stopped::Failed(_),
            ..
        }) = &answer
        {
            let metrics = match at {
                super::Which::First => first_metrics,
                super::Which::Second => second_metrics.get().cloned(),
            };
            if let Some(metrics) = metrics {
                metrics
                    .errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        answer
    }
}

/// A WRITE's answer, counted for its export: the bytes written, or an
/// error, an object that could not be had or a write that failed. A
/// refusal is none: the gate's, or the kernel's of a write made as the
/// caller (`Refused` in the write's error: the local backend writes a
/// set-id file as its caller).
fn count_written(metrics: &ExportMetrics, answer: &Result<Result<Written>, Stopped>) {
    use std::sync::atomic::Ordering::Relaxed;
    match answer {
        Ok(Ok(written)) => {
            let count = u64::from(written.count());
            metrics.bytes_written.fetch_add(count, Relaxed);
        }
        Ok(done) if failed(done) => {
            metrics.errors.fetch_add(1, Relaxed);
        }
        Err(Stopped::Failed(_)) => {
            metrics.errors.fetch_add(1, Relaxed);
        }
        Ok(Err(_)) | Err(Stopped::Refused { .. }) => {}
    }
}

/// A changing checked call's error, counted for its export: an object
/// that could not be had or an operation that failed. A refusal is none,
/// whether the gate's, the sticky rule's or the kernel's of a making made
/// as the caller (the last two answered as the operation's error,
/// `Refused` in it), as the gates' refusals were none when they were
/// GETATTRs of their own.
fn count_changed<T>(metrics: &ExportMetrics, answer: &Result<Changed<T>, Stopped>) {
    let failed = match answer {
        Err(Stopped::Failed(_)) => true,
        Err(Stopped::Refused { .. }) => false,
        Ok(changed) => changed.done.as_ref().is_err_and(|error| {
            !error
                .chain()
                .any(|cause| cause.downcast_ref::<super::Refused>().is_some())
        }),
    };
    if failed {
        metrics
            .errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_ANON_ID, Squash};
    use crate::fsal::handle::MAX_HANDLE_LEN;
    /// The length of the handles made up here, which no export issued.
    const HANDLE_LEN: usize = 32;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn export(name: &str, uid: u32, path: PathBuf, read_only: bool) -> ExportConfig {
        ExportConfig {
            read_only: read_only,
            ..ExportConfig::local(name, uid, path)
        }
    }

    crate::test_volumes::volume_test! {
    /// On ext4 and on XFS (the copy mounted `nouuid`, as XFS asks for a
    /// second volume of one UUID): two exports of a volume and of its
    /// block-level copy are refused, at startup and when the second is
    /// added (the dry run too), naming both and the remedy for each
    /// filesystem; nothing is added. One volume exported twice, and the
    /// same volume mounted at a second place, start: one space of inode
    /// numbers, one device number.
    fn a_volume_and_its_copy_are_refused_one_volume_twice_is_not() {
        use crate::test_volumes::Volume;
        let base = TempDir::new().unwrap();
        for kind in ["ext4", "xfs"] {
            let mut live = Volume::make(kind, base.path(), &format!("{kind}-live"));
            std::fs::create_dir(live.at.join("d")).unwrap();
            std::fs::create_dir(live.at.join("e")).unwrap();
            live.unmount();
            let copy = live.copy(base.path(), &format!("{kind}-copy"));
            live.mount_with(if kind == "xfs" { "nouuid" } else { "defaults" });
            let live_d = export("/live", 1, live.at.join("d"), false);
            let copy_d = export("/copy", 2, copy.at.join("d"), false);

            let refused = MultiExportFilesystem::build_from_config(
                &[live_d.clone(), copy_d.clone()],
                HandleKey::for_test(),
            )
            .err()
            .unwrap()
            .to_string();
            assert!(
                refused.starts_with("The exports '/live' and '/copy' cannot both be served: "),
                "{kind}: {refused}"
            );
            for remedy in [
                "`tune2fs -U random <device>` for ext4",
                "`xfs_admin -U generate <device>` for XFS",
            ] {
                assert!(refused.contains(remedy), "{kind}: {refused}");
            }
            let router = MultiExportFilesystem::build_from_config(
                std::slice::from_ref(&live_d),
                HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
            let dry = router.dry_run_add(&copy_d).err().unwrap().to_string();
            assert!(dry.starts_with("The exports '/live' and '/copy'"), "{dry}");
            let added = router.add_export(&copy_d).err().unwrap().to_string();
            assert_eq!(added, dry);
            assert_eq!(router.list_exports().len(), 1, "{kind}: nothing added");
            drop(router);

            let second = base.path().join(format!("{kind}-second"));
            std::fs::create_dir(&second).unwrap();
            let mounted = std::process::Command::new("mount")
                .args(["-t", kind])
                .arg(&live.device.node)
                .arg(&second)
                .status()
                .unwrap();
            assert!(mounted.success(), "{kind}: a second mount");
            let twice = MultiExportFilesystem::build_from_config(
                &[
                    live_d,
                    export("/e", 3, live.at.join("e"), false),
                    export("/second", 4, second.join("d"), false),
                ],
                HandleKey::for_test(),
            );
            assert!(twice.is_ok(), "{kind}: {:#}", twice.err().unwrap());
            drop(twice);
            let unmounted = std::process::Command::new("umount")
                .arg(&second)
                .status()
                .unwrap();
            assert!(unmounted.success());
        }
    }
    }

    /// One file reached through two exports of one filesystem, by a hard
    /// link, is one object to lock, with one arbiter: a lock taken through
    /// one export is in the way through the other. Another file is
    /// another object. The key is had from the handle alone: a file
    /// removed still has one, and a handle never issued is refused as
    /// not ours.
    #[tokio::test]
    async fn one_file_through_two_exports_is_one_object_to_lock() {
        use crate::fsal::Unusable;
        use crate::fsal::locks::{Acquired, Mode, OwnerToken, Range};
        let dir = TempDir::new().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::fs::write(a.join("f"), b"f").unwrap();
        std::fs::write(a.join("h"), b"h").unwrap();
        std::fs::hard_link(a.join("f"), b.join("g")).unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export("/a", 1, a.clone(), false), export("/b", 2, b, false)],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let root = |name: &str| router.root_handle_for(name).unwrap();
        let (in_a, in_b) = (root("/a"), root("/b"));
        let f = router.lookup(&in_a, &checked_lookup("f")).await.unwrap();
        let g = router.lookup(&in_b, &checked_lookup("g")).await.unwrap();
        let h = router.lookup(&in_a, &checked_lookup("h")).await.unwrap();
        assert_ne!(f, g, "two exports, two handles");
        let (of, og, oh) = (
            router.lock_object(&f).unwrap(),
            router.lock_object(&g).unwrap(),
            router.lock_object(&h).unwrap(),
        );
        assert_eq!(of.key, og.key);
        assert_ne!(of.key, oh.key);
        assert!(of.key.as_bytes().starts_with(b"\x05local"));
        assert!(Arc::ptr_eq(&of.arbiter, &og.arbiter));
        assert!(Arc::ptr_eq(&of.arbiter, &oh.arbiter));
        let (one, two) = (OwnerToken::new(b"1"), OwnerToken::new(b"2"));
        let (all, x) = (Range::WHOLE, Mode::Exclusive);
        let through_f = of.arbiter.acquire(&of.key, &one, all, x, false).await;
        assert_eq!(through_f.unwrap(), Acquired::Granted);
        let through_g = og.arbiter.acquire(&og.key, &two, all, x, false).await;
        assert!(matches!(through_g.unwrap(), Acquired::Conflict(_)));
        let other = oh.arbiter.acquire(&oh.key, &two, all, x, false).await;
        assert_eq!(other.unwrap(), Acquired::Granted);

        std::fs::remove_file(a.join("h")).unwrap();
        assert_eq!(router.lock_object(&h).unwrap().key, oh.key);
        let mut forged = f.clone();
        *forged.last_mut().unwrap() ^= 1;
        let refused = router.lock_object(&forged).unwrap_err();
        assert_eq!(HandleError::of(&refused), Some(Unusable::NotOurs));
    }

    /// Build a router with two exports rooted at fresh temp dirs.
    /// Returns the router plus the temp dirs (kept alive for the test).
    fn build_two_export_router() -> (InProcess, TempDir, TempDir) {
        let data_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();
        let exports = vec![
            export("/data", 1, data_dir.path().to_path_buf(), false),
            export("/backup", 2, backup_dir.path().to_path_buf(), true),
        ];
        let router =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build_from_config must succeed for valid exports")
                .serving(crate::clients::Client::IN_PROCESS);
        (router, data_dir, backup_dir)
    }

    /// REMOVE and RMDIR, checked, are one request of their export each,
    /// and an error of it when the removal failed (an entry not there) or
    /// the directory could not be had; neither a removal that worked nor
    /// a refusal of the gate is.
    #[tokio::test]
    async fn a_checked_removal_is_counted_for_its_export() {
        use crate::fsal::Requires;
        let (router, data, _backup) = build_two_export_router();
        std::fs::write(data.path().join("f"), b"content").unwrap();
        std::fs::create_dir(data.path().join("d")).unwrap();
        std::fs::create_dir(data.path().join("gone")).unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let gone = router.lookup(&root, &checked_lookup("gone")).await.unwrap();
        let (f, d, x) = (checked_entry("f"), checked_entry("d"), checked_entry("x"));
        std::fs::remove_dir(data.path().join("gone")).unwrap();
        let counted = || {
            let of = &router.export_metrics()[0];
            (of.requests, of.errors)
        };
        let directory = || Gate::without_permission(Requires::Directory, false);
        let before = counted();
        let delta = |(r, e): (u64, u64)| (r - before.0, e - before.1);

        let removed = router.remove_checked(&root, directory(), &f);
        assert!(removed.await.unwrap().done.is_ok());
        assert_eq!(delta(counted()), (1, 0));
        let removed = router.rmdir_checked(&root, directory(), &d);
        assert!(removed.await.unwrap().done.is_ok());
        assert_eq!(delta(counted()), (2, 0));
        let missing = router.remove_checked(&root, directory(), &f);
        assert!(missing.await.unwrap().done.is_err());
        assert_eq!(delta(counted()), (3, 1));
        let file_gate = Gate::without_permission(Requires::RegularFile, false);
        let refused = router.rmdir_checked(&root, file_gate, &x);
        assert!(matches!(refused.await, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (4, 1));
        let failed = router.remove_checked(&gone, directory(), &x);
        assert!(matches!(failed.await, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (5, 2));
        // Refused by the sticky rule: an entry of root's, in a sticky
        // directory, by nobody (the gate's caller, uid u32::MAX).
        let sticky = data.path().join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        std::fs::write(sticky.join("theirs"), b"t").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let sticky = router
            .lookup(&root, &checked_lookup("sticky"))
            .await
            .unwrap();
        let theirs = checked_entry("theirs");
        let refused = router.remove_checked(&sticky, directory(), &theirs).await;
        let refused = refused.unwrap().done.unwrap_err();
        let sticky_refusal = refused.downcast_ref::<crate::fsal::Refused>().copied();
        assert_eq!(sticky_refusal, Some(crate::fsal::Refused::Sticky));
        // The lookup is a request of its own; the refusal no error.
        assert_eq!(delta(counted()), (7, 2));
    }

    /// READLINK is one request of its export, an error when the link could
    /// not be had or could not be read, none when its gate refused; and a
    /// read-only export serves it.
    #[tokio::test]
    async fn a_readlink_is_counted_for_its_export() {
        use crate::fsal::{Requires, text_of};
        use crate::test_refused_calls::{Call, refused};
        let (router, _data, backup) = build_two_export_router();
        for name in ["link", "gone"] {
            std::os::unix::fs::symlink("text", backup.path().join(name)).unwrap();
        }
        let root = router.root_handle_for("/backup").unwrap();
        assert!(router.is_read_only(&root));
        let link = router.lookup(&root, &checked_lookup("link")).await.unwrap();
        let gone = router.lookup(&root, &checked_lookup("gone")).await.unwrap();
        std::fs::remove_file(backup.path().join("gone")).unwrap();
        let counted = || {
            let of = &router.export_metrics()[1];
            (of.requests, of.errors)
        };
        let before = counted();
        let delta = |(r, e): (u64, u64)| (r - before.0, e - before.1);
        let gate = || Gate::without_permission(Requires::SymbolicLink, false);

        let text = text_of(&router, &link).await.unwrap();
        assert_eq!(text.as_bytes(), b"text");
        assert_eq!(delta(counted()), (1, 0));
        let refused_kind = router.readlink(&root, gate()).await;
        assert!(matches!(refused_kind, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (2, 0));
        let failed = router.readlink(&gone, gate()).await;
        assert!(matches!(failed, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (3, 1));
        let (router, link) = (&router, &link);
        let unread = refused(Call::ReadLink, libc::EACCES, || {
            router.readlink(link, gate())
        });
        assert!(unread.unwrap().done.is_err());
        assert_eq!(delta(counted()), (4, 2));
    }

    /// SETATTR, checked, is one request of its export (main's handler made
    /// three calls of the backend: the gate's GETATTR, the change, the
    /// GETATTR after), and an error of it when the object could not be
    /// had or the change failed (a sync that failed); neither a change
    /// that worked nor a refusal is.
    #[tokio::test]
    async fn a_checked_setattr_is_counted_for_its_export() {
        use crate::fsal::{Identity, Requires, Want};
        let (router, data, _backup) = build_two_export_router();
        std::fs::write(data.path().join("f"), b"content").unwrap();
        std::fs::write(data.path().join("gone"), b"content").unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let f = router.lookup(&root, &checked_lookup("f")).await.unwrap();
        let gone = router.lookup(&root, &checked_lookup("gone")).await.unwrap();
        std::fs::remove_file(data.path().join("gone")).unwrap();
        let counted = || {
            let of = &router.export_metrics()[0];
            (of.requests, of.errors)
        };
        let as_ = |uid| Gate {
            kind: Requires::Any,
            read_only: false,
            who: Identity::new(uid, uid, []),
            want: Want::Nothing,
        };
        let mode = crate::fsal::SetAttributes {
            mode: Some(0o600),
            ..Default::default()
        };
        let before = counted();
        let delta = |(r, e): (u64, u64)| (r - before.0, e - before.1);

        let set = router.setattr_checked(&f, as_(0), mode, None).await;
        assert!(set.unwrap().done.is_ok());
        assert_eq!(delta(counted()), (1, 0));
        let refused = router.setattr_checked(&f, as_(54321), mode, None).await;
        assert!(matches!(refused, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (2, 0));
        let failed = router.setattr_checked(&gone, as_(0), mode, None).await;
        assert!(matches!(failed, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (3, 1));
        {
            use crate::fsal::durable::record;
            let _failing = record::fail_syncs_of(record::at(&data.path().join("f")));
            let unsynced = router.setattr_checked(&f, as_(0), mode, None).await;
            assert!(unsynced.unwrap().done.is_err());
        }
        assert_eq!(delta(counted()), (4, 2));
    }

    /// The router refuses a change of a read-only export whatever the gate
    /// it is handed says: a gate that says "writable" is answered
    /// [`Refused::ReadOnly`](crate::fsal::Refused::ReadOnly) for WRITE,
    /// REMOVE, RMDIR, CREATE of a name that is free, MKDIR, SYMLINK and
    /// MKNOD, and nothing is changed; READ, LOOKUP and COMMIT are served,
    /// and CREATE UNCHECKED of a name that is taken answers what is there,
    /// unchanged, as it asks nothing more of the directory, but refuses
    /// the size of the file it was sent ([`Gate::writing`]).
    #[tokio::test]
    async fn a_read_only_export_refuses_a_change_whatever_the_gate_says() {
        use crate::fsal::{ReadRange, Refused, Requires, WriteAt, any_file};
        let (router, _data, backup) = build_two_export_router();
        std::fs::write(backup.path().join("f"), b"content").unwrap();
        std::fs::create_dir(backup.path().join("d")).unwrap();
        let root = router.root_handle_for("/backup").unwrap();
        let file = router.lookup(&root, &checked_lookup("f")).await.unwrap();
        let writable = || Gate::without_permission(Requires::Directory, false);
        let read_only = |stopped: &Result<_, Stopped>| {
            matches!(
                stopped,
                Err(Stopped::Refused {
                    refused: Refused::ReadOnly,
                    ..
                })
            )
        };

        let at = WriteAt::new(0, b"CO").unwrap();
        let written = router.write_checked(&file, any_file(), at).await;
        assert!(read_only(&written.map(|_| ())));
        let removed = router
            .remove_checked(&root, writable(), &checked_entry("f"))
            .await;
        assert!(read_only(&removed.map(|_| ())));
        let removed = router
            .rmdir_checked(&root, writable(), &checked_entry("d"))
            .await;
        assert!(read_only(&removed.map(|_| ())));
        let none = crate::fsal::SetAttributes::default();
        let new = checked_entry("new");
        let made = [
            router
                .create_checked(
                    &root,
                    writable(),
                    &new,
                    crate::fsal::CreateHow::Guarded(none),
                )
                .await,
            router.mkdir_checked(&root, writable(), &new, none).await,
            router
                .symlink_checked(
                    &root,
                    writable(),
                    &new,
                    &crate::fsal::name::checked_text("f"),
                    none,
                )
                .await,
            router
                .mknod_checked(
                    &root,
                    writable(),
                    &new,
                    (crate::fsal::FileType::NamedPipe, (0, 0)),
                    none,
                )
                .await,
        ];
        for made in made {
            assert!(read_only(&made.map(|_| ())));
        }
        assert!(!backup.path().join("new").exists());
        let sized = crate::fsal::SetAttributes {
            size: Some(0),
            ..none
        };
        let unchecked = |sent| crate::fsal::CreateHow::Unchecked(sent);
        let f = checked_entry("f");
        let kept = router
            .create_checked(&root, writable(), &f, unchecked(none))
            .await;
        let kept = kept.unwrap();
        assert!(kept.done.is_ok());
        // Nothing of the directory changed: its attributes after alone.
        assert!(kept.around.before.is_none() && kept.around.after.is_some());
        let truncated = router
            .create_checked(&root, writable(), &f, unchecked(sized))
            .await;
        let refused = truncated.unwrap().done.unwrap_err();
        assert_eq!(refused.downcast_ref::<Refused>(), Some(&Refused::ReadOnly));
        assert_eq!(std::fs::read(backup.path().join("f")).unwrap(), b"content");
        assert!(backup.path().join("d").exists());
        // SETATTR, through a gate that asks nothing of the export, of the
        // file and of the directory.
        let anything = || Gate::without_permission(Requires::Any, false);
        let mode = crate::fsal::SetAttributes {
            mode: Some(0o600),
            ..none
        };
        for object in [&file, &root] {
            let set = router.setattr_checked(object, anything(), mode, None).await;
            assert!(read_only(&set.map(|_| ())));
        }
        use std::os::unix::fs::MetadataExt;
        let mode_of = |name| std::fs::metadata(backup.path().join(name)).unwrap().mode() & 0o7777;
        assert_ne!(mode_of("f"), 0o600);
        assert_ne!(mode_of(""), 0o600);

        let read = router.read_checked(&file, any_file(), ReadRange::clamped(0, 4), Vec::new());
        assert!(read.await.unwrap().is_ok());
        let name = checked_lookup("f");
        let looked = router.lookup_checked(&root, writable(), &name);
        assert!(looked.await.unwrap().done.is_ok());
        let committed = router.commit_checked(&file, any_file(), 0, 0).await;
        assert!(committed.unwrap().done.is_ok());
    }

    /// RENAME and LINK of a read-only export, through gates that say
    /// nothing of it: the router adds its read-only flag to each gate, so
    /// the first object is refused `Refused::ReadOnly`, and nothing moves
    /// or is linked.
    #[tokio::test]
    async fn a_read_only_export_refuses_a_rename_and_a_link_whatever_the_gates_say() {
        use crate::fsal::{Refused, RenameEnd, Requires, StoppedAt, Which};
        let (router, data_dir, backup) = build_two_export_router();
        std::fs::write(backup.path().join("f"), b"content").unwrap();
        let root = router.root_handle_for("/backup").unwrap();
        let file = router.lookup(&root, &checked_lookup("f")).await.unwrap();
        let writable = || Gate::without_permission(Requires::Directory, false);
        let (f, g) = (checked_entry("f"), checked_entry("g"));
        let end = |name| RenameEnd {
            dir: &root,
            gate: writable(),
            name,
        };
        let renamed = router.rename_checked(end(&f), end(&g)).await.map(drop);
        let files = Gate::without_permission(Requires::NotDirectory, false);
        let linked = router
            .link_checked(&file, files, &root, writable(), &g)
            .await
            .map(drop);
        for answer in [renamed, linked] {
            assert!(
                matches!(
                    answer,
                    Err(StoppedAt {
                        at: Which::First,
                        stopped: Stopped::Refused {
                            refused: Refused::ReadOnly,
                            ..
                        },
                        ..
                    })
                ),
                "{answer:?}"
            );
        }
        assert!(backup.path().join("f").exists() && !backup.path().join("g").exists());

        // From a writable export to the read-only one: the target's gate
        // is refused for its export's flag, before the two exports are
        // found apart (NFS3ERR_ROFS, not NFS3ERR_XDEV).
        std::fs::write(data_dir.path().join("f"), b"content").unwrap();
        let data = router.root_handle_for("/data").unwrap();
        let from = RenameEnd {
            dir: &data,
            gate: writable(),
            name: &f,
        };
        let answer = router.rename_checked(from, end(&g)).await.map(drop);
        assert!(
            matches!(
                answer,
                Err(StoppedAt {
                    at: Which::Second,
                    stopped: Stopped::Refused {
                        refused: Refused::ReadOnly,
                        ..
                    },
                    ..
                })
            ),
            "{answer:?}"
        );

        // LINK of the read-only export's file into the writable one: the
        // file's gate is refused for its export's flag, before the two
        // exports are found apart (NFS3ERR_ROFS, main's order: the file's
        // export before XDEV), with the directory's attributes and the
        // file's as judged.
        let files = Gate::without_permission(Requires::NotDirectory, false);
        let answer = router
            .link_checked(&file, files, &data, writable(), &g)
            .await
            .map(drop);
        match answer {
            Err(StoppedAt {
                at: Which::Second,
                stopped:
                    Stopped::Refused {
                        refused: Refused::ReadOnly,
                        seen: Some(seen),
                    },
                other: Some(dir),
            }) => {
                assert_eq!(seen.size, 7, "the file as judged");
                assert_eq!(dir.ftype, crate::fsal::FileType::Directory);
            }
            other => panic!("{other:?}"),
        }
        assert!(!data_dir.path().join("g").exists());
    }

    /// RENAME and LINK, checked, are an error of their export when the
    /// operation failed (a source not there, a name taken) or an object
    /// could not be had; neither one that worked, nor a refusal of a gate,
    /// nor one of a rule (the sticky rule) is.
    #[tokio::test]
    async fn a_checked_rename_and_link_are_counted_for_their_export() {
        use crate::fsal::access::{EXEC, Identity, WRITE, Want};
        use crate::fsal::{RenameEnd, Requires};
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::Ordering::Relaxed;
        let (router, data, _backup) = build_two_export_router();
        for (name, mode) in [("open", 0o777), ("sticky", 0o1777), ("gone", 0o777)] {
            std::fs::create_dir(data.path().join(name)).unwrap();
            std::fs::set_permissions(
                data.path().join(name),
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
            .unwrap();
        }
        std::fs::write(data.path().join("open/f"), b"f").unwrap();
        std::fs::write(data.path().join("sticky/theirs"), b"t").unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let at = |name: &'static str| {
            let (router, root) = (&router, &root);
            async move { router.lookup(root, &checked_lookup(name)).await.unwrap() }
        };
        let (open, sticky, gone) = (at("open").await, at("sticky").await, at("gone").await);
        std::fs::remove_dir(data.path().join("gone")).unwrap();
        let owner = std::fs::metadata(data.path()).unwrap().uid();
        let caller = |uid: u32| Gate {
            kind: Requires::Directory,
            read_only: false,
            who: Identity::new(uid, 65000, []),
            want: Want::Bits(WRITE | EXEC),
        };
        let errors = || router.state.load().by_uid[&1].metrics.errors.load(Relaxed);
        let rename = |from: &FileHandle, f: &str, to: &FileHandle, t: &str, uid: u32| {
            let (from, to, f, t) = (from.clone(), to.clone(), checked_entry(f), checked_entry(t));
            let router = &router;
            async move {
                let from = RenameEnd {
                    dir: &from,
                    gate: caller(uid),
                    name: &f,
                };
                let to = RenameEnd {
                    dir: &to,
                    gate: caller(uid),
                    name: &t,
                };
                let _ = router.rename_checked(from, to).await;
            }
        };
        let file_gate = || Gate::without_permission(Requires::NotDirectory, false);
        let file = router.lookup(&open, &checked_lookup("f")).await.unwrap();

        // (what, the call, errors it adds)
        let before = errors();
        rename(&open, "f", &open, "g", owner).await;
        assert_eq!(errors() - before, 0, "a rename that worked");
        rename(&open, "none", &open, "x", owner).await;
        assert_eq!(errors() - before, 1, "a source not there");
        rename(&sticky, "theirs", &sticky, "mine", owner + 1).await;
        assert_eq!(errors() - before, 1, "the sticky rule");
        rename(&open, "g", &gone, "g", owner).await;
        assert_eq!(errors() - before, 2, "a target gone");
        let name = checked_entry("g");
        let _ = router
            .link_checked(&file, file_gate(), &open, caller(owner), &name)
            .await;
        assert_eq!(errors() - before, 3, "a name taken");
        let _ = router
            .link_checked(&file, file_gate(), &gone, caller(owner), &name)
            .await;
        assert_eq!(errors() - before, 4, "a directory gone");
        let second = checked_entry("second");
        let _ = router
            .link_checked(&file, file_gate(), &open, caller(owner), &second)
            .await;
        assert_eq!(errors() - before, 4, "a link that worked");
    }

    /// RENAME, checked, that the kernel refuses the caller (the local
    /// backend makes its rename as the caller) is a refusal, no error of
    /// its export: an immutable file renamed by the export's owner is
    /// EPERM from `may_delete` (fs/namei.c), carried as
    /// `Refused::NotPermitted`, and stays; a source not there, the
    /// rename's own failure, is an error.
    #[tokio::test]
    async fn a_rename_the_kernel_refuses_the_caller_is_no_error_of_its_export() {
        use crate::fsal::access::{EXEC, Identity, WRITE, Want};
        use crate::fsal::{RenameEnd, Requires};
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::Ordering::Relaxed;
        let (router, data, _backup) = build_two_export_router();
        let open = data.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        std::fs::write(open.join("fixed"), b"f").unwrap();
        assert!(
            set_flags(&open.join("fixed"), FS_IMMUTABLE_FL),
            "no inode flags"
        );
        let root = router.root_handle_for("/data").unwrap();
        let open_handle = router.lookup(&root, &checked_lookup("open")).await.unwrap();
        let owner = std::fs::metadata(data.path()).unwrap().uid();
        let errors = || router.state.load().by_uid[&1].metrics.errors.load(Relaxed);
        let rename = |f: &str, t: &str| {
            let (dir, f, t) = (open_handle.clone(), checked_entry(f), checked_entry(t));
            let router = &router;
            async move {
                let gate = || Gate {
                    kind: Requires::Directory,
                    read_only: false,
                    who: Identity::new(owner, 65000, []),
                    want: Want::Bits(WRITE | EXEC),
                };
                let from = RenameEnd {
                    dir: &dir,
                    gate: gate(),
                    name: &f,
                };
                let to = RenameEnd {
                    dir: &dir,
                    gate: gate(),
                    name: &t,
                };
                router.rename_checked(from, to).await.unwrap().done
            }
        };
        let before = errors();
        let refused = rename("fixed", "moved").await.unwrap_err();
        let carried = refused
            .chain()
            .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
            .copied();
        assert!(set_flags(&open.join("fixed"), 0));
        assert_eq!(
            carried,
            Some(crate::fsal::Refused::NotPermitted),
            "{refused:#}"
        );
        assert_eq!(errors() - before, 0, "the kernel's refusal");
        assert!(open.join("fixed").exists() && !open.join("moved").exists());
        assert!(rename("none", "x").await.is_err());
        assert_eq!(errors() - before, 1, "a source not there");
    }

    /// Set the inode flags of `path` (`FS_IOC_SETFLAGS`); whether the
    /// filesystem took them.
    fn set_flags(path: &std::path::Path, flags: libc::c_int) -> bool {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).unwrap();
        // SAFETY: the descriptor is open for the call, and the argument
        // points at an int, as FS_IOC_SETFLAGS reads.
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
    }

    /// `FS_IMMUTABLE_FL` (include/uapi/linux/fs.h).
    const FS_IMMUTABLE_FL: libc::c_int = 0x10;

    /// A WRITE the kernel refuses its caller (`Refused` in the write's
    /// error, as the local backend gives it for a set-id file written as
    /// its caller) is no error of its export, EACCES and EPERM alike; a
    /// write that failed otherwise is one, and so is an object that could
    /// not be had.
    #[test]
    fn a_write_the_kernel_refuses_the_caller_is_no_error_of_its_export() {
        use crate::fsal::Refused;
        type Answer = std::result::Result<Result<Written>, Stopped>;
        let metrics = ExportMetrics::default();
        let errors = || metrics.errors.load(std::sync::atomic::Ordering::Relaxed);
        let refused = |refused: Refused| -> Answer {
            Ok(Err(
                anyhow::Error::new(refused).context("Failed to write file")
            ))
        };
        count_written(&metrics, &refused(Refused::Denied));
        count_written(&metrics, &refused(Refused::NotPermitted));
        assert_eq!(errors(), 0, "the kernel's refusals");
        let full = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC));
        let failed: Answer = Ok(Err(full.context("Failed to write file")));
        count_written(&metrics, &failed);
        assert_eq!(errors(), 1, "a write that failed");
        let unhad: Answer = Err(Stopped::Failed(anyhow::anyhow!("no object")));
        count_written(&metrics, &unhad);
        assert_eq!(errors(), 2, "an object not had");
    }

    /// Each creating call, checked, that the kernel refuses the caller
    /// (the local backend makes each object as the caller) is a refusal,
    /// no error of its export: an immutable directory is EPERM from
    /// `inode_permission` (fs/namei.c) for every making, carried as
    /// `Refused::NotPermitted`, and nothing is made. A making that fails
    /// is still an error of its export: a caller with an id that is none,
    /// whom the daemon cannot act as (its own failure, before any call).
    #[tokio::test]
    async fn a_making_the_kernel_refuses_the_caller_is_no_error_of_its_export() {
        use crate::fsal::access::{EXEC, Identity, WRITE, Want};
        use crate::fsal::{CreateHow, FileType, Requires, SetAttributes};
        let (router, data, _backup) = build_two_export_router();
        let fixed = data.path().join("fixed");
        std::fs::create_dir(&fixed).unwrap();
        std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let named = checked_lookup("fixed");
        let dir = router.lookup(&root, &named).await.unwrap();
        let errors = || router.export_metrics()[0].errors;
        let make = |uid: u32, how: &'static str| {
            let (dir, router) = (dir.clone(), &router);
            async move {
                let gate = Gate {
                    kind: Requires::Directory,
                    read_only: false,
                    who: Identity::new(uid, 4321, []),
                    want: Want::Bits(WRITE | EXEC),
                };
                let (name, sent) = (checked_entry(how), SetAttributes::default());
                let answer = match how {
                    "unchecked" => {
                        let how = CreateHow::Unchecked(sent);
                        router.create_checked(&dir, gate, &name, how).await
                    }
                    "guarded" => {
                        let how = CreateHow::Guarded(sent);
                        router.create_checked(&dir, gate, &name, how).await
                    }
                    "exclusive" => {
                        let how = CreateHow::Exclusive([7; 8]);
                        router.create_checked(&dir, gate, &name, how).await
                    }
                    "mkdir" => router.mkdir_checked(&dir, gate, &name, sent).await,
                    "symlink" => {
                        router
                            .symlink_checked(
                                &dir,
                                gate,
                                &name,
                                &crate::fsal::name::checked_text("x"),
                                sent,
                            )
                            .await
                    }
                    _ => {
                        let node = (FileType::NamedPipe, (0, 0));
                        router.mknod_checked(&dir, gate, &name, node, sent).await
                    }
                };
                let error = answer.unwrap().done.err().expect("nothing is made");
                error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
                    .copied()
            }
        };
        let creating = ["unchecked", "guarded", "exclusive"];
        let makings = creating.into_iter().chain(["mkdir", "symlink", "mknod"]);
        assert!(set_flags(&fixed, FS_IMMUTABLE_FL), "no inode flags");
        let before = errors();
        let mut refused = Vec::new();
        for how in makings.clone() {
            refused.push(make(4321, how).await);
        }
        let counted = errors() - before;
        assert!(set_flags(&fixed, 0));
        assert_eq!(refused, [Some(crate::fsal::Refused::NotPermitted); 6]);
        assert_eq!(counted, 0, "the kernel's refusals");
        let before = errors();
        for how in makings {
            assert_eq!(make(u32::MAX, how).await, None, "{how}");
        }
        assert_eq!(errors() - before, 6, "the daemon's failures");
        assert_eq!(std::fs::read_dir(&fixed).unwrap().count(), 0);
    }

    /// RENAME and LINK of two objects of two exports are counted as main
    /// counted them, with its two GETATTRs before its own XDEV: a request
    /// of each export reached, the second's only once the first let the
    /// request through, none for a handle of no export; an error of the
    /// export whose object could not be had; neither a refusal nor XDEV is
    /// an error. And they are judged before they are found apart: a caller
    /// refused on the first is NFS3ERR_ACCES's refusal with the first's
    /// attributes as judged, a first object gone a stop at the first, not
    /// XDEV.
    #[tokio::test]
    async fn two_exports_are_judged_then_counted_as_main_counted_them() {
        use crate::fsal::access::{EXEC, Identity, WRITE, Want};
        use crate::fsal::{Refused, RenameEnd, Requires, StoppedAt, Which};
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::Ordering::Relaxed;
        let (one, two) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/one", 1, one.path().to_path_buf(), false),
                export("/two", 2, two.path().to_path_buf(), false),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        for (dir, mode) in [("open", 0o777), ("shut", 0o755), ("gone", 0o777)] {
            std::fs::create_dir(one.path().join(dir)).unwrap();
            std::fs::set_permissions(
                one.path().join(dir),
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
            .unwrap();
        }
        std::fs::write(one.path().join("open/f"), b"f").unwrap();
        let (top, other) = (
            router.root_handle_for("/one").unwrap(),
            router.root_handle_for("/two").unwrap(),
        );
        let at = |name: &'static str| {
            let (router, top) = (&router, &top);
            async move { router.lookup(top, &checked_lookup(name)).await.unwrap() }
        };
        let (open, shut, gone) = (at("open").await, at("shut").await, at("gone").await);
        std::fs::remove_dir(one.path().join("gone")).unwrap();
        let no_export = {
            let mut handle = open.clone();
            handle[..4].copy_from_slice(&9u32.to_be_bytes());
            handle
        };
        let owner = std::fs::metadata(one.path()).unwrap().uid();
        let caller = |uid: u32| Gate {
            kind: Requires::Directory,
            read_only: false,
            who: Identity::new(uid, 65000, []),
            want: Want::Bits(WRITE | EXEC),
        };
        let counts = |uid: u32| {
            let metrics = &router.state.load().by_uid[&uid].metrics;
            (metrics.requests.load(Relaxed), metrics.errors.load(Relaxed))
        };
        let f = checked_entry("f");
        // (what, the first directory, the caller, where it stops, what
        // each export counts: (requests, errors) of /one, then of /two)
        let rows: [(
            &str,
            &FileHandle,
            u32,
            Option<Which>,
            (u64, u64),
            (u64, u64),
        ); 4] = [
            ("XDEV", &open, owner, None, (1, 0), (1, 0)),
            (
                "the first refused",
                &shut,
                owner + 1,
                Some(Which::First),
                (1, 0),
                (0, 0),
            ),
            (
                "the first gone",
                &gone,
                owner,
                Some(Which::First),
                (1, 1),
                (0, 0),
            ),
            (
                "the first of no export",
                &no_export,
                owner,
                Some(Which::First),
                (0, 0),
                (0, 0),
            ),
        ];
        for (what, from_dir, uid, stops, wanted_one, wanted_two) in rows {
            let (before_one, before_two) = (counts(1), counts(2));
            let from = RenameEnd {
                dir: from_dir,
                gate: caller(uid),
                name: &f,
            };
            let to = RenameEnd {
                dir: &other,
                gate: caller(uid),
                name: &f,
            };
            let answer = router.rename_checked(from, to).await;
            let (after_one, after_two) = (counts(1), counts(2));
            let delta =
                |after: (u64, u64), before: (u64, u64)| (after.0 - before.0, after.1 - before.1);
            assert_eq!(delta(after_one, before_one), wanted_one, "{what}: /one");
            assert_eq!(delta(after_two, before_two), wanted_two, "{what}: /two");
            match (stops, answer) {
                (None, Ok(renamed)) => {
                    let error = renamed.done.unwrap_err();
                    let kind = error
                        .chain()
                        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                        .map(std::io::Error::kind);
                    assert_eq!(kind, Some(std::io::ErrorKind::CrossesDevices), "{what}");
                    assert!(renamed.from.after.is_some() && renamed.to.after.is_some());
                }
                (
                    Some(Which::First),
                    Err(StoppedAt {
                        at: Which::First,
                        stopped,
                        other,
                    }),
                ) => {
                    assert!(other.is_none(), "{what}");
                    if what == "the first refused" {
                        match stopped {
                            Stopped::Refused {
                                refused: Refused::Denied,
                                seen: Some(seen),
                            } => assert_eq!(seen.mode & 0o7777, 0o755, "{what}"),
                            stopped => panic!("{what}: {stopped:?}"),
                        }
                    } else {
                        assert!(matches!(stopped, Stopped::Failed(_)), "{what}: {stopped:?}");
                    }
                }
                (_, answer) => panic!("{what}: {answer:?}"),
            }
        }
        assert!(one.path().join("open/f").exists());
    }

    /// A checked call is one request of its export, and an error of it
    /// when the object could not be had or the operation failed; a gate's
    /// refusal is none, nor is a call that worked. What READ and WRITE
    /// moved is counted as by the unchecked calls.
    #[tokio::test]
    async fn a_checked_call_is_counted_for_its_export() {
        use crate::fsal::access::{Gate, Identity, Want};
        use crate::fsal::{ReadRange, Requires, WriteAt, any_file};
        let (router, data, _backup) = build_two_export_router();
        std::fs::write(data.path().join("f"), b"content").unwrap();
        std::fs::create_dir(data.path().join("d")).unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let file = router.lookup(&root, &checked_lookup("f")).await.unwrap();
        let gone = router.lookup(&root, &checked_lookup("d")).await.unwrap();
        std::fs::remove_dir(data.path().join("d")).unwrap();
        // (requests, errors, bytes read, bytes written) of /data.
        let counted = || {
            let of = &router.export_metrics()[0];
            (of.requests, of.errors, of.bytes_read, of.bytes_written)
        };
        let directory = || Gate::without_permission(Requires::Directory, false);
        // Refused: a stranger may not write a file of mode 0644.
        let stranger = || Gate {
            kind: Requires::RegularFile,
            read_only: false,
            who: Identity::new(4242, 4242, []),
            want: Want::Io(crate::fsal::access::WRITE),
        };
        let before = counted();
        let delta = |(r, e, br, bw): (u64, u64, u64, u64)| {
            (r - before.0, e - before.1, br - before.2, bw - before.3)
        };

        let read = router.read_checked(&file, any_file(), ReadRange::clamped(0, 4), Vec::new());
        assert!(read.await.unwrap().is_ok());
        assert_eq!(delta(counted()), (1, 0, 4, 0));
        let at = WriteAt::new(0, b"CO").unwrap();
        assert!(
            router
                .write_checked(&file, any_file(), at)
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(delta(counted()), (2, 0, 4, 2));
        let at = WriteAt::new(0, b"CO").unwrap();
        let refused = router.write_checked(&file, stranger(), at).await;
        assert!(matches!(refused, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (3, 0, 4, 2));
        let read = router.read_checked(&gone, any_file(), ReadRange::clamped(0, 4), Vec::new());
        assert!(matches!(read.await, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (4, 1, 4, 2));

        assert!(
            router
                .commit_checked(&file, any_file(), 0, 0)
                .await
                .unwrap()
                .done
                .is_ok()
        );
        assert_eq!(delta(counted()), (5, 1, 4, 2));
        let refused = router.commit_checked(&file, stranger(), 0, 0).await;
        assert!(matches!(refused, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (6, 1, 4, 2));
        let failed = router.commit_checked(&gone, any_file(), 0, 0).await;
        assert!(matches!(failed, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (7, 2, 4, 2));

        let found = router
            .lookup_checked(&root, directory(), &checked_lookup("f"))
            .await;
        assert!(found.unwrap().done.is_ok());
        assert_eq!(delta(counted()), (8, 2, 4, 2));
        let missing = router
            .lookup_checked(&root, directory(), &checked_lookup("x"))
            .await;
        assert!(missing.unwrap().done.is_err());
        assert_eq!(delta(counted()), (9, 3, 4, 2));
        let refused = router
            .lookup_checked(&file, directory(), &checked_lookup("x"))
            .await;
        assert!(matches!(refused, Err(Stopped::Refused { .. })));
        assert_eq!(delta(counted()), (10, 3, 4, 2));
        let failed = router
            .lookup_checked(&gone, directory(), &checked_lookup("x"))
            .await;
        assert!(matches!(failed, Err(Stopped::Failed(_))));
        assert_eq!(delta(counted()), (11, 4, 4, 2));
    }

    #[test]
    fn build_from_config_succeeds_with_two_exports() {
        let (router, _data, _backup) = build_two_export_router();
        let snap = router.state.load();
        assert_eq!(snap.by_uid.len(), 2);
        assert_eq!(snap.by_name.get("/data"), Some(&1));
        assert_eq!(snap.by_name.get("/backup"), Some(&2));
        assert!(snap.retired_uids.is_empty());
    }

    #[test]
    fn build_from_config_rejects_empty() {
        // `expect_err` would force `Debug` on MultiExportFilesystem just for
        // this one negative test; match on the Err arm instead so the
        // production type stays `Debug`-free.
        let result =
            MultiExportFilesystem::build_from_config(&[], crate::fsal::HandleKey::for_test());
        match result {
            Ok(_) => panic!("empty exports must fail"),
            Err(err) => assert!(err.to_string().contains("at least one"), "got: {err}"),
        }
    }

    #[test]
    fn root_handle_for_known_name_returns_handle() {
        let (router, _data, _backup) = build_two_export_router();
        let h = router
            .root_handle_for("/data")
            .expect("known name must resolve");
        assert!(h.len() <= MAX_HANDLE_LEN, "{}", h.len());
        assert_eq!(h.as_slice().export_uid(), Some(1));
    }

    #[test]
    fn root_handle_for_unknown_name_returns_none() {
        let (router, _data, _backup) = build_two_export_router();
        assert!(router.root_handle_for("/missing").is_none());
    }

    #[test]
    fn list_exports_is_sorted_by_uid() {
        let (router, _data, _backup) = build_two_export_router();
        let infos = router.list_exports();
        assert_eq!(
            infos,
            vec![
                ExportInfo {
                    name: "/data".to_string(),
                    uid: 1,
                    read_only: false,
                    squash: Squash::Root,
                    anonuid: DEFAULT_ANON_ID,
                    anongid: DEFAULT_ANON_ID,
                    fsal: "local".to_string(),
                    clients: vec!["*".to_string()],
                    insecure_ports: false,
                },
                ExportInfo {
                    name: "/backup".to_string(),
                    uid: 2,
                    read_only: true,
                    squash: Squash::Root,
                    anonuid: DEFAULT_ANON_ID,
                    anongid: DEFAULT_ANON_ID,
                    fsal: "local".to_string(),
                    clients: vec!["*".to_string()],
                    insecure_ports: false,
                },
            ]
        );
    }

    #[test]
    fn is_read_only_reflects_owning_export() {
        let (router, _data, _backup) = build_two_export_router();
        let rw = router.root_handle_for("/data").unwrap();
        let ro = router.root_handle_for("/backup").unwrap();
        assert!(!router.is_read_only(&rw));
        assert!(router.is_read_only(&ro));
    }

    #[test]
    fn is_read_only_unknown_uid_returns_false() {
        let (router, _data, _backup) = build_two_export_router();
        let mut bogus = vec![0u8; HANDLE_LEN];
        bogus[..4].copy_from_slice(&999u32.to_be_bytes());
        assert!(!router.is_read_only(&bogus));
    }

    #[test]
    fn export_for_handle_decodes_prefix_or_returns_none() {
        let (router, _data, _backup) = build_two_export_router();
        let h = router.root_handle_for("/data").unwrap();
        assert_eq!(router.export_for_handle(&h), Some(1));

        // All-zero prefix decodes to Some(0) — that's a real (if invalid)
        // uid; the registry distinguishes "too short to decode" (None) from
        // "decoded but unknown" (Some).
        let zero = vec![0u8; HANDLE_LEN];
        assert_eq!(router.export_for_handle(&zero), Some(0));

        // Slice shorter than the prefix length cannot be decoded at all.
        let short: FileHandle = vec![0u8; 3];
        assert_eq!(router.export_for_handle(&short), None);
    }

    /// Two exports, one rooted inside the other (the configuration takes
    /// that). Through the outer one the inner root is renamed away and
    /// made again; through the inner one, `..` of its root is its root,
    /// the directory the inner export holds (the one renamed away, not the
    /// new one), and nothing of the outer export is reached.
    #[tokio::test]
    async fn the_parent_of_a_nested_export_root_is_that_root() {
        let base = TempDir::new().unwrap();
        let outer = base.path().join("outer");
        std::fs::create_dir_all(outer.join("inner")).unwrap();
        std::fs::write(outer.join("kept"), b"of the outer export").unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/outer", 1, outer.clone(), false),
                export("/inner", 2, outer.join("inner"), false),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let (outer_root, inner_root) = (
            router.root_handle_for("/outer").unwrap(),
            router.root_handle_for("/inner").unwrap(),
        );
        let up = checked_lookup("..");
        let at_root = |answer: anyhow::Result<FileHandle>| {
            crate::fsal::boundary(&answer.unwrap_err()) == Some(crate::fsal::Boundary::ExportRoot)
        };
        assert!(at_root(router.lookup(&inner_root, &up).await));

        let (inner, was) = (checked_entry("inner"), checked_entry("inner-was"));
        router
            .rename(&outer_root, &inner, &outer_root, &was)
            .await
            .unwrap();
        router
            .mkdir(&outer_root, &inner, 0o755, &crate::fsal::Caller::DAEMON)
            .await
            .unwrap();

        assert!(at_root(router.lookup(&inner_root, &up).await));
        let parent = inner_root.clone();
        let attributes = router.getattr(&parent).await.unwrap();
        let held = std::fs::metadata(outer.join("inner-was")).unwrap();
        assert_eq!(
            attributes.fileid,
            std::os::unix::fs::MetadataExt::ino(&held)
        );
        let listed = crate::fsal::listing::collect::names(&router, &parent)
            .await
            .unwrap();
        assert!(listed.is_empty(), "{listed:?}");
        let kept = router.lookup(&parent, &checked_lookup("kept")).await;
        assert!(kept.is_err());
    }

    #[tokio::test]
    async fn lookup_routes_to_inner_filesystem_by_handle_prefix() {
        let (router, data_dir, backup_dir) = build_two_export_router();

        // Plant a distinguishable file in each export so we can prove
        // routing went to the right backend.
        std::fs::write(data_dir.path().join("hello.txt"), b"data").unwrap();
        std::fs::write(backup_dir.path().join("hello.txt"), b"backup").unwrap();

        let data_root = router.root_handle_for("/data").unwrap();
        let backup_root = router.root_handle_for("/backup").unwrap();

        let from_data = router
            .lookup(&data_root, &checked_lookup("hello.txt"))
            .await
            .unwrap();
        let from_backup = router
            .lookup(&backup_root, &checked_lookup("hello.txt"))
            .await
            .unwrap();

        assert_eq!(from_data.as_slice().export_uid(), Some(1));
        assert_eq!(from_backup.as_slice().export_uid(), Some(2));

        // And the actual file contents are export-specific, confirming
        // the routing reached different backends rather than just
        // returning prefixed handles for the same path.
        assert_eq!(
            router
                .read(&from_data, ReadRange::clamped(0, 64), Vec::new())
                .await
                .map(|read| read.0)
                .unwrap(),
            b"data"
        );
        assert_eq!(
            router
                .read(&from_backup, ReadRange::clamped(0, 64), Vec::new())
                .await
                .map(|read| read.0)
                .unwrap(),
            b"backup"
        );
    }

    #[tokio::test]
    async fn lookup_with_short_handle_errors() {
        let (router, _data, _backup) = build_two_export_router();
        let short: FileHandle = vec![0u8; 3];
        let err = router
            .lookup(&short, &checked_lookup("anything"))
            .await
            .expect_err("must fail");
        // Substring "Invalid handle" is what the NFS handler matchers in
        // src/nfs/{read,write,access,fsstat,fsinfo}.rs key on to map to
        // NFS3ERR_STALE; assert on it so a future rename can't silently
        // demote stale-handle errors back to NFS3ERR_IO.
        assert!(err.to_string().contains("Invalid handle"), "got: {err}");
        assert_eq!(
            HandleError::of(&err),
            Some(super::super::Unusable::Malformed)
        );
    }

    #[tokio::test]
    async fn lookup_with_unknown_uid_errors() {
        let (router, _data, _backup) = build_two_export_router();
        let mut bogus = vec![0u8; HANDLE_LEN];
        bogus[..4].copy_from_slice(&999u32.to_be_bytes());
        bogus[4] = 1;
        let err = router
            .lookup(&bogus, &checked_lookup("anything"))
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("Invalid handle"), "got: {err}");
        assert!(err.to_string().contains("stale export uid"), "got: {err}");
        assert_eq!(HandleError::of(&err), Some(super::super::Unusable::NotOurs));
    }

    /// RENAME and LINK judge each handle whole, the first before the
    /// second, before they compare the two exports (nfsd's order: each
    /// `fh_verify`, then `nfserr_xdev`): a handle malformed, or not ours,
    /// is that, though it carries another export's uid, or names none.
    #[tokio::test]
    async fn a_pair_is_judged_handle_by_handle_before_the_exports_are_compared() {
        use super::super::Unusable::{Malformed, NotOurs};
        let (router, _data, _backup) = build_two_export_router();
        let data = router.root_handle_for("/data").unwrap();
        let backup = router.root_handle_for("/backup").unwrap();
        let backup_uid = backup[..4].to_vec();
        // Of `/backup`'s uid, and of a version no handle has.
        let mut malformed = backup.clone();
        malformed[4] = 9;
        // Of `/backup`'s uid, its signature broken.
        let mut not_ours = backup.clone();
        if let Some(last) = not_ours.last_mut() {
            *last ^= 1;
        }
        let mut no_export = data.clone();
        no_export[..4].copy_from_slice(&999u32.to_be_bytes());
        let short = backup_uid[..3].to_vec();
        let (a, b) = (checked_entry("a"), checked_entry("b"));
        for (what, first, second, why) in [
            ("malformed second", &data, &malformed, Malformed),
            ("not ours second", &data, &not_ours, NotOurs),
            ("no export second", &data, &no_export, NotOurs),
            ("short second", &data, &short, Malformed),
            ("malformed first", &malformed, &no_export, Malformed),
            ("not ours first", &not_ours, &short, NotOurs),
        ] {
            let renamed = router.rename(first, &a, second, &b).await.unwrap_err();
            assert_eq!(HandleError::of(&renamed), Some(why), "RENAME {what}");
            let linked = router.link(first, second, &a).await.unwrap_err();
            assert_eq!(HandleError::of(&linked), Some(why), "LINK {what}");
        }
    }

    #[tokio::test]
    async fn cross_export_rename_rejects() {
        let (router, _data, _backup) = build_two_export_router();
        let from = router.root_handle_for("/data").unwrap();
        let to = router.root_handle_for("/backup").unwrap();
        let err = router
            .rename(&from, &checked_entry("a"), &to, &checked_entry("b"))
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("cross-device"), "got: {err}");
        assert_eq!(
            os_error_kind(&err),
            Some(std::io::ErrorKind::CrossesDevices)
        );
    }

    /// The kind of the OS error an operation failed with.
    fn os_error_kind(error: &anyhow::Error) -> Option<std::io::ErrorKind> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind)
    }

    #[tokio::test]
    async fn cross_export_link_rejects() {
        let (router, _data, _backup) = build_two_export_router();
        let file = router.root_handle_for("/data").unwrap();
        let dir = router.root_handle_for("/backup").unwrap();
        let err = router
            .link(&file, &dir, &checked_entry("alias"))
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("cross-device"), "got: {err}");
        assert_eq!(
            os_error_kind(&err),
            Some(std::io::ErrorKind::CrossesDevices)
        );
    }

    #[tokio::test]
    async fn fs_stats_routes_to_the_handles_export() {
        // Two exports rooted at different tempdirs; the router must call
        // fs_stats on the backend that owns the handle's uid prefix.
        // We can't directly check which backend was called, but each
        // tempdir lives on the same filesystem in CI, so we settle for
        // verifying both routes return populated stats with the same
        // shape — and that a third, bogus handle errors out.
        let (router, _data, _backup) = build_two_export_router();

        let data_root = router.root_handle_for("/data").unwrap();
        let backup_root = router.root_handle_for("/backup").unwrap();

        let s_data = router.fs_stats(&data_root).await.expect("data fs_stats");
        let s_backup = router
            .fs_stats(&backup_root)
            .await
            .expect("backup fs_stats");

        assert!(s_data.total_bytes > 0);
        assert!(s_backup.total_bytes > 0);
        assert!(s_data.block_size > 0);
        assert!(s_backup.block_size > 0);
    }

    #[tokio::test]
    async fn fs_stats_with_short_handle_returns_stale_error() {
        let (router, _data, _backup) = build_two_export_router();
        let short: FileHandle = vec![0u8; 3];
        let err = router.fs_stats(&short).await.expect_err("must fail");
        // Same "Invalid handle" substring contract every other handle-keyed
        // op satisfies — the fsstat/fsinfo/pathconf handlers map it to STALE.
        assert!(err.to_string().contains("Invalid handle"), "got: {err}");
    }

    #[tokio::test]
    async fn fs_stats_with_unknown_uid_returns_stale_error() {
        let (router, _data, _backup) = build_two_export_router();
        let mut bogus = vec![0u8; HANDLE_LEN];
        bogus[..4].copy_from_slice(&999u32.to_be_bytes());
        bogus[4] = 1;
        let err = router.fs_stats(&bogus).await.expect_err("must fail");
        assert!(err.to_string().contains("Invalid handle"), "got: {err}");
        assert!(err.to_string().contains("stale export uid"), "got: {err}");
    }

    #[test]
    fn is_read_only_with_short_handle_returns_false() {
        // A handle shorter than the export-uid prefix cannot resolve to any
        // export, so the read-only question has no answer; the registry
        // returns false rather than panicking or defaulting to true.
        let (router, _data, _backup) = build_two_export_router();
        let short: FileHandle = vec![0u8; 3];
        assert!(!router.is_read_only(&short));
    }

    // ---------------------------------------------------------------
    // Phase 4: add_export / remove_export / update_export unit tests.
    // ---------------------------------------------------------------

    #[test]
    fn add_export_makes_it_visible_in_list_and_routes() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/extra", 99, new_dir.path().to_path_buf(), false);

        router.add_export(&cfg).expect("add must succeed");

        let infos = router.list_exports();
        assert!(
            infos
                .iter()
                .any(|i| i.name == "/extra" && i.uid == 99 && !i.read_only),
            "list missing new export: {infos:?}"
        );

        // The new export must be reachable by name; its root handle must
        // carry the configured uid in the prefix.
        let h = router.root_handle_for("/extra").expect("name must resolve");
        assert_eq!(h.as_slice().export_uid(), Some(99));
    }

    #[test]
    fn add_export_rejects_existing_uid() {
        let (router, _data, _backup) = build_two_export_router();
        let dup_dir = TempDir::new().unwrap();
        // uid 1 is already taken by /data.
        let cfg = export("/other", 1, dup_dir.path().to_path_buf(), false);

        let err = router
            .add_export(&cfg)
            .expect_err("duplicate uid must fail")
            .to_string();
        assert!(err.contains("already in use"), "got: {err}");

        // Live snapshot is unchanged.
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn add_export_rejects_existing_name() {
        let (router, _data, _backup) = build_two_export_router();
        let dup_dir = TempDir::new().unwrap();
        // name /data is already taken by uid 1.
        let cfg = export("/data", 7, dup_dir.path().to_path_buf(), false);

        let err = router
            .add_export(&cfg)
            .expect_err("duplicate name must fail")
            .to_string();
        assert!(err.contains("already in use"), "got: {err}");
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn add_export_with_invalid_config_errors() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();

        // uid 0 is reserved.
        let bad_uid = export("/zero", 0, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&bad_uid)
            .expect_err("uid 0 must fail")
            .to_string();
        assert!(err.contains("uid 0"), "got: {err}");

        // Name must start with '/'.
        let bad_name = export("nope", 11, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&bad_name)
            .expect_err("bad name must fail")
            .to_string();
        assert!(err.contains("must start with '/'"), "got: {err}");

        // Local backend path must be absolute.
        let bad_path = export("/rel", 12, PathBuf::from("relative/path"), false);
        let err = router
            .add_export(&bad_path)
            .expect_err("relative path must fail")
            .to_string();
        assert!(err.contains("must be absolute"), "got: {err}");

        // None of the failures should have touched the live snapshot.
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn remove_export_by_name_disappears_from_list() {
        let (router, _data, _backup) = build_two_export_router();
        let removed = router
            .remove_export(&ExportSelector::Name("/data".to_string()))
            .expect("remove must succeed");
        assert_eq!(removed.uid, 1);
        assert_eq!(removed.name, "/data");

        let infos = router.list_exports();
        assert!(!infos.iter().any(|i| i.name == "/data"), "got: {infos:?}");
        assert_eq!(infos.len(), 1);
        assert!(router.root_handle_for("/data").is_none());
    }

    #[test]
    fn remove_export_by_uid_disappears_from_list() {
        let (router, _data, _backup) = build_two_export_router();
        let removed = router
            .remove_export(&ExportSelector::Uid(2))
            .expect("remove must succeed");
        assert_eq!(removed.uid, 2);
        assert_eq!(removed.name, "/backup");
        assert!(router.root_handle_for("/backup").is_none());
    }

    #[test]
    fn remove_export_moves_uid_to_retired_and_blocks_reuse() {
        let (router, _data, _backup) = build_two_export_router();
        router
            .remove_export(&ExportSelector::Uid(1))
            .expect("remove must succeed");

        // Re-adding uid 1, even with a fresh name and path, must fail —
        // in-flight client handles still encode uid 1 against the old
        // backend.
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/new", 1, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg)
            .expect_err("retired uid reuse must fail")
            .to_string();
        assert!(err.contains("retired"), "got: {err}");
    }

    /// An export removed keeps none of its files open, so that its
    /// filesystem can be unmounted once its requests are done; the files
    /// of the exports still served stay open.
    #[tokio::test]
    async fn remove_export_closes_the_files_it_kept_open() {
        let (data, backup) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let exports = [
            export("/data", 1, data.path().to_path_buf(), false),
            export("/backup", 2, backup.path().to_path_buf(), false),
        ];
        let shared = Shared::keeping(8);
        let fs =
            MultiExportFilesystem::build_sharing(&exports, HandleKey::for_test(), shared.clone())
                .unwrap()
                .serving(crate::clients::Client::IN_PROCESS);
        for (name, dir) in [("/data", &data), ("/backup", &backup)] {
            std::fs::write(dir.path().join("file"), b"content").unwrap();
            let root = fs.root_handle_for(name).unwrap();
            let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
            fs.read(&file, ReadRange::clamped(0, 4), Vec::new())
                .await
                .map(|read| read.0)
                .unwrap();
        }
        assert_eq!(shared.kept_open(), 2);
        fs.remove_export(&ExportSelector::Name("/data".to_string()))
            .unwrap();
        assert_eq!(shared.kept_open(), 1);
        let root = fs.root_handle_for("/backup").unwrap();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        fs.read(&file, ReadRange::clamped(0, 4), Vec::new())
            .await
            .map(|read| read.0)
            .unwrap();
        assert_eq!(shared.kept_open(), 1, "the one kept is /backup's");
    }

    /// What the server asks of the files its exports keep open goes
    /// through the router: how many there may be, the sync of what is
    /// unsynced as it shuts down, and the sweep, which runs until it is
    /// told to stop and no longer.
    #[tokio::test(start_paused = true)]
    async fn the_router_syncs_and_sweeps_the_files_its_exports_keep_open() {
        use crate::fsal::Stability;
        use crate::fsal::durable::{Event, How, record};

        let data = TempDir::new().unwrap();
        std::fs::write(data.path().join("file"), b"").unwrap();
        let shared = Shared::keeping(8);
        let exports = [export("/data", 1, data.path().to_path_buf(), false)];
        let fs =
            MultiExportFilesystem::build_sharing(&exports, HandleKey::for_test(), shared.clone())
                .unwrap()
                .serving(crate::clients::Client::IN_PROCESS);
        assert_eq!(fs.open_files(), 8);

        let root = fs.root_handle_for("/data").unwrap();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let id = record::at(&data.path().join("file"));
        let unsynced = || {
            WriteAt::new(0, b"unsynced")
                .unwrap()
                .asking(Stability::Unstable)
        };
        fs.write(&file, unsynced()).await.unwrap();
        {
            let _failing = record::fail_syncs_of(id);
            assert_eq!(fs.sync_open_files().await.unwrap(), 1);
        }
        fs.write(&file, unsynced()).await.unwrap();
        let mark = record::mark();
        assert_eq!(fs.sync_open_files().await.unwrap(), 0);
        let events = record::since(mark, &[id]);
        assert_eq!(events, [(id, Event::Synced(How::Fsync))]);

        // The sweep: its first round lets go of a file whose last name
        // went behind the server's back, and it goes on until told.
        std::fs::remove_file(data.path().join("file")).unwrap();
        assert_eq!(shared.kept_open(), 1);
        let started = tokio::time::Instant::now();
        let a_minute = std::time::Duration::from_secs(60);
        fs.keep_open_files_swept(tokio::time::sleep(a_minute)).await;
        assert!(started.elapsed() >= a_minute, "{:?}", started.elapsed());
        assert_eq!(shared.kept_open(), 0);
    }

    #[test]
    fn remove_export_errors_when_not_found() {
        let (router, _data, _backup) = build_two_export_router();

        let err = router
            .remove_export(&ExportSelector::Name("/missing".to_string()))
            .expect_err("missing name must fail")
            .to_string();
        assert!(err.contains("No export named"), "got: {err}");

        let err = router
            .remove_export(&ExportSelector::Uid(404))
            .expect_err("missing uid must fail")
            .to_string();
        assert!(err.contains("No export with uid"), "got: {err}");

        // Failed lookups leave the live snapshot untouched.
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn update_export_flips_read_only_round_trip() {
        let (router, _data, _backup) = build_two_export_router();
        let data_root = router.root_handle_for("/data").unwrap();
        let backup_root = router.root_handle_for("/backup").unwrap();

        // Baseline: /data is rw, /backup is ro.
        assert!(!router.is_read_only(&data_root));
        assert!(router.is_read_only(&backup_root));

        // Flip /data to ro.
        let updated = router
            .update_export(
                &ExportSelector::Name("/data".to_string()),
                &ExportChange {
                    read_only: Some(true),
                    ..Default::default()
                },
            )
            .expect("update must succeed");
        assert_eq!(updated.uid, 1);
        assert_eq!(updated.name, "/data");
        assert!(!updated.prev_read_only);
        assert!(updated.new_read_only);
        assert!(router.is_read_only(&data_root));
        // The other export is untouched.
        assert!(router.is_read_only(&backup_root));

        // Flip /backup to rw via uid selector.
        let updated = router
            .update_export(
                &ExportSelector::Uid(2),
                &ExportChange {
                    read_only: Some(false),
                    ..Default::default()
                },
            )
            .expect("update must succeed");
        assert_eq!(updated.uid, 2);
        assert_eq!(updated.name, "/backup");
        assert!(updated.prev_read_only);
        assert!(!updated.new_read_only);
        assert!(!router.is_read_only(&backup_root));

        // And list_exports reflects both mutations.
        let infos = router.list_exports();
        let data_info = infos.iter().find(|i| i.uid == 1).unwrap();
        let backup_info = infos.iter().find(|i| i.uid == 2).unwrap();
        assert!(data_info.read_only);
        assert!(!backup_info.read_only);
    }

    #[test]
    fn update_export_no_change_args_errors() {
        let (router, _data, _backup) = build_two_export_router();
        let err = router
            .update_export(
                &ExportSelector::Name("/data".to_string()),
                &ExportChange::default(),
            )
            .expect_err("no-op update must fail")
            .to_string();
        assert!(err.contains("no fields to mutate"), "got: {err}");
    }

    #[test]
    fn update_export_errors_when_not_found() {
        let (router, _data, _backup) = build_two_export_router();
        let err = router
            .update_export(
                &ExportSelector::Name("/missing".to_string()),
                &ExportChange {
                    read_only: Some(true),
                    ..Default::default()
                },
            )
            .expect_err("missing export must fail")
            .to_string();
        assert!(err.contains("No export named"), "got: {err}");
    }

    /// A name retired by `remove_export` must be reusable by a fresh `add_export`
    /// as long as the new uid is also fresh. Only uids are retired for the
    /// lifetime of the daemon — names are not, because no in-flight file handle
    /// references the name (handles carry the uid prefix).
    #[test]
    fn remove_then_readd_same_name_with_fresh_uid_succeeds() {
        let (router, _data, _backup) = build_two_export_router();

        router
            .remove_export(&ExportSelector::Name("/data".to_string()))
            .expect("remove must succeed");

        // Re-add /data with a fresh uid — must succeed.
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/data", 3, new_dir.path().to_path_buf(), false);
        router.add_export(&cfg).expect("readd must succeed");

        let infos = router.list_exports();
        let data_entries: Vec<_> = infos.iter().filter(|i| i.name == "/data").collect();
        assert_eq!(
            data_entries.len(),
            1,
            "exactly one /data entry expected, got: {infos:?}"
        );
        assert_eq!(data_entries[0].uid, 3);
        assert!(!data_entries[0].read_only);

        // And uid retirement is asymmetric: trying to recycle the original
        // uid 1 (now retired) must still fail, even under a brand-new name.
        let bogus_dir = TempDir::new().unwrap();
        let cfg_retired = export("/elsewhere", 1, bogus_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg_retired)
            .expect_err("retired uid reuse must fail")
            .to_string();
        assert!(err.contains("retired"), "got: {err}");
    }

    // ---------------------------------------------------------------
    // Export-name normalization (validate_export_name) tests.
    // ---------------------------------------------------------------

    #[test]
    fn add_export_rejects_name_with_parent_dir_component() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/foo/../bar", 50, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg)
            .expect_err("'..' must be rejected")
            .to_string();
        assert!(err.contains("'..'"), "got: {err}");
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn add_export_rejects_name_with_double_slash() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/foo//bar", 51, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg)
            .expect_err("'//' must be rejected")
            .to_string();
        assert!(err.contains("'//'"), "got: {err}");
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn add_export_rejects_name_with_trailing_slash() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/foo/", 52, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg)
            .expect_err("trailing '/' must be rejected")
            .to_string();
        assert!(err.contains("must not end with '/'"), "got: {err}");
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn add_export_rejects_empty_name() {
        let (router, _data, _backup) = build_two_export_router();
        let new_dir = TempDir::new().unwrap();
        let cfg = export("", 53, new_dir.path().to_path_buf(), false);
        let err = router
            .add_export(&cfg)
            .expect_err("empty name must be rejected")
            .to_string();
        assert!(err.contains("must not be empty"), "got: {err}");
        assert_eq!(router.list_exports().len(), 2);
    }

    #[test]
    fn validate_export_name_accepts_root_and_typical_names() {
        // Mirrors Config::validate() behavior: "/" is accepted because it
        // passes starts_with('/') and our trailing-slash rule special-cases it.
        validate_export_name("/").expect("'/' must be accepted");
        validate_export_name("/data").expect("'/data' must be accepted");
        validate_export_name("/srv/nfs/data").expect("nested path must be accepted");
    }

    /// `dry_run_add` must reject inputs that `add_export` would reject for
    /// the same reason. Before this test, the dry-run only checked
    /// `path.is_absolute()`, so `--dry-run --path /does/not/exist`
    /// returned "would succeed" while the real add would then fail with
    /// "Failed to canonicalize root path". Now both paths go through
    /// `build_backend`, which canonicalizes the root and verifies it's a
    /// directory.
    #[test]
    fn dry_run_add_rejects_path_that_does_not_exist() {
        let (router, _data, _backup) = build_two_export_router();
        let cfg = export(
            "/missing",
            42,
            PathBuf::from("/this/path/does/not/exist/arcticwolf"),
            false,
        );
        let err = router
            .dry_run_add(&cfg)
            .expect_err("nonexistent path must fail dry-run")
            .to_string();
        assert!(
            err.contains("Failed to initialize local backend"),
            "got: {err}"
        );
        // Live snapshot unchanged.
        assert_eq!(router.list_exports().len(), 2);
    }

    /// Pin the externally-tagged wire shape of `ExportSelector` —
    /// `{"name": "/data"}` / `{"uid": 5}`. The CLI relies on it on the
    /// way out and tests + future audit-log replay rely on it on the way in.
    #[test]
    fn export_selector_wire_format() {
        use serde_json::json;

        assert_eq!(
            serde_json::to_value(ExportSelector::Name("/data".to_string())).unwrap(),
            json!({ "name": "/data" })
        );
        assert_eq!(
            serde_json::to_value(ExportSelector::Uid(5)).unwrap(),
            json!({ "uid": 5 })
        );

        let v: ExportSelector = serde_json::from_value(json!({ "name": "/data" })).unwrap();
        assert!(matches!(v, ExportSelector::Name(ref s) if s == "/data"));
        let v: ExportSelector = serde_json::from_value(json!({ "uid": 5 })).unwrap();
        assert!(matches!(v, ExportSelector::Uid(5)));
    }

    // ---------------------------------------------------------------
    // Phase 7: per-export metrics survive update, reset on remove.
    // ---------------------------------------------------------------

    /// Bumping a counter then `update_export`ing an unrelated field
    /// (read_only) must leave the counter intact — the same
    /// `Arc<ExportMetrics>` is carried into the rebuilt snapshot rather than
    /// a fresh zeroed one.
    #[test]
    fn export_metrics_survive_update_export_snapshot_rebuild() {
        use std::sync::atomic::Ordering::Relaxed;
        let (router, _data, _backup) = build_two_export_router();

        // Capture uid 1's metrics Arc and bump every counter.
        let before = router.state.load().by_uid[&1].metrics.clone();
        before.requests.fetch_add(5, Relaxed);
        before.bytes_read.fetch_add(100, Relaxed);
        before.bytes_written.fetch_add(40, Relaxed);
        before.errors.fetch_add(1, Relaxed);

        // Flip read_only — rebuilds the snapshot copy-on-write.
        router
            .update_export(
                &ExportSelector::Uid(1),
                &ExportChange {
                    read_only: Some(true),
                    ..Default::default()
                },
            )
            .expect("update must succeed");

        let after = router.state.load().by_uid[&1].metrics.clone();
        assert!(
            Arc::ptr_eq(&before, &after),
            "update_export must preserve the existing Arc<ExportMetrics>, not reallocate",
        );
        assert_eq!(after.requests.load(Relaxed), 5);
        assert_eq!(after.bytes_read.load(Relaxed), 100);
        assert_eq!(after.bytes_written.load(Relaxed), 40);
        assert_eq!(after.errors.load(Relaxed), 1);

        // The public snapshot agrees.
        let snap = router.export_metrics();
        let one = snap.iter().find(|e| e.uid == 1).expect("uid 1 present");
        assert_eq!(one.requests, 5);
        assert_eq!(one.bytes_read, 100);
        assert_eq!(one.bytes_written, 40);
        assert_eq!(one.errors, 1);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The entries a listing could not look at are counted for its
    /// export, apart from its errors: the listing succeeded. Here the
    /// looks fail for want of a descriptor.
    fn the_looks_a_listing_failed_are_counted_for_its_export(_alone) {
        use crate::fsal::listing::collect::Collector;
        use crate::fsal::local::descriptors_per_request::{leave_free, restore};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (router, data, _backup) = build_two_export_router();
            for name in ["a", "b", "c"] {
                std::fs::write(data.path().join(name), b"").unwrap();
            }
            let root = router.root_handle_for("/data").unwrap();
            let list = || {
                let looking = Collector::looking(100);
                crate::fsal::listing::list(&router, &root, DirCookie::START, looking)
            };
            let counted = || {
                let of = router.export_metrics();
                assert_eq!((of[0].uid, of[1].uid), (1, 2));
                (of[0].errors, of[0].listing_looks_failed, of[1].listing_looks_failed)
            };
            // The blocking pool's thread is started here, before any limit.
            assert_eq!(list().await.unwrap().looks_failed, 0);
            assert_eq!(counted(), (0, 0, 0));

            // Descriptors for the directory, and none for an entry.
            let was = leave_free(2);
            let listed = list().await;
            restore(was);
            assert_eq!(listed.unwrap().looks_failed, 3);
            assert_eq!(counted(), (0, 3, 0));

            let was = leave_free(2);
            let listed = list().await;
            restore(was);
            assert_eq!(listed.unwrap().looks_failed, 3);
            assert_eq!(counted(), (0, 6, 0));
        });
    }
    }

    /// Removing an export drops its metrics; re-adding under the same name
    /// (with a fresh uid, since the old one is retired) yields a brand-new
    /// zeroed `Arc<ExportMetrics>`.
    #[test]
    fn export_metrics_reset_on_remove_then_readd() {
        use std::sync::atomic::Ordering::Relaxed;
        let (router, _data, _backup) = build_two_export_router();

        let before = router.state.load().by_uid[&1].metrics.clone();
        before.requests.fetch_add(9, Relaxed);

        router
            .remove_export(&ExportSelector::Uid(1))
            .expect("remove must succeed");

        // Re-add the same name with a fresh uid (uid 1 is retired).
        let new_dir = TempDir::new().unwrap();
        let cfg = export("/data", 3, new_dir.path().to_path_buf(), false);
        router.add_export(&cfg).expect("re-add must succeed");

        let after = router.state.load().by_uid[&3].metrics.clone();
        assert!(
            !Arc::ptr_eq(&before, &after),
            "a re-added export must get a fresh Arc<ExportMetrics>",
        );
        assert_eq!(after.requests.load(Relaxed), 0);

        let snap = router.export_metrics();
        let three = snap.iter().find(|e| e.uid == 3).expect("uid 3 present");
        assert_eq!(three.requests, 0);
        assert_eq!(three.bytes_read, 0);
        assert_eq!(three.bytes_written, 0);
        assert_eq!(three.errors, 0);
    }

    /// Every way from a caller's handle or name to an export asks the
    /// export's rules on the caller: the single-handle calls
    /// (`inner_for_handle`), the pair of RENAME and LINK
    /// (`inner_for_same_export_pair`, `one_export` and `across`), the lock
    /// object, the read-only flag and the squash policy, and MNT's name.
    /// A host the export does not list is told its handle is not ours
    /// (NFS3ERR_STALE), a port it does not take is told so
    /// (NFS3ERR_PERM); a listed host on a reserved port reaches it.
    #[tokio::test]
    async fn every_way_to_an_export_asks_its_rules() {
        use crate::clients::{Client, ClientList};
        use crate::fsal::Unusable;
        use crate::fsal::name::checked_entry;
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("f"), b"x").unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[ExportConfig {
                read_only: true,
                squash: crate::config::Squash::None,
                clients: ClientList::try_from(vec!["192.0.2.0/24".to_string()]).ok(),
                ..ExportConfig::local("/a", 1, dir.path())
            }],
            HandleKey::for_test(),
        )
        .unwrap();
        let at = |address: &str, port| Client::new(address.parse().unwrap(), port);
        let served = router.for_client(at("192.0.2.7", 1023));
        let root = served.root_handle_for("/a").unwrap();
        let file = served.lookup(&root, &checked_lookup("f")).await.unwrap();
        assert!(served.is_read_only(&root));
        assert_eq!(
            served.squash_policy(&root).squash,
            crate::config::Squash::None
        );
        assert!(served.lock_object(&file).is_ok());

        for (client, why) in [
            (at("198.51.100.7", 700), Unusable::NotOurs),
            (at("192.0.2.7", 1024), Unusable::PortNotReserved),
        ] {
            let view = router.for_client(client);
            let of = |error: &anyhow::Error| HandleError::of(error);
            let wanted = Some(why);
            assert_eq!(of(&view.getattr(&root).await.unwrap_err()), wanted);
            assert_eq!(of(&view.lock_object(&file).unwrap_err()), wanted);
            let (a, b) = (checked_entry("f"), checked_entry("g"));
            let renamed = view.rename(&root, &a, &root, &b).await.unwrap_err();
            assert_eq!(of(&renamed), wanted, "{client}: the pair");
            let gate = crate::fsal::any_file();
            let end = |name| RenameEnd {
                dir: &root,
                gate: gate.clone(),
                name,
            };
            match view.rename_checked(end(&a), end(&b)).await {
                Err(StoppedAt {
                    stopped: Stopped::Failed(error),
                    ..
                }) => assert_eq!(of(&error), wanted, "{client}: checked"),
                _ => panic!("{client}: a checked rename must stop at the handle"),
            }
            assert!(!view.is_read_only(&root), "{client}");
            assert_eq!(view.squash_policy(&root), SquashPolicy::default());
            let refused = match why {
                Unusable::NotOurs => crate::clients::Refusal::NotListed,
                _ => crate::clients::Refusal::PortNotReserved,
            };
            assert_eq!(view.mount("/a"), Err(Unmountable::Refused(refused)));
        }
        assert_eq!(
            served.mount("/none"),
            Err(Unmountable::NotExported),
            "a name no export has"
        );
        assert!(router.names("192.0.2.200".parse().unwrap()));
        assert!(!router.names("192.0.3.1".parse().unwrap()));
    }
}
