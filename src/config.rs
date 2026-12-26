//! Configuration management for Arctic Wolf NFS Server
//!
//! Loads configuration from:
//! 1. CLI argument `--config <path>` (if provided)
//! 2. Default path `/etc/arcticwolf/config.toml` (falls back to defaults if not found)

use anyhow::bail;
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::clients::{Access, ClientList, Prefix};
use std::net::{Ipv4Addr, Ipv6Addr};

const DEFAULT_CONFIG_PATH: &str = "/etc/arcticwolf/config.toml";

#[derive(Parser, Debug)]
#[command(name = "arcticwolf")]
#[command(about = "Arctic Wolf NFS Server", long_about = None)]
// `arcticwolf --version`: `arcticwolf <version> (<commit>)`.
#[command(version = crate::build_info::version_line())]
pub struct Cli {
    /// Path to configuration file
    #[arg(short, long)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub exports: Vec<ExportConfig>,
    pub logging: LoggingConfig,
    pub admin: AdminConfig,
    pub audit: AuditConfig,
    pub shutdown: ShutdownConfig,
    pub locks: LocksConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind_address: String,
    pub nfs_port: u16,
    pub mount_port: u16,
    /// The port the lock manager (NLM, program 100021 version 4) listens
    /// on, registered with the portmapper: [`crate::nlm::DEFAULT_NLM_PORT`]
    /// unless set, so that a firewall rule can name it; `0` lets the
    /// kernel choose, as `mount_port = 0` does. Without a `state_dir` or a
    /// `state_secret` it answers every request for a lock "no locks
    /// available" (`crate::nlm`).
    pub nlm_port: u16,
    /// The UDP port the status monitor (NSM, program 100024 version 1)
    /// listens on, registered with the portmapper, where a client that
    /// restarted says so (`crate::nsm`): [`crate::nsm::DEFAULT_NSM_PORT`]
    /// unless set ([`Self::nsm_port`]); `0` lets the kernel choose. Only
    /// a server with a `state_dir` or a `state_secret` listens there:
    /// refused without either.
    pub nsm_port: Option<u16>,
    /// The server's own state directory, which turns NLM locks on: the
    /// clients that hold locks are recorded there before their first lock
    /// is granted, and told of a restart from there
    /// (`crate::fsal::state`). Absolute, never inside an export's path
    /// nor holding one, and it must exist (it is never made). A directory
    /// on tmpfs, ramfs or overlayfs is refused at startup: a restart loses
    /// it. Without one and without a `state_secret`, locks are off.
    pub state_dir: Option<PathBuf>,
    /// The Kubernetes Secret that keeps the server's state in place of a
    /// `state_dir`, for a server in a pod
    /// (`crate::fsal::state::kubernetes`): its name. It turns locks on as
    /// a `state_dir` does, exactly one of the two is given, and it must
    /// exist (it is never made).
    pub state_secret: Option<String>,
    /// The namespace `state_secret` is in: the pod's own unless given.
    /// Refused without a `state_secret`.
    pub state_namespace: Option<String>,
    /// The file the key every file handle is signed with is read from, at
    /// startup: [`DEFAULT_HANDLE_KEY_FILE`] when not given. Every handle is
    /// signed: the server does not start without the key.
    pub handle_key_file: Option<PathBuf>,
    /// How many connections the server holds at once, all listeners
    /// together, in place of the number it works out at startup from the
    /// descriptor limit and the memory the process may use
    /// (`startup::connection_budget`). At least
    /// [`crate::startup::FEWEST_CONNECTIONS`]; the server refuses to start
    /// with more than its descriptor limit allows.
    pub max_connections: Option<usize>,
    /// How many requests may be in flight at once beyond the one each
    /// connection has of its own, all connections together, in place of
    /// as many as there are connections (`startup::Shared`). `0`: every
    /// connection is served one request at a time.
    pub max_shared_requests: Option<usize>,
}

/// Where the handle key is read from when `handle_key_file` is not given.
pub const DEFAULT_HANDLE_KEY_FILE: &str = "/etc/arcticwolf/handle.key";

/// The portmapper's port, fixed by RFC 1833.
pub const PORTMAP_PORT: u16 = 111;

impl ServerConfig {
    /// Refuses two listeners on one port: the portmapper's (111),
    /// `nfs_port`, and `mount_port`, `nlm_port` and, with locks on,
    /// `nsm_port` unless they are `0` (the kernel then picks a free one).
    /// The second bind would fail at startup anyway; this names the keys.
    /// (`nsm_port`'s, over UDP, would not: a firewall's rule and its
    /// reader have one number for one listener.)
    fn validate_ports(&self) -> anyhow::Result<()> {
        let mut taken: Vec<(&str, u16)> = vec![("the portmapper (fixed)", PORTMAP_PORT)];
        for (key, port) in [
            ("server.nfs_port", self.nfs_port),
            ("server.mount_port", self.mount_port),
            ("server.nlm_port", self.nlm_port),
            (
                "server.nsm_port",
                if self.keeps_state() {
                    self.nsm_port()
                } else {
                    0
                },
            ),
        ] {
            if port == 0 {
                continue;
            }
            if let Some((other, _)) = taken.iter().find(|(_, held)| *held == port) {
                bail!("{key} = {port} is the port of {other}: each listener needs its own");
            }
            taken.push((key, port));
        }
        Ok(())
    }

    /// Whether the server keeps its state across a restart, in a
    /// directory or in a Secret: locks are on.
    pub fn keeps_state(&self) -> bool {
        self.state_dir.is_some() || self.state_secret.is_some()
    }

    /// Refuses a `state_secret` beside a `state_dir`, a `state_namespace`
    /// without one, and names no Secret or namespace can have.
    fn validate_state_secret(&self) -> anyhow::Result<()> {
        use crate::fsal::state::kubernetes::{is_namespace, is_secret_name};
        let Some(name) = &self.state_secret else {
            if self.state_namespace.is_some() {
                bail!(
                    "server.state_namespace is set and server.state_secret is not: it says \
                     where that Secret is; set state_secret, or remove state_namespace"
                );
            }
            return Ok(());
        };
        if self.state_dir.is_some() {
            bail!(
                "server.state_dir and server.state_secret are both set: the server keeps its \
                 state in one place, a directory or a Kubernetes Secret; remove one"
            );
        }
        if !is_secret_name(name) {
            bail!(
                "server.state_secret {name:?} is no Secret's name: lower case letters, digits, \
                 '-' and '.', 253 at most, each part between dots with a letter or a digit at \
                 both ends"
            );
        }
        if let Some(namespace) = &self.state_namespace
            && !is_namespace(namespace)
        {
            bail!(
                "server.state_namespace {namespace:?} is no namespace's name: lower case \
                 letters, digits and '-', 63 at most, a letter or a digit at both ends"
            );
        }
        Ok(())
    }

    /// The status monitor's port in effect: the one given, or the default.
    pub fn nsm_port(&self) -> u16 {
        self.nsm_port.unwrap_or(crate::nsm::DEFAULT_NSM_PORT)
    }

    /// The key file in effect: the one named, or the default.
    pub fn handle_key_path(&self) -> PathBuf {
        self.handle_key_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_HANDLE_KEY_FILE))
    }

    /// The key the handles are signed with, read from the key file in
    /// effect. Fails, in plain words, when the file is missing, unreadable
    /// or too short.
    pub fn handle_key(&self) -> anyhow::Result<crate::fsal::HandleKey> {
        crate::fsal::HandleKey::read(&self.handle_key_path())
    }
}

/// Configuration for a single NFS export.
///
/// Note: cannot use `#[serde(deny_unknown_fields)]` on this struct because the
/// `backend` field is `#[serde(flatten)]` and serde rejects the combination
/// (fields belonging to the flattened `BackendConfig` would get reported as
/// unknown at this level). Typos at the export level are still rejected,
/// just by a cascade rather than directly here: serde routes any key not
/// matched by `ExportConfig`'s direct fields through the flatten buffer into
/// `BackendConfig`, whose own `deny_unknown_fields` errors out — so e.g.
/// `readOnly = true` instead of `read_only = true` fails with
/// "unknown field `readOnly`, expected `path`". For non-flattened sections
/// like `[server]` and `[logging]`, `Config::load` additionally wraps
/// deserialization with `serde_ignored` to catch typos there as well.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ExportConfig {
    /// Export path as advertised to NFS clients (e.g. "/data"). Must start with `/`.
    pub name: String,
    /// Unique non-zero export identifier used to derive file handles.
    pub uid: u32,
    /// If true, deny writes against this export.
    #[serde(default)]
    pub read_only: bool,
    /// How caller identities are mapped before permission checks.
    /// Defaults to `root`, matching `exportfs(8)`.
    #[serde(default)]
    pub squash: Squash,
    /// uid that squashed callers (and `AUTH_NONE` callers) act as.
    #[serde(default = "default_anon_id")]
    pub anonuid: AnonId,
    /// gid that squashed callers (and `AUTH_NONE` callers) act as.
    #[serde(default = "default_anon_id")]
    pub anongid: AnonId,
    /// The hosts that may use the export (`crate::clients`). Required:
    /// `None` only while the file is read, so that [`ExportConfig::access`]
    /// can say what to write rather than serde's "missing field".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<ClientList>,
    /// Whether a call may come from a port of 1024 or more
    /// (`crate::clients::RESERVED_PORTS`); `insecure` in `exports(5)`.
    #[serde(default)]
    pub insecure_ports: bool,
    /// Backend-specific configuration. Discriminated by the `backend` field.
    #[serde(flatten)]
    pub backend: BackendConfig,
}

impl ExportConfig {
    /// The export `name`, of uid `uid`, of the local directory `path`, with
    /// every other key as the configuration file has it when not written:
    /// writable, root squashed to the anonymous ids, the kernel's handles.
    /// The one place a test writes an export, so that a key added later is
    /// given its value here.
    pub fn local(name: impl Into<String>, uid: u32, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            uid,
            read_only: false,
            squash: Squash::default(),
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
            clients: Some(ClientList::Everyone),
            insecure_ports: false,
            backend: BackendConfig::Local {
                path: path.into(),
                handles: Handles::Kernel,
            },
        }
    }

    /// The export's rules on its callers, or, when `clients` is not
    /// written, what to write: an export that names no hosts is refused
    /// rather than served to everyone, as `exportfs` and NFS-Ganesha
    /// both make the operator say who.
    pub fn access(&self) -> anyhow::Result<Access> {
        let Some(clients) = self.clients.clone() else {
            bail!(
                "export {:?} has no `clients`: write the hosts that may use it, as addresses \
                 and prefixes (clients = [\"192.0.2.7\", \"10.0.0.0/8\"]), or \
                 clients = [\"*\"] for every host",
                self.name
            );
        };
        Ok(Access {
            clients,
            insecure_ports: self.insecure_ports,
        })
    }
}

/// A uid or gid that squashed and anonymous callers act as: any but
/// `4294967295`, which is `-1`, no id. Linux takes that value for "leave it
/// as it is" wherever an id is set (`setresuid(2)`, `chown(2)`), so a
/// caller could not act as it, and it is what a caller that sends no id is
/// mapped from (`crate::nfs::access_check::identity_for`).
///
/// The one type an export's `anonuid` and `anongid` are held in, wherever
/// they come from: the configuration file and the admin command both
/// decode an [`ExportConfig`], whose fields are of this type, and
/// `arcticwolfctl` parses its `--anonuid` and `--anongid` into it. None of
/// them can make one of the value that is none, so no export has it, and
/// no caller made from an export's anonymous ids has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct AnonId(u32);

/// Why a number is no [`AnonId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoId;

impl std::fmt::Display for NoId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is no id (it is -1): an anonymous uid or gid is any number below it",
            u32::MAX
        )
    }
}

impl std::error::Error for NoId {}

impl AnonId {
    /// The anonymous id `id`; `None` for the value that is none.
    pub const fn new(id: u32) -> Option<Self> {
        if id == u32::MAX { None } else { Some(Self(id)) }
    }

    /// The id, as a number.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for AnonId {
    type Error = NoId;

    fn try_from(id: u32) -> Result<Self, NoId> {
        Self::new(id).ok_or(NoId)
    }
}

impl From<AnonId> for u32 {
    fn from(id: AnonId) -> u32 {
        id.0
    }
}

impl std::str::FromStr for AnonId {
    type Err = String;

    /// As a command line gives it: a number, and not the one that is none.
    fn from_str(text: &str) -> Result<Self, String> {
        let id: u32 = text.parse().map_err(|error| format!("{error}"))?;
        Self::try_from(id).map_err(|error| error.to_string())
    }
}

impl std::fmt::Display for AnonId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PartialEq<u32> for AnonId {
    fn eq(&self, other: &u32) -> bool {
        self.0 == *other
    }
}

/// Default anonymous uid/gid: `nobody`/`nogroup` on Linux.
pub const DEFAULT_ANON_ID: AnonId = AnonId(65534);

fn default_anon_id() -> AnonId {
    DEFAULT_ANON_ID
}

impl ExportConfig {
    /// The identity-mapping policy for this export, as the FSAL consumes it.
    pub fn squash_policy(&self) -> crate::fsal::SquashPolicy {
        crate::fsal::SquashPolicy {
            squash: self.squash,
            anonuid: self.anonuid,
            anongid: self.anongid,
        }
    }
}

/// Identity squashing applied to the caller of every NFS procedure.
///
/// Same three modes as `exportfs(8)`: `root` maps uid 0 / gid 0 to the
/// anonymous ids, `all` maps every caller, `none` trusts the credential
/// as sent. `AUTH_NONE` callers are always anonymous regardless of mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Squash {
    #[default]
    Root,
    All,
    None,
}

impl Squash {
    /// Lowercase name as written in `config.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Squash::Root => "root",
            Squash::All => "all",
            Squash::None => "none",
        }
    }
}

/// Storage backend selection for an export.
///
/// Tagged union — the `backend` key in TOML selects the variant and the remaining
/// keys deserialize into that variant's fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "lowercase", deny_unknown_fields)]
pub enum BackendConfig {
    Local {
        path: PathBuf,
        /// How the export's file handles work. `"kernel"`, the default and
        /// for now the only one.
        #[serde(default)]
        handles: Handles,
    },
}

/// How the file handles of a local export work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Handles {
    /// The kernel's handles (`name_to_handle_at(2)`, `open_by_handle_at(2)`),
    /// as Linux nfsd and NFS-Ganesha's VFS backend use: they last across
    /// renames and restarts, and the server needs `CAP_DAC_READ_SEARCH`
    /// and an export on a filesystem that decodes them (ext4, XFS, btrfs,
    /// tmpfs; not overlayfs).
    #[default]
    Kernel,
}

impl Handles {
    /// The name as written in `config.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Handles::Kernel => "kernel",
        }
    }
}

impl BackendConfig {
    /// Short identifier for the active backend variant, suitable for log/banner output.
    pub fn name(&self) -> &'static str {
        match self {
            BackendConfig::Local { .. } => "local",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LoggingConfig {
    /// Log level. If not set, falls back to RUST_LOG env var, then "info"
    pub level: Option<String>,
}

/// Admin Unix-domain-socket server settings.
///
/// The admin transport (issue #25) is opt-in: by default `enabled = false`
/// so the scaffolding is inert and existing deployments are unaffected.
/// When enabled, the daemon binds a length-prefixed JSON server at
/// `socket_path` and applies `socket_mode` (default `0o600`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    /// Whether the admin server is started at all. Defaults to `false`.
    pub enabled: bool,
    /// Filesystem path for the admin Unix domain socket.
    pub socket_path: PathBuf,
    /// File mode applied to the socket via `chmod(2)` after bind.
    ///
    /// TOML doesn't have an octal literal, so values are written in either
    /// decimal (e.g. `384`) or Rust-style octal (e.g. `0o600`) — both
    /// deserialize through `u32` here. We don't try to validate the mode
    /// bits beyond their range; the kernel will reject anything wider when
    /// `chmod` is called.
    pub socket_mode: u32,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: PathBuf::from(crate::admin::DEFAULT_ADMIN_SOCKET_PATH),
            socket_mode: 0o600,
        }
    }
}

/// Admin audit-log settings (issue #25 Phase 6).
///
/// When `enabled = true`, every admin request the daemon accepts produces
/// one JSON-lines record in `path`. `enabled = false` (the default) makes
/// the audit subsystem inert — no file is opened, no events are recorded.
///
/// `path` is required when `enabled = true`; `Config::validate()` rejects
/// the combination of `enabled = true` and `path = None`. The parent
/// directory of `path` must already exist at daemon startup — the daemon
/// will not auto-create it (paths under `/var/log` are operator territory).
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Whether the audit writer is started. Defaults to `false`.
    pub enabled: bool,
    /// Filesystem path for the JSON-lines audit log. Required when
    /// `enabled = true`. Opened for appending, never truncated; made, when
    /// it is not there, with mode `0o640` whatever umask the daemon was
    /// started under (it runs with none).
    pub path: Option<PathBuf>,
}

/// Graceful-shutdown settings (issue #25 Phase 8).
///
/// On `SIGTERM`/`SIGINT` the daemon stops accepting new connections and
/// waits for in-flight requests to finish before exiting. The wait is
/// bounded by `drain_timeout_seconds`: it is a *ceiling*, not a target —
/// a server that drains in 5ms exits in 5ms. A connection waiting on its
/// client, RPC or admin, closes at once (polrstorage/arcticwolf#30), and
/// one whose client does not take its reply or response closes within
/// five seconds: only a request or an admin command that does not end, or
/// the sync of unsynced writes after them, makes the daemon wait the full
/// window. When the ceiling is hit the daemon logs a warning and exits
/// anyway (with status 0 — a slow drain is not a failure). The section is
/// optional; an absent `[shutdown]` block uses the 30-second default.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShutdownConfig {
    /// Maximum number of seconds to wait for in-flight requests to drain
    /// before forcing exit. Default 30.
    pub drain_timeout_seconds: u64,
}

/// The lock manager's settings, for a server with locks on (`[server]
/// state_dir` or `state_secret`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocksConfig {
    /// The name the restart's notices give as `mon_name`, in place of the
    /// server address each client reached (`crate::nlm::notify`): needed
    /// where clients mount an address that is not the server's own (a
    /// Kubernetes Service, a NAT), the address or name they mount. 1 to
    /// 1024 bytes of printable ASCII, no space and no `/`. Only with a
    /// `state_dir` or a `state_secret`.
    pub notify_name: Option<String>,
    /// Whether a client that waits for a lock is told when it comes free
    /// (`crate::nlm::grant`), rather than granted it when it next asks:
    /// [`Self::tells_waiters`]. `true` only with a `state_dir` or a
    /// `state_secret`.
    pub tell_waiters: Option<bool>,
}

/// `[locks] tell_waiters` left out.
pub const TELL_WAITERS: bool = true;

/// The most bytes of `[locks] notify_name`: NSM's `SM_MAXSTRLEN`
/// (`sm_inter.x`), the most a `mon_name` may be.
pub const MOST_NOTIFY_NAME_BYTES: usize = 1024;

impl LocksConfig {
    /// `tell_waiters`, or [`TELL_WAITERS`]. Nobody waits, and so nobody is
    /// told, without a `state_dir`.
    pub fn tells_waiters(&self) -> bool {
        self.tell_waiters.unwrap_or(TELL_WAITERS)
    }

    /// Refuses a `notify_name` a client's statd could not take or a log
    /// line could not show as given: empty, longer than
    /// [`MOST_NOTIFY_NAME_BYTES`], or with a byte that is not printable
    /// ASCII, a space or a `/`.
    fn validate(&self) -> anyhow::Result<()> {
        let Some(name) = &self.notify_name else {
            return Ok(());
        };
        if name.is_empty() || name.len() > MOST_NOTIFY_NAME_BYTES {
            bail!(
                "locks.notify_name is {} bytes: it is 1 to {MOST_NOTIFY_NAME_BYTES}",
                name.len()
            );
        }
        if let Some(wrong) = name.bytes().find(|b| !b.is_ascii_graphic() || *b == b'/') {
            bail!(
                "locks.notify_name {:?} has the byte {:?}: a name or address clients mount, \
                 printable ASCII with no space and no '/'",
                name,
                char::from(wrong)
            );
        }
        Ok(())
    }
}

/// Whether one of `a` and `b` is the other or inside it, by their
/// components as written (`Path::starts_with`).
pub fn nested(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            drain_timeout_seconds: 30,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0".to_string(),
            nfs_port: 2049,
            mount_port: 0, // 0 = dynamic (OS-assigned)
            nlm_port: crate::nlm::DEFAULT_NLM_PORT,
            nsm_port: None,
            state_dir: None,
            state_secret: None,
            state_namespace: None,
            handle_key_file: None,
            max_connections: None,
            max_shared_requests: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            // With no configuration file, only this host may mount: the
            // loopback addresses of both families.
            exports: vec![ExportConfig {
                clients: Some(ClientList::Listed(vec![
                    Prefix::host(Ipv4Addr::LOCALHOST.into()),
                    Prefix::host(Ipv6Addr::LOCALHOST.into()),
                ])),
                ..ExportConfig::local("/", 1, PathBuf::from("/tmp/nfs_exports"))
            }],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        }
    }
}

impl LoggingConfig {
    /// Get log level with fallback: config -> RUST_LOG -> "info"
    pub fn effective_level(&self) -> String {
        match self.level.as_deref() {
            Some(level) => level.to_string(),
            None => std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()),
        }
    }
}

impl Config {
    /// Load configuration from file or use defaults
    pub fn load() -> anyhow::Result<Self> {
        let cli = Cli::parse();

        let (config_path, user_specified) = match cli.config {
            Some(path) => (path, true),
            None => (PathBuf::from(DEFAULT_CONFIG_PATH), false),
        };

        let config = if config_path.exists() {
            let content = std::fs::read_to_string(&config_path)?;
            let config = Self::parse(&content, &config_path)?;
            println!("  Config: {}", config_path.display());
            config
        } else if user_specified {
            // User specified --config but file doesn't exist
            bail!("Configuration file not found: {}", config_path.display());
        } else {
            // Default path doesn't exist, use defaults
            println!("  Config: using defaults");
            Config::default()
        };

        config.validate()?;
        Ok(config)
    }

    /// The configuration in `content`, read from `origin`, refusing any key
    /// it does not know. `Config` and `BackendConfig` carry
    /// `deny_unknown_fields`, but `ExportConfig` can't (it uses
    /// `#[serde(flatten)]`), and `[server]` and `[logging]` allow partial
    /// sections. The deserializer is wrapped in `serde_ignored` so any key
    /// serde would have silently dropped is surfaced as an error.
    fn parse(content: &str, origin: &std::path::Path) -> anyhow::Result<Self> {
        let mut unknown_keys: Vec<String> = Vec::new();
        let de = toml::Deserializer::new(content);
        let config: Config = serde_ignored::deserialize(de, |path| {
            unknown_keys.push(path.to_string());
        })?;
        if !unknown_keys.is_empty() {
            bail!(
                "Unknown configuration key(s) in {}: {}",
                origin.display(),
                unknown_keys.join(", ")
            );
        }
        Ok(config)
    }

    /// Validate that the loaded configuration describes a usable server.
    ///
    /// Enforces invariants the rest of the code relies on:
    /// - at least one export is defined
    /// - every export `uid` is non-zero (uid 0 is reserved)
    /// - export `uid`s are unique (collisions would make file handles ambiguous)
    /// - export `name`s are unique and start with `/`
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.exports.is_empty() {
            bail!("Configuration must define at least one [[exports]] entry");
        }

        // Reject mode values that overflow the chmod(2) permission bits.
        // `chmod` silently masks anything above 0o777, so accepting e.g.
        // `0o7777` would lead to a surprising "I set 7777 but stat shows
        // 0777" mismatch. Validating up front gives the operator a clear
        // error pointing at the field they got wrong.
        if let Some(path) = &self.server.handle_key_file
            && !path.is_absolute()
        {
            bail!(
                "server.handle_key_file '{}' must be absolute",
                path.display()
            );
        }

        self.server.validate_ports()?;
        self.validate_locks()?;

        if let Some(max) = self.server.max_connections
            && max < crate::startup::FEWEST_CONNECTIONS
        {
            bail!(
                "server.max_connections = {max} is too few: the server needs at least {}, one \
                 for each listener a client mounting uses (portmap, MOUNT, NFS)",
                crate::startup::FEWEST_CONNECTIONS
            );
        }

        if self.admin.socket_mode > 0o777 {
            bail!(
                "admin.socket_mode = {:o} is invalid; must be <= 0o777 (chmod silently masks higher bits)",
                self.admin.socket_mode,
            );
        }

        // Phase 6 audit config: `path` is mandatory and non-empty when the
        // audit writer is enabled. Without it we'd have nowhere to write
        // events, and silently disabling audit on a half-configured section
        // would be worse than failing fast at startup. An empty `path = ""`
        // is caught here too: otherwise the error only surfaces deep inside
        // `FileAuditWriter::open` as a confusing "No such file or directory"
        // against an empty display.
        if self.audit.enabled {
            match &self.audit.path {
                None => bail!(
                    "audit.enabled = true requires audit.path to be set (no default audit-log path)"
                ),
                Some(path) if path.as_os_str().is_empty() => {
                    bail!("[audit] path must not be empty when enabled = true");
                }
                Some(_) => {}
            }
        }

        let mut seen_uids: HashMap<u32, &str> = HashMap::new();
        let mut seen_names: HashSet<&str> = HashSet::new();

        for export in &self.exports {
            if export.uid == 0 {
                bail!(
                    "Export '{}' has uid 0; uid must be a non-zero u32",
                    export.name
                );
            }
            if let Some(first_name) = seen_uids.get(&export.uid) {
                bail!(
                    "Duplicate export uid {}: first used by '{}', conflict on '{}'",
                    export.uid,
                    first_name,
                    export.name
                );
            }
            seen_uids.insert(export.uid, export.name.as_str());
            crate::fsal::multi_export::validate_export_name(&export.name)?;
            export.access()?;
            if !seen_names.insert(export.name.as_str()) {
                bail!("Duplicate export name '{}'", export.name);
            }
            // Backend-specific validation.
            match &export.backend {
                BackendConfig::Local { path, .. } => {
                    if !path.is_absolute() {
                        bail!(
                            "Export '{}' local backend path '{}' must be absolute",
                            export.name,
                            path.display()
                        );
                    }
                }
            }
        }

        Ok(())
    }

    /// Refuses what turns locks on wrongly (docs/clients.md, "Locks"): a
    /// `notify_name` the restart's notices could not send, one with
    /// neither a `state_dir` nor a `state_secret` to send it from, an
    /// `nsm_port` with neither to listen for and a `tell_waiters = true`
    /// with nobody to tell, a `state_namespace` with no `state_secret` in
    /// it (keys that would do nothing), the two stores at once, a name
    /// Kubernetes would not give, and a `state_dir` that is relative,
    /// inside an export's path or holding
    /// one, as written: startup compares them again once each is resolved
    /// (`crate::startup::locks`).
    fn validate_locks(&self) -> anyhow::Result<()> {
        self.locks.validate()?;
        self.server.validate_state_secret()?;
        if !self.server.keeps_state() {
            if self.locks.notify_name.is_some() {
                bail!(
                    "locks.notify_name is set and neither server.state_dir nor \
                     server.state_secret is: without either locks are off and no notice is \
                     sent; set one, or remove notify_name"
                );
            }
            if self.server.nsm_port.is_some() {
                bail!(
                    "server.nsm_port is set and neither server.state_dir nor \
                     server.state_secret is: without either locks are off and no status \
                     monitor listens; set one, or remove nsm_port"
                );
            }
            if self.locks.tell_waiters == Some(true) {
                bail!(
                    "locks.tell_waiters is set and neither server.state_dir nor \
                     server.state_secret is: locks are off and nobody waits for one; \
                     set one, or remove tell_waiters"
                );
            }
        }
        let Some(state) = &self.server.state_dir else {
            return Ok(());
        };
        if !state.is_absolute() {
            bail!("server.state_dir '{}' must be absolute", state.display());
        }
        for export in &self.exports {
            let BackendConfig::Local { path, .. } = &export.backend;
            if nested(state, path) {
                bail!(
                    "server.state_dir '{}' and the path '{}' of export '{}' are one inside the \
                     other: the state directory is the server's own, and no client may reach \
                     it, nor may the server's records hold an export",
                    state.display(),
                    path.display(),
                    export.name
                );
            }
        }
        Ok(())
    }

    /// Get the bind address for a specific port
    pub fn bind_addr_for(&self, port: u16) -> String {
        format!("{}:{}", self.server.bind_address, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_export(name: &str, uid: u32, path: &str) -> ExportConfig {
        crate::config::ExportConfig::local(name, uid, PathBuf::from(path))
    }

    #[test]
    fn test_server_config_default() {
        let config = ServerConfig::default();
        assert_eq!(config.bind_address, "0.0.0.0");
        assert_eq!(config.nfs_port, 2049);
        assert_eq!(config.mount_port, 0);
        assert_eq!(config.nlm_port, 4045);
        assert_eq!(config.nsm_port(), 4046);
    }

    /// `nlm_port` is read, `0` among its values; a port two listeners
    /// would share is refused, naming both, and `0` is never a clash.
    #[test]
    fn nlm_port_is_read_and_ports_are_not_shared() {
        let with = |server: &str| {
            let toml = format!(
                "[server]\n{server}\n[[exports]]\nclients = [\"*\"]\nname = \"/data\"\nuid = 1\n\
                 backend = \"local\"\npath = \"/srv/data\"\n"
            );
            let config: Config = toml::from_str(&toml).unwrap();
            config.validate().map(|()| config.server.nlm_port)
        };
        assert_eq!(with("nlm_port = 4001").unwrap(), 4001);
        assert_eq!(with("").unwrap(), 4045);
        assert_eq!(with("nlm_port = 0\nmount_port = 0").unwrap(), 0);
        let locks_off = with("nlm_port = 4046").unwrap();
        assert_eq!(locks_off, 4046, "nothing listens at nsm_port");
        for (server, said) in [
            (
                "nlm_port = 2049",
                "server.nlm_port = 2049 is the port of server.nfs_port",
            ),
            (
                "nlm_port = 111",
                "server.nlm_port = 111 is the port of the portmapper",
            ),
            (
                "mount_port = 4045",
                "server.nlm_port = 4045 is the port of server.mount_port",
            ),
            (
                "state_dir = \"/s\"\nmount_port = 4046",
                "server.nsm_port = 4046 is the port of server.mount_port",
            ),
            (
                "state_dir = \"/s\"\nnsm_port = 111",
                "server.nsm_port = 111 is the port of the portmapper",
            ),
            (
                "nfs_port = 111",
                "server.nfs_port = 111 is the port of the portmapper",
            ),
            (
                "mount_port = 2049",
                "server.mount_port = 2049 is the port of server.nfs_port",
            ),
        ] {
            let refused = with(server).unwrap_err().to_string();
            assert!(refused.starts_with(said), "{server}: {refused}");
        }
    }

    /// `[server] state_dir` and the keys of `[locks]` are read, through
    /// the loader's own path (unknown keys refused), and each wrong value
    /// is refused, one by one, naming the key.
    #[test]
    fn the_locks_keys_are_read_and_each_wrong_value_refused() {
        let with = |server: &str, locks: &str| -> anyhow::Result<Config> {
            let toml = format!(
                "[server]\n{server}\n[locks]\n{locks}\n[[exports]]\nclients = [\"*\"]\n\
                 name = \"/data\"\nuid = 1\nbackend = \"local\"\npath = \"/srv/data\"\n"
            );
            let config = load_from_str(&toml)?;
            config.validate().map(|()| config)
        };
        let config = with(
            "state_dir = \"/var/lib/arcticwolf\"",
            "notify_name = \"nfs.example\"",
        )
        .unwrap();
        assert_eq!(
            config.server.state_dir,
            Some(PathBuf::from("/var/lib/arcticwolf"))
        );
        assert_eq!(config.locks.notify_name.as_deref(), Some("nfs.example"));
        let off = with("", "").unwrap();
        assert_eq!((off.server.state_dir, off.locks.notify_name), (None, None));
        // Waiting clients are told unless the key says otherwise; `false`
        // asks for nothing, and so is taken with locks off.
        assert_eq!(config.locks.tell_waiters, None);
        assert!(config.locks.tells_waiters());
        let state = "state_dir = \"/var/lib/arcticwolf\"";
        for (server, key, tells) in [
            (state, "true", true),
            (state, "false", false),
            ("", "false", false),
        ] {
            let read = with(server, &format!("tell_waiters = {key}")).unwrap();
            assert_eq!(read.locks.tells_waiters(), tells, "{server} {key}");
        }
        let longest = format!("notify_name = \"{}\"", "n".repeat(MOST_NOTIFY_NAME_BYTES));
        assert!(with(state, &longest).is_ok());
        let too_long = format!(
            "notify_name = \"{}\"",
            "n".repeat(MOST_NOTIFY_NAME_BYTES + 1)
        );
        for (server, locks, said) in [
            (
                "state_dir = \"var/lib\"",
                "",
                "server.state_dir 'var/lib' must be absolute",
            ),
            (
                "state_dir = \"/srv/data/state\"",
                "",
                "server.state_dir '/srv/data/state' and the path '/srv/data' of export '/data' are one inside the other",
            ),
            (
                "state_dir = \"/srv\"",
                "",
                "server.state_dir '/srv' and the path '/srv/data'",
            ),
            (
                "state_dir = \"/srv/data\"",
                "",
                "server.state_dir '/srv/data' and the path '/srv/data'",
            ),
            (
                "",
                "notify_name = \"nfs.example\"",
                "locks.notify_name is set and neither server.state_dir nor server.state_secret is",
            ),
            (
                "nsm_port = 4046",
                "",
                "server.nsm_port is set and neither server.state_dir nor server.state_secret is",
            ),
            (
                "",
                "tell_waiters = true",
                "locks.tell_waiters is set and neither server.state_dir nor \
                 server.state_secret is",
            ),
            (state, "notify_name = \"\"", "locks.notify_name is 0 bytes"),
            (state, &too_long, "locks.notify_name is 1025 bytes"),
            (state, "notify_name = \"nfs example\"", "has the byte ' '"),
            (state, "notify_name = \"nfs/example\"", "has the byte '/'"),
            (
                state,
                "notify_name = \"nfs\\u0007\"",
                "has the byte '\\u{7}'",
            ),
            (state, "notify_name = \"nfs\u{e9}\"", "has the byte"),
            (state, "notify_nam = \"x\"", "notify_nam"),
        ] {
            let refused = format!("{:#}", with(server, locks).err().expect(locks));
            assert!(refused.contains(said), "{server} {locks}: {refused}");
        }
        // A path that only shares a prefix of its name is not inside.
        assert!(with("state_dir = \"/srv/data-state\"", "").is_ok());
    }

    /// `[server] state_secret` and `state_namespace` are read and turn
    /// locks on as a `state_dir` does (`notify_name` and `nsm_port` are
    /// taken, the status monitor's port is held apart from the others);
    /// each wrong value, and each key that would do nothing, is refused.
    #[test]
    fn the_state_secret_keys_are_read_and_each_wrong_value_refused() {
        let with = |server: &str| -> anyhow::Result<Config> {
            let toml = format!(
                "{server}\n[[exports]]\nclients = [\"*\"]\nname = \"/data\"\nuid = 1\n\
                 backend = \"local\"\npath = \"/srv/data\"\n"
            );
            let config = load_from_str(&toml)?;
            config.validate().map(|()| config)
        };
        let config = with(
            "[server]\nstate_secret = \"nfs.state-1\"\nstate_namespace = \"nfs\"\n\
             nsm_port = 4050\n[locks]\nnotify_name = \"nfs.example\"",
        )
        .unwrap();
        assert!(config.server.keeps_state());
        assert_eq!(config.server.state_secret.as_deref(), Some("nfs.state-1"));
        assert_eq!(config.server.state_namespace.as_deref(), Some("nfs"));
        let alone = with("[server]\nstate_secret = \"s\"").unwrap();
        assert_eq!(alone.server.state_namespace, None);
        assert!(!with("").unwrap().server.keeps_state());
        let long = |n: usize| "n".repeat(n);
        let named = |name: &str| format!("[server]\nstate_secret = \"{name}\"");
        let within = |name: &str| format!("{}\nstate_namespace = \"{name}\"", named("s"));
        assert!(with(&named(&long(253))).is_ok());
        assert!(with(&within(&long(63))).is_ok());
        let (no_name, no_namespace) = ("is no Secret's name", "is no namespace's name");
        for (server, said) in [
            (
                "[server]\nstate_dir = \"/s\"\nstate_secret = \"s\"".to_string(),
                "server.state_dir and server.state_secret are both set",
            ),
            (
                "[server]\nstate_namespace = \"nfs\"".to_string(),
                "server.state_namespace is set and server.state_secret is not",
            ),
            (
                "[server]\nstate_dir = \"/s\"\nstate_namespace = \"nfs\"".to_string(),
                "server.state_namespace is set and server.state_secret is not",
            ),
            (
                format!("{}\nmount_port = 4046", named("s")),
                "server.nsm_port = 4046 is the port of server.mount_port",
            ),
            (named(""), no_name),
            (named("State"), no_name),
            (named("a/b"), no_name),
            (named("-a"), no_name),
            (named("a-"), no_name),
            (named("a..b"), no_name),
            (named("a.b-"), no_name),
            (named(&long(254)), no_name),
            (within(""), no_namespace),
            (within("a.b"), no_namespace),
            (within("a_b"), no_namespace),
            (within(&long(64)), no_namespace),
        ] {
            let refused = format!("{:#}", with(&server).err().expect(&server));
            assert!(refused.contains(said), "{server}: {refused}");
        }
    }

    #[test]
    fn test_logging_config_default() {
        let config = LoggingConfig::default();
        assert!(config.level.is_none());
    }

    #[test]
    fn test_config_default_has_one_export() {
        let config = Config::default();
        assert_eq!(config.server.bind_address, "0.0.0.0");
        assert_eq!(config.server.nfs_port, 2049);
        assert_eq!(config.server.mount_port, 0);
        assert!(config.logging.level.is_none());

        assert_eq!(config.exports.len(), 1);
        let export = &config.exports[0];
        assert_eq!(export.name, "/");
        assert_eq!(export.uid, 1);
        assert!(!export.read_only);
        match &export.backend {
            BackendConfig::Local { path, .. } => {
                assert_eq!(path, &PathBuf::from("/tmp/nfs_exports"));
            }
        }
    }

    #[test]
    fn test_config_default_passes_validation() {
        Config::default()
            .validate()
            .expect("default config must be valid");
    }

    #[test]
    fn test_bind_addr_for() {
        let config = Config::default();
        assert_eq!(config.bind_addr_for(2049), "0.0.0.0:2049");
        assert_eq!(config.bind_addr_for(111), "0.0.0.0:111");

        let mut custom = Config::default();
        custom.server.bind_address = "127.0.0.1".to_string();
        assert_eq!(custom.bind_addr_for(2049), "127.0.0.1:2049");
    }

    #[test]
    fn test_effective_level_with_config() {
        let config = LoggingConfig {
            level: Some("debug".to_string()),
        };
        assert_eq!(config.effective_level(), "debug");
    }

    #[test]
    fn test_effective_level_fallback() {
        // Determine expected level based on current environment without mutating it
        let expected = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
        let config = LoggingConfig { level: None };
        assert_eq!(config.effective_level(), expected);
    }

    #[test]
    fn test_parse_multiple_exports() {
        let toml = r#"
            [server]
            bind_address = "192.168.1.100"
            nfs_port = 2049
            mount_port = 20048

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"

            [[exports]]
            clients = ["*"]
            name = "/backup"
            uid = 2
            read_only = true
            backend = "local"
            path = "/srv/backup"

            [logging]
            level = "trace"
        "#;

        let config: Config = toml::from_str(toml).expect("Failed to parse TOML");
        config.validate().expect("validation should pass");

        assert_eq!(config.server.bind_address, "192.168.1.100");
        assert_eq!(config.server.nfs_port, 2049);
        assert_eq!(config.server.mount_port, 20048);
        assert_eq!(config.logging.level, Some("trace".to_string()));

        assert_eq!(config.exports.len(), 2);

        assert_eq!(config.exports[0].name, "/data");
        assert_eq!(config.exports[0].uid, 1);
        assert!(!config.exports[0].read_only);
        match &config.exports[0].backend {
            BackendConfig::Local { path, .. } => assert_eq!(path, &PathBuf::from("/srv/data")),
        }

        assert_eq!(config.exports[1].name, "/backup");
        assert_eq!(config.exports[1].uid, 2);
        assert!(config.exports[1].read_only);
        match &config.exports[1].backend {
            BackendConfig::Local { path, .. } => assert_eq!(path, &PathBuf::from("/srv/backup")),
        }
    }

    #[test]
    fn test_parse_local_backend_tagged_enum() {
        // BackendConfig is a tagged enum flattened into ExportConfig — the
        // `backend = "local"` discriminator selects the Local variant.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/exp"
            uid = 7
            backend = "local"
            path = "/var/exp"
        "#;

        let config: Config = toml::from_str(toml).expect("Failed to parse TOML");
        config.validate().expect("validation should pass");
        assert_eq!(config.exports.len(), 1);
        match &config.exports[0].backend {
            BackendConfig::Local { path, .. } => assert_eq!(path, &PathBuf::from("/var/exp")),
        }
    }

    /// An export without `clients` does not start, and says what to
    /// write; so does every list that cannot be one, each with its own
    /// reason (`crate::clients` holds them all).
    #[test]
    fn an_export_must_say_its_clients() {
        let export = |clients: &str| {
            format!(
                "[[exports]]\nname = \"/data\"\nuid = 1\n{clients}backend = \"local\"\n\
                 path = \"/srv/data\"\n"
            )
        };
        let unwritten = load_from_str(&export("")).unwrap().validate().unwrap_err();
        let words = unwritten.to_string();
        assert!(words.contains("\"/data\" has no `clients`"), "{words}");
        assert!(
            words.contains("clients = [\"*\"] for every host"),
            "{words}"
        );
        for (clients, reason) in [
            ("[]", "names no host"),
            ("[\"10.0.0.0/33\"]", "too long"),
            ("[\"10.0.0.7/8\"]", "has bits set past its prefix"),
            ("[\"nfs.example\"]", "host names are not taken"),
        ] {
            let refused = load_from_str(&export(&format!("clients = {clients}\n"))).unwrap_err();
            assert!(
                format!("{refused:#}").contains(reason),
                "{clients}: {refused:#}"
            );
        }
        let config = load_from_str(&export(
            "clients = [\"10.0.0.0/8\"]\ninsecure_ports = true\n",
        ))
        .unwrap();
        let access = config.exports[0].access().unwrap();
        assert!(access.insecure_ports);
        assert_eq!(access.clients.specs(), ["10.0.0.0/8"]);
        // Unwritten, the port rule holds.
        let config = load_from_str(&export("clients = [\"*\"]\n")).unwrap();
        assert!(!config.exports[0].insecure_ports);
    }

    /// With no configuration file, only this host may use the export.
    #[test]
    fn the_default_export_is_for_this_host_alone() {
        let access = Config::default().exports[0].access().unwrap();
        assert_eq!(access.clients.specs(), ["127.0.0.1", "::1"]);
        assert!(!access.insecure_ports);
    }

    #[test]
    fn test_squash_defaults_to_root_and_nobody() {
        let toml = r#"
[[exports]]
clients = ["*"]
name = "/data"
uid = 1
backend = "local"
path = "/srv/data"
"#;
        let config: Config = toml::from_str(toml).expect("parse");
        let export = &config.exports[0];
        assert_eq!(export.squash, Squash::Root);
        assert_eq!(export.anonuid, DEFAULT_ANON_ID);
        assert_eq!(export.anongid, DEFAULT_ANON_ID);
        assert_eq!(export.squash_policy(), crate::fsal::SquashPolicy::default());
    }

    #[test]
    fn test_squash_keys_parse() {
        let toml = r#"
[[exports]]
clients = ["*"]
name = "/data"
uid = 1
squash = "none"
anonuid = 4000
anongid = 4001
backend = "local"
path = "/srv/data"
"#;
        let config: Config = toml::from_str(toml).expect("parse");
        let export = &config.exports[0];
        assert_eq!(export.squash, Squash::None);
        assert_eq!(export.anonuid, 4000);
        assert_eq!(export.anongid, 4001);
        for (text, want) in [("root", Squash::Root), ("all", Squash::All)] {
            let toml = format!(
                "[[exports]]\nclients = [\"*\"]\nname = \"/d\"\nuid = 1\nsquash = \"{text}\"\nbackend = \"local\"\npath = \"/srv\"\n"
            );
            let config: Config = toml::from_str(&toml).expect("parse");
            assert_eq!(config.exports[0].squash, want);
            assert_eq!(want.as_str(), text);
        }
    }

    #[test]
    fn test_squash_rejects_unknown_mode() {
        let toml = r#"
[[exports]]
clients = ["*"]
name = "/data"
uid = 1
squash = "root_squash"
backend = "local"
path = "/srv/data"
"#;
        let err = toml::from_str::<Config>(toml).expect_err("must reject");
        assert!(
            err.to_string().contains("root_squash"),
            "error should name the bad value: {err}"
        );
    }

    #[test]
    fn test_parse_unknown_backend_discriminator_is_rejected() {
        // The `backend` tag selects a BackendConfig variant; unknown values
        // (e.g. an S3 backend that doesn't exist yet) must fail at parse time
        // rather than silently fall through to a default.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "s3"
            bucket = "example"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(
            result.is_err(),
            "unknown backend discriminator must fail to parse"
        );
    }

    #[test]
    fn test_empty_toml_uses_defaults_and_validates() {
        // An empty config file should round-trip through Config::default(),
        // pass validation, and yield exactly one export.
        let config: Config = toml::from_str("").expect("empty TOML must parse via defaults");
        config.validate().expect("default config must validate");
        assert_eq!(config.exports.len(), 1);
    }

    #[test]
    fn test_validate_rejects_empty_exports() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        let err = config.validate().expect_err("empty exports must fail");
        let msg = err.to_string();
        assert!(msg.contains("at least one"), "unexpected error: {msg}");
    }

    #[test]
    fn test_validate_rejects_duplicate_uid() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![
                local_export("/a", 5, "/srv/a"),
                local_export("/b", 5, "/srv/b"),
            ],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        let err = config.validate().expect_err("duplicate uid must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("Duplicate export uid"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains("'/a'"), "should report first name; got: {msg}");
        assert!(
            msg.contains("'/b'"),
            "should report conflicting name; got: {msg}"
        );
    }

    #[test]
    fn test_validate_rejects_duplicate_name() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![
                local_export("/data", 1, "/srv/a"),
                local_export("/data", 2, "/srv/b"),
            ],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        let err = config.validate().expect_err("duplicate name must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("Duplicate export name"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn test_validate_rejects_uid_zero() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![local_export("/data", 0, "/srv/a")],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        let err = config.validate().expect_err("uid 0 must fail");
        let msg = err.to_string();
        assert!(msg.contains("uid 0"), "unexpected error: {msg}");
    }

    /// An anonymous id of 4294967295 is no id: no `AnonId` holds it, so
    /// neither the configuration file (TOML) nor the admin command (JSON)
    /// decodes an export that has it, each saying why, and a command line
    /// does not parse it. The one below it is an id like any other.
    #[test]
    fn an_anonymous_id_that_is_none_is_decoded_from_nowhere() {
        let last = u32::MAX - 1;
        assert_eq!(AnonId::new(u32::MAX), None);
        assert_eq!(AnonId::try_from(u32::MAX), Err(NoId));
        assert_eq!(AnonId::new(last).map(AnonId::get), Some(last));
        assert_eq!(AnonId::try_from(0).map(u32::from), Ok(0));
        assert_eq!("65534".parse::<AnonId>(), Ok(DEFAULT_ANON_ID));
        assert_eq!(DEFAULT_ANON_ID, 65534u32);
        assert_ne!(DEFAULT_ANON_ID, 65533u32);
        assert_eq!(DEFAULT_ANON_ID.to_string(), "65534");
        for refused in ["4294967295", "-1", "nobody", "4294967296"] {
            assert!(refused.parse::<AnonId>().is_err(), "{refused}");
        }
        let said = "4294967295".parse::<AnonId>().unwrap_err();
        assert!(said.contains("is no id"), "{said}");

        let toml = |key: &str, id: u32| {
            let text = format!(
                "[[exports]]\nclients = [\"*\"]\nname = \"/data\"\nuid = 1\n{key} = {id}\n\
                 backend = \"local\"\npath = \"/srv/data\"\n"
            );
            toml::from_str::<Config>(&text)
        };
        let json = |key: &str, id: u32| {
            let mut export = serde_json::to_value(local_export("/data", 1, "/srv/a")).unwrap();
            export[key] = id.into();
            serde_json::from_value::<ExportConfig>(export)
        };
        for key in ["anonuid", "anongid"] {
            let said = toml(key, u32::MAX).expect_err(key).to_string();
            assert!(said.contains("4294967295 is no id"), "{said}");
            let said = json(key, u32::MAX).expect_err(key).to_string();
            assert!(said.contains("4294967295 is no id"), "{said}");
            let config = toml(key, last).expect(key);
            let export = &config.exports[0];
            assert!(export.anonuid == last || export.anongid == last);
            assert!(config.validate().is_ok());
            assert!(json(key, last).is_ok());
        }
        // What is written out is the number.
        let written = serde_json::to_value(local_export("/data", 1, "/srv/a")).unwrap();
        assert_eq!(written["anonuid"], 65534);
    }

    #[test]
    fn test_validate_rejects_name_without_leading_slash() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![local_export("data", 1, "/srv/a")],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        let err = config.validate().expect_err("relative name must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("must start with '/'"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn test_validate_rejects_relative_local_path() {
        let mut config = Config::default();
        config.exports = vec![crate::config::ExportConfig::local(
            "/data",
            1,
            PathBuf::from("relative/path"),
        )];
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("must be absolute"), "got: {}", err);
    }

    #[test]
    fn test_validate_accepts_multiple_distinct_exports() {
        let config = Config {
            server: ServerConfig::default(),
            exports: vec![
                local_export("/a", 1, "/srv/a"),
                local_export("/b", 2, "/srv/b"),
                local_export("/c", 3, "/srv/c"),
            ],
            logging: LoggingConfig::default(),
            admin: AdminConfig::default(),
            audit: AuditConfig::default(),
            shutdown: ShutdownConfig::default(),
            locks: LocksConfig::default(),
        };
        config.validate().expect("distinct exports must validate");
    }

    /// Runs the same deserialization pipeline as `Config::load()` against an
    /// in-memory TOML string: `toml::Deserializer` wrapped in `serde_ignored`,
    /// with unknown keys promoted to an error. Lets tests exercise the full
    /// load path without needing an on-disk file.
    fn load_from_str(toml: &str) -> anyhow::Result<Config> {
        let mut unknown_keys: Vec<String> = Vec::new();
        let de = toml::Deserializer::new(toml);
        let config: Config = serde_ignored::deserialize(de, |path| {
            unknown_keys.push(path.to_string());
        })?;
        if !unknown_keys.is_empty() {
            anyhow::bail!("Unknown configuration key(s): {}", unknown_keys.join(", "));
        }
        Ok(config)
    }

    /// The example configuration loads and validates as shipped, and
    /// with its commented `max_connections` line, or its commented
    /// `max_shared_requests` line, put in effect: both sit in `[server]`.
    #[test]
    fn the_example_configuration_loads() {
        let example = include_str!("../arcticwolf.example.toml");
        let config = load_from_str(example).unwrap();
        config.validate().unwrap();
        assert_eq!(config.server.max_connections, None);
        let line = "#   max_connections = 60\n";
        assert_eq!(example.matches(line).count(), 1);
        let set = load_from_str(&example.replace(line, "max_connections = 60\n")).unwrap();
        set.validate().unwrap();
        assert_eq!(set.server.max_connections, Some(60));
        let line = "#   max_shared_requests = 0\n";
        assert_eq!(example.matches(line).count(), 1);
        let set = load_from_str(&example.replace(line, "max_shared_requests = 0\n")).unwrap();
        set.validate().unwrap();
        assert_eq!(set.server.max_shared_requests, Some(0));
        assert_eq!(set.server.max_connections, None);
    }

    #[test]
    fn test_load_rejects_typo_in_export_level_field() {
        // Inside `[[exports]]`, `ExportConfig` cannot carry
        // `#[serde(deny_unknown_fields)]` (it flattens `BackendConfig`). For
        // typos like `readOnly` the cascade still rejects them: serde routes
        // unknown-to-`ExportConfig` keys through the flatten buffer into
        // `BackendConfig`, whose own `deny_unknown_fields` errors out. This
        // test pins that end-to-end behavior — regardless of which layer
        // produces the error, the load path must fail fast.
        let toml = r#"
[[exports]]
clients = ["*"]
name = "/data"
uid = 1
backend = "local"
path = "/srv/data"
readOnly = true   # typo: should be read_only
"#;
        let err = load_from_str(toml).expect_err("readOnly typo must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("readOnly"),
            "error should mention the offending key; got: {msg}"
        );
    }

    #[test]
    fn test_load_rejects_typo_in_server_section() {
        // `ServerConfig` does not (and cannot conveniently) carry
        // `deny_unknown_fields` because it uses `#[serde(default)]` to allow
        // partial overrides. Typos there used to be silently dropped; the
        // `serde_ignored` wrapper in `Config::load()` is what catches them.
        let toml = r#"
[server]
bind_addres = "127.0.0.1"   # typo: should be bind_address
nfs_port = 2049

[[exports]]
clients = ["*"]
name = "/data"
uid = 1
backend = "local"
path = "/srv/data"
"#;
        let err = load_from_str(toml).expect_err("server-section typo must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("bind_addres"),
            "error should mention the offending key; got: {msg}"
        );
    }

    #[test]
    fn test_parse_unknown_field_in_backend_is_rejected() {
        // An unknown field at the backend level (e.g. a typo of `path`) should
        // fail to parse rather than be silently dropped.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            pat = "/srv/data"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(result.is_err(), "typo'd backend field should fail to parse");
    }

    #[test]
    fn test_parse_invalid_toml() {
        let result: Result<Config, _> = toml::from_str("this is not valid toml [[[");
        assert!(result.is_err());
    }

    #[test]
    fn test_legacy_fsal_section_is_rejected() {
        let toml = r#"
            [fsal]
            backend = "local"
            export_path = "/data"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(
            result.is_err(),
            "legacy [fsal] section should fail to parse"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown") || err.contains("fsal"),
            "error should mention unknown field; got: {}",
            err
        );
    }

    #[test]
    fn test_admin_config_defaults_when_section_absent() {
        // The defining contract for #25 phase 1: a config file that doesn't
        // mention `[admin]` at all must still parse and produce an inert
        // (`enabled = false`) admin section. Existing deployments must not
        // need to touch their TOML to keep building.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse without [admin]");
        assert!(!config.admin.enabled);
        assert_eq!(
            config.admin.socket_path,
            PathBuf::from("/run/arcticwolf/admin.sock")
        );
        assert_eq!(config.admin.socket_mode, 0o600);
    }

    #[test]
    fn test_admin_config_parses_explicit_values() {
        // Operators write the mode either as a decimal number or a Rust-style
        // octal literal; both must reach `AdminConfig::socket_mode` as the
        // same `u32`. We exercise the octal form here — TOML accepts `0o600`
        // as a numeric literal, but the assertion is on the decoded value.
        let toml = r#"
            [admin]
            enabled = true
            socket_path = "/tmp/aw-admin.sock"
            socket_mode = 0o640

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse [admin]");
        assert!(config.admin.enabled);
        assert_eq!(
            config.admin.socket_path,
            PathBuf::from("/tmp/aw-admin.sock")
        );
        assert_eq!(config.admin.socket_mode, 0o640);
    }

    #[test]
    fn test_admin_socket_mode_decimal_value() {
        // TOML has no octal syntax outside the Rust-style `0o...` literal, so
        // operators may write the mode as plain decimal. `384 == 0o600` must
        // round-trip through deserialization to the same numeric value as
        // `0o600` would. Pairs with `test_admin_config_parses_explicit_values`
        // (which exercises the `0o640` form).
        let toml = r#"
            [admin]
            enabled = true
            socket_path = "/tmp/aw-admin.sock"
            socket_mode = 384

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse decimal socket_mode");
        assert_eq!(config.admin.socket_mode, 0o600);
        config
            .validate()
            .expect("decimal socket_mode within range must validate");
    }

    #[test]
    fn test_admin_socket_mode_too_high_is_rejected() {
        // `chmod(2)` silently masks anything wider than 0o777, so passing
        // a 4-digit octal (or a very large decimal) would silently drop
        // bits without warning the operator. `validate()` must reject it.
        let mut config = Config::default();
        config.admin.socket_mode = 0o7777;
        let err = config
            .validate()
            .expect_err("socket_mode > 0o777 must be rejected")
            .to_string();
        assert!(
            err.contains("must be <= 0o777"),
            "error should explain the upper bound; got: {err}",
        );

        // Decimal far outside the chmod range — same code path, just confirms
        // we don't have a magic-octal shortcut bypass.
        let mut config = Config::default();
        config.admin.socket_mode = 9_999_999;
        let err = config
            .validate()
            .expect_err("absurd decimal socket_mode must be rejected")
            .to_string();
        assert!(
            err.contains("must be <= 0o777"),
            "error should explain the upper bound; got: {err}",
        );
    }

    #[test]
    fn test_admin_config_rejects_unknown_field() {
        // `AdminConfig` carries `deny_unknown_fields`, so a typo such as
        // `socket_perms` instead of `socket_mode` must fail at load time
        // rather than be silently dropped.
        let toml = r#"
            [admin]
            enabled = true
            socket_perms = 384

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(
            result.is_err(),
            "unknown field inside [admin] must fail to parse"
        );
    }

    #[test]
    fn test_audit_config_defaults_when_section_absent() {
        // Phase 6: a config file that doesn't mention `[audit]` must still
        // parse and produce an inert (`enabled = false`, `path = None`)
        // audit section. The audit subsystem must be opt-in.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse without [audit]");
        assert!(!config.audit.enabled);
        assert!(config.audit.path.is_none());
        config.validate().expect("disabled audit must validate");
    }

    #[test]
    fn test_audit_enabled_without_path_is_rejected() {
        // `[audit] enabled = true` with no `path` is a half-configured
        // section — silently disabling audit would mask the operator's
        // intent. `validate()` must fail fast.
        let mut config = Config::default();
        config.audit.enabled = true;
        config.audit.path = None;
        let err = config
            .validate()
            .expect_err("enabled audit without path must fail")
            .to_string();
        assert!(
            err.contains("audit.path"),
            "error should mention the missing field; got: {err}",
        );
    }

    #[test]
    fn audit_enabled_with_empty_path_is_rejected() {
        // `path = ""` is `Some` but not a usable destination. `validate()`
        // must reject it up front with a clear message rather than letting
        // it slip through to `FileAuditWriter::open`, where it surfaces as a
        // confusing "No such file or directory" against an empty path.
        let mut config = Config::default();
        config.audit.enabled = true;
        config.audit.path = Some(PathBuf::from(""));
        let err = config
            .validate()
            .expect_err("empty audit path must be rejected")
            .to_string();
        assert!(
            err.contains("must not be empty"),
            "error should explain the empty path; got: {err}",
        );
    }

    #[test]
    fn test_audit_enabled_with_path_validates() {
        let mut config = Config::default();
        config.audit.enabled = true;
        config.audit.path = Some(PathBuf::from("/var/log/arcticwolf/admin-audit.jsonl"));
        config.validate().expect("enabled+path must validate");
    }

    #[test]
    fn test_shutdown_config_defaults_when_section_absent() {
        // Phase 8: a config file without `[shutdown]` must still parse and
        // yield the 30-second default drain timeout. The section is opt-in.
        let toml = r#"
            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse without [shutdown]");
        assert_eq!(config.shutdown.drain_timeout_seconds, 30);
        config
            .validate()
            .expect("absent shutdown section must validate");
    }

    #[test]
    fn test_shutdown_config_parses_explicit_value() {
        let toml = r#"
            [shutdown]
            drain_timeout_seconds = 5

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let config: Config = toml::from_str(toml).expect("should parse [shutdown]");
        assert_eq!(config.shutdown.drain_timeout_seconds, 5);
    }

    #[test]
    fn test_shutdown_config_rejects_unknown_field() {
        // `ShutdownConfig` carries `deny_unknown_fields`, so a typo such as
        // `drain_timeout` instead of `drain_timeout_seconds` must fail at
        // load time rather than be silently dropped.
        let toml = r#"
            [shutdown]
            drain_timeout = 5

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(
            result.is_err(),
            "unknown field inside [shutdown] must fail to parse"
        );
    }

    #[test]
    fn test_audit_config_rejects_unknown_field() {
        let toml = r#"
            [audit]
            enabled = true
            path = "/tmp/x"
            file = "/tmp/y"

            [[exports]]
            clients = ["*"]
            name = "/data"
            uid = 1
            backend = "local"
            path = "/srv/data"
        "#;
        let result: Result<Config, _> = toml::from_str(toml);
        assert!(
            result.is_err(),
            "unknown field inside [audit] must fail to parse"
        );
    }

    /// A configuration with `[server]` lines `server` and one export with
    /// the extra line `export`.
    fn with(server: &str, export: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(&format!(
            "[server]\n{server}\n[[exports]]\nclients = [\"*\"]\nname = \"/d\"\nuid = 1\nbackend = \"local\"\n\
             path = \"/srv\"\n{export}\n"
        ))
    }

    /// The key file is the default one unless named; a named one has to
    /// be an absolute path.
    #[test]
    fn a_key_file_is_absolute() {
        let config = with("", "").unwrap();
        assert_eq!(config.server.handle_key_file, None);
        assert_eq!(
            config.server.handle_key_path(),
            PathBuf::from(DEFAULT_HANDLE_KEY_FILE)
        );
        config.validate().unwrap();
        let named = with("handle_key_file = \"/etc/key\"", "").unwrap();
        named.validate().unwrap();
        assert_eq!(named.server.handle_key_path(), PathBuf::from("/etc/key"));
        let relative = with("handle_key_file = \"key\"", "").unwrap();
        let error = relative.validate().unwrap_err().to_string();
        assert!(error.contains("must be absolute"), "{error}");
    }

    /// The `handle_signature` key of earlier versions is gone (every handle
    /// is signed): a configuration that still carries it does not load,
    /// with the generic message for a key the server does not know.
    #[test]
    fn a_configuration_with_handle_signature_does_not_load() {
        let origin = std::path::Path::new("/etc/arcticwolf/config.toml");
        for value in ["\"hmac-sha256\"", "\"none\""] {
            let text = format!(
                "[server]\nhandle_signature = {value}\n\n[[exports]]\nclients = [\"*\"]\nname = \"/d\"\n\
                 uid = 1\nbackend = \"local\"\npath = \"/srv\"\n"
            );
            let error = Config::parse(&text, origin).unwrap_err().to_string();
            assert_eq!(
                error,
                "Unknown configuration key(s) in /etc/arcticwolf/config.toml: \
                 server.handle_signature"
            );
        }
        let text = "[[exports]]\nclients = [\"*\"]\nname = \"/d\"\nuid = 1\nbackend = \"local\"\npath = \"/srv\"\n";
        assert!(Config::parse(text, origin).is_ok());
    }

    /// What `handle_key` gives: the key from the file named, or the key
    /// file refused in plain words when it is missing or too short.
    #[test]
    fn max_connections_is_read_and_held_to_the_fewest_the_server_serves_with() {
        let parsed: Config = toml::from_str(
            "[server]\nmax_connections = 300\n[[exports]]\nclients = [\"*\"]\nname = \"/data\"\nuid = 1\n\
             backend = \"local\"\npath = \"/srv\"\n",
        )
        .unwrap();
        assert_eq!(parsed.server.max_connections, Some(300));
        assert_eq!(parsed.server.max_shared_requests, None);
        assert!(parsed.validate().is_ok());
        assert_eq!(Config::default().server.max_connections, None);
        assert_eq!(Config::default().server.max_shared_requests, None);
        let mut few = parsed.clone();
        few.server.max_connections = Some(2);
        let refused = few.validate().unwrap_err().to_string();
        assert!(
            refused.contains("max_connections = 2 is too few"),
            "{refused}"
        );
        few.server.max_connections = Some(3);
        assert!(few.validate().is_ok());
    }

    #[test]
    fn the_key_is_read_from_the_file_named() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, [5u8; 32]).unwrap();
        let mut server = ServerConfig {
            handle_key_file: Some(key.clone()),
            ..ServerConfig::default()
        };
        assert!(server.handle_key().is_ok());
        std::fs::write(&key, [5u8; 31]).unwrap();
        let error = format!("{:#}", server.handle_key().unwrap_err());
        assert!(error.contains("holds 31 bytes"), "{error}");
        server.handle_key_file = Some(dir.path().join("missing"));
        let error = format!("{:#}", server.handle_key().unwrap_err());
        assert!(error.contains("there is no such file"), "{error}");
        server.handle_key_file = None;
        let error = format!("{:#}", server.handle_key().unwrap_err());
        assert!(error.contains(DEFAULT_HANDLE_KEY_FILE), "{error}");
    }

    /// The local backend's `handles`: `"kernel"`, which is the default;
    /// nothing else.
    #[test]
    fn handles_are_the_kernels_and_nothing_else() {
        let kernel = |config: &Config| match &config.exports[0].backend {
            BackendConfig::Local { handles, .. } => *handles,
        };
        assert_eq!(kernel(&with("", "").unwrap()), Handles::Kernel);
        let config = with("", "handles = \"kernel\"").unwrap();
        assert_eq!(kernel(&config), Handles::Kernel);
        assert_eq!(Handles::Kernel.as_str(), "kernel");
        for value in ["\"paths\"", "\"Kernel\"", "1"] {
            assert!(with("", &format!("handles = {value}")).is_err(), "{value}");
        }
    }
}
