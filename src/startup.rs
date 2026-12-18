//! The exports the server starts with, and what it says of them.
//!
//! What `main` does with the configuration's handle key file and its
//! `[[exports]]`, here in the library where tests see it: the key read,
//! every export built with it, and the lines the startup banner prints
//! about them.

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::config::{BackendConfig, Config};
use crate::fsal::MultiExportFilesystem;

/// The exports a server starts with, and the banner's lines about them.
pub struct Exports {
    pub filesystem: Arc<MultiExportFilesystem>,
    /// What to print, one line each, before the server binds its ports.
    pub said: Vec<String>,
    /// Warnings, one line each, for where the other startup warnings go
    /// (standard error).
    pub warnings: Vec<String>,
}

/// The exports of `config`, their handles signed with the key read from
/// its key file, and what to say of them. Fails, in plain words, when the
/// key file is missing, unreadable or too short, or when an export cannot
/// be served.
pub fn exports(config: &Config) -> Result<Exports> {
    // The files the exports keep open are a share of the descriptor
    // limit (`fsal::local::open_files_for`), read when the exports are
    // built: so it is raised first. A refusal is warned of where the
    // budget is worked out ([`connection_budget`]), which asks again.
    let _warned_of_later = raise_descriptor_limit();
    let key = config.server.handle_key()?;
    let path = config.server.handle_key_path();
    let mut said = vec![format!(
        "  File handles: signed (hmac-sha256), key file {}, each bound to its export's \
         filesystem identity (shown with the export)",
        path.display()
    )];
    let server = nix::unistd::geteuid().as_raw();
    let mut warnings = std::fs::metadata(&path)
        .map(|meta| key_file_warnings(&path, meta.mode(), meta.uid(), server))
        .unwrap_or_default();
    let filesystem = Arc::new(MultiExportFilesystem::build_from_config(
        &config.exports,
        key,
    )?);
    for export in filesystem.list_exports() {
        // Backend type/path live in `config.exports` (the FSAL view via
        // `ExportInfo` is intentionally backend-agnostic). Cross-reference
        // by uid so the banner stays accurate as we add backends.
        let source = config
            .exports
            .iter()
            .find(|e| e.uid == export.uid)
            .with_context(|| format!("export uid {} has no config entry", export.uid))?;
        let (backend_path, handles) = match &source.backend {
            BackendConfig::Local { path, handles } => {
                (path.display().to_string(), handles.as_str())
            }
        };
        let volume = filesystem.volume_of(export.uid).unwrap_or_default();
        if let Some(warning) = filesystem.volume_warning_of(export.uid) {
            warnings.push(format!("Warning: export {}: {warning}", export.name));
        }
        said.push(format!(
            "  Export: {} (uid {}, {}, squash={}, anon={}:{}, backend={}, path={}, handles={}, \
             filesystem {volume})",
            export.name,
            export.uid,
            if export.read_only { "ro" } else { "rw" },
            export.squash.as_str(),
            export.anonuid,
            export.anongid,
            source.backend.name(),
            backend_path,
            handles,
        ));
    }
    Ok(Exports {
        filesystem,
        said,
        warnings,
    })
}

/// Warnings for the key file at `path`, of `mode` and owned by `owner`,
/// read by a server running as `server`: when anyone but its owner may
/// read or write it, and when its owner is not the server's user.
/// Suspicious, and usable, so the server says so and goes on (a mounted
/// Secret has the mode and owner its manifest gives it).
fn key_file_warnings(path: &std::path::Path, mode: u32, owner: u32, server: u32) -> Vec<String> {
    let mut warnings = Vec::new();
    if mode & 0o066 != 0 {
        warnings.push(format!(
            "Warning: the handle key file {} can be read or written by group or others \
             (mode {:03o}); anyone who reads it can sign a handle for any object on an \
             export's filesystem, and anyone who writes it can change the key. Make it \
             readable by the server alone (chmod 0400)",
            path.display(),
            mode & 0o777
        ));
    }
    if owner != server {
        warnings.push(format!(
            "Warning: the handle key file {} is owned by uid {owner}, not by uid {server} \
             the server runs as; whoever owns it can change the key. Give it to the \
             server's user",
            path.display()
        ));
    }
    warnings
}

/// Clear the process umask: the daemon runs with none, from the first
/// thing `main` does to its exit. This is the one place the umask is
/// set (`tests/test_architecture.rs` holds it so): it is process-global,
/// and a change made while requests are served cuts the modes of
/// whatever any thread is creating meanwhile.
///
/// Basis. RFC 1813 makes the mode of a new object the client's to give:
/// `sattr3` holds "the file attributes that can be set from the client"
/// (section 2.6), and CREATE, MKDIR, SYMLINK and MKNOD each take
/// a `sattr3` of "initial attributes" (sections 3.3.8 to 3.3.11); the
/// client has applied its own umask before it sends one. The RFC says
/// nothing of a server-side umask, so Linux nfsd decides: each nfsd
/// thread unshares its `fs_struct` from init and sets
/// `current->fs->umask = 0`, "to create files with the umask as defined
/// by the client instead of init's umask" (fs/nfsd/nfssvc.c, `nfsd()`,
/// line 937 in Linux master as of 2026-12).
///
/// What depends on it: the local backend makes each object with the mode
/// the client asked for, in the creating call, as nfsd does
/// (`fsal::local::handles::calls`, "The mode of a new object"), and the
/// audit log is made with its mode the same way; with a umask, both would
/// be cut. The admin socket does not depend on it (`admin::server::
/// bind_admin_socket`).
#[expect(
    clippy::disallowed_methods,
    reason = "the one place the umask is set: at startup, before anything is created or served"
)]
pub fn clear_umask() {
    rustix::process::umask(rustix::fs::Mode::empty());
}

/// Admin connections served at once (`admin::server`): the rest wait in
/// the socket's backlog, or are closed.
pub const ADMIN_CONNECTIONS: usize = 4;

/// Descriptors kept beside the connections, their requests and those
/// open once startup is done: the admin connections, and four for what
/// the runtime or a log opens later. An export added at run time is not
/// in it: it holds its root and its canary open
/// (`fsal::local::DESCRIPTORS_PER_EXPORT`), and the budget is worked out
/// again with those counted ([`ConnectionPlan`]).
pub const DESCRIPTOR_HEADROOM: usize = ADMIN_CONNECTIONS + 4;

/// The fewest connections the server can serve with: one for each of the
/// three listeners a client mounting uses (portmap, MOUNT, NFS). The
/// fourth, the lock manager's, is used only by a client that locks, and
/// is answered "no locks available" today.
pub const FEWEST_CONNECTIONS: usize = 3;

/// The share of the memory the process may use that connections may
/// hold at worst: the rest is for the backend, the runtime, and a
/// request's passing copies.
pub const MEMORY_SHARE_DIVISOR: u64 = 2;

/// How many requests may be in flight beyond the one each connection has
/// of its own: the shared permits (`rpc::connections::Permits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shared {
    /// As many as there are connections, whatever that comes to: the
    /// default. Basis: measured (2026-12-04, Linux 6.8 VM, 4 CPUs, a
    /// Linux client and fio), a connection with 16 requests in flight did
    /// 4 to 8 times the small reads of one with a single request, and one
    /// shared permit a connection leaves every connection its own and as
    /// many again for the busy ones, at about half the connections.
    AsConnections,
    /// This many: `[server] max_shared_requests`.
    Fixed(usize),
}

/// What the configuration says of the budget: `[server] max_connections`
/// and `[server] max_shared_requests`, each in place of the number worked
/// out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Configured {
    pub connections: Option<usize>,
    pub shared: Option<usize>,
}

impl Configured {
    fn shared_rule(&self) -> Shared {
        self.shared.map_or(Shared::AsConnections, Shared::Fixed)
    }
}

/// The budget of connections and of requests in flight, and what it was
/// worked out from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// The descriptor limit (`RLIMIT_NOFILE`), raised to its hard value;
    /// `None` when unlimited.
    pub limit: Option<u64>,
    /// The descriptors open once startup had opened all it opens: the
    /// listeners, the admin socket, each export's held root and canary
    /// (one not made yet counted as open), the audit log, the runtime's
    /// own, standard streams.
    pub open: usize,
    /// The files the exports keep open at most, all together
    /// (`fsal::local::handles::open_files`): taken from the start, open
    /// or not.
    pub open_files: usize,
    /// The connections the descriptors allow, with their shared requests.
    pub by_descriptors: usize,
    /// The memory the process may use, in bytes, when known; less what
    /// the reply cache holds, and the lock books, when a lock service is
    /// built ([`memory_for_connections`]).
    pub memory: Option<u64>,
    /// The connections the memory allows, with their shared requests.
    pub by_memory: usize,
    /// What the configuration set in place of the numbers worked out.
    pub configured: Configured,
    /// How many connections the server may hold at once, each with one
    /// request in flight.
    pub connections: usize,
    /// How many requests more may be in flight at once, all connections
    /// together.
    pub shared: usize,
}

impl std::fmt::Display for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let per_request = crate::fsal::local::DESCRIPTORS_PER_REQUEST;
        let per_connection = 1 + per_request;
        let spare = crate::rpc::connections::SPARE_CONNECTIONS * per_connection;
        let connection = crate::rpc::connections::CONNECTION_MEMORY;
        let request = crate::rpc::connections::REQUEST_MEMORY;
        let spare_memory = crate::rpc::connections::SPARE_CONNECTIONS * connection;
        let (connections, shared) = (self.connections, self.shared);
        write!(
            f,
            "at most {connections} at once, all listeners together, each with one request \
             in flight"
        )?;
        match self.configured.connections {
            Some(_) => write!(f, " ([server] max_connections)")?,
            None => write!(f, " (the smaller of what descriptors and memory allow)")?,
        }
        write!(
            f,
            ", and {shared} requests more in flight shared among them"
        )?;
        match self.configured.shared {
            Some(_) => write!(f, " ([server] max_shared_requests)")?,
            None => write!(f, " (as many as connections)")?,
        }
        match (self.limit, self.configured.shared) {
            (Some(limit), None) => write!(
                f,
                "; descriptors allow {}: (limit {limit} - {} open - {} for files kept open - \
                 {DESCRIPTOR_HEADROOM} kept aside - {spare} for spare connections) / \
                 ({per_connection} a connection + {per_request} a shared request)",
                self.by_descriptors, self.open, self.open_files
            )?,
            (Some(limit), Some(_)) => write!(
                f,
                "; descriptors allow {}: (limit {limit} - {} open - {} for files kept open - \
                 {DESCRIPTOR_HEADROOM} kept aside - {spare} for spare connections - \
                 {per_request} x {shared} shared requests) / {per_connection} a connection",
                self.by_descriptors, self.open, self.open_files
            )?,
            (None, _) => write!(f, "; descriptors: unlimited")?,
        }
        match (self.memory, self.configured.shared) {
            (Some(memory), None) => write!(
                f,
                "; memory allows {}: ({memory} bytes / {MEMORY_SHARE_DIVISOR} - {spare_memory} \
                 for spare connections) / ({connection} a connection + {request} a shared \
                 request)",
                self.by_memory
            ),
            (Some(memory), Some(_)) => write!(
                f,
                "; memory allows {}: ({memory} bytes / {MEMORY_SHARE_DIVISOR} - {spare_memory} \
                 for spare connections - {request} x {shared} shared requests) / {connection} \
                 a connection",
                self.by_memory
            ),
            (None, _) => write!(f, "; memory: unknown"),
        }
    }
}

/// Raises this process's soft descriptor limit to its hard one, as
/// NFS-Ganesha does at startup (src/FSAL/commonlib.c): the budget comes
/// from it, and memory now bounds the connections too.
///
/// A refusal is no reason not to start: as Ganesha does, it is warned of
/// (the warning returned, for where startup warnings go) and the soft
/// limit stays.
pub fn raise_descriptor_limit() -> Option<String> {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return None;
    }
    let soft = limit.current;
    limit.current = limit.maximum;
    setrlimit(Resource::Nofile, limit).err().map(|error| {
        format!(
            "could not raise the descriptor limit (RLIMIT_NOFILE) from {soft:?} to its hard \
             limit {:?}: {error}; the connection budget is worked out from {soft:?}",
            limit.maximum
        )
    })
}

/// Tells glibc's allocator how many arenas it may make, at startup, so
/// that it never has to find out later. Left to itself, malloc works the
/// number out the first time a thread needs an arena when more than eight
/// exist, by counting the processors online: it reads
/// `/sys/devices/system/cpu/online` (glibc 2.41, malloc/arena.c,
/// `arena_get2`: `narenas > mp_.arena_test`, then `__get_nprocs`). That
/// is on whichever thread gets there, in its first allocation, whenever
/// that comes, and on every thread that gets there before one of them is
/// done: a descriptor each, open for the length of a read, which no
/// request holds and no budget counts, taken while requests are served.
/// With the descriptors all counted out, a request then lacks one it was
/// counted on (EMFILE): seen in
/// `no_request_holds_more_than_descriptors_per_request`, which failed
/// once in some thousand runs on a busy machine: whenever the blocking
/// pool had started that many threads and one of them made its first
/// allocation with the limit lowered.
///
/// Told its number (`M_ARENA_MAX`), malloc asks for nothing. The number
/// told is the one it would have worked out ([`arenas_for`]), so that
/// nothing else changes, and the processors are counted here, once. What
/// the operator has set (`MALLOC_ARENA_MAX`, or `glibc.malloc.arena_max`
/// in `GLIBC_TUNABLES`) is left as set: malloc has its number then
/// ([`arenas_set_by_operator`]). With another C library there is nothing
/// to tell.
///
/// `main` calls this first; a test's own child does in its place
/// (`test_children::alone`), where the tests that count descriptors run.
///
/// `mallopt` refusing is no reason not to start: it is warned of (the
/// warning returned, for where startup warnings go).
pub fn settle_arenas() -> Option<String> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let max = std::env::var_os("MALLOC_ARENA_MAX");
        let tunables = std::env::var_os("GLIBC_TUNABLES");
        if arenas_set_by_operator(max.as_deref(), tunables.as_deref()) {
            return None;
        }
        // SAFETY: sysconf takes a name and answers a number; it changes
        // nothing.
        let online = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        let arenas = arenas_for(online, size_of::<libc::c_long>());
        // SAFETY: mallopt takes two integers, and may be called with
        // other threads allocating: it takes the main arena's lock.
        let told = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
        if told != 1 {
            return Some(format!(
                "the allocator did not take its number of arenas (mallopt(M_ARENA_MAX, \
                 {arenas}) answered {told}): a thread that starts may open a file to count \
                 the processors, one descriptor more than the connection budget counts"
            ));
        }
    }
    None
}

/// The arenas glibc's malloc allows itself with `online` processors
/// online, where `long` has `long_bytes` bytes (malloc/malloc.c,
/// `NARENAS_FROM_NCORES`: eight a processor, two where `long` has four
/// bytes; two processors when it does not know how many).
fn arenas_for(online: libc::c_long, long_bytes: usize) -> libc::c_int {
    let each = if long_bytes == 4 { 2 } else { 8 };
    let processors = if online >= 1 { online } else { 2 };
    libc::c_int::try_from(processors.saturating_mul(each)).unwrap_or(libc::c_int::MAX)
}

/// Whether the operator has told malloc its number of arenas, through
/// the environment glibc reads at startup: `MALLOC_ARENA_MAX` (`max`), or
/// `glibc.malloc.arena_max` among `GLIBC_TUNABLES` (`tunables`). What it
/// is set to is glibc's to judge.
fn arenas_set_by_operator(
    max: Option<&std::ffi::OsStr>,
    tunables: Option<&std::ffi::OsStr>,
) -> bool {
    let named = |tunables: &std::ffi::OsStr| {
        tunables
            .to_string_lossy()
            .split(':')
            .any(|tunable| tunable.starts_with("glibc.malloc.arena_max="))
    };
    max.is_some() || tunables.is_some_and(named)
}

/// How many connections the server may hold at once, all listeners
/// together, and how many requests may be in flight beyond the one each
/// connection has of its own, worked out once startup has opened all it
/// opens. Connections: the smaller of what the descriptors allow
/// ([`by_descriptors`]) and what the memory allows ([`by_memory`]), or
/// `[server] max_connections` in their place, which may not pass what the
/// descriptors allow. Shared requests: as many as connections, or
/// `[server] max_shared_requests` ([`Shared`]); both numbers above count
/// them. The soft descriptor limit is raised to the hard one first.
/// Fails, saying why, when the connections are below
/// [`FEWEST_CONNECTIONS`]. nfsd needs no such budget: its sockets take no
/// descriptors, and what it executes at once is its threads.
///
/// `to_come`: descriptors the exports will hold that are not open yet
/// (a canary not made yet: `MultiExportFilesystem::descriptors_to_come`),
/// counted as open; with a lock service, its state directory's records
/// being written besides (`fsal::state::StateDir::DESCRIPTORS_TO_COME`:
/// the directory, `clients/` and its canary are open by then, and counted
/// as such). `open_files`: the files the exports keep open at most
/// (`MultiExportFilesystem::open_files`), counted as taken whether or not
/// they are open yet, so that a full table never takes a descriptor a
/// connection or a request was counted on.
///
/// `kept_for_locks`: the bytes the lock books and their arbiter may
/// hold at most ([`lock_books_memory`]), taken from the connections'
/// share of the memory ([`memory_for_connections`]); 0 while no lock
/// service is built. What the reply cache holds at most
/// (`rpc::reply_cache::MEMORY`) is taken from it the same way, always:
/// one cache for all connections.
///
/// Also the warnings to print where startup warnings go: the limit that
/// could not be raised, and a `max_connections` above what the memory
/// allows (accepted: the operator knows the site).
pub fn connection_budget(
    configured: Configured,
    to_come: usize,
    open_files: usize,
    kept_for_locks: u64,
) -> Result<(Budget, Vec<String>)> {
    let mut warnings: Vec<String> = raise_descriptor_limit().into_iter().collect();
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    // The directory read is itself one descriptor, not counted.
    let open = std::fs::read_dir("/proc/self/fd")
        .context("counting the descriptors open at startup in /proc/self/fd")?
        .count()
        .saturating_sub(1)
        .saturating_add(to_come);
    let memory = memory_for_connections(memory_limit(), kept_beside(kept_for_locks));
    let budget = budget_keeping(limit, open, open_files, memory, configured)?;
    warnings.extend(budget.memory_warning());
    Ok((budget, warnings))
}

impl Budget {
    /// The warning for a `max_connections` above what the memory allows.
    pub fn memory_warning(&self) -> Option<String> {
        let configured = self.configured.connections?;
        (configured > self.by_memory).then(|| {
            format!(
                "[server] max_connections = {configured} is more than the memory the process \
                 may use allows with {} shared requests: {} ({} bytes / {MEMORY_SHARE_DIVISOR}, \
                 at {} a connection, {} spare ones counted, and {} a shared request); the \
                 server holds {configured}",
                self.shared,
                self.by_memory,
                self.memory.unwrap_or_default(),
                crate::rpc::connections::CONNECTION_MEMORY,
                crate::rpc::connections::SPARE_CONNECTIONS,
                crate::rpc::connections::REQUEST_MEMORY
            )
        })
    }

    /// How many connections may be open at once: the budget's and the
    /// spare ones.
    fn open_at_most(&self) -> u64 {
        (self.connections as u64).saturating_add(crate::rpc::connections::SPARE_CONNECTIONS as u64)
    }

    /// What the budget counts for the server itself, in bytes: its
    /// connections and the spare ones at `CONNECTION_MEMORY` each, and
    /// its shared requests at `REQUEST_MEMORY` each ([`by_memory`]).
    pub fn counted(&self) -> u64 {
        let connection = crate::rpc::connections::CONNECTION_MEMORY as u64;
        let request = crate::rpc::connections::REQUEST_MEMORY as u64;
        self.open_at_most()
            .saturating_mul(connection)
            .saturating_add((self.shared as u64).saturating_mul(request))
    }

    /// The most the kernel may hold in the socket buffers of the
    /// connections that may be open at once, in bytes: each socket's
    /// two buffers at the most `buffers` says they may be.
    pub fn in_sockets(&self, buffers: SocketBuffers) -> u64 {
        self.open_at_most()
            .saturating_mul(buffers.receive.saturating_add(buffers.send))
    }

    /// What startup says of the socket buffers, after the budget: that
    /// they are not counted, and what they could come to at this budget.
    pub fn sockets(&self, buffers: Option<SocketBuffers>) -> String {
        let Some(buffers) = buffers else {
            return "not in that count; the most the kernel allows a socket \
                    (net.ipv4.tcp_rmem, tcp_wmem) could not be read"
                .to_string();
        };
        format!(
            "not in that count. The kernel may hold up to {} bytes in them at this budget: \
             ({} connections + {} spare) x ({} to receive + {} to send, the most \
             net.ipv4.tcp_rmem and tcp_wmem allow a socket)",
            self.in_sockets(buffers),
            self.connections,
            crate::rpc::connections::SPARE_CONNECTIONS,
            buffers.receive,
            buffers.send
        )
    }

    /// The warning for a budget whose connections could have the kernel
    /// hold, in their socket buffers, more than the memory leaves beside
    /// what the server counts for itself: clients that all send or take
    /// the most at once can then fill the memory, and the kernel kills
    /// the server (measured: `crate::limits`, "What the budget does not
    /// count"). None when the memory is not known, or the buffers' most
    /// could not be read.
    pub fn sockets_warning(&self, buffers: Option<SocketBuffers>) -> Option<String> {
        let (memory, buffers) = (self.memory?, buffers?);
        let (counted, in_sockets) = (self.counted(), self.in_sockets(buffers));
        let in_all = counted.saturating_add(in_sockets);
        (in_all > memory).then(|| {
            format!(
                "at this budget the server counts {counted} bytes for itself and the kernel \
                 may hold up to {in_sockets} bytes in socket buffers, {in_all} in all: more \
                 than the memory the process may use ({memory} bytes). Clients that all send \
                 or take the most at once can then have the kernel kill the server; lower \
                 [server] max_connections for a server that must not be (arcticwolf.example.toml \
                 says how to work out a number)"
            )
        })
    }

    /// How many connections the server may hold when `extra` descriptors
    /// more than at startup are held for good (exports added at run time;
    /// fewer, removed): the descriptors' number worked out again, and the
    /// memory's or `max_connections` as at startup. The shared requests
    /// stay as many as startup set, so the descriptors left are divided
    /// among connections alone once they are fewer than that leaves room
    /// for.
    pub fn with_more_open(&self, extra: isize) -> usize {
        let open = self
            .open
            .saturating_add_signed(extra)
            .saturating_add(self.open_files);
        let as_at_startup = by_descriptors(self.limit, open, self.configured.shared_rule());
        let beside_the_shared = by_descriptors(self.limit, open, Shared::Fixed(self.shared));
        let by_descriptors = as_at_startup.min(beside_the_shared);
        match self.configured.connections {
            Some(configured) => configured.min(by_descriptors),
            None => by_descriptors.min(self.by_memory),
        }
    }
}

/// The most the kernel lets the two buffers of one TCP socket grow to, in
/// bytes: the last of the three numbers of `net.ipv4.tcp_rmem`, to
/// receive, and of `net.ipv4.tcp_wmem`, to send. The server gives a
/// connection's buffers no size and the budget does not count them
/// (`crate::limits`, "What the budget does not count"); these are read
/// at startup to say what the budget's connections could have the kernel
/// hold beside what is counted ([`Budget::sockets`]), and to warn when
/// the two together are more than the memory there is
/// ([`Budget::sockets_warning`]). They change nothing in the budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketBuffers {
    pub receive: u64,
    pub send: u64,
}

/// [`SocketBuffers`] as the kernel has them now; `None` when either
/// cannot be read.
pub fn socket_buffers() -> Option<SocketBuffers> {
    let read = |name: &str| std::fs::read_to_string(format!("/proc/sys/net/ipv4/{name}")).ok();
    socket_buffers_from(read("tcp_rmem"), read("tcp_wmem"))
}

/// [`socket_buffers`] from what the two files say: each the least, the
/// default and the most a socket's buffer may be.
pub fn socket_buffers_from(rmem: Option<String>, wmem: Option<String>) -> Option<SocketBuffers> {
    let most = |said: Option<String>| said?.split_whitespace().nth(2)?.parse::<u64>().ok();
    Some(SocketBuffers {
        receive: most(rmem)?,
        send: most(wmem)?,
    })
}

/// The connection budget as exports are added and removed at run time:
/// each export holds `fsal::local::DESCRIPTORS_PER_EXPORT` descriptors
/// for good (its root and its canary), so what the descriptors allow is
/// worked out again from the startup reading with the exports counted
/// then and now. An export is refused only when the
/// budget would fall below the connections open, or below
/// [`FEWEST_CONNECTIONS`]; otherwise it is taken and the budget lowered
/// (or, for a removal, raised again up to what startup allowed).
#[derive(Debug)]
pub struct ConnectionPlan {
    /// Held from the count of the exports to the change made: two admin
    /// connections adding at once count each other's export.
    changing: std::sync::Mutex<()>,
    budget: Budget,
    exports_at_start: usize,
    connections: std::sync::Arc<crate::rpc::connections::ConnectionBudget>,
}

impl ConnectionPlan {
    pub fn new(
        budget: Budget,
        exports_at_start: usize,
        connections: std::sync::Arc<crate::rpc::connections::ConnectionBudget>,
    ) -> Self {
        Self {
            changing: std::sync::Mutex::new(()),
            budget,
            exports_at_start,
            connections,
        }
    }

    fn allowed(&self, exports: usize) -> usize {
        let per_export = crate::fsal::local::DESCRIPTORS_PER_EXPORT as isize;
        let extra = (exports as isize - self.exports_at_start as isize) * per_export;
        self.budget.with_more_open(extra)
    }

    /// Held while exports are counted and changed.
    pub fn changing(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `exports` in all leave room for the connections open and
    /// the fewest the server serves with: the budget they allow, or the
    /// refusal, saying why and what to raise.
    pub fn room_for(&self, exports: usize) -> Result<usize> {
        let allowed = self.allowed(exports);
        let open = self.connections.open();
        let needed = open.max(FEWEST_CONNECTIONS);
        if allowed < needed {
            anyhow::bail!(
                "the descriptor limit (RLIMIT_NOFILE {:?}) cannot take another export: with \
                 {exports} exports it leaves room for {allowed} connections, and {open} are \
                 open (the server needs at least {FEWEST_CONNECTIONS}); raise the limit \
                 (LimitNOFILE=) and restart, or remove an export",
                self.budget.limit
            );
        }
        Ok(allowed)
    }

    /// Sets the budget to what `exports` in all allow: before an export
    /// is added (after [`Self::room_for`]), lower; after one is removed,
    /// higher again.
    pub fn exports_now(&self, exports: usize) -> usize {
        let allowed = self.allowed(exports);
        self.connections.set_max(allowed);
        allowed
    }
}

/// [`budget_keeping`] for a server that keeps no file open.
pub fn budget_from(
    limit: Option<u64>,
    open: usize,
    memory: Option<u64>,
    configured: Configured,
) -> Result<Budget> {
    budget_keeping(limit, open, 0, memory, configured)
}

/// Threads for blocking calls beside those requests make: the admin
/// connections' commands, the audit log, the sweep of the files kept
/// open, and a few to spare.
pub const OTHER_BLOCKING_THREADS: usize = ADMIN_CONNECTIONS + 4;

/// How many threads the runtime may have for blocking calls, which is
/// where the backend makes its system calls: one for each request that
/// may be in flight at once, and [`OTHER_BLOCKING_THREADS`]. A request
/// in flight makes one such call at a time, and holds a permit: each
/// connection's own, `connections` of them and those of the spare
/// connections beside (`rpc::connections::SPARE_CONNECTIONS`: a
/// connection told to close for the budget still executes the request
/// it had begun, while the newcomer in its place executes its own), and
/// the `shared` ones. So no request with a permit waits for a thread.
///
/// Requests that wait for one another do so each on the thread it
/// holds: the stable writers of one file wait for the sync that covers
/// them on their blocking threads, and that sync is made on the thread
/// of one of them (`fsal::local::handles::open_files`, "One sync for
/// those who wait"). Waiting so takes no thread beyond these. A change
/// that gave such a sync, or anything else a request waits for, a
/// thread of the pool to itself would have to count it here: with
/// every thread held by a request that waits, it would never run.
///
/// It is also what bounds the threads: the runtime starts a thread
/// whenever none is idle at that instant and keeps it while it is used,
/// so that under load there come to be far more threads than requests in
/// flight (247 for 16, measured 2026-12-04), up to the most it may have,
/// which is 512 unless set (tokio, `Builder::max_blocking_threads`). Set
/// from the budget, the most is what the requests permitted can use: 140
/// in a pod limited to 512 MiB, fewer than tokio's own; with more memory
/// it passes 512 (thousands on a host of 12 GiB), where the bound is of
/// no use and the first point is all it is for.
pub fn blocking_threads(connections: usize, shared: usize) -> usize {
    connections
        .saturating_add(crate::rpc::connections::SPARE_CONNECTIONS)
        .saturating_add(shared)
        .saturating_add(OTHER_BLOCKING_THREADS)
}

/// [`blocking_threads`] for the most connections and shared requests
/// this process could be given, worked out before anything is open: the
/// runtime is built before the listeners and the exports are, and takes
/// its number then. The budget set later ([`connection_budget`]) reads
/// the same limits and counts more as taken (what startup opened, the
/// files kept open), so it is never more than this. Where no budget can
/// be worked out at all, startup stops there and says why; the threads
/// are then those of no connection.
pub fn blocking_threads_at_most(configured: Configured) -> usize {
    // A refusal is warned of where the budget is worked out.
    let _warned_of_later = raise_descriptor_limit();
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    blocking_threads_within(limit, memory_limit(), configured)
}

/// [`blocking_threads_at_most`] from what it reads: a descriptor limit
/// and the memory the process may use.
pub fn blocking_threads_within(
    limit: Option<u64>,
    memory: Option<u64>,
    configured: Configured,
) -> usize {
    match budget_from(limit, 0, memory, configured) {
        Ok(budget) => blocking_threads(budget.connections, budget.shared),
        Err(_) => blocking_threads(0, 0),
    }
}

/// The most memory a lock service's books and the arbiter in memory
/// hold with `bounds`: the books' entries at their most, the clients'
/// records among them (`Bounds::bytes`), and for each range the arbiter
/// may hold (`MOST_RANGES`) its entry and the books' record of a split
/// that made it. What [`connection_budget`] is told to keep, by whoever
/// builds a lock service (pull request 5, in `main.rs`, beside
/// `crate::locks::restart`).
pub fn lock_books_memory(bounds: &crate::locks::Bounds) -> u64 {
    use crate::fsal::locks::memory::{ENTRY_BYTES, MOST_RANGES};
    let per_range = ENTRY_BYTES.saturating_add(crate::locks::SPLIT_BYTES);
    let bytes = bounds
        .bytes()
        .saturating_add(MOST_RANGES.saturating_mul(per_range));
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// What is held beside the connections, out of their share of the
/// memory: the reply cache at its most (`rpc::reply_cache::MEMORY`), and
/// `kept_for_locks`.
pub fn kept_beside(kept_for_locks: u64) -> u64 {
    kept_for_locks.saturating_add(crate::rpc::reply_cache::MEMORY as u64)
}

/// What startup says of the reply cache, after the budget: the memory
/// the budget's line names is already less what this holds, twice, so
/// that half of it is the connections'.
pub fn reply_cache() -> String {
    use crate::rpc::reply_cache::{ENTRIES, KEPT_FOR, MEMORY};
    format!(
        "at most {ENTRIES} replies kept {} s against retransmissions, {MEMORY} bytes, taken \
         from the connections' half of the memory before the budget above",
        KEPT_FOR.as_secs()
    )
}

/// The memory the connections' budget is worked out from, `kept` bytes
/// being held by the lock books: `kept` comes out of the connections'
/// share (`memory / MEMORY_SHARE_DIVISOR`), so the memory is told
/// `MEMORY_SHARE_DIVISOR` times less of it.
pub fn memory_for_connections(memory: Option<u64>, kept: u64) -> Option<u64> {
    memory.map(|memory| memory.saturating_sub(kept.saturating_mul(MEMORY_SHARE_DIVISOR)))
}

/// [`connection_budget`] from its readings.
pub fn budget_keeping(
    limit: Option<u64>,
    open: usize,
    open_files: usize,
    memory: Option<u64>,
    configured: Configured,
) -> Result<Budget> {
    let rule = configured.shared_rule();
    let by_descriptors = by_descriptors(limit, open.saturating_add(open_files), rule);
    let by_memory = memory.map_or(usize::MAX, |memory| by_memory(memory, rule));
    let connections = match configured.connections {
        Some(connections) if connections > by_descriptors => anyhow::bail!(
            "[server] max_connections = {connections} is more than the descriptor limit \
             (RLIMIT_NOFILE) allows{}: {by_descriptors}; raise the limit (LimitNOFILE=) or \
             lower max_connections{}",
            match rule {
                Shared::AsConnections => " with as many shared requests".to_string(),
                Shared::Fixed(shared) => format!(" with {shared} shared requests"),
            },
            match rule {
                Shared::AsConnections => " (or set max_shared_requests lower than it)",
                Shared::Fixed(_) => " or max_shared_requests",
            }
        ),
        Some(connections) => connections,
        None => by_descriptors.min(by_memory),
    };
    if connections < FEWEST_CONNECTIONS {
        anyhow::bail!(
            "the server can hold only {connections} connections, and needs at least \
             {FEWEST_CONNECTIONS}: descriptors allow {by_descriptors} (limit {limit:?}, \
             {open} open at startup, {open_files} for files kept open, \
             {DESCRIPTOR_HEADROOM} kept aside), memory allows \
             {by_memory} ({memory:?} bytes){}; raise the descriptor limit (ulimit -n, \
             LimitNOFILE=) or the memory limit{}",
            match rule {
                Shared::AsConnections => String::new(),
                Shared::Fixed(shared) => format!(
                    ", each beside the {shared} shared requests of [server] max_shared_requests"
                ),
            },
            match rule {
                Shared::AsConnections => "",
                Shared::Fixed(_) => ", or lower max_shared_requests",
            }
        );
    }
    let shared = match rule {
        Shared::AsConnections => connections,
        Shared::Fixed(shared) => shared,
    };
    Ok(Budget {
        limit,
        open,
        open_files,
        by_descriptors,
        memory,
        by_memory,
        configured,
        connections,
        shared,
    })
}

/// The connections a soft limit of `limit` descriptors (`None`:
/// unlimited) allows with `open` open or taken (the files kept open
/// among them), beside the requests they share:
/// (C + spare) * (1 + k) + S * k + open + headroom <= limit. Each
/// connection takes its socket and what its own request can hold in the
/// backend (`fsal::local::DESCRIPTORS_PER_REQUEST`, k); each shared
/// request (S of them: as many as connections, or the number set) what a
/// request can hold; and the spare connections, which may be open while
/// connections closed for the budget end
/// (`rpc::connections::SPARE_CONNECTIONS`), what a connection takes.
pub fn by_descriptors(limit: Option<u64>, open: usize, shared: Shared) -> usize {
    let Some(limit) = limit else {
        return usize::MAX;
    };
    let per_request = crate::fsal::local::DESCRIPTORS_PER_REQUEST;
    let per_connection = 1 + per_request;
    let spare = crate::rpc::connections::SPARE_CONNECTIONS * per_connection;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let left = limit.saturating_sub(open + DESCRIPTOR_HEADROOM + spare);
    match shared {
        Shared::AsConnections => left / (per_connection + per_request),
        Shared::Fixed(shared) => {
            left.saturating_sub(shared.saturating_mul(per_request)) / per_connection
        }
    }
}

/// The connections `memory` bytes allow beside the requests they share:
/// (C + spare) * `CONNECTION_MEMORY` + S * `REQUEST_MEMORY` within
/// 1/[`MEMORY_SHARE_DIVISOR`] of it, a connection at the most it can make
/// the server hold with one request in flight
/// (`rpc::connections::CONNECTION_MEMORY`) and a shared request (S of
/// them: as many as connections, or the number set) at the most one
/// request holds (`rpc::connections::REQUEST_MEMORY`). The spare
/// connections (`rpc::connections::SPARE_CONNECTIONS`) are those that
/// may be open beyond the budget while connections told to close for it
/// end: such a one reads no more and holds the request it is executing,
/// so it is counted as a connection, which is no less, as the
/// descriptors count it ([`by_descriptors`]).
pub fn by_memory(memory: u64, shared: Shared) -> usize {
    let per_connection = crate::rpc::connections::CONNECTION_MEMORY as u64;
    let per_request = crate::rpc::connections::REQUEST_MEMORY as u64;
    let spare = crate::rpc::connections::SPARE_CONNECTIONS as u64 * per_connection;
    let left = (memory / MEMORY_SHARE_DIVISOR).saturating_sub(spare);
    let connections = match shared {
        Shared::AsConnections => left / (per_connection + per_request),
        Shared::Fixed(shared) => {
            left.saturating_sub((shared as u64).saturating_mul(per_request)) / per_connection
        }
    };
    usize::try_from(connections).unwrap_or(usize::MAX)
}

/// The memory this process may use, in bytes: its cgroup's limit (v2
/// `memory.max`, v1 `memory.limit_in_bytes`) where there is one, and no
/// more than the machine's memory (`MemTotal`). Only the process's own
/// cgroup is read: a lower limit on a cgroup above it (a pod's, around a
/// container's) is not seen, and the budget is then too high for it.
pub fn memory_limit() -> Option<u64> {
    let read = |path: String| std::fs::read_to_string(path).ok();
    let cgroups = read("/proc/self/cgroup".to_string()).unwrap_or_default();
    let v2 = cgroup_path(&cgroups, "0::").and_then(|path| {
        read(format!("/sys/fs/cgroup{path}/memory.max"))
            .or_else(|| read("/sys/fs/cgroup/memory.max".to_string()))
    });
    let v1 = cgroup_path(&cgroups, ":memory:").and_then(|path| {
        read(format!("/sys/fs/cgroup/memory{path}/memory.limit_in_bytes"))
            .or_else(|| read("/sys/fs/cgroup/memory/memory.limit_in_bytes".to_string()))
    });
    memory_from(v2, v1, read("/proc/meminfo".to_string()))
}

/// The path of the cgroup whose line in `/proc/self/cgroup` holds `tag`.
fn cgroup_path<'a>(cgroups: &'a str, tag: &str) -> Option<&'a str> {
    cgroups.lines().find_map(|line| {
        let at = line.find(tag)?;
        line.get(at + tag.len()..)
    })
}

/// [`memory_limit`] from what the files read say: a cgroup v2
/// `memory.max` ("max" when unlimited), a v1 `memory.limit_in_bytes` (a
/// value near 2^63 when unlimited), and `/proc/meminfo`.
pub fn memory_from(v2: Option<String>, v1: Option<String>, meminfo: Option<String>) -> Option<u64> {
    const V1_UNLIMITED: u64 = 1 << 62;
    let v2 = v2.and_then(|value| value.trim().parse::<u64>().ok());
    let v1 = v1
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|&value| value < V1_UNLIMITED);
    let total = meminfo.and_then(|meminfo| {
        let line = meminfo.lines().find(|line| line.starts_with("MemTotal:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        kib.checked_mul(1024)
    });
    [v2, v1, total].into_iter().flatten().min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::connections::ConnectionBudget;
    use std::sync::Arc;

    /// What 512 MiB, a small pod's limit, allows: half of it, less the
    /// spare connections, at `CONNECTION_MEMORY` a connection and
    /// `REQUEST_MEMORY` for the shared request there is for each. Startup
    /// takes the reply cache from it first, which leaves fewer
    /// ([`the_pods_limits_names_allow_what_it_says`]).
    const SMALL_POD_ALLOWS: usize = 67;

    /// The same with no shared requests: at `CONNECTION_MEMORY` a
    /// connection.
    const SMALL_POD_ALLOWS_ALONE: usize = 105;

    /// What a pod limited to 2 GiB allows, as the small one.
    const LARGER_POD_ALLOWS: usize = 286;

    /// What startup works out for the two pods `limits` and the example
    /// configuration name, 512 MiB and the deployment's 2 GiB with
    /// 1,048,576 descriptors, the reply cache's share taken from the
    /// memory first ([`kept_beside`]): the budget, the budget with no
    /// shared requests, and the most connections startup does not warn
    /// of with every socket at the most Linux 6.8 and 7.0 let it grow to
    /// (6 MiB and 32 MiB to receive, 4 MiB to send).
    #[test]
    fn the_pods_the_documents_name_allow_what_they_say() {
        let pod = |memory: u64, configured: Configured| {
            let left = memory_for_connections(Some(memory), kept_beside(0));
            budget_keeping(Some(1_048_576), 20, 0, left, configured).unwrap()
        };
        let budget = |memory: u64| pod(memory, DEFAULT).connections;
        assert_eq!(pod(512 << 20, DEFAULT).shared, 58);
        assert_eq!((budget(512 << 20), budget(2 << 30)), (58, 277));
        assert_eq!(pod(512 << 20, ALONE).connections, 91);
        let unwarned = |memory: u64, receive: u64| {
            let send = 4 << 20;
            let buffers = Some(SocketBuffers { receive, send });
            let quiet = |most: &usize| pod(memory, set(*most, None)).sockets_warning(buffers);
            (3..400).rev().find(|most| quiet(most).is_none())
        };
        let (small, large) = (512 << 20, 2 << 30);
        assert_eq!(unwarned(small, 6 << 20), Some(25));
        assert_eq!(unwarned(small, 32 << 20), Some(3));
        assert_eq!(unwarned(large, 6 << 20), Some(139));
        assert_eq!(unwarned(large, 32 << 20), Some(42));
        assert_eq!(
            reply_cache(),
            "at most 65536 replies kept 120 s against retransmissions, 33554432 bytes, taken \
             from the connections' half of the memory before the budget above"
        );
    }

    /// No shared requests, `[server] max_shared_requests = 0`: every
    /// connection has its one request, and the descriptors' arithmetic is
    /// the one of a server that serves a connection one request at a time.
    const ALONE: Configured = Configured {
        connections: None,
        shared: Some(0),
    };

    /// `connections` set, the shared requests as `shared` says.
    fn set(connections: usize, shared: Option<usize>) -> Configured {
        Configured {
            connections: Some(connections),
            shared,
        }
    }

    /// The default: nothing set.
    const DEFAULT: Configured = Configured {
        connections: None,
        shared: None,
    };

    /// The lock books at their default bounds cost their entries and, for
    /// each of the arbiter's 65,536 ranges, 40 bytes and a split record;
    /// what they keep comes out of the connections' share, so a budget
    /// worked out with it has fewer connections by that many bytes.
    #[test]
    fn the_lock_books_are_kept_out_of_the_connections_share() {
        use crate::fsal::locks::memory::MOST_RANGES;
        use crate::locks::{Bounds, SPLIT_BYTES};
        let bounds = Bounds::default();
        let expected = bounds.bytes() + MOST_RANGES * (40 + SPLIT_BYTES);
        assert_eq!(lock_books_memory(&bounds), expected as u64);
        let bigger = Bounds {
            locks: bounds.locks + 1,
            ..bounds
        };
        assert!(lock_books_memory(&bigger) > lock_books_memory(&bounds));
        assert_eq!(memory_for_connections(Some(1000), 100), Some(800));
        assert_eq!(memory_for_connections(Some(100), 100), Some(0));
        assert_eq!(memory_for_connections(None, 100), None);
        assert_eq!(memory_for_connections(Some(1000), 0), Some(1000));
        let memory = 4u64 << 30;
        let kept = lock_books_memory(&bounds);
        let with = budget_keeping(
            None,
            20,
            0,
            memory_for_connections(Some(memory), kept),
            DEFAULT,
        );
        let without = budget_keeping(None, 20, 0, Some(memory), DEFAULT).unwrap();
        let per = (crate::rpc::connections::CONNECTION_MEMORY
            + crate::rpc::connections::REQUEST_MEMORY) as u64;
        let fewer = (without.connections - with.unwrap().connections) as u64;
        assert!(fewer >= kept / per && fewer <= kept / per + 1, "{fewer}");
    }

    /// The reply cache, one for the whole server, is kept out of the
    /// connections' share as the lock books are: always, beside them.
    #[test]
    fn the_reply_cache_is_kept_out_of_the_connections_share() {
        let cache = crate::rpc::reply_cache::MEMORY as u64;
        assert_eq!(kept_beside(0), cache);
        assert_eq!(kept_beside(1000), cache + 1000);
        assert_eq!(kept_beside(u64::MAX), u64::MAX);
    }

    /// The runtime may have a thread for every request that can be in
    /// flight at once, and eight more: one for each connection, the
    /// spare ones with them, and one for each shared request. It is
    /// never fewer than the budget set later permits, which counts more
    /// as taken; it is fewer than tokio's 512 in a small pod, and more
    /// with much memory.
    #[test]
    fn the_runtime_has_a_blocking_thread_for_each_request_permitted() {
        use crate::rpc::connections::SPARE_CONNECTIONS;
        assert_eq!((OTHER_BLOCKING_THREADS, SPARE_CONNECTIONS), (8, 8));
        // The most requests that hold a permit at once: one for each
        // connection open, of which there are at most the budget's and
        // the spare ones, and the shared ones.
        for (connections, shared) in [(0, 0), (3, 3), (77, 77), (20, 3), (140, 0)] {
            let in_flight_at_most = (connections + SPARE_CONNECTIONS) + shared;
            assert_eq!(
                blocking_threads(connections, shared),
                in_flight_at_most + OTHER_BLOCKING_THREADS
            );
        }
        assert_eq!(blocking_threads(0, 0), 16);
        assert_eq!(blocking_threads(usize::MAX, 5), usize::MAX);
        assert_eq!(blocking_threads(5, usize::MAX), usize::MAX);
        // A small pod: the memory binds before anything is open and
        // after, and the threads are those of the budget set later.
        let (pod, descriptors) = (Some(512 << 20), Some(1_048_576));
        let threads = blocking_threads_within(descriptors, pod, DEFAULT);
        assert_eq!(threads, 2 * SMALL_POD_ALLOWS + 16);
        assert_eq!(threads, 150);
        let later = budget_from(descriptors, 20, pod, DEFAULT).unwrap();
        assert_eq!(blocking_threads(later.connections, later.shared), threads);
        // 1024 descriptors: (1024 - 8 - 40) / 9 of each with nothing
        // open, and fewer once what is open and kept open is counted.
        let plenty = Some(64 << 30);
        let threads = blocking_threads_within(Some(1024), plenty, DEFAULT);
        assert_eq!(threads, 108 + 8 + 108 + 8);
        let later = budget_keeping(Some(1024), 20, 256, plenty, DEFAULT).unwrap();
        assert_eq!((later.connections, later.shared), (77, 77));
        assert!(blocking_threads(later.connections, later.shared) < threads);
        let both_set = set(20, Some(3));
        assert_eq!(
            blocking_threads_within(Some(1024), plenty, both_set),
            20 + 8 + 3 + 8
        );
        // With much memory, more than tokio's own 512.
        let host = blocking_threads_within(descriptors, Some(12 << 30), DEFAULT);
        assert_eq!(host, 2 * 1744 + 16);
        // No budget at all: startup stops where it is worked out.
        assert_eq!(blocking_threads_within(Some(50), plenty, DEFAULT), 16);
    }

    /// The files kept open are a quarter of the descriptor limit, at most
    /// 4096, and are counted out of what the connections may take: every
    /// one of them is a descriptor a connection or a request does not
    /// get. With them counted as taken, and the table full, the limit
    /// still has a connection's five for each connection of the budget
    /// and a request's four for each shared request.
    #[test]
    fn the_files_kept_open_are_counted_out_of_the_descriptors() {
        use crate::fsal::local::{DESCRIPTORS_PER_REQUEST, MOST_OPEN_FILES, open_files_for};
        use crate::rpc::connections::SPARE_CONNECTIONS;
        assert_eq!(MOST_OPEN_FILES, 4096);
        for (limit, kept) in [
            (Some(1024), 256),
            (Some(100), 25),
            (Some(3), 0),
            (Some(16_384), 4096),
            (Some(16_388), 4096),
            (Some(1_048_576), 4096),
            (Some(u64::MAX), 4096),
            (None, 4096),
        ] {
            assert_eq!(open_files_for(limit), kept, "{limit:?}");
        }

        // (1024 - 20 open - 256 kept open - 8 kept aside - 40 spare) / 9.
        let budget = budget_keeping(Some(1024), 20, 256, None, DEFAULT).unwrap();
        assert_eq!(
            (budget.open_files, budget.connections, budget.shared),
            (256, 77, 77)
        );
        let none_kept = budget_from(Some(1024), 20, None, DEFAULT).unwrap();
        assert_eq!((none_kept.connections, none_kept.shared), (106, 106));
        // An export added counts on top of them.
        assert_eq!(budget.with_more_open(0), 77);
        assert_eq!(budget.with_more_open(7), 77);
        assert_eq!(budget.with_more_open(9), 76);
        assert!(budget.to_string().contains("- 256 for files kept open -"));
        // More than the descriptors allow with the files counted is
        // refused, though it would fit without them.
        assert!(budget_keeping(Some(1024), 20, 256, None, set(78, None)).is_err());
        assert!(budget_keeping(Some(1024), 20, 256, None, set(77, None)).is_ok());
        // Without shared requests: (1024 - 20 - 256 - 8) / 5 - 8.
        let alone = budget_keeping(Some(1024), 20, 256, None, ALONE).unwrap();
        assert_eq!((alone.connections, alone.shared), (140, 0));
        assert!(budget_keeping(Some(1024), 20, 256, None, set(141, Some(0))).is_err());
        assert!(budget_keeping(Some(1024), 20, 256, None, set(140, Some(0))).is_ok());

        for limit in [300u64, 1024, 4096, 65_536, 1_048_576] {
            let kept = open_files_for(Some(limit));
            for configured in [DEFAULT, ALONE, set(4, Some(9))] {
                let budget = budget_keeping(Some(limit), 20, kept, None, configured).unwrap();
                let taken = |connections: usize, shared: usize| {
                    20 + kept
                        + DESCRIPTOR_HEADROOM
                        + (connections + SPARE_CONNECTIONS) * (1 + DESCRIPTORS_PER_REQUEST)
                        + shared * DESCRIPTORS_PER_REQUEST
                };
                let all = taken(budget.connections, budget.shared);
                assert!(all as u64 <= limit, "{limit}, {configured:?}: {all} taken");
                // And no room is left for what the rule would add: a
                // connection, with its shared request where there is one
                // for each.
                let one_more = match configured.shared {
                    None => taken(budget.connections + 1, budget.shared + 1),
                    Some(_) => taken(budget.by_descriptors + 1, budget.shared),
                };
                assert!(
                    one_more as u64 > limit,
                    "{limit}, {configured:?}: room left"
                );
            }
        }
    }

    /// An export added at run time lowers the budget by what its
    /// descriptors take from the descriptors' number, and one removed
    /// raises it again; an export is refused only when the budget would
    /// fall below the connections open or the fewest the server serves
    /// with, saying what to raise. The shared requests stay as startup
    /// set them, so past the first few an export's descriptors come out
    /// of the connections alone.
    #[test]
    fn an_export_added_shrinks_the_budget_and_is_refused_only_below_what_is_open() {
        // (1024 - 20 open - 8 - 40) / 9: 106 connections and 106 shared
        // requests, with 2 descriptors to spare.
        let budget = budget_from(Some(1024), 20, None, DEFAULT).unwrap();
        assert_eq!((budget.connections, budget.shared), (106, 106));
        assert_eq!(budget.with_more_open(0), 106);
        assert_eq!(budget.with_more_open(2), 106);
        // Then a connection for every five descriptors: (956 - 424 - 5) / 5.
        assert_eq!(budget.with_more_open(5), 105);
        assert_eq!(budget.with_more_open(7), 105);
        assert_eq!(budget.with_more_open(8), 104);
        // Fewer than at startup: as startup would have had it, the shared
        // requests still 106.
        assert_eq!(budget.with_more_open(-20), 108);
        let held = budget_from(Some(1024), 20, Some(64 << 30), set(100, None)).unwrap();
        assert_eq!((held.connections, held.shared), (100, 100));
        assert_eq!(
            held.with_more_open(500),
            11,
            "the descriptors' number, if lower: (456 - 400) / 5"
        );
        assert_eq!(held.with_more_open(1), 100);
        let by_memory = budget_from(Some(1024), 20, Some(512 << 20), DEFAULT).unwrap();
        assert_eq!(by_memory.with_more_open(1), SMALL_POD_ALLOWS);
        // With no shared requests, a fifth of a connection a descriptor.
        let alone = budget_from(Some(1024), 20, None, ALONE).unwrap();
        assert_eq!(alone.with_more_open(0), 191);
        assert_eq!(alone.with_more_open(1), 191);
        assert_eq!(alone.with_more_open(2), 190);
        assert_eq!(alone.with_more_open(7), 189);
        assert_eq!(alone.with_more_open(-20), 195);

        // Each export added holds two descriptors (its root and its
        // canary: `fsal::local::DESCRIPTORS_PER_EXPORT`).
        assert_eq!(crate::fsal::local::DESCRIPTORS_PER_EXPORT, 2);
        let connections = Arc::new(ConnectionBudget::with_shared(106, 106));
        let plan = ConnectionPlan::new(budget, 1, connections.clone());
        let _changing = plan.changing();
        assert_eq!(plan.room_for(3).unwrap(), 105);
        assert_eq!(connections.max(), 106, "room_for changes nothing");
        assert_eq!(plan.exports_now(8), 103);
        assert_eq!(connections.max(), 103);
        assert_eq!(plan.exports_now(1), 106, "removed, raised again");
        assert_eq!(connections.max(), 106);
        assert_eq!(connections.shared_free(), (106, 106), "the shared stay");
        // Room for 3 is left with (956 - 424 - 2x) / 5 >= 3: 258 exports
        // more at most.
        assert_eq!(plan.room_for(259).unwrap(), 3);
        let refused = plan.room_for(260).unwrap_err().to_string();
        assert_eq!(
            refused,
            "the descriptor limit (RLIMIT_NOFILE Some(1024)) cannot take another export: \
             with 260 exports it leaves room for 2 connections, and 0 are open (the server \
             needs at least 3); raise the limit (LimitNOFILE=) and restart, or remove an \
             export"
        );
    }

    /// With connections open, an export is taken as long as the budget
    /// stays at or above them, and refused past that.
    #[test]
    fn an_export_is_refused_when_the_budget_would_fall_below_the_connections_open() {
        let budget = budget_from(Some(1024), 20, None, DEFAULT).unwrap();
        let connections = Arc::new(ConnectionBudget::with_shared(106, 106));
        let slots = connections.hold_places(10);
        assert_eq!(slots.len(), 10);
        let plan = ConnectionPlan::new(budget, 1, connections.clone());
        // 10 connections: (532 - 2x) / 5 >= 10 holds up to x = 241 exports
        // more.
        assert_eq!(plan.room_for(242).unwrap(), 10);
        let refused = plan.room_for(243).unwrap_err().to_string();
        assert!(
            refused.contains("leaves room for 9 connections, and 10 are open"),
            "{refused}"
        );
        drop(slots);
        assert_eq!(plan.room_for(243).unwrap(), 9);
    }

    #[test]
    fn the_budget_is_the_smaller_of_what_descriptors_and_memory_allow() {
        use crate::rpc::connections::{CONNECTION_MEMORY, REQUEST_MEMORY, SPARE_CONNECTIONS};
        let (as_many, none) = (Shared::AsConnections, Shared::Fixed(0));
        // (1024 - 20 open - 8 kept aside - 40 for the spare) / (5 a
        // connection + 4 a shared request).
        assert_eq!(by_descriptors(Some(1024), 20, as_many), 106);
        assert_eq!(by_descriptors(Some(95), 20, as_many), 3);
        assert_eq!(by_descriptors(Some(94), 20, as_many), 2);
        assert_eq!(by_descriptors(Some(10), 20, as_many), 0);
        assert_eq!(by_descriptors(None, 20, as_many), usize::MAX);
        // With the shared requests set: what they leave, at 5 a
        // connection. With none, (1024 - 20 - 8) / 5 - 8.
        assert_eq!(by_descriptors(Some(1024), 20, none), 191);
        assert_eq!(by_descriptors(Some(83), 20, none), 3);
        assert_eq!(by_descriptors(Some(10), 20, none), 0);
        assert_eq!(by_descriptors(Some(1024), 20, Shared::Fixed(50)), 151);
        assert_eq!(by_descriptors(Some(1024), 20, Shared::Fixed(239)), 0);
        assert_eq!(by_descriptors(Some(1024), 20, Shared::Fixed(usize::MAX)), 0);
        assert_eq!(by_descriptors(None, 20, Shared::Fixed(50)), usize::MAX);
        // 512 MiB, half of it, less what the spare connections may hold,
        // at a connection and a shared request each.
        let (connection, request) = (CONNECTION_MEMORY as u64, REQUEST_MEMORY as u64);
        let spare = SPARE_CONNECTIONS as u64 * connection;
        let left = (256u64 << 20) - spare;
        assert_eq!(
            by_memory(512 << 20, as_many),
            (left / (connection + request)) as usize
        );
        assert_eq!(by_memory(512 << 20, as_many), SMALL_POD_ALLOWS);
        assert_eq!(by_memory(512 << 20, none), (left / connection) as usize);
        assert_eq!(by_memory(512 << 20, none), SMALL_POD_ALLOWS_ALONE);
        assert_eq!(
            by_memory(512 << 20, Shared::Fixed(10)),
            ((left - 10 * request) / connection) as usize
        );
        assert_eq!(by_memory(512 << 20, Shared::Fixed(1 << 40)), 0);
        assert_eq!(by_memory(512 << 20, Shared::Fixed(usize::MAX)), 0);
        // Less than the spare connections alone may hold: none.
        assert_eq!(by_memory(2 * spare - 2, as_many), 0);
        assert_eq!(by_memory(2 * (spare + connection + request), as_many), 1);
        // What the budget's connections, the spare ones and the shared
        // requests may hold, all together, is within half the memory, and
        // one connection more (with its shared request, where there is
        // one for each) would not be.
        for memory in [64u64 << 20, 512 << 20, 2 << 30, 64 << 30] {
            for rule in [as_many, none, Shared::Fixed(5)] {
                let connections = by_memory(memory, rule) as u64;
                let held = |connections: u64| {
                    let shared = match rule {
                        Shared::AsConnections => connections,
                        Shared::Fixed(shared) => shared as u64,
                    };
                    (connections + SPARE_CONNECTIONS as u64) * connection + shared * request
                };
                assert!(connections > 0, "{memory}, {rule:?}");
                assert!(held(connections) <= memory / 2, "{memory}, {rule:?}");
                assert!(held(connections + 1) > memory / 2, "{memory}, {rule:?}");
            }
        }

        let pod = budget_from(Some(1_048_576), 20, Some(512 << 20), DEFAULT).unwrap();
        assert_eq!(
            (
                pod.by_descriptors,
                pod.by_memory,
                pod.connections,
                pod.shared
            ),
            (
                116_500,
                SMALL_POD_ALLOWS,
                SMALL_POD_ALLOWS,
                SMALL_POD_ALLOWS
            )
        );
        assert_eq!(pod.memory_warning(), None);
        // With 2 GiB and as many descriptors, the memory still binds.
        let larger = budget_from(Some(1_048_576), 20, Some(2 << 30), DEFAULT).unwrap();
        assert_eq!(
            (larger.by_descriptors, larger.connections, larger.shared),
            (116_500, LARGER_POD_ALLOWS, LARGER_POD_ALLOWS)
        );
        let alone = budget_from(Some(1_048_576), 20, Some(512 << 20), ALONE).unwrap();
        assert_eq!(
            (alone.by_descriptors, alone.connections, alone.shared),
            (209_701, SMALL_POD_ALLOWS_ALONE, 0)
        );
        let plenty = budget_from(Some(1024), 20, Some(64 << 30), DEFAULT).unwrap();
        assert_eq!((plenty.connections, plenty.shared), (106, 106));
        let most = budget_from(Some(1024), 20, None, set(106, None)).unwrap();
        assert_eq!(
            (most.connections, most.shared),
            (106, 106),
            "as many as the descriptors allow"
        );
        let both = budget_from(Some(1024), 20, None, set(151, Some(50))).unwrap();
        assert_eq!((both.connections, both.shared), (151, 50));
        let few_shared = budget_from(Some(1024), 20, Some(64 << 30), set(20, Some(3))).unwrap();
        assert_eq!((few_shared.connections, few_shared.shared), (20, 3));
        let only_shared = Configured {
            connections: None,
            shared: Some(50),
        };
        let fixed = budget_from(Some(1024), 20, None, only_shared).unwrap();
        assert_eq!((fixed.connections, fixed.shared), (151, 50));
        let within = set(SMALL_POD_ALLOWS, None);
        let within = budget_from(Some(1024), 20, Some(512 << 20), within).unwrap();
        assert_eq!(within.connections, SMALL_POD_ALLOWS);
        assert_eq!(within.memory_warning(), None);
        let above = budget_from(Some(1024), 20, Some(512 << 20), set(100, None)).unwrap();
        assert_eq!(
            (above.connections, above.shared),
            (100, 100),
            "more than memory allows, held"
        );
        assert_eq!(
            above.memory_warning().unwrap(),
            format!(
                "[server] max_connections = 100 is more than the memory the process may use \
                 allows with 100 shared requests: {SMALL_POD_ALLOWS} ({} bytes / 2, at \
                 {connection} a connection, 8 spare ones counted, and {request} a shared \
                 request); the server holds 100",
                512u64 << 20
            )
        );
        let too_many = budget_from(Some(1024), 20, None, set(107, None)).unwrap_err();
        assert_eq!(
            too_many.to_string(),
            "[server] max_connections = 107 is more than the descriptor limit (RLIMIT_NOFILE) \
             allows with as many shared requests: 106; raise the limit (LimitNOFILE=) or lower \
             max_connections (or set max_shared_requests lower than it)"
        );
        let too_many = budget_from(Some(1024), 20, None, set(152, Some(50))).unwrap_err();
        assert_eq!(
            too_many.to_string(),
            "[server] max_connections = 152 is more than the descriptor limit (RLIMIT_NOFILE) \
             allows with 50 shared requests: 151; raise the limit (LimitNOFILE=) or lower \
             max_connections or max_shared_requests"
        );
        let low = budget_from(Some(94), 20, None, DEFAULT)
            .unwrap_err()
            .to_string();
        assert!(low.contains("only 2 connections"), "{low}");
        assert!(!low.contains("max_shared_requests"), "{low}");
        let low = budget_from(
            Some(1024),
            20,
            None,
            Configured {
                shared: Some(237),
                ..DEFAULT
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            low.contains("only 1 connections")
                && low.contains("each beside the 237 shared requests")
                && low.ends_with("or lower max_shared_requests"),
            "{low}"
        );
        assert!(
            budget_from(None, 20, Some(1 << 20), DEFAULT).is_err(),
            "memory too small"
        );
        assert!(budget_from(None, 20, None, set(2, None)).is_err());
        let unlimited = budget_from(None, 20, None, set(3, None)).unwrap();
        assert_eq!((unlimited.connections, unlimited.shared), (3, 3));

        assert_eq!(
            plenty.to_string(),
            format!(
                "at most 106 at once, all listeners together, each with one request in \
                 flight (the smaller of what descriptors and memory allow), and 106 requests \
                 more in flight shared among them (as many as connections); descriptors allow \
                 106: (limit 1024 - 20 open - 0 for files kept open - 8 kept aside - 40 for \
                 spare connections) / (5 a connection + 4 a shared request); memory allows \
                 {}: ({} bytes / 2 - {spare} for spare connections) / ({connection} a \
                 connection + {request} a shared request)",
                by_memory(64 << 30, as_many),
                64u64 << 30
            )
        );
        let both = budget_from(Some(1024), 20, Some(64 << 30), set(20, Some(3))).unwrap();
        assert_eq!(
            both.to_string(),
            format!(
                "at most 20 at once, all listeners together, each with one request in flight \
                 ([server] max_connections), and 3 requests more in flight shared among them \
                 ([server] max_shared_requests); descriptors allow 188: (limit 1024 - 20 open \
                 - 0 for files kept open - 8 kept aside - 40 for spare connections - 4 x 3 \
                 shared requests) / 5 a connection; memory allows {}: ({} bytes / 2 - \
                 {spare} for spare connections - {request} x 3 shared requests) / \
                 {connection} a connection",
                by_memory(64 << 30, Shared::Fixed(3)),
                64u64 << 30
            )
        );
        assert_eq!(
            budget_from(None, 20, None, set(3, None))
                .unwrap()
                .memory_warning(),
            None,
            "memory unknown"
        );
        let unknown = budget_from(None, 20, None, DEFAULT).unwrap().to_string();
        assert!(unknown.contains("descriptors: unlimited") && unknown.contains("memory: unknown"));
    }

    /// The most a socket's two buffers may be is the last number of each
    /// of the kernel's two settings, as Linux 6.8 and 7.0 have them
    /// unset; anything else read is no number at all.
    #[test]
    fn the_most_a_sockets_buffers_may_be_is_read_from_the_kernels_settings() {
        let said = |text: &str| Some(text.to_string());
        let wmem = "4096\t16384\t4194304\n";
        assert_eq!(
            socket_buffers_from(said("4096\t131072\t6291456\n"), said(wmem)),
            Some(SocketBuffers {
                receive: 6_291_456,
                send: 4_194_304
            })
        );
        assert_eq!(
            socket_buffers_from(said("4096 131072 33554432"), said(wmem)),
            Some(SocketBuffers {
                receive: 33_554_432,
                send: 4_194_304
            })
        );
        assert_eq!(socket_buffers_from(None, said(wmem)), None);
        assert_eq!(socket_buffers_from(said(wmem), None), None);
        assert_eq!(
            socket_buffers_from(said("4096\t131072\n"), said(wmem)),
            None
        );
        assert_eq!(
            socket_buffers_from(said(wmem), said("4096 16384 most")),
            None
        );
        // On Linux, where the tests run, both are there.
        let here = socket_buffers().expect("net.ipv4.tcp_rmem and tcp_wmem");
        assert!(here.receive >= 131_072 && here.send >= 16_384, "{here:?}");
    }

    /// Startup says what the kernel may hold in the socket buffers of
    /// the connections that may be open at once (the budget's and the
    /// eight spare ones, each socket at both of its buffers' most), and
    /// warns when that and what the server counts for itself are more
    /// than the memory: from the first byte over, not at it. Neither
    /// changes the budget.
    #[test]
    fn startup_says_what_the_sockets_may_hold_and_warns_when_memory_is_less() {
        use crate::rpc::connections::{CONNECTION_MEMORY, REQUEST_MEMORY};
        let (connection, request) = (CONNECTION_MEMORY as u64, REQUEST_MEMORY as u64);
        let buffers = SocketBuffers {
            receive: 6 << 20,
            send: 4 << 20,
        };
        // Five connections and two shared requests, in a pod of 512 MiB.
        let pod: u64 = 512 << 20;
        let few = budget_from(Some(1024), 20, Some(pod), set(5, Some(2))).unwrap();
        assert_eq!(few.counted(), 13 * connection + 2 * request);
        assert_eq!(few.in_sockets(buffers), 13 * (10 << 20));
        assert_eq!(few.in_sockets(buffers), 136_314_880);
        assert_eq!(
            few.sockets(Some(buffers)),
            "not in that count. The kernel may hold up to 136314880 bytes in them at this \
             budget: (5 connections + 8 spare) x (6291456 to receive + 4194304 to send, the \
             most net.ipv4.tcp_rmem and tcp_wmem allow a socket)"
        );
        assert_eq!(few.sockets_warning(Some(buffers)), None, "there is room");
        // The default budget of that pod: the server's own half, and
        // the sockets of its connections at ten mebibytes each.
        let all = budget_from(Some(1_048_576), 20, Some(pod), DEFAULT).unwrap();
        assert_eq!(
            (all.connections, all.shared),
            (SMALL_POD_ALLOWS, SMALL_POD_ALLOWS)
        );
        let open = SMALL_POD_ALLOWS as u64 + 8;
        let counted = open * connection + SMALL_POD_ALLOWS as u64 * request;
        assert_eq!(all.counted(), counted);
        assert!(counted <= pod / 2 && counted > pod / 2 - connection - request);
        let in_sockets = open * (10 << 20);
        assert_eq!(all.in_sockets(buffers), in_sockets);
        assert!(counted + in_sockets > pod);
        assert_eq!(
            all.sockets_warning(Some(buffers)).unwrap(),
            format!(
                "at this budget the server counts {counted} bytes for itself and the kernel \
                 may hold up to {in_sockets} bytes in socket buffers, {} in all: more than the \
                 memory the process may use ({pod} bytes). Clients that all send or take the \
                 most at once can then have the kernel kill the server; lower [server] \
                 max_connections for a server that must not be (arcticwolf.example.toml says \
                 how to work out a number)",
                counted + in_sockets
            )
        );
        // Warned of from the first byte the two are over the memory.
        let with = |memory: Option<u64>| Budget { memory, ..all };
        let in_all = counted + in_sockets;
        assert_eq!(with(Some(in_all)).sockets_warning(Some(buffers)), None);
        assert!(
            with(Some(in_all - 1))
                .sockets_warning(Some(buffers))
                .is_some()
        );
        // Nothing to compare with: no warning, and the line says what
        // could not be read.
        assert_eq!(with(None).sockets_warning(Some(buffers)), None);
        assert_eq!(all.sockets_warning(None), None);
        assert_eq!(
            all.sockets(None),
            "not in that count; the most the kernel allows a socket (net.ipv4.tcp_rmem, \
             tcp_wmem) could not be read"
        );
        // No limit of anything: nothing overflows.
        let unbounded = budget_from(None, 20, None, DEFAULT).unwrap();
        assert_eq!(unbounded.connections, usize::MAX);
        assert_eq!(
            (unbounded.counted(), unbounded.in_sockets(buffers)),
            (u64::MAX, u64::MAX)
        );
    }

    #[test]
    fn the_memory_is_the_cgroups_limit_and_no_more_than_the_machines() {
        let meminfo = Some("MemTotal:        8000000 kB\nMemFree: 1 kB\n".to_string());
        let total = 8_000_000 * 1024;
        let some = |text: &str| Some(text.to_string());
        assert_eq!(
            memory_from(some("536870912\n"), None, meminfo.clone()),
            Some(536_870_912)
        );
        assert_eq!(
            memory_from(some("max\n"), None, meminfo.clone()),
            Some(total)
        );
        assert_eq!(
            memory_from(None, some("268435456"), meminfo.clone()),
            Some(268_435_456)
        );
        assert_eq!(
            memory_from(None, some("9223372036854771712"), meminfo.clone()),
            Some(total),
            "v1 unlimited"
        );
        assert_eq!(
            memory_from(None, some("4611686018427387904"), None),
            None,
            "v1 at 2^62: unlimited"
        );
        assert_eq!(
            memory_from(None, some("4611686018427387903"), None),
            Some(4_611_686_018_427_387_903)
        );
        assert_eq!(
            memory_from(some("99999999999999"), None, meminfo),
            Some(total)
        );
        assert_eq!(memory_from(None, None, None), None);
        assert_eq!(
            cgroup_path("0::/kubepods/pod1\n", "0::"),
            Some("/kubepods/pod1")
        );
        assert_eq!(cgroup_path("3:memory:/x\n0::/\n", ":memory:"), Some("/x"));
        assert_eq!(cgroup_path("0::/\n", ":memory:"), None);
        assert!(memory_limit().is_some());
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// Once the allocator is told its arenas, a thread that starts reads
    /// no file: of more threads alive at once, each with an allocation of
    /// its own, than glibc gives an arena before it counts the processors
    /// (eight), none has made a read by the time it looks at its own
    /// count of them. (Not told, one of them has made one, of the four
    /// bytes of `/sys/devices/system/cpu/online` on four processors.)
    fn a_thread_that_starts_reads_no_file(_alone) {
        const THREADS: usize = 24;
        assert_eq!(settle_arenas(), None);
        let together = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let together = Arc::clone(&together);
                std::thread::spawn(move || {
                    let held = std::hint::black_box(vec![0u8; 4096]);
                    // The calls this thread has made, before this read of
                    // them. Nothing here may panic: the others wait.
                    let io = std::fs::read_to_string("/proc/thread-self/io")
                        .unwrap_or_else(|error| format!("/proc/thread-self/io: {error}"));
                    together.wait();
                    drop(held);
                    io
                })
            })
            .collect();
        for (nth, thread) in threads.into_iter().enumerate() {
            let io = thread.join().unwrap();
            let reads = io.lines().find_map(|line| line.strip_prefix("syscr: "));
            assert_eq!(reads, Some("0"), "thread {nth} of {THREADS}:\n{io}");
        }
    }
    }

    /// The number told is glibc's own: eight arenas a processor, two
    /// where `long` has four bytes, and two processors when their number
    /// is not known.
    #[test]
    fn the_arenas_told_are_the_ones_malloc_would_make() {
        assert_eq!(arenas_for(1, 8), 8);
        assert_eq!(arenas_for(4, 8), 32);
        assert_eq!(arenas_for(4, 4), 8);
        assert_eq!(arenas_for(0, 8), 16);
        assert_eq!(arenas_for(-1, 8), 16);
        assert_eq!(arenas_for(-1, 4), 4);
        assert_eq!(arenas_for(libc::c_long::MAX, 8), libc::c_int::MAX);
    }

    /// The operator's own number of arenas is found in either variable
    /// glibc reads, and in nothing else.
    #[test]
    fn the_operators_arenas_are_seen_in_the_environment() {
        use std::ffi::OsStr;
        let set = |max: Option<&str>, tunables: Option<&str>| {
            arenas_set_by_operator(max.map(OsStr::new), tunables.map(OsStr::new))
        };
        assert!(!set(None, None));
        assert!(set(Some("2"), None));
        assert!(set(None, Some("glibc.malloc.arena_max=2")));
        assert!(set(
            None,
            Some("glibc.malloc.tcache_count=0:glibc.malloc.arena_max=2")
        ));
        assert!(!set(None, Some("glibc.malloc.tcache_count=0")));
        assert!(!set(None, Some("glibc.malloc.arena_test=2")));
        assert!(!set(None, Some("")));
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The soft descriptor limit is raised to the hard one.
    fn the_descriptor_limit_is_raised_to_the_hard_one(_alone) {
        use rustix::process::{Resource, getrlimit, setrlimit};
        let mut limit = getrlimit(Resource::Nofile);
        let hard = limit.maximum;
        limit.current = Some(256);
        setrlimit(Resource::Nofile, limit).unwrap();
        assert_eq!(raise_descriptor_limit(), None);
        assert_eq!(getrlimit(Resource::Nofile).current, hard);
        let (budget, warnings) = connection_budget(Configured::default(), 0, 0, 0).unwrap();
        assert_eq!(budget.limit, hard);
        assert!(warnings.is_empty(), "{warnings:?}");

        // The threads are worked out from the limit raised as well, and
        // are no fewer than the budget set later permits.
        limit.current = Some(256);
        setrlimit(Resource::Nofile, limit).unwrap();
        let threads = blocking_threads_at_most(Configured::default());
        assert_eq!(getrlimit(Resource::Nofile).current, hard);
        assert!(
            threads >= blocking_threads(budget.connections, budget.shared),
            "{threads} threads for {budget}"
        );
    }
    }
    use crate::config::{ExportConfig, ServerConfig};
    use crate::test_volumes::volume_test;
    use std::path::Path;
    use tempfile::TempDir;

    fn config(export: &Path, server: ServerConfig) -> Config {
        Config {
            server,
            exports: vec![ExportConfig {
                read_only: true,
                ..ExportConfig::local("/data", 1, export.to_path_buf())
            }],
            ..Config::default()
        }
    }

    /// The key file in effect is named (never anything of the key), and
    /// the export line names its handles; a key file that group or others
    /// can read is warned about (a warning of its own, for standard
    /// error), and still used.
    #[test]
    fn the_key_file_is_named_and_warned_about_when_others_can_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, b"SECRET-KEY-BYTES-SECRET-KEY-BYTES").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let server = ServerConfig {
            handle_key_file: Some(key.clone()),
            ..ServerConfig::default()
        };
        let started = exports(&config(dir.path(), server.clone())).unwrap();
        let said = started.said.join("\n");
        assert_eq!(
            started.said[0],
            format!(
                "  File handles: signed (hmac-sha256), key file {}, each bound to its \
                 export's filesystem identity (shown with the export)",
                key.display()
            )
        );
        assert_eq!(started.said.len(), 2, "{said}");
        assert!(started.warnings.is_empty(), "{:?}", started.warnings);
        assert!(!said.contains("SECRET"), "{said}");
        // The identity the export got, as its filesystem gives it: on a
        // tmpfs, its `f_fsid`, with the UUID it folds where this kernel
        // gives that whole.
        let volume = started.filesystem.volume_of(1).unwrap();
        assert_eq!(volume, crate::test_volumes::tmpfs_shown(dir.path()));
        let fsid = rustix::fs::statvfs(dir.path()).unwrap().f_fsid;
        assert!(volume.starts_with(&format!("{fsid:016x} (statvfs f_fsid")));
        assert_eq!(started.filesystem.volume_of(2), None);
        assert_eq!(
            started.said[1],
            format!(
                "  Export: /data (uid 1, ro, squash=root, anon=65534:65534, backend=local, \
                 path={}, handles=kernel, filesystem {volume})",
                dir.path().display()
            )
        );
        assert_eq!(started.filesystem.list_exports().len(), 1);

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let started = exports(&config(dir.path(), server)).unwrap();
        assert_eq!(started.said.len(), 2);
        assert_eq!(started.warnings.len(), 1, "{:?}", started.warnings);
        assert!(
            started.warnings[0].contains("mode 644"),
            "{:?}",
            started.warnings
        );
    }

    volume_test! {
    /// A btrfs export whose identity cannot be checked to be the volume's
    /// own (no `/sys/fs/btrfs` to read, as in a container without sysfs)
    /// is served, said so on its export line, and warned about once, where
    /// the other startup warnings go.
    fn a_btrfs_export_not_checked_for_a_temporary_identity_is_warned_about() {
        use crate::test_volumes::Volume;
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let volume = Volume::make("btrfs", base.path(), "btrfs");
        let uuid = volume.blkid();
        // An empty directory where btrfs's sysfs was, in this namespace.
        let masked = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "none", "/sys/fs/btrfs"])
            .status()
            .unwrap();
        assert!(masked.success());
        let key = base.path().join("key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let server = ServerConfig {
            handle_key_file: Some(key),
            ..ServerConfig::default()
        };
        let started = exports(&config(&volume.at, server)).unwrap();
        assert_eq!(started.warnings.len(), 1, "{:?}", started.warnings);
        assert!(
            started.warnings[0].starts_with(&format!(
                "Warning: export /data: btrfs could not be asked whether the identity {uuid} \
                 is the volume's own"
            )),
            "{:?}",
            started.warnings
        );
        assert!(
            started.said[1].ends_with(&format!(
                "filesystem {uuid} (BTRFS_IOC_FS_INFO; not checked for a temporary identity, \
                 sysfs unread: compare with blkid))"
            )),
            "{}",
            started.said[1]
        );
    }
    }

    /// What is warned about: any read or write bit of group or others, and
    /// an owner other than the server's user.
    #[test]
    fn a_key_file_others_can_read_write_or_own_is_warned_about() {
        let path = Path::new("/k");
        for mode in [0o400, 0o600, 0o700, 0o100400] {
            assert!(key_file_warnings(path, mode, 0, 0).is_empty(), "{mode:o}");
        }
        for mode in [0o440, 0o404, 0o420, 0o402, 0o622, 0o644, 0o666, 0o100604] {
            let warned = key_file_warnings(path, mode, 0, 0);
            assert_eq!(warned.len(), 1, "{mode:o}");
            assert!(warned[0].contains("read or written by group or others"));
        }
        let warned = key_file_warnings(path, 0o400, 1000, 0);
        assert_eq!(warned.len(), 1);
        assert!(
            warned[0].contains("owned by uid 1000, not by uid 0"),
            "{warned:?}"
        );
        assert_eq!(key_file_warnings(path, 0o644, 1000, 0).len(), 2);
    }

    /// A missing key refuses to start, saying so.
    #[test]
    fn a_missing_key_refuses_to_start() {
        let dir = TempDir::new().unwrap();
        let server = ServerConfig {
            handle_key_file: Some(dir.path().join("missing")),
            ..ServerConfig::default()
        };
        let error = exports(&config(dir.path(), server)).err().unwrap();
        assert!(
            format!("{error:#}").contains("there is no such file"),
            "{error:#}"
        );
    }

    /// Started under a restrictive umask, the daemon runs with none once
    /// `clear_umask` has run: in a child started under 077, which
    /// `test_children::under_umasks` made sure of before it cleared it as
    /// `main` does; never in this process.
    #[test]
    fn the_daemon_runs_with_no_umask() {
        let Some(mask) = crate::test_children::under_umasks(&["077"]) else {
            return;
        };
        assert_eq!(mask, 0o077);
        assert_eq!(crate::test_children::umask_of_this_process(), 0);
    }
}
