//! The server binary itself: what only a working `main` does.
//!
//! Each test starts the real `arcticwolf` binary with a configuration of
//! its own and watches its output:
//!
//! - with a key file that is missing, it exits with a failure, and what it
//!   says names the key file and why;
//! - with a valid configuration it prints the startup lines the library
//!   makes (`arcticwolf::startup`): the key file in effect and each
//!   export, with its handles; binds its ports; and on SIGTERM drains and
//!   exits with status 0.
//!
//! One test runs `arcticwolfctl` the same way, for what its `main` does.
//!
//! The portmapper's port is fixed at 111, so each server runs in a network
//! namespace of its own (`unshare(CLONE_NEWNET)` before exec): two runs,
//! side by side (in `make mutants`, say), never meet on a port. That takes
//! `CAP_SYS_ADMIN`, which the tests have (`make test` runs them
//! privileged; see TEST_RUN_NOTE in the Earthfile). Every wait has a
//! deadline that fails the test; nothing waits by sleeping.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tempfile::TempDir;

/// How long anything here is waited for before the test fails.
const DEADLINE: Duration = Duration::from_secs(30);

/// A directory with an export in it, a key (or not), and the configuration
/// naming them.
struct Setup {
    dir: TempDir,
}

impl Setup {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("export")).unwrap();
        Self { dir }
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("handle.key")
    }

    /// Write the key, readable by its owner alone.
    fn with_key(self) -> Self {
        self.with_key_of_mode(0o400)
    }

    /// Write the key, with `mode`.
    fn with_key_of_mode(self, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(self.key(), [0x5a; 32]).unwrap();
        std::fs::set_permissions(self.key(), std::fs::Permissions::from_mode(mode)).unwrap();
        self
    }

    /// The configuration: the export, the key file, everything else as
    /// the defaults have it (the admin socket off).
    fn config(&self) -> PathBuf {
        self.config_with("")
    }

    /// [`Self::config`], with the lines `server` more in its `[server]`
    /// section.
    fn config_with(&self, server: &str) -> PathBuf {
        let path = self.dir.path().join("config.toml");
        let text = format!(
            "[server]\nbind_address = \"0.0.0.0\"\nhandle_key_file = \"{}\"\n{server}\n\
             [[exports]]\nclients = [\"*\"]\nname = \"/data\"\nuid = 1\nbackend = \"local\"\npath = \"{}\"\n\
             handles = \"kernel\"\n\n[logging]\nlevel = \"warn\"\n",
            self.key().display(),
            self.dir.path().join("export").display()
        );
        std::fs::write(&path, text).unwrap();
        path
    }

    /// [`Self::config_with`], logging at debug: several lines a request.
    fn config_at_debug(&self, server: &str) -> PathBuf {
        let path = self.config_with(server);
        let text = std::fs::read_to_string(&path).unwrap();
        let debug = text.replace("level = \"warn\"", "level = \"debug\"");
        assert_ne!(text, debug);
        std::fs::write(&path, debug).unwrap();
        path
    }

    fn export(&self) -> PathBuf {
        self.dir.path().join("export")
    }
}

/// The server, started with `config` in a network namespace of its own,
/// its output read line by line on two threads.
struct Server {
    child: Child,
    stdout: Receiver<String>,
    stderr: Receiver<String>,
}

impl Server {
    fn start(config: &Path) -> Self {
        Self::start_with(config, Command::new("unshare"))
    }

    /// The server started with the umask `mask` (octal digits), which
    /// `sh(1)` sets in itself before it execs the rest: this process's
    /// umask is never changed (`tests/test_architecture.rs`).
    fn start_under_umask(config: &Path, mask: &str) -> Self {
        let mut command = Command::new("sh");
        command.args(["-c", "umask \"$0\" && exec \"$@\"", mask, "unshare"]);
        Self::start_with(config, command)
    }

    /// The server started by `command`, which runs `unshare(1)` with the
    /// arguments added here.
    fn start_with(config: &Path, command: Command) -> Self {
        let (mut server, stdout) = Self::spawned(config, command);
        server.stdout = lines(stdout);
        server
    }

    /// The server started with nobody reading its standard output: a pipe,
    /// given back, that holds what the kernel lets it.
    fn start_unread(config: &Path) -> (Self, ChildStdout) {
        Self::spawned(config, Command::new("unshare"))
    }

    fn spawned(config: &Path, mut command: Command) -> (Self, ChildStdout) {
        // In a network namespace of its own (portmap's port is fixed),
        // made by `unshare(1)` after its exec: no `pre_exec` (see the
        // library's `test_children`). `sh` and `unshare` exec the server
        // in their place, so the child's pid is the server's.
        command
            .args(["--net", "--", env!("CARGO_BIN_EXE_arcticwolf")])
            .args(["--config", config.to_str().unwrap()])
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = lines(child.stderr.take().unwrap());
        let server = Self {
            child,
            stdout: mpsc::channel().1,
            stderr,
        };
        (server, stdout)
    }

    /// `work`, on a thread in the server's network namespace, where
    /// 127.0.0.1 is the server's.
    fn beside<T: Send>(&self, work: impl FnOnce() -> T + Send) -> T {
        let namespace = format!("/proc/{}/ns/net", self.child.id());
        std::thread::scope(|scope| {
            let there = scope.spawn(|| {
                enter(&namespace);
                work()
            });
            there
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    /// The lines of standard output up to and including the first that
    /// holds `marker`; fails the test at the deadline, or when the output
    /// ends without it.
    fn until(&self, marker: &str) -> Vec<String> {
        let end = Instant::now() + DEADLINE;
        let mut seen = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.stdout.recv_timeout(left) {
                Ok(line) => {
                    let found = line.contains(marker);
                    seen.push(line);
                    if found {
                        return seen;
                    }
                }
                Err(_) => panic!(
                    "no {marker:?} from the server; it said:\n{}\n{}",
                    seen.join("\n"),
                    self.rest_of_stderr()
                ),
            }
        }
    }

    /// Its exit status and all it wrote to standard error, waited for until
    /// the deadline: the end of its standard error, then its exit.
    fn exit(mut self) -> (std::process::ExitStatus, String) {
        let end = Instant::now() + DEADLINE;
        let mut said = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.stderr.recv_timeout(left) {
                Ok(line) => said.push(line),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    panic!("the server did not exit; stderr:\n{}", said.join("\n"));
                }
            }
        }
        // Standard error is closed: the process is exiting.
        let status = self.child.wait().unwrap();
        (status, said.join("\n"))
    }

    fn rest_of_stderr(&self) -> String {
        self.stderr.try_iter().collect::<Vec<_>>().join("\n")
    }

    fn terminate(&self) {
        let pid = libc::pid_t::try_from(self.child.id()).unwrap();
        // SAFETY: kill(2) on our own child.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    }
}

/// A server still running when its test ends, by a panic or otherwise, is
/// killed and reaped: no test leaves a server behind.
impl Drop for Server {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The lines of `from`, as they come, on a thread of their own.
fn lines(from: impl Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines() {
            match line {
                Ok(line) => {
                    if sender.send(line).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });
    receiver
}

/// Puts the calling thread, alone, in the network namespace of a process
/// started by `unshare(1)`, once it is there, and its loopback up.
fn enter(namespace: &str) {
    use std::os::fd::AsRawFd;
    let ours = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    let end = Instant::now() + DEADLINE;
    while std::fs::read_link(namespace).unwrap() == ours {
        assert!(Instant::now() < end, "the server is in this namespace");
        std::thread::yield_now();
    }
    let file = std::fs::File::open(namespace).unwrap();
    // SAFETY: setns(2) on a descriptor this function holds.
    let entered = unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) };
    assert_eq!(entered, 0, "{}", std::io::Error::last_os_error());
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // SAFETY: an all-zero `ifreq` is one (integers and a union of them).
    let mut loopback: libc::ifreq = unsafe { std::mem::zeroed() };
    loopback.ifr_name[0] = b'l' as libc::c_char;
    loopback.ifr_name[1] = b'o' as libc::c_char;
    loopback.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
    // SAFETY: SIOCSIFFLAGS reads one `ifreq`, which `loopback` is.
    let up = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &loopback) };
    assert_eq!(up, 0, "{}", std::io::Error::last_os_error());
}

/// A connection to the NFS port of the server of this thread's network
/// namespace, waited for until it listens.
fn nfs() -> TcpStream {
    let end = Instant::now() + DEADLINE;
    loop {
        match TcpStream::connect(("127.0.0.1", 2049)) {
            Ok(stream) => return stream,
            Err(error) => assert!(Instant::now() < end, "the server does not listen: {error}"),
        }
        std::thread::yield_now();
    }
}

/// Makes `calls` NFS NULL calls (RFC 1813, 3.3.0; RFC 5531, section 9), a
/// few at a time, and reads the reply to each: how many were answered
/// before one took more than `patience`.
fn answered(stream: &mut TcpStream, calls: u32, patience: Duration) -> u32 {
    const AT_A_TIME: u32 = 8;
    stream.set_read_timeout(Some(patience)).unwrap();
    let mut answered = 0;
    while answered < calls {
        let mut batch = Vec::new();
        for xid in answered..answered + AT_A_TIME {
            // The record mark, then xid, CALL, RPC 2, NFS 3, NULL, and
            // AUTH_NONE twice.
            for word in [0x8000_0028, xid, 0, 2, 100_003, 3, 0, 0, 0, 0, 0] {
                batch.extend_from_slice(&u32::to_be_bytes(word));
            }
        }
        stream.write_all(&batch).unwrap();
        for _ in 0..AT_A_TIME {
            // The record mark, and 24 bytes: accepted, SUCCESS.
            let mut reply = [0; 28];
            if stream.read_exact(&mut reply).is_err() {
                return answered;
            }
            assert_eq!(reply[..4], [0x80, 0, 0, 24]);
            assert_eq!(reply[8..], [&[0, 0, 0, 1][..], &[0; 16]].concat());
            answered += 1;
        }
    }
    answered
}

/// Without its key file the server does not start: it exits with a
/// failure, and says which file and why.
#[test]
fn a_server_without_its_key_does_not_start() {
    let setup = Setup::new();
    let server = Server::start(&setup.config());
    let (status, said) = server.exit();
    assert!(!status.success(), "{status:?}\n{said}");
    assert!(said.contains(&setup.key().display().to_string()), "{said}");
    assert!(said.contains("there is no such file"), "{said}");
}

/// With a valid configuration the server says what it serves (the key
/// file in effect, never the key; each export with its handles), binds
/// its ports, and on SIGTERM drains and exits with status 0.
#[test]
fn a_server_starts_says_what_it_serves_and_stops_on_sigterm() {
    let setup = Setup::new().with_key();
    let server = Server::start(&setup.config());
    let said = server.until("NFS v3 (TCP) on port").join("\n");
    let key_line = format!(
        "  File handles: signed (hmac-sha256), key file {}, each bound to its export's \
         filesystem identity (shown with the export)",
        setup.key().display()
    );
    assert!(said.lines().any(|line| line == key_line), "{said}");
    // The export, then the identity of the filesystem it is on, which
    // depends on where the test runs.
    let export_line = format!(
        "  Export: /data (uid 1, rw, squash=root, anon=65534:65534, backend=local, path={}, \
         handles=kernel, filesystem ",
        setup.export().display()
    );
    assert!(
        said.lines().any(|line| line
            .strip_prefix(&export_line)
            .is_some_and(|volume| volume.len() > 1 && volume.ends_with(')'))),
        "{said}"
    );
    assert!(!said.contains("Warning: the handle key file"), "{said}");
    server.terminate();
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
    assert!(!stderr.contains("Warning: the handle key file"), "{stderr}");
}

/// The server holds as many connections, and has as many requests more
/// in flight among them, as its configuration says, and says so as it
/// starts: `[server] max_connections` and `max_shared_requests` reach the
/// budget.
#[test]
fn a_server_says_the_connections_and_shared_requests_it_was_configured_for() {
    let setup = Setup::new().with_key();
    let config = setup.config_with("max_connections = 5\nmax_shared_requests = 2\n");
    let server = Server::start(&config);
    let said = server.until("Connections: ").join("\n");
    let line = said.lines().last().unwrap();
    let wanted = "Connections: at most 5 at once, all listeners together, each with one request \
                  in flight ([server] max_connections), and 2 requests more in flight shared \
                  among them ([server] max_shared_requests); ";
    assert!(line.starts_with(wanted), "{line}");
    // And, beside the budget, what the kernel may hold in the sockets
    // of those connections, which it does not count.
    let said = server.until("Socket buffers: ").join("\n");
    let line = said.lines().last().unwrap();
    assert!(
        line.starts_with("Socket buffers: not in that count"),
        "{line}"
    );
    assert!(
        line.contains("(5 connections + 8 spare) x (") || line.contains("could not be read"),
        "{line}"
    );
    server.terminate();
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
}

/// A server dropped while it runs (as when its test panics) is killed and
/// reaped: its process is gone once the drop returns.
#[test]
fn a_server_left_running_is_killed_when_dropped() {
    let setup = Setup::new().with_key();
    let server = Server::start(&setup.config());
    server.until("NFS v3 (TCP) on port");
    let pid = libc::pid_t::try_from(server.child.id()).unwrap();
    drop(server);
    // SAFETY: signal 0 only asks whether the process exists.
    let alive = unsafe { libc::kill(pid, 0) };
    assert_eq!(alive, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

/// A key file others may read is warned about on standard error, where
/// the other startup warnings go, and the server still starts.
#[test]
fn a_server_warns_of_a_key_file_others_can_read() {
    let setup = Setup::new().with_key_of_mode(0o644);
    let server = Server::start(&setup.config());
    server.until("NFS v3 (TCP) on port");
    server.terminate();
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
    let warning = format!(
        "Warning: the handle key file {} can be read or written by group or others (mode 644)",
        setup.key().display()
    );
    assert!(stderr.contains(&warning), "{stderr}");
}

/// Started under a restrictive umask, the server runs with none
/// (`startup::clear_umask`, the first thing `main` does): the umask of the
/// running process, as the kernel shows it, is 0.
#[test]
fn a_server_started_under_a_umask_runs_with_none() {
    let setup = Setup::new().with_key();
    let server = Server::start_under_umask(&setup.config(), "077");
    server.until("NFS v3 (TCP) on port");
    let status = std::fs::read_to_string(format!("/proc/{}/status", server.child.id())).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .map(str::trim);
    assert_eq!(mask, Some("0000"), "{status}");
    server.terminate();
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
}

/// Without `[server] state_dir` or `state_secret` the server serves with locks off, and
/// says so once, as it starts.
#[test]
fn a_server_without_a_state_dir_says_its_locks_are_off() {
    let setup = Setup::new().with_key();
    let server = Server::start(&setup.config());
    let said = server.until("NFS v3 (TCP) on port").join("\n");
    assert_eq!(
        said.lines()
            .filter(|line| line.contains("no locks available"))
            .count(),
        1,
        "{said}"
    );
    assert!(
        said.lines()
            .any(|line| line == arcticwolf::startup::locks::OFF),
        "{said}"
    );
    server.terminate();
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
}

/// A `state_dir` that does not exist, or that a restart loses (the test's
/// own directory, on a tmpfs), stops the server before it serves, saying
/// why; nothing is made there.
#[test]
fn a_state_dir_missing_or_on_tmpfs_stops_the_server() {
    let setup = Setup::new().with_key();
    let missing = setup.dir.path().join("missing");
    let config = setup.config_with(&format!("state_dir = \"{}\"", missing.display()));
    let (status, said) = Server::start(&config).exit();
    assert!(!status.success(), "{status:?}\n{said}");
    assert!(said.contains("it must exist, and is never made"), "{said}");
    assert!(!missing.exists());
    let state = setup.dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let config = setup.config_with(&format!("state_dir = \"{}\"", state.display()));
    let (status, said) = Server::start(&config).exit();
    assert!(!status.success(), "{status:?}\n{said}");
    assert!(said.contains("it is on tmpfs"), "{said}");
    assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
}

/// A `state_secret` outside a pod stops the server before it serves,
/// saying that it takes one.
#[test]
fn a_state_secret_outside_a_pod_stops_the_server() {
    let setup = Setup::new().with_key();
    let config = setup.config_with("state_secret = \"state\"");
    let (status, said) = Server::start(&config).exit();
    assert!(!status.success(), "{status:?}\n{said}");
    assert!(
        said.contains("from inside a Kubernetes pod") && said.contains("KUBERNETES_SERVICE_HOST"),
        "{said}"
    );
}

/// `arcticwolfctl`, asked of a server that is not there, exits with a
/// failure and says which command failed: a script that runs it can tell.
#[test]
fn arcticwolfctl_fails_when_there_is_no_server() {
    let dir = TempDir::new().unwrap();
    let ran = Command::new(env!("CARGO_BIN_EXE_arcticwolfctl"))
        .arg("--socket")
        .arg(dir.path().join("admin.sock"))
        .args(["locks", "list"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(!ran.status.success(), "{:?}\n{said}", ran.status);
    assert!(said.contains("locks list failed"), "{said}");
}

/// With nobody reading its standard output (a container runtime that was
/// stopped), a server logging at debug goes on answering when it has
/// logged more than the pipe holds, and stops when it is told to, once it
/// has waited for its last lines as long as it may (`logging::EXIT_WAIT`).
#[test]
fn a_server_whose_log_nobody_reads_goes_on_answering() {
    let setup = Setup::new().with_key();
    let (server, _unread) = Server::start_unread(&setup.config_at_debug(""));
    let calls = 1000;
    let answers = server.beside(|| answered(&mut nfs(), calls, Duration::from_secs(10)));
    assert_eq!(answers, calls, "calls answered, of {calls}");
    let told = Instant::now();
    server.terminate();
    let (status, stderr) = server.exit();
    let took = told.elapsed();
    assert!(status.success(), "{status:?}\n{stderr}");
    let wait = arcticwolf::logging::EXIT_WAIT;
    let most = wait + Duration::from_secs(10);
    assert!((wait..most).contains(&took), "{took:?}");
}

/// Lines logged with nobody reading and no room left are counted in the
/// metrics; read again, the log says how many are missing, and goes on:
/// its last line is there when the server has stopped.
#[test]
fn a_log_read_again_says_how_many_lines_were_lost() {
    let setup = Setup::new().with_key();
    let config = setup.config_at_debug("");
    let socket = setup.dir.path().join("admin.sock");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "\n[admin]\nenabled = true\nsocket_path = \"{}\"\n",
        socket.display()
    ));
    std::fs::write(&config, text).unwrap();
    let (mut server, unread) = Server::start_unread(&config);
    let lost = || {
        let asked = arcticwolf::admin::client::fetch_metrics(&socket);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let metrics = runtime.block_on(asked).unwrap();
        metrics["server"]["log_lines_lost_total"].as_u64().unwrap()
    };
    let end = Instant::now() + DEADLINE;
    let counted = loop {
        let answers = server.beside(|| answered(&mut nfs(), 1000, Duration::from_secs(10)));
        assert_eq!(answers, 1000);
        match lost() {
            0 => assert!(Instant::now() < end, "no line was lost"),
            some => break some,
        }
    };
    server.stdout = lines(unread);
    let said = server.until(" log line(s) lost here").pop().unwrap();
    let told = said.split(" log line(s)").next().unwrap();
    let told: u64 = told.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(told >= counted, "{counted} counted; {said}");
    server.terminate();
    server.until("shutdown complete");
    let (status, stderr) = server.exit();
    assert!(status.success(), "{status:?}\n{stderr}");
}
