//! The test binary's children, started so that none holds what a test
//! expects to be gone
//!
//! A test that removes an object and expects its handle to be stale finds
//! it still opening while any process holds a descriptor on it. Every
//! process the test binary starts holds a copy of all the binary's
//! descriptors, close-on-exec ones too, from the fork until its exec; the
//! tests run in threads, so a child started by one test can hold, for that
//! time, what another test has just closed and removed. Seen: about one
//! run in twenty failed that way (`holders_of` named the file still
//! opening), with children forked to run a `pre_exec` closure, whose
//! window is a fork of the whole test process, the closure, and the wait
//! to be scheduled.
//!
//! So every child of the test binary is started by [`rerun`]:
//!
//! - exec first: what a child needs done to it (another uid, a user or
//!   mount namespace, a death signal) is done by `setpriv(1)` or
//!   `unshare(1)` after they have exec'ed, never in `pre_exec`, so the
//!   child is started with `posix_spawn`, whose window is the child's
//!   exec alone (`tests/test_architecture.rs` forbids `pre_exec`);
//! - under [`SPAWNING`], held for writing from before the fork until
//!   `spawn` returns, which is after the exec, so that a test asking the
//!   kernel to open by handle (`fsal::local::handles::fh::open_by_handle`,
//!   which takes it for reading in test builds) never does so while a
//!   child is between fork and exec. What is left is the stretch inside
//!   the child's `execve` after it releases a `posix_spawn` parent and
//!   before it closes its close-on-exec descriptors (`begin_new_exec`:
//!   `exec_mmap`, then `do_close_on_exec`).

use std::ffi::OsStr;
use std::process::{Command, Output};
use std::sync::{PoisonError, RwLock, RwLockReadGuard};

/// Held for writing while a child of the test binary is being started;
/// see the top of this file.
static SPAWNING: RwLock<()> = RwLock::new(());

/// A guard under which no child of the test binary is being started: no
/// process holds a copy of this one's descriptors.
pub(crate) fn no_child_is_starting() -> RwLockReadGuard<'static, ()> {
    SPAWNING.read().unwrap_or_else(PoisonError::into_inner)
}

/// What is done to a child before it runs the test, each by a program
/// that does it after its own exec.
pub(crate) enum Setup {
    /// Nothing.
    Plain,
    /// It runs as `uid`, holding no capability (`setpriv --reuid`).
    Uid(u32),
    /// It runs in a user namespace of its own, its uid mapped to nothing
    /// (`unshare --user`).
    UserNamespace,
    /// It runs in a mount namespace of its own, private, and is killed if
    /// the thread that started it goes (`unshare --mount`, `setpriv
    /// --pdeathsig`).
    MountNamespace,
}

/// Runs the test `test` (its full name, as `cargo test --exact` takes it)
/// of this binary again, in a child set up as `setup` says, with `env`
/// added to its environment; what it said and how it ended.
pub(crate) fn rerun(test: &str, setup: Setup, env: &[(&str, &OsStr)]) -> Output {
    let exe = std::env::current_exe().unwrap();
    let uid;
    let (program, before): (&OsStr, Vec<&OsStr>) = match setup {
        Setup::Plain => (exe.as_os_str(), Vec::new()),
        Setup::Uid(to) => {
            uid = to.to_string();
            (
                OsStr::new("setpriv"),
                vec![OsStr::new("--reuid"), OsStr::new(&uid), OsStr::new("--")],
            )
        }
        Setup::UserNamespace => (
            OsStr::new("unshare"),
            vec![OsStr::new("--user"), OsStr::new("--")],
        ),
        Setup::MountNamespace => (
            OsStr::new("unshare"),
            [
                "--mount",
                "--propagation",
                "private",
                "setpriv",
                "--pdeathsig",
                "KILL",
                "--",
            ]
            .map(OsStr::new)
            .to_vec(),
        ),
    };
    let mut command = Command::new(program);
    command.args(before);
    if program != exe.as_os_str() {
        command.arg(&exe);
    }
    command.args(["--exact", test, "--nocapture", "--test-threads=1"]);
    for (name, value) in env {
        command.env(name, value);
    }
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = {
        let _starting = SPAWNING.write().unwrap_or_else(PoisonError::into_inner);
        command.spawn().unwrap()
    };
    child.wait_with_output().unwrap()
}

/// Every process that holds a descriptor on a file whose path contains
/// `needle` (a removed file reads "<path> (deleted)"), as "pid (name,
/// state): fd -> target; …", read from `/proc/*/fd`; "none" when none
/// does. For a test that expected an object to be gone and found it held,
/// to say by whom before it fails.
pub(crate) fn holders_of(needle: &str) -> String {
    let mut held = Vec::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return "unknown: /proc cannot be read".to_string();
    };
    for process in processes.filter_map(Result::ok) {
        let pid = process.file_name().to_string_lossy().to_string();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds.filter_map(Result::ok) {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy().to_string();
            if target.contains(needle) {
                let status =
                    std::fs::read_to_string(process.path().join("status")).unwrap_or_default();
                let field = |name: &str| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix(name))
                        .map(str::trim)
                        .unwrap_or("?")
                        .to_string()
                };
                let cmdline = std::fs::read(process.path().join("cmdline"))
                    .map(|bytes| String::from_utf8_lossy(&bytes).replace('\0', " "))
                    .unwrap_or_default();
                let flags =
                    std::fs::read_to_string(process.path().join("fdinfo").join(fd.file_name()))
                        .unwrap_or_default()
                        .lines()
                        .find_map(|line| line.strip_prefix("flags:"))
                        .map(str::trim)
                        .unwrap_or("?")
                        .to_string();
                let whose = if pid == std::process::id().to_string() {
                    "this test process"
                } else {
                    "another process"
                };
                held.push(format!(
                    "{pid}, {whose} ({}, {}, ppid {}, {} threads, cmdline {cmdline:?}): \
                     fd {} (flags {flags}) -> {target}",
                    field("Name:"),
                    field("State:"),
                    field("PPid:"),
                    field("Threads:"),
                    fd.file_name().to_string_lossy()
                ));
            }
        }
    }
    if held.is_empty() {
        "none".to_string()
    } else {
        held.join("; ")
    }
}
