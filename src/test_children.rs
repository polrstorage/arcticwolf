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
//!
//! A lock that goes with a descriptor (`flock`) is held by such a copy
//! too, and that last stretch is enough for it: a test that closes a
//! descriptor and takes the same lock again waits for the copies to go
//! ([`until_no_child_holds`]).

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

/// How long [`until_no_child_holds`] asks: far longer than a child is
/// between its fork and its exec.
const A_CHILD_HOLDS: std::time::Duration = std::time::Duration::from_secs(5);

/// Takes the `flock` on `held`, asking again for at most
/// [`A_CHILD_HOLDS`] while it is held: for code that takes such a lock
/// and refuses at once when another holds it, in a test that closes the
/// descriptor and opens the same again.
///
/// The lock goes with the last copy of the descriptor that took it, and a
/// child holds a copy of every descriptor from its fork until its exec
/// (the top of this file): of the one a test has just closed too. Measured
/// on kernel 7.0, a directory closed and locked again at once: beside a
/// thread starting `true`, refused one time in seven; in the whole test
/// run, 16 and 19 times in 410,000; under [`no_child_is_starting`], still
/// 4 and 3 times, the stretch inside `execve` that the guard does not
/// cover; in a process that starts no child, never in 210,000.
///
/// A lock anyone else holds is still held after the wait, and the
/// caller's own request, made next, is refused as it would be.
pub(crate) fn until_no_child_holds(held: impl std::os::fd::AsFd) {
    use rustix::fs::{FlockOperation, flock};
    let until = std::time::Instant::now() + A_CHILD_HOLDS;
    while flock(&held, FlockOperation::NonBlockingLockExclusive)
        == Err(rustix::io::Errno::WOULDBLOCK)
        && std::time::Instant::now() < until
    {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// What is done to a child before it runs the test, each by a program
/// that does it after its own exec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// It starts with the umask `mask`, in octal digits, set by `sh(1)`
    /// in itself before it execs the test: this process's umask, which
    /// every test in it shares, is never changed to give a child one
    /// (`tests/test_architecture.rs` holds it so).
    Umask(&'static str),
    /// It runs as root without `CAP_CHOWN`, which it cannot get back
    /// (`setpriv --inh-caps -chown --bounding-set -chown`): a daemon that
    /// cannot give what it makes to its clients.
    WithoutChown,
    /// It runs as root without `CAP_FOWNER`, which it cannot get back
    /// (`setpriv --inh-caps -fowner --bounding-set -fowner`): a daemon
    /// that may not change the mode of an object it does not own.
    WithoutFowner,
    /// It runs as root without `CAP_DAC_OVERRIDE`, which it cannot get
    /// back (`setpriv --inh-caps -dac_override --bounding-set
    /// -dac_override`): a daemon whose capabilities were trimmed, for
    /// which root is refused what a file's mode refuses.
    WithoutDacOverride,
    /// It runs as root and keeps its capabilities whatever uid it takes
    /// (`setpriv --securebits +no_setuid_fixup`): a daemon the kernel
    /// would check nothing for while it acts as a client.
    KeepsCapabilities,
    /// As [`KeepsCapabilities`](Self::KeepsCapabilities), without the six
    /// capabilities that override a file's mode (`--bounding-set`): of
    /// those a client must not have, it keeps `CAP_SYS_RESOURCE` alone.
    KeepsSysResource,
    /// It runs as root without `CAP_SETUID`, which it cannot get back
    /// (`setpriv --inh-caps -setuid --bounding-set -setuid`): a daemon
    /// that cannot act as its clients.
    WithoutSetuid,
}

/// For `setpriv`: without the capabilities that override what a file's
/// owner, group and mode allow.
const MODE_OVERRIDES: &str = "-chown,-dac_override,-dac_read_search,-fowner,-fsetid,-mknod";

/// The full name of the test this thread runs, as `cargo test --exact`
/// takes it: libtest runs each test on a thread it names so, in the test
/// binary and in a child started with `--test-threads=1` alike. A child
/// is only ever told to run the test that starts it, by this name: never
/// by a name a caller typed, which could be another test's, or none.
pub(crate) fn this_test() -> String {
    let thread = std::thread::current();
    match thread.name() {
        Some(name) if name != "main" => name.to_string(),
        other => panic!("not on a thread libtest runs a test on (thread {other:?})"),
    }
}

/// Set, in a child [`alone_test`] starts, to the full name of the test
/// it runs.
const ALONE: &str = "ARCTICWOLF_TEST_ALONE";

/// Set, in a child [`alone_test`] starts in a mount namespace of its own,
/// to the mount namespace of the test binary, for the child to make sure
/// it is in another one.
const PARENT_MOUNTS: &str = "ARCTICWOLF_TEST_PARENT_MOUNTS";

/// How the child this process is was set up, once [`alone`] has
/// answered it the [`Alone`] of its test.
static ALONE_AS: std::sync::OnceLock<Setup> = std::sync::OnceLock::new();

/// What the body of an [`alone_test`] holds, in the child where it runs
/// alone, and nothing else can make: the right to do there what must not
/// be done in a process other tests share (install a `tracing`
/// subscriber, `src/test_tracing.rs`; make a volume, `src/test_volumes.rs`,
/// which takes a child of its own mount namespace).
pub(crate) struct Alone(());

/// How this process was set up, if it is a child an [`alone_test`]
/// started and its test is running: `None` anywhere else.
pub(crate) fn alone_as() -> Option<Setup> {
    ALONE_AS.get().copied()
}

/// The mount namespace of this process, as `/proc/self/ns/mnt` reads.
fn mount_namespace() -> std::ffi::OsString {
    std::fs::read_link("/proc/self/ns/mnt")
        .unwrap()
        .into_os_string()
}

/// A test whose body runs in a child of its own, set up as `setup` says,
/// where no other test runs:
/// `alone_test! { Setup::Plain, /// docs  fn name(alone) { body } }`,
/// the body holding an [`Alone`] as `alone`. The child runs the test that
/// started it ([`this_test`]). `#[should_panic]` is refused: the test
/// would pass when its child failed.
macro_rules! alone_test {
    ($setup:expr, $(#[$($attr:tt)*])* fn $name:ident($alone:pat) $body:block) => {
        $( $crate::test_children::not_should_panic!($($attr)*); )*
        $(#[$($attr)*])*
        #[test]
        fn $name() {
            if let Some($alone) = $crate::test_children::alone($setup) $body
        }
    };
}
pub(crate) use alone_test;

/// Refuses `#[should_panic]` on an [`alone_test`].
macro_rules! not_should_panic {
    (should_panic $($rest:tt)*) => {
        compile_error!(
            "an alone_test cannot be #[should_panic]: it would pass when its child failed"
        );
    };
    ($($other:tt)*) => {};
}
pub(crate) use not_should_panic;

/// For [`alone_test`]: in the test binary's own process it runs the test
/// again ([`rerun`]) in a child set up as `setup` says, and answers
/// `None`; in that child it answers the [`Alone`] the body holds, once it
/// has made sure a mount namespace it was promised is its own.
pub(crate) fn alone(setup: Setup) -> Option<Alone> {
    let test = this_test();
    if std::env::var_os(ALONE).is_some_and(|name| name == test.as_str()) {
        if setup == Setup::MountNamespace {
            let parent = std::env::var_os(PARENT_MOUNTS);
            assert!(
                parent.is_some_and(|parent| parent != mount_namespace()),
                "{test}: promised a mount namespace of its own, in its parent's"
            );
        }
        assert!(
            ALONE_AS.set(setup).is_ok(),
            "{test}: one alone test per child"
        );
        // The child stands where the daemon does once `main` has begun:
        // no thread that starts in it opens a file of the C library's
        // (`startup::settle_arenas`). A test that counts the descriptors
        // open, or leaves a request just as many as it may hold, is such
        // a child's, and would meet that file once in thousands of runs.
        assert_eq!(crate::startup::settle_arenas(), None);
        return Some(Alone(()));
    }
    let parent = mount_namespace();
    rerun(
        setup,
        &[(ALONE, OsStr::new(&test)), (PARENT_MOUNTS, &parent)],
    );
    None
}

/// Runs the test that calls it ([`this_test`]) of this binary again, in a
/// child set up as `setup` says, with `env` added to its environment (by
/// which the test knows, in the child, that it is the child); fails
/// unless the child ran that test and it passed; what the child said.
pub(crate) fn rerun(setup: Setup, env: &[(&str, &OsStr)]) -> Output {
    let test = this_test();
    let out = spawn(&test, setup, env);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        ran_and_passed(&said, &test) && out.status.success(),
        "{test}, in a child ({setup:?}): {:?}\n{said}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Runs the test that calls it ([`this_test`]) of this binary again, in a
/// child set up as `setup` says, with `env` added to its environment, and
/// answers what became of the child, whatever that is: for a test whose
/// child is to end some other way than by passing (killed by a signal).
/// Any other test wants [`rerun`], which fails unless the child passed.
pub(crate) fn run(setup: Setup, env: &[(&str, &OsStr)]) -> Output {
    spawn(&this_test(), setup, env)
}

/// Whether libtest's report `said` (with `--nocapture`) is of exactly
/// the test `test`, run and passed: it names the test as it starts it
/// (`test <name> ... `, after which the test's own output, if any, comes
/// before its verdict) and sums up one test passed.
fn ran_and_passed(said: &str, test: &str) -> bool {
    said.contains(&format!("\ntest {test} ... "))
        && said.contains("\ntest result: ok. 1 passed; 0 failed;")
}

/// Starts the test binary again as a child set up as `setup` says, to
/// run the test `test` alone, with `env` added; waits for it.
fn spawn(test: &str, setup: Setup, env: &[(&str, &OsStr)]) -> Output {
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
        Setup::WithoutChown => (
            OsStr::new("setpriv"),
            ["--inh-caps", "-chown", "--bounding-set", "-chown", "--"]
                .map(OsStr::new)
                .to_vec(),
        ),
        Setup::WithoutFowner => (
            OsStr::new("setpriv"),
            ["--inh-caps", "-fowner", "--bounding-set", "-fowner", "--"]
                .map(OsStr::new)
                .to_vec(),
        ),
        Setup::WithoutDacOverride => (
            OsStr::new("setpriv"),
            [
                "--inh-caps",
                "-dac_override",
                "--bounding-set",
                "-dac_override",
                "--",
            ]
            .map(OsStr::new)
            .to_vec(),
        ),
        Setup::KeepsCapabilities => (
            OsStr::new("setpriv"),
            ["--securebits", "+no_setuid_fixup", "--"]
                .map(OsStr::new)
                .to_vec(),
        ),
        Setup::KeepsSysResource => (
            OsStr::new("setpriv"),
            [
                "--securebits",
                "+no_setuid_fixup",
                "--inh-caps",
                MODE_OVERRIDES,
                "--bounding-set",
                MODE_OVERRIDES,
                "--",
            ]
            .map(OsStr::new)
            .to_vec(),
        ),
        Setup::WithoutSetuid => (
            OsStr::new("setpriv"),
            ["--inh-caps", "-setuid", "--bounding-set", "-setuid", "--"]
                .map(OsStr::new)
                .to_vec(),
        ),
        Setup::Umask(mask) => (
            OsStr::new("sh"),
            vec![
                OsStr::new("-c"),
                OsStr::new("umask \"$0\" && exec \"$@\""),
                OsStr::new(mask),
            ],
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

/// The variable that tells a test it is the child [`under_umasks`]
/// started, and under which umask, in octal digits.
const UMASK_CHILD: &str = "ARCTICWOLF_TEST_UMASK";

/// For a test of the daemon started under each umask of `masks` (octal
/// digits): `None` in the test as `cargo test` runs it, after running it
/// again ([`rerun`]) in a child started under each of them
/// ([`Setup::Umask`]). In such a child: the umask it was started under,
/// made sure of, once the child has cleared it as the daemon's `main`
/// does first (`startup::clear_umask`). The test does its work in the
/// child, when this gives it `Some`.
///
/// This and `main` are the only callers of `clear_umask`
/// (`tests/test_architecture.rs`): here it runs only in a child, so the
/// umask of the test binary, which every test shares, stays as it is.
pub(crate) fn under_umasks(masks: &[&'static str]) -> Option<u32> {
    assert!(
        !masks.is_empty(),
        "under_umasks with no umask runs no child"
    );
    if let Some(mask) = std::env::var_os(UMASK_CHILD) {
        let mask = u32::from_str_radix(mask.to_str().unwrap(), 8).unwrap();
        assert_eq!(
            umask_of_this_process(),
            mask,
            "the umask the child was started under"
        );
        crate::startup::clear_umask();
        return Some(mask);
    }
    for mask in masks {
        rerun(Setup::Umask(mask), &[(UMASK_CHILD, OsStr::new(mask))]);
    }
    None
}

/// The umask of this process, as the kernel shows it in
/// `/proc/self/status`: read, never set.
pub(crate) fn umask_of_this_process() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .unwrap();
    u32::from_str_radix(mask.trim(), 8).unwrap()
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

#[cfg(test)]
mod tests {
    use super::*;

    alone_test! {
    Setup::Plain,
    /// A body that prints is run alone and passes: libtest puts what it
    /// printed between the test's name and its verdict.
    fn a_body_that_prints_passes_alone(_alone) {
        println!("said by the body, on its own line");
        print!("and some more, ");
    }
    }

    /// What libtest says of one test run with `--nocapture` is read as
    /// that test run and passed only when it is.
    #[test]
    fn a_report_is_read_as_run_and_passed_only_when_it_is() {
        let test = "a::b";
        let passed = "\nrunning 1 test\ntest a::b ... said by the body\nok\n\n\
                      test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; \
                      9 filtered out; finished in 0.00s\n";
        assert!(ran_and_passed(passed, test));
        let none = "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; \
                    0 measured; 10 filtered out; finished in 0.00s\n";
        assert!(!ran_and_passed(none, test), "no test ran");
        let other = passed.replace("test a::b ...", "test a::bc ...");
        assert!(!ran_and_passed(&other, test), "another test ran");
        let failed = passed.replace("ok. 1 passed; 0 failed", "FAILED. 0 passed; 1 failed");
        assert!(!ran_and_passed(&failed, test), "the test failed");
    }

    /// Under no umask at all, no child would run: refused.
    #[test]
    fn under_no_umask_is_refused() {
        let ran = std::panic::catch_unwind(|| under_umasks(&[]));
        assert!(ran.is_err(), "under_umasks(&[]) passed with no child run");
    }

    /// The name a child is told to run is that of the running test.
    #[test]
    fn this_test_is_the_running_test() {
        assert_eq!(
            this_test(),
            "test_children::tests::this_test_is_the_running_test"
        );
    }
}
