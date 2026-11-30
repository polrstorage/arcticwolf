//! The environment the tests run in can name a file by its kernel handle
//! (`name_to_handle_at(2)`) and open it again by that handle
//! (`open_by_handle_at(2)`), as Linux nfsd and NFS-Ganesha do.
//!
//! That takes two things the tests do not control themselves: the
//! capability `CAP_DAC_READ_SEARCH` (in the initial user namespace), and a
//! temporary directory on a filesystem that can decode handles (tmpfs,
//! ext4; not overlayfs). `make test` (and `make verify`, `make mutants`)
//! provide both; see the Earthfile. Every export a test builds is checked
//! the same way (`handle_probe::ensure_kernel_handles`); this test goes
//! further, through a rename and an unlink.

use super::handle_probe::{self, HOW_TO_RUN, KernelHandle, explain};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tempfile::TempDir;

/// Opens `handle` and checks that it is the file `expected` was taken from.
fn assert_opens_file(
    dir: &Path,
    mount_dir: &fs::File,
    handle: &mut KernelHandle,
    expected: &fs::Metadata,
    contents: &[u8],
) {
    let opened = handle
        .open(mount_dir)
        .unwrap_or_else(|err| panic!("{}", explain(dir, "open_by_handle_at", &err)));
    let meta = opened.metadata().unwrap();
    assert_eq!(
        (meta.dev(), meta.ino()),
        (expected.dev(), expected.ino()),
        "the handle opened another object than the file it was taken from"
    );
    let mut read = Vec::new();
    (&opened).read_to_end(&mut read).unwrap();
    assert_eq!(read, contents);
}

#[test]
fn kernel_handles_open_in_the_test_temp_dir() {
    let temp = TempDir::new().unwrap_or_else(|err| {
        let tmp = std::env::temp_dir();
        panic!(
            "no temporary directory in {}: {err}. {HOW_TO_RUN}",
            tmp.display()
        )
    });
    let dir = temp.path();
    let original = dir.join("probe");
    let contents = b"kernel handle probe";
    fs::write(&original, contents).unwrap();
    let expected = fs::metadata(&original).unwrap();

    let mut handle = KernelHandle::of(&original)
        .unwrap_or_else(|err| panic!("{}", explain(dir, "name_to_handle_at", &err)));
    let mount_dir = fs::File::open(dir).unwrap();

    assert_opens_file(dir, &mount_dir, &mut handle, &expected, contents);

    let renamed = dir.join("renamed");
    fs::rename(&original, &renamed).unwrap();
    assert_opens_file(dir, &mount_dir, &mut handle, &expected, contents);

    fs::remove_file(&renamed).unwrap();
    match handle.open(&mount_dir) {
        Err(err) if err.raw_os_error() == Some(libc::ESTALE) => {}
        Err(err) => panic!("a handle to a removed file failed with {err}, not ESTALE"),
        Ok(_) => panic!("a handle to a removed file still opened, instead of ESTALE"),
    }
}

/// An export is not built in a test where kernel handles do not work, and
/// the error says why. /proc cannot give out handles.
#[test]
fn an_export_is_not_built_in_a_test_where_handles_do_not_work() {
    let error = super::LocalFilesystem::new("/proc", 1)
        .err()
        .expect("an export was built on /proc");
    let said = format!("{error:#}");
    assert!(said.contains("name_to_handle_at failed"), "{said}");
    assert!(
        said.contains("/proc is on a filesystem with magic"),
        "{said}"
    );
    assert!(said.contains("cannot give out or decode"), "{said}");
}

/// The tests run with the capability, in the initial user namespace:
/// every export they build needs both. Reading either from /proc works.
#[test]
fn the_tests_hold_the_capability_in_the_initial_user_namespace() {
    assert_eq!(handle_probe::holds_dac_read_search(), Some(true));
    assert_eq!(handle_probe::in_initial_user_namespace(), Some(true));
}

/// The variable that tells a test it is a child of itself, and what was
/// done to the child before it started.
const CHILD: &str = "ARCTICWOLF_TEST_HANDLE_PROBE_CHILD";

/// Runs the test `name` of this module again in a child that `prepare`
/// changes between fork and exec, and expects it to pass.
fn in_a_child(name: &str, kind: &str, prepare: fn() -> std::io::Result<()>) {
    use std::os::unix::process::CommandExt;
    let test = format!("fsal::local::test_environment::{name}");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test.as_str(), "--nocapture", "--test-threads=1"])
        .env(CHILD, kind);
    // Only async-signal-safe calls happen in `prepare`.
    unsafe { command.pre_exec(prepare) };
    let child = command.output().unwrap();
    assert!(
        child.status.success(),
        "{test} in a child ({kind}):\n{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

/// A process that has given up root has no capability left, and is told
/// so; the probe reads that from /proc, not from what the tests hold.
#[test]
fn a_process_without_the_capability_is_told_so() {
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(handle_probe::holds_dac_read_search(), Some(false));
        let err = std::io::Error::from_raw_os_error(libc::EPERM);
        let said = explain(Path::new("/"), "open_by_handle_at", &err);
        assert!(said.contains("lacks the capability"), "{said}");
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root to give up root");
        return;
    }
    in_a_child(
        "a_process_without_the_capability_is_told_so",
        "setuid",
        || match unsafe { libc::setuid(65534) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        },
    );
}

/// A process in a user namespace of its own is not in the initial one,
/// and the probe sees it (this is what rootless Docker or Podman give).
#[test]
fn a_process_in_another_user_namespace_is_told_so() {
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(handle_probe::in_initial_user_namespace(), Some(false));
        return;
    }
    in_a_child(
        "a_process_in_another_user_namespace_is_told_so",
        "unshare",
        || match unsafe { libc::unshare(libc::CLONE_NEWUSER) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        },
    );
}

#[test]
fn the_capability_is_read_from_the_effective_set() {
    // Measured: the unprivileged test container, and a privileged one.
    assert_eq!(
        handle_probe::dac_read_search_in("00000000a80425fb"),
        Some(false)
    );
    assert_eq!(
        handle_probe::dac_read_search_in("000001ffffffffff"),
        Some(true)
    );
    assert_eq!(
        handle_probe::dac_read_search_in("0000000000000004"),
        Some(true)
    );
    assert_eq!(handle_probe::dac_read_search_in("CapEff"), None);
}

#[test]
fn only_the_identity_uid_map_is_the_initial_user_namespace() {
    assert!(handle_probe::is_initial_uid_map(
        "         0          0 4294967295\n"
    ));
    // What `unshare -U -r` gives a process whose uid is 0.
    assert!(!handle_probe::is_initial_uid_map(
        "         0          0          1\n"
    ));
}

#[test]
fn an_eperm_names_its_cause() {
    let cause = handle_probe::eperm_cause;
    assert!(cause(Some(true), Some(false)).contains("inside a user namespace"));
    assert!(cause(Some(true), Some(true)).contains("seccomp"));
    assert!(cause(Some(false), Some(true)).contains("lacks the capability"));
    assert!(cause(None, None).contains("lacks the capability"));
}

/// On a filesystem that decodes handles, a failure other than EPERM is
/// reported as it is, not blamed on the filesystem.
#[test]
fn a_failure_on_a_filesystem_that_decodes_handles_is_not_blamed_on_it() {
    let temp = TempDir::new().unwrap();
    let err = std::io::Error::from_raw_os_error(libc::ESTALE);
    let said = explain(temp.path(), "open_by_handle_at", &err);
    assert!(said.contains("Stale file handle"), "{said}");
    assert!(said.contains("a filesystem that gives out"), "{said}");
    assert!(!said.contains("cannot give out"), "{said}");
}
