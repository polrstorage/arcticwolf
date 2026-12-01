//! The environment the tests run in can name a file by its kernel handle
//! (`name_to_handle_at(2)`) and open it again by that handle
//! (`open_by_handle_at(2)`), as the server does for every handle it issues
//! (`handles::kernel`).
//!
//! That takes two things the tests do not control themselves: the
//! capability `CAP_DAC_READ_SEARCH` (in the initial user namespace), and a
//! temporary directory on a filesystem that can decode handles (tmpfs,
//! ext4; not overlayfs). `make test` (and `make verify`, `make mutants`)
//! provide both; see the Earthfile. Every export a test builds goes
//! through the server's own startup check (`KernelHandles::new`), which
//! fails, saying why, where they do not work; this module goes further,
//! through a rename and an unlink, and pins what that check says.

use super::HandleKey;
use super::handles::fh;
use super::handles::startup::{self, HOW_TO_RUN, explain};
use crate::test_children::{Setup, rerun};
use rustix::fs::{Mode, OFlags};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use tempfile::TempDir;

/// Opens `handle` and checks that it is the file `expected` was taken from.
fn assert_opens_file(
    dir: &Path,
    mount_dir: &fs::File,
    handle: &fh::KernelFh,
    expected: &fs::Metadata,
    contents: &[u8],
) {
    let opened = fh::open_by_handle(mount_dir.as_fd(), handle, OFlags::RDONLY | OFlags::CLOEXEC)
        .map(fs::File::from)
        .unwrap_or_else(|err| {
            panic!(
                "{}",
                explain(dir, mount_dir.as_fd(), "open_by_handle_at", &err)
            )
        });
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
            "no temporary directory in {}: {err}.{HOW_TO_RUN}",
            tmp.display()
        )
    });
    let dir = temp.path();
    let original = dir.join("probe");
    let contents = b"kernel handle probe";
    fs::write(&original, contents).unwrap();
    let expected = fs::metadata(&original).unwrap();

    let mount_dir = fs::File::open(dir).unwrap();
    let held = rustix::fs::open(&original, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let (handle, _) = fh::name_to_handle(held.as_fd()).unwrap_or_else(|err| {
        panic!(
            "{}",
            explain(dir, mount_dir.as_fd(), "name_to_handle_at", &err)
        )
    });
    drop(held);

    assert_opens_file(dir, &mount_dir, &handle, &expected, contents);

    let renamed = dir.join("renamed");
    fs::rename(&original, &renamed).unwrap();
    assert_opens_file(dir, &mount_dir, &handle, &expected, contents);

    fs::remove_file(&renamed).unwrap();
    match fh::open_by_handle(mount_dir.as_fd(), &handle, OFlags::RDONLY) {
        Err(err) if err.raw_os_error() == Some(libc::ESTALE) => {}
        Err(err) => panic!("a handle to a removed file failed with {err}, not ESTALE"),
        Ok(still) => {
            drop(still);
            panic!(
                "a handle to a removed file still opened, instead of ESTALE; held by: {}",
                crate::test_children::holders_of(&renamed.to_string_lossy())
            )
        }
    }
}

/// An export is not built where kernel handles do not work, and the error
/// says why: /proc cannot give out handles.
#[test]
fn an_export_is_not_built_where_handles_do_not_work() {
    let error = super::LocalFilesystem::new("/proc", 1, HandleKey::for_test())
        .err()
        .expect("an export was built on /proc");
    let said = format!("{error:#}");
    assert!(said.contains("The export /proc cannot be served"), "{said}");
    assert!(said.contains("name_to_handle_at failed"), "{said}");
    assert!(said.contains("It is on proc"), "{said}");
    assert!(said.contains("cannot give out or decode"), "{said}");
}

/// The tests run with the capability, in the initial user namespace:
/// every export they build needs both. Reading either from /proc works.
#[test]
fn the_tests_hold_the_capability_in_the_initial_user_namespace() {
    assert_eq!(startup::holds_dac_read_search(), Some(true));
    assert_eq!(startup::in_initial_user_namespace(), Some(true));
}

/// The variable that tells a test it is a child of itself, and what was
/// done to the child before it started.
const CHILD: &str = "ARCTICWOLF_TEST_HANDLE_PROBE_CHILD";
/// The directory a child is to build an export at.
const EXPORT: &str = "ARCTICWOLF_TEST_HANDLE_PROBE_EXPORT";

/// Runs the test `name` of this module again in a child set up as
/// `setup` says (see `crate::test_children`), and expects it to pass.
fn in_a_child(name: &str, kind: &str, export: &Path, setup: Setup) {
    let test = format!("fsal::local::test_environment::{name}");
    let child = rerun(
        &test,
        setup,
        &[(CHILD, OsStr::new(kind)), (EXPORT, export.as_os_str())],
    );
    assert!(
        child.status.success(),
        "{test} in a child ({kind}):\n{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

/// A directory anyone may enter, for a child that gave up root.
fn open_to_all() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    dir
}

/// The export a child is to build, when this is that child.
fn child_export() -> Option<std::ffi::OsString> {
    std::env::var_os(CHILD)?;
    std::env::var_os(EXPORT)
}

/// A process that has given up root has no capability left: the server's
/// startup check refuses its export, saying the capability is missing.
#[test]
fn a_process_without_the_capability_is_refused_and_told_so() {
    if let Some(export) = child_export() {
        assert_eq!(startup::holds_dac_read_search(), Some(false));
        let error = super::LocalFilesystem::new(&export, 1, HandleKey::for_test())
            .err()
            .expect("an export was built without the capability");
        let said = format!("{error:#}");
        assert!(said.contains("open_by_handle_at failed"), "{said}");
        assert!(
            said.contains("lacks the capability CAP_DAC_READ_SEARCH"),
            "{said}"
        );
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root to give up root");
        return;
    }
    let export = open_to_all();
    in_a_child(
        "a_process_without_the_capability_is_refused_and_told_so",
        "setuid",
        export.path(),
        Setup::Uid(65534),
    );
}

/// A process in a user namespace of its own is not in the initial one
/// (this is what rootless Docker or Podman give), and its export is
/// refused for want of the capability. Here the child's uid is mapped to
/// nothing, so it holds no capability even inside its namespace; what the
/// check says of one that does is pinned by `an_eperm_names_its_cause`.
#[test]
fn a_process_in_another_user_namespace_is_refused_and_told_so() {
    if let Some(export) = child_export() {
        assert_eq!(startup::in_initial_user_namespace(), Some(false));
        let error = super::LocalFilesystem::new(&export, 1, HandleKey::for_test())
            .err()
            .expect("an export was built in a user namespace");
        let said = format!("{error:#}");
        assert!(said.contains("open_by_handle_at failed"), "{said}");
        assert!(said.contains("CAP_DAC_READ_SEARCH"), "{said}");
        return;
    }
    let export = open_to_all();
    in_a_child(
        "a_process_in_another_user_namespace_is_refused_and_told_so",
        "unshare",
        export.path(),
        Setup::UserNamespace,
    );
}

#[test]
fn the_capability_is_read_from_the_effective_set() {
    // Measured: the unprivileged test container, and a privileged one.
    assert_eq!(startup::dac_read_search_in("00000000a80425fb"), Some(false));
    assert_eq!(startup::dac_read_search_in("000001ffffffffff"), Some(true));
    assert_eq!(startup::dac_read_search_in("0000000000000004"), Some(true));
    assert_eq!(startup::dac_read_search_in("CapEff"), None);
}

#[test]
fn only_the_identity_uid_map_is_the_initial_user_namespace() {
    assert!(startup::is_initial_uid_map(
        "         0          0 4294967295\n"
    ));
    // What `unshare -U -r` gives a process whose uid is 0.
    assert!(!startup::is_initial_uid_map(
        "         0          0          1\n"
    ));
}

#[test]
fn an_eperm_names_its_cause() {
    let cause = startup::eperm_cause;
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
    let dir = fs::File::open(temp.path()).unwrap();
    let err = std::io::Error::from_raw_os_error(libc::ESTALE);
    let said = explain(temp.path(), dir.as_fd(), "open_by_handle_at", &err);
    assert!(said.contains("Stale file handle"), "{said}");
    assert!(
        said.contains("on tmpfs, a filesystem that gives out"),
        "{said}"
    );
    assert!(!said.contains("cannot give out"), "{said}");
    // In a test build every message ends with how the tests are run.
    assert!(said.ends_with(HOW_TO_RUN), "{said}");
    let said = startup::another_object(temp.path());
    assert!(said.contains("cannot be served"), "{said}");
    assert!(said.contains("opened another object"), "{said}");
    assert!(said.ends_with(HOW_TO_RUN), "{said}");
}

/// A filesystem known not to decode handles is told so; one that is not
/// known is told it is not known to, whatever the failure was.
#[test]
fn an_unknown_filesystem_is_not_told_it_cannot_decode_handles() {
    let err = std::io::Error::from_raw_os_error(libc::EOPNOTSUPP);
    let root = Path::new("/e");
    let known = startup::explain_on(root, "name_to_handle_at", &err, ("proc".into(), false));
    assert!(
        known.contains("It is on proc, which cannot give out"),
        "{known}"
    );
    let unknown = startup::filesystem_named(0x1234);
    let said = startup::explain_on(root, "name_to_handle_at", &err, unknown);
    assert!(!said.contains("cannot give out"), "{said}");
    assert!(
        said.contains("a filesystem with magic 0x1234, not one known to give out"),
        "{said}"
    );
    assert!(said.ends_with(HOW_TO_RUN), "{said}");
}

/// The filesystems named by their magic numbers, and whether they decode
/// handles; a root handle too long is refused saying how long, and where.
#[test]
fn a_filesystem_is_named_and_a_handle_too_long_says_so() {
    for (magic, name, works) in [
        (0x0102_1994, "tmpfs", true),
        (0xef53, "ext4", true),
        (0x5846_5342, "xfs", true),
        (0x9123_683e, "btrfs", true),
        (0x794c_7630, "overlayfs", false),
        (0x9fa0, "proc", false),
    ] {
        assert_eq!(startup::filesystem_named(magic), (name.to_string(), works));
    }
    assert_eq!(
        startup::filesystem_named(0x1234),
        ("a filesystem with magic 0x1234".to_string(), false)
    );
    let temp = TempDir::new().unwrap();
    let dir = fs::File::open(temp.path()).unwrap();
    let said = startup::too_long(temp.path(), dir.as_fd(), 48, 39);
    assert!(
        said.contains("tmpfs gives it a kernel file handle of 48 bytes"),
        "{said}"
    );
    assert!(said.contains("at most 39 fit"), "{said}");
}
