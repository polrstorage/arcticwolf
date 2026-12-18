// Why the kernel's handles do not work for an export, in words
//
// When an export is built, its root is named by its kernel handle, the
// handle is sealed and opened again, and the root is opened by it
// (`super::kernel::KernelHandles::new`). When a step fails the export is
// refused, and the error says why in words an operator can act on: the
// capability is missing, or held only inside a user namespace; the
// filesystem cannot give out or decode handles (named); its handles are
// too long. What reads /proc here only explains a failure: nothing
// depends on it working.

use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::Path;

/// How the tests are meant to be run, added to every message here in a
/// test build.
#[cfg(any(test, feature = "test-util"))]
pub(in crate::fsal::local) const HOW_TO_RUN: &str = " Run the tests with `make test` (or \
     `make verify`, `make mutants`): they execute in a privileged Earthly RUN (`RUN \
     --privileged`, `earthly -P`) whose test binaries get a TMPDIR on a tmpfs, where \
     tempfile::TempDir puts every export (see TEST_RUN_NOTE in the Earthfile).";

/// What a message ends with: nothing in a build that ships, how the tests
/// are meant to be run in a test build.
fn and_then() -> &'static str {
    #[cfg(any(test, feature = "test-util"))]
    let tail = HOW_TO_RUN;
    #[cfg(not(any(test, feature = "test-util")))]
    let tail = "";
    tail
}

/// The filesystem `fd` is on, and whether it is one known to give out and
/// decode kernel handles.
pub(in crate::fsal::local) fn filesystem_of(fd: BorrowedFd<'_>) -> (String, bool) {
    let stat = match rustix::fs::fstatfs(fd) {
        Ok(stat) => stat,
        Err(error) => {
            let error = io::Error::from(error);
            return (format!("an unknown filesystem (statfs: {error})"), false);
        }
    };
    // `f_type` is an i64 on the 64-bit Linux targets the server is built
    // for; a target where it is not stops the build here.
    let magic: i64 = stat.f_type;
    filesystem_named(magic)
}

/// The filesystem of the magic number `magic` (`statfs(2)`), and whether
/// it is one known to give out and decode kernel handles.
pub(in crate::fsal::local) fn filesystem_named(magic: i64) -> (String, bool) {
    let known: [(i64, &str, bool); 7] = [
        (TMPFS, "tmpfs", true),
        (0xef53, "ext4", true),
        (0x5846_5342, "xfs", true),
        (0x9123_683e, "btrfs", true),
        (OVERLAYFS, "overlayfs", false),
        (0x9fa0, "proc", false),
        (RAMFS, "ramfs", false),
    ];
    match known.iter().find(|(m, _, _)| *m == magic) {
        Some((_, name, works)) => ((*name).to_string(), *works),
        None => (format!("a filesystem with magic {magic:#x}"), false),
    }
}

/// The magic numbers (`statfs(2)`, linux/magic.h) of the filesystems
/// whose files a restart loses: tmpfs and ramfs, in memory, at the
/// machine's; overlayfs, a container's own layer, at the container's.
const TMPFS: i64 = 0x0102_1994;
const RAMFS: i64 = 0x8584_58f6;
const OVERLAYFS: i64 = 0x794c_7630;

/// The filesystem `fd` is on, named, when it is one whose files a restart
/// loses (by [`filesystem_named`]'s table); `Err` with why when it cannot
/// be told.
pub(in crate::fsal::local) fn lost_at_restart(
    fd: BorrowedFd<'_>,
) -> Result<Option<String>, String> {
    let stat = rustix::fs::fstatfs(fd).map_err(|error| io::Error::from(error).to_string())?;
    Ok(lost_named(stat.f_type))
}

/// [`lost_at_restart`] of the magic number `magic`.
pub(in crate::fsal::local) fn lost_named(magic: i64) -> Option<String> {
    [TMPFS, RAMFS, OVERLAYFS]
        .contains(&magic)
        .then(|| filesystem_named(magic).0)
}

/// Whether this process holds `CAP_DAC_READ_SEARCH` in its effective set,
/// from /proc/self/status. `None` when that cannot be read.
pub(in crate::fsal::local) fn holds_dac_read_search() -> Option<bool> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    dac_read_search_in(hex.trim())
}

/// Whether the capability set `hex` (as /proc shows CapEff) has
/// `CAP_DAC_READ_SEARCH`.
pub(in crate::fsal::local) fn dac_read_search_in(hex: &str) -> Option<bool> {
    const CAP_DAC_READ_SEARCH: u32 = 2; // linux/capability.h
    let effective = u64::from_str_radix(hex, 16).ok()?;
    Some(effective & (1 << CAP_DAC_READ_SEARCH) != 0)
}

/// Whether this process is in the initial user namespace. `None` when
/// /proc/self/uid_map cannot be read.
pub(in crate::fsal::local) fn in_initial_user_namespace() -> Option<bool> {
    let map = fs::read_to_string("/proc/self/uid_map").ok()?;
    Some(is_initial_uid_map(&map))
}

/// Whether `map` (as /proc/self/uid_map shows it) is the identity over the
/// whole range, which only the initial user namespace has.
pub(in crate::fsal::local) fn is_initial_uid_map(map: &str) -> bool {
    let fields: Vec<&str> = map.split_whitespace().collect();
    fields == ["0", "0", "4294967295"]
}

/// What an EPERM from `open_by_handle_at` means, given whether the process
/// holds `CAP_DAC_READ_SEARCH` and whether it is in the initial user
/// namespace (`None`: could not be read).
pub(in crate::fsal::local) fn eperm_cause(
    holds: Option<bool>,
    initial: Option<bool>,
) -> &'static str {
    match (holds, initial) {
        (Some(true), Some(false)) => {
            "The process holds CAP_DAC_READ_SEARCH, but inside a user namespace \
             (as rootless Docker or Podman give): the kernel honours it for \
             open_by_handle_at only in the initial user namespace. Run the server \
             in the initial user namespace."
        }
        (Some(true), Some(true)) => {
            "The process holds CAP_DAC_READ_SEARCH in the initial user namespace, \
             so something else refuses the call: a seccomp profile or a security \
             module."
        }
        _ => {
            "The process lacks the capability CAP_DAC_READ_SEARCH, which opening \
             a file by its kernel handle needs. Give it to the server (Kubernetes: \
             securityContext.capabilities.add: [DAC_READ_SEARCH]; Docker: \
             --cap-add DAC_READ_SEARCH)."
        }
    }
}

/// Why `step` failed with `error` for the export root at `root`, whose
/// descriptor is `fd`, in words.
pub(in crate::fsal::local) fn explain(
    root: &Path,
    fd: BorrowedFd<'_>,
    step: &str,
    error: &io::Error,
) -> String {
    let tail = and_then();
    if error.raw_os_error() == Some(libc::EPERM) {
        let cause = eperm_cause(holds_dac_read_search(), in_initial_user_namespace());
        return format!(
            "The export {} cannot be served: {step} failed: {error}. {cause}{tail}",
            root.display()
        );
    }
    explain_on(root, step, error, filesystem_of(fd))
}

/// [`explain`] for a failure other than `EPERM`, on `filesystem`, which is
/// or is not one known to give out and decode handles.
pub(in crate::fsal::local) fn explain_on(
    root: &Path,
    step: &str,
    error: &io::Error,
    (filesystem, works): (String, bool),
) -> String {
    let tail = and_then();
    if works {
        format!(
            "The export {} cannot be served: {step} failed: {error}, on {filesystem}, \
             a filesystem that gives out and decodes kernel file handles.{tail}",
            root.display()
        )
    } else if filesystem.starts_with("a filesystem with magic") {
        format!(
            "The export {} cannot be served: {step} failed: {error}. It is on {filesystem}, \
             not one known to give out and decode kernel file handles; they are known to \
             work on ext4, XFS, btrfs and tmpfs, and not on a container's overlayfs.{tail}",
            root.display()
        )
    } else {
        format!(
            "The export {} cannot be served: {step} failed: {error}. It is on \
             {filesystem}, which cannot give out or decode kernel file handles; put the \
             export on a filesystem that does (ext4, XFS, btrfs, tmpfs), not on a \
             container's overlayfs.{tail}",
            root.display()
        )
    }
}

/// What to say when the kernel's handle of the export root, of `length`
/// bytes, does not fit in a handle a client can hold.
pub(in crate::fsal::local) fn too_long(
    root: &Path,
    fd: BorrowedFd<'_>,
    length: usize,
    most: usize,
) -> String {
    let (filesystem, _) = filesystem_of(fd);
    format!(
        "The export {} cannot be served: {filesystem} gives it a kernel file handle of \
         {length} bytes, and at most {most} fit in the 64 bytes a file handle may have in \
         every protocol the server serves (NFSv3's limit, RFC 1813), \
         file handle, with the export's uid, the format version, the handle type and, \
         when handles are signed, the signature.{}",
        root.display(),
        and_then()
    )
}

/// What to say when the root, opened by its own handle, is another object.
pub(in crate::fsal::local) fn another_object(root: &Path) -> String {
    format!(
        "The export {} cannot be served: the kernel handle of its root opened another \
         object.{}",
        root.display(),
        and_then()
    )
}
