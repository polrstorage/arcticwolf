//! Kernel file handles (`name_to_handle_at(2)`, `open_by_handle_at(2)`) in
//! test builds only: whether they work where a test puts an export, and
//! when not, why, in words.
//!
//! Every export a test builds goes through [`ensure_kernel_handles`] (see
//! `LocalFilesystem::new`), so a test that puts its export on a filesystem
//! that cannot decode handles, or runs without the capability, fails there
//! and says so. `test_environment.rs` checks the same in more detail.
//! Compiled only with `cfg(test)` or the `test-util` feature: nothing here
//! is in the shipping build.

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// How the tests are meant to be run, for every message here.
pub(crate) const HOW_TO_RUN: &str = "Run the tests with `make test` (or `make verify`, \
     `make mutants`): they execute in a privileged Earthly RUN (`RUN --privileged`, \
     `earthly -P`) whose test binaries get a TMPDIR on a tmpfs, where \
     tempfile::TempDir puts every export (see TEST_RUN_NOTE in the Earthfile).";

/// `struct file_handle` (linux/fcntl.h) with room for the largest handle
/// the kernel hands out: the kernel reads and writes `f_handle` past the
/// header `libc::file_handle` declares, so the pointer passed to it is
/// derived from this whole struct, never from a header field.
#[repr(C)]
pub(crate) struct KernelHandle {
    handle_bytes: libc::c_uint,
    handle_type: libc::c_int,
    f_handle: [u8; libc::MAX_HANDLE_SZ as usize],
}

// The layout the kernel expects: the header of `libc::file_handle`, then
// the bytes of the handle right after it.
const _: () = {
    assert!(offset_of!(KernelHandle, handle_bytes) == offset_of!(libc::file_handle, handle_bytes));
    assert!(offset_of!(KernelHandle, handle_type) == offset_of!(libc::file_handle, handle_type));
    assert!(offset_of!(KernelHandle, f_handle) == size_of::<libc::file_handle>());
};

impl KernelHandle {
    fn as_mut_ptr(&mut self) -> *mut libc::file_handle {
        std::ptr::from_mut(self).cast()
    }

    /// The handle of what `path` names (a final symbolic link is not
    /// followed).
    pub(crate) fn of(path: &Path) -> io::Result<Self> {
        let mut handle = KernelHandle {
            handle_bytes: libc::MAX_HANDLE_SZ as libc::c_uint,
            handle_type: 0,
            f_handle: [0; libc::MAX_HANDLE_SZ as usize],
        };
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let mut mount_id: libc::c_int = 0;
        // SAFETY: `c_path` is a NUL-terminated string; the handle pointer
        // covers the whole struct, whose `handle_bytes` says how much room
        // follows the header; `mount_id` is a valid c_int to write.
        let rc = unsafe {
            libc::name_to_handle_at(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                handle.as_mut_ptr(),
                &mut mount_id,
                0,
            )
        };
        if rc == 0 {
            Ok(handle)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Opens what this handle names, on the filesystem `mount` is on.
    pub(crate) fn open(&mut self, mount: &fs::File) -> io::Result<fs::File> {
        // SAFETY: the handle pointer covers the whole struct, filled in by
        // `name_to_handle_at`; `mount` is an open descriptor.
        let fd = unsafe {
            libc::open_by_handle_at(
                mount.as_raw_fd(),
                self.as_mut_ptr(),
                // Read-only (O_RDONLY is 0), closed on exec.
                libc::O_CLOEXEC,
            )
        };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by the kernel and nothing else owns it.
        Ok(fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
}

/// The filesystem `path` is on, and whether it is one known to give out
/// and decode kernel handles.
fn filesystem_of(path: &Path) -> (String, bool) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return ("an unknown filesystem".to_string(), false);
    };
    // SAFETY: `statfs` is plain data; all zeroes is a valid value.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is NUL-terminated and `stat` is a valid statfs to fill.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        let err = io::Error::last_os_error();
        return (format!("an unknown filesystem (statfs: {err})"), false);
    }
    // f_type and the magic constants are i64, u32 or i32 depending on the
    // target: compare them all as i64.
    let magic = stat.f_type as i64;
    let known: [(i64, &str, bool); 5] = [
        (libc::TMPFS_MAGIC as i64, "tmpfs", true),
        (libc::EXT4_SUPER_MAGIC as i64, "ext4", true),
        (0x5846_5342, "xfs", true),
        (libc::BTRFS_SUPER_MAGIC as i64, "btrfs", true),
        (libc::OVERLAYFS_SUPER_MAGIC as i64, "overlayfs", false),
    ];
    match known.iter().find(|(m, _, _)| *m == magic) {
        Some((_, name, works)) => ((*name).to_string(), *works),
        None => (format!("a filesystem with magic {magic:#x}"), false),
    }
}

/// Whether this process holds `CAP_DAC_READ_SEARCH` in its effective set,
/// from /proc/self/status. `None` when that cannot be read.
pub(crate) fn holds_dac_read_search() -> Option<bool> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    dac_read_search_in(hex.trim())
}

/// Whether the capability set `hex` (as /proc shows CapEff) has
/// `CAP_DAC_READ_SEARCH`.
pub(crate) fn dac_read_search_in(hex: &str) -> Option<bool> {
    const CAP_DAC_READ_SEARCH: u32 = 2; // linux/capability.h
    let effective = u64::from_str_radix(hex, 16).ok()?;
    Some(effective & (1 << CAP_DAC_READ_SEARCH) != 0)
}

/// Whether this process is in the initial user namespace. `None` when
/// /proc/self/uid_map cannot be read.
pub(crate) fn in_initial_user_namespace() -> Option<bool> {
    let map = fs::read_to_string("/proc/self/uid_map").ok()?;
    Some(is_initial_uid_map(&map))
}

/// Whether `map` (as /proc/self/uid_map shows it) is the identity over the
/// whole range, which only the initial user namespace has.
pub(crate) fn is_initial_uid_map(map: &str) -> bool {
    let fields: Vec<&str> = map.split_whitespace().collect();
    fields == ["0", "0", "4294967295"]
}

/// Why `step` failed on `dir` with `err`, in words, ending with how the
/// tests are meant to be run.
pub(crate) fn explain(dir: &Path, step: &str, err: &io::Error) -> String {
    if err.raw_os_error() == Some(libc::EPERM) {
        let cause = eperm_cause(holds_dac_read_search(), in_initial_user_namespace());
        return format!("{step} failed: {err}. {cause} {HOW_TO_RUN}");
    }
    let (filesystem, works) = filesystem_of(dir);
    if works {
        format!(
            "{step} failed: {err}, in {} on {filesystem}, a filesystem that gives \
             out and decodes kernel file handles. {HOW_TO_RUN}",
            dir.display()
        )
    } else {
        format!(
            "{step} failed: {err}. {} is on {filesystem}, which cannot give out or \
             decode kernel file handles; an export in a test needs a tmpfs (or ext4) \
             and should be a tempfile::TempDir. {HOW_TO_RUN}",
            dir.display()
        )
    }
}

/// What an EPERM from `open_by_handle_at` means, given whether the process
/// holds `CAP_DAC_READ_SEARCH` and whether it is in the initial user
/// namespace (`None`: could not be read).
pub(crate) fn eperm_cause(holds: Option<bool>, initial: Option<bool>) -> &'static str {
    match (holds, initial) {
        (Some(true), Some(false)) => {
            "The process holds CAP_DAC_READ_SEARCH, but inside a user namespace \
                 (as rootless Docker or Podman give): the kernel honours it for \
                 open_by_handle_at only in the initial user namespace."
        }
        (Some(true), Some(true)) => {
            "The process holds CAP_DAC_READ_SEARCH in the initial user namespace, \
                 so something else refuses the call: a seccomp profile or a security \
                 module."
        }
        _ => {
            "The test process lacks the capability CAP_DAC_READ_SEARCH, which \
                 opening a file by its kernel handle needs."
        }
    }
}

/// Fails, with [`explain`], unless the directory `root` can be named by
/// its kernel handle and opened again by it.
pub(crate) fn ensure_kernel_handles(root: &Path) -> anyhow::Result<()> {
    let fail = |step: &str, err: io::Error| anyhow::anyhow!(explain(root, step, &err));
    let mut handle = KernelHandle::of(root).map_err(|err| fail("name_to_handle_at", err))?;
    let mount = fs::File::open(root).map_err(|err| fail("open", err))?;
    let opened = handle
        .open(&mount)
        .map_err(|err| fail("open_by_handle_at", err))?;
    let (got, want) = (opened.metadata()?, mount.metadata()?);
    if (got.dev(), got.ino()) != (want.dev(), want.ino()) {
        anyhow::bail!(
            "the kernel handle of {} opened another object. {HOW_TO_RUN}",
            root.display()
        );
    }
    Ok(())
}
