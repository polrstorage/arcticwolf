// The kernel's file handles
//
// `name_to_handle_at(2)` names the object a descriptor holds by the
// kernel's handle for it, and `open_by_handle_at(2)` opens the object a
// handle names, on the filesystem of a descriptor given, as Linux nfsd and
// NFS-Ganesha's VFS backend do. The two calls, and the `unsafe` they take,
// are here and nowhere else; the scheme that makes the handles a client
// holds out of them is `super::kernel`.

use std::ffi::{c_int, c_uint};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use rustix::fs::OFlags;

/// The most bytes a kernel handle has (`MAX_HANDLE_SZ`, linux/exportfs.h).
const MAX_HANDLE_SZ: usize = libc::MAX_HANDLE_SZ as usize;

/// `struct file_handle` (linux/fcntl.h) with room for the largest handle
/// the kernel hands out: the kernel reads and writes `f_handle` past the
/// header `libc::file_handle` declares, so the pointer passed to it is
/// derived from this whole struct, never from a header field.
#[repr(C)]
struct RawHandle {
    handle_bytes: c_uint,
    handle_type: c_int,
    f_handle: [u8; MAX_HANDLE_SZ],
}

// The layout the kernel expects: the header of `libc::file_handle`, then
// the bytes of the handle right after it.
const _: () = {
    assert!(offset_of!(RawHandle, handle_bytes) == offset_of!(libc::file_handle, handle_bytes));
    assert!(offset_of!(RawHandle, handle_type) == offset_of!(libc::file_handle, handle_type));
    assert!(offset_of!(RawHandle, f_handle) == size_of::<libc::file_handle>());
};

impl RawHandle {
    fn empty() -> Self {
        Self {
            handle_bytes: MAX_HANDLE_SZ as c_uint,
            handle_type: 0,
            f_handle: [0; MAX_HANDLE_SZ],
        }
    }

    fn as_mut_ptr(&mut self) -> *mut libc::file_handle {
        std::ptr::from_mut(self).cast()
    }
}

/// A kernel file handle, as `name_to_handle_at(2)` gave it: its type and
/// its bytes. Opaque: only the filesystem that made it knows what the
/// bytes say, and only `open_by_handle_at(2)` on that filesystem reads
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::fsal::local) struct KernelFh {
    pub(in crate::fsal::local) handle_type: i32,
    pub(in crate::fsal::local) bytes: Vec<u8>,
}

/// The kernel's handle of the object `fd` holds, itself (`AT_EMPTY_PATH`
/// with no `AT_SYMLINK_FOLLOW`: a symbolic link held with `O_PATH` is
/// named as the link), and the id of the mount `fd` reaches it through.
pub(in crate::fsal::local) fn name_to_handle(fd: BorrowedFd<'_>) -> io::Result<(KernelFh, i32)> {
    let mut raw = RawHandle::empty();
    let mut mount_id: c_int = 0;
    // SAFETY: the path is a NUL-terminated (empty) string; the handle
    // pointer covers the whole struct, whose `handle_bytes` says how much
    // room follows the header; `mount_id` is a valid c_int to write; `fd`
    // is open for the length of the call.
    let rc = unsafe {
        libc::name_to_handle_at(
            fd.as_raw_fd(),
            c"".as_ptr(),
            raw.as_mut_ptr(),
            &mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = usize::try_from(raw.handle_bytes)
        .ok()
        .and_then(|length| raw.f_handle.get(..length))
        .ok_or_else(|| io::Error::other("the kernel gave a handle longer than MAX_HANDLE_SZ"))?;
    let fh = KernelFh {
        handle_type: raw.handle_type,
        bytes: bytes.to_vec(),
    };
    Ok((fh, mount_id))
}

/// The object `fh` names, opened with `flags` on the filesystem of the
/// descriptor `mount`, which must not be an `O_PATH` one (`fs/fhandle.c`
/// takes it with `fdget`, which refuses those). Fails with `ESTALE` when
/// the object is gone, and `EPERM` without `CAP_DAC_READ_SEARCH`.
pub(in crate::fsal::local) fn open_by_handle(
    mount: BorrowedFd<'_>,
    fh: &KernelFh,
    flags: OFlags,
) -> io::Result<OwnedFd> {
    let mut raw = RawHandle::empty();
    raw.f_handle
        .get_mut(..fh.bytes.len())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .copy_from_slice(&fh.bytes);
    raw.handle_bytes = c_uint::try_from(fh.bytes.len())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    raw.handle_type = fh.handle_type;
    let flags =
        c_int::try_from(flags.bits()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // Test builds only: never while a child of the test binary is between
    // fork and exec, holding what a test has closed (`crate::test_children`).
    #[cfg(test)]
    let _no_child_starting = crate::test_children::no_child_is_starting();
    // SAFETY: the handle pointer covers the whole struct, whose
    // `handle_bytes` is at most the room after the header; `mount` is
    // open for the length of the call.
    let fd = unsafe { libc::open_by_handle_at(mount.as_raw_fd(), raw.as_mut_ptr(), flags) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by the kernel and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
