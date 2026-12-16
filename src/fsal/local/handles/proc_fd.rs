// What can only be done to an object held through /proc/self/fd
//
// Everything the backend does to an object it holds goes through the
// descriptor, with a call that takes one (`fstat`, `fchownat`,
// `readlinkat`, `fstatvfs`, and the `*at` calls on the entries of a
// directory). Five things have no such call for an `O_PATH` descriptor
// to a process without `CAP_DAC_READ_SEARCH`, on every kernel the backend
// serves:
//
// - opening the object again to read or write it: `open(2)` on `O_PATH`
//   says the descriptor itself cannot be read or written, and `openat`
//   with an empty path does not exist (`open_by_handle_at` does it, with
//   the capability);
// - setting its mode: `fchmod(2)` refuses an `O_PATH` descriptor, and
//   `fchmodat(2)` takes `AT_EMPTY_PATH` only from Linux 6.6 on;
// - giving it a second name: `linkat(2)` with `AT_EMPTY_PATH` needs
//   `CAP_DAC_READ_SEARCH` (`link(2)`);
// - setting its times: `utimensat(2)` takes `AT_EMPTY_PATH` only from
//   Linux 5.8 on (fs/utimes.c, `do_utimes_path`).
//
// - reading its access ACL (`access_acl`), which the permission gate
//   judges by as the kernel does: `fgetxattr(2)` refuses an `O_PATH`
//   descriptor (EBADF), and `getxattrat(2)`, which takes `AT_EMPTY_PATH`,
//   is Linux 6.13 on.
//
// For those, and for nothing else, the object is reached by the path
// `/proc/self/fd/N` of its descriptor. One more reads that entry itself
// (`name`): what the kernel calls the object, asked only to explain a
// link refused (`apparmor`). The kernel does not walk that path
// like another: it goes straight to the object the descriptor holds, and
// stops there even when that is a symbolic link. Those paths mean
// something only while the descriptor is open, so each is used inside the
// function that is given the object held.
//
// They are all here, so that a backend with the capability and the
// kernel's file handles can replace them in one place. The startup check
// (`check`) stays as long as any of them does.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD};
use rustix::io::Errno;

use super::Pinned;
use crate::fsal::access::Acl;
use crate::fsal::name::EntryName;

/// The path of the object `held` holds, for the three calls below.
fn path_of(held: &Pinned) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", held.fd().as_raw_fd()))
}

/// Make sure the path of an object held leads to that object, and opens
/// it: that `/proc` is mounted here and its `fd` entries lead where they
/// say. Opening a file for I/O, setting a mode or times and making a hard
/// link rest on it. `held` is a directory (an export root), opened to be
/// read as a file is opened again for I/O. Asked once a thread of this
/// process has acted as a client and is itself again
/// (`as_caller::check`): the process is no longer dumpable then, and its
/// `/proc` entries are root's, which must not shut it out of them.
pub(super) fn check(held: &Pinned) -> io::Result<()> {
    let path = path_of(held);
    let reached = fs::File::open(&path)?.metadata()?;
    let meta = held.meta();
    if (reached.dev(), reached.ino()) != (meta.dev(), meta.ino()) {
        return Err(io::Error::other(format!(
            "{:?} is not the object it was opened for",
            path
        )));
    }
    Ok(())
}

/// What a regular file is opened for (`open_files::OpenFiles::open`,
/// `calls::open_regular`): to be read, or to be read and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::fsal::local) enum Access {
    Read,
    Write,
}

/// Open the regular file `held` holds for reading, or for reading and
/// writing (a descriptor kept open for a file serves its readers too).
/// Nothing but a regular file, which the caller has made sure of, is
/// opened this way: anything else could block (a FIFO) or act (a device).
pub(super) fn reopen(held: &Pinned, access: Access) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    if access == Access::Write {
        options.write(true);
    }
    options.open(path_of(held))
}

/// Set the mode of the object `held` holds, which is no symbolic link.
pub(super) fn set_mode(held: &Pinned, mode: u32) -> io::Result<()> {
    fs::set_permissions(path_of(held), fs::Permissions::from_mode(mode))
}

/// Set the times of the object `held` holds to `times`, a symbolic link's
/// own included: the magic link `/proc/self/fd/N` is followed to the
/// object, and no further, so a link held is the link whose times are set,
/// and what it points at keeps its own (seen on Linux 6.8 and 7.0, and
/// what `times_are_set_on_the_object_itself_and_never_through_a_link`
/// holds). No `AT_SYMLINK_NOFOLLOW`: that would stop at the magic link
/// itself.
pub(super) fn set_times(held: &Pinned, times: &rustix::fs::Timestamps) -> io::Result<()> {
    rustix::fs::utimensat(CWD, path_of(held).as_path(), times, AtFlags::empty())?;
    Ok(())
}

/// The access ACL of the object `held` holds, read as the kernel judges by
/// it ([`access_acl_at`]): what the permission gate reads, each time the
/// rule asks for it, never kept.
pub(in crate::fsal::local) fn access_acl(held: &Pinned) -> io::Result<Option<Acl>> {
    #[cfg(test)]
    reads::count(held.id());
    access_acl_at(&path_of(held))
}

/// The access ACL of what `path` leads to (`system.posix_acl_access`):
/// `Ok(None)` where the system call answers ENODATA (none set) or
/// EOPNOTSUPP (a filesystem without ACLs, a symbolic link; asked anew
/// each time, never remembered, so that a remount or another filesystem
/// below an export's root is answered for itself), and those two alone.
/// A value [`Acl::from_xattr`] refuses fails, as does any other error.
/// The value is read into room for 32 entries, and where that is too
/// little (ERANGE) its size is asked and it is read once more.
fn access_acl_at(path: &Path) -> io::Result<Option<Acl>> {
    const NAME: &str = "system.posix_acl_access";
    let mut room = [0u8; 4 + 8 * 32];
    let read = match rustix::fs::getxattr(path, NAME, &mut room[..]) {
        Err(errno) if errno == Errno::RANGE => {
            let Some(size) = none_or(rustix::fs::getxattr(path, NAME, &mut [0u8; 0][..]))? else {
                return Ok(None);
            };
            let mut value = vec![0u8; size];
            let Some(read) = none_or(rustix::fs::getxattr(path, NAME, &mut value[..]))? else {
                return Ok(None);
            };
            value.truncate(read);
            return parsed(&value);
        }
        read => none_or(read)?,
    };
    match read {
        Some(read) => parsed(room.get(..read).unwrap_or_default()),
        None => Ok(None),
    }
}

/// What a read of the ACL's value came to: its length, `None` for the two
/// answers that say the object has no ACL (ENODATA, EOPNOTSUPP), and any
/// other error as it is.
fn none_or(read: rustix::io::Result<usize>) -> io::Result<Option<usize>> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(errno) if errno == Errno::NODATA || errno == Errno::OPNOTSUPP => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

/// The ACL `value` holds: one that is no ACL the kernel would hold fails
/// (`InvalidData`), and is never taken for none.
fn parsed(value: &[u8]) -> io::Result<Option<Acl>> {
    Acl::from_xattr(value).map_err(|bad| io::Error::new(io::ErrorKind::InvalidData, bad))
}

/// For tests: how many times the ACL of each object was read, so that a
/// test can count the reads of its own objects, whatever other tests do.
#[cfg(test)]
pub(in crate::fsal::local) mod reads {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Mutex;

    use super::super::ObjectId;

    static READS: Mutex<BTreeMap<(u64, u64), usize>> = Mutex::new(BTreeMap::new());

    pub(in crate::fsal::local) fn count(id: ObjectId) {
        *READS.lock().unwrap().entry((id.dev, id.ino)).or_default() += 1;
    }

    /// How many times the ACL of what is at `path` (not through a link)
    /// has been read.
    pub(in crate::fsal::local) fn of(path: &std::path::Path) -> usize {
        let meta = std::fs::symlink_metadata(path).unwrap();
        let key = (meta.dev(), meta.ino());
        READS.lock().unwrap().get(&key).copied().unwrap_or(0)
    }
}

/// What the kernel says is the path of the object `held` holds: "/" for a
/// file opened by its handle that has no path to the root (`apparmor`).
pub(super) fn name(held: &Pinned) -> io::Result<PathBuf> {
    fs::read_link(path_of(held))
}

/// Give the object `held` holds the second name `name` in the directory
/// `dir` holds. `AT_SYMLINK_FOLLOW` takes the kernel from the path to the
/// object held, and no further: a symbolic link gets the name itself, not
/// what it points at.
pub(super) fn link(held: &Pinned, dir: &Pinned, name: &EntryName) -> io::Result<()> {
    rustix::fs::linkat(
        CWD,
        path_of(held).as_path(),
        dir.fd(),
        name.as_bytes(),
        AtFlags::SYMLINK_FOLLOW,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the system call's ENODATA and EOPNOTSUPP are "no ACL"; any
    /// other error is one, a value refused too, and the request that
    /// asked fails with it.
    #[test]
    fn only_enodata_and_eopnotsupp_say_there_is_no_acl() {
        assert_eq!(none_or(Ok(12)).unwrap(), Some(12));
        assert_eq!(none_or(Err(Errno::NODATA)).unwrap(), None);
        assert_eq!(none_or(Err(Errno::OPNOTSUPP)).unwrap(), None);
        for errno in [Errno::IO, Errno::ACCESS, Errno::RANGE, Errno::NOENT] {
            let failed = none_or(Err(errno)).unwrap_err();
            assert_eq!(failed.raw_os_error(), Some(errno.raw_os_error()));
        }
        let bad = parsed(&[1, 0, 0, 0]).unwrap_err();
        assert_eq!(bad.kind(), io::ErrorKind::InvalidData, "a value refused");
    }

    crate::test_volumes::volume_test! {
    /// On a filesystem without ACLs (ramfs) the read answers none, asked
    /// anew each time; on one with them (the tests' tmpfs) a file with
    /// none has none, and an ACL set is read back, whatever its size
    /// (more entries than the first read has room for: read again).
    fn an_acl_is_read_where_there_is_one_and_none_where_there_cannot_be() {
        let base = tempfile::TempDir::new().unwrap();
        let ramfs = base.path().join("ramfs");
        std::fs::create_dir(&ramfs).unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "ramfs", "none"])
            .arg(&ramfs)
            .status()
            .unwrap();
        assert!(mounted.success());
        std::fs::write(ramfs.join("file"), b"").unwrap();
        for _ in 0..2 {
            assert_eq!(access_acl_at(&ramfs.join("file")).unwrap(), None);
        }
        let file = base.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(access_acl_at(&file).unwrap(), None);
        let mut value = 2u32.to_le_bytes().to_vec();
        let named = (0..40u32).map(|id| (2u16, 4u16, 5000 + id));
        let ends = [(4, 4, u32::MAX), (0x10, 4, u32::MAX), (0x20, 0, u32::MAX)];
        let entries = [(1u16, 7u16, u32::MAX)].into_iter().chain(named).chain(ends);
        for (tag, perm, id) in entries {
            value.extend_from_slice(&tag.to_le_bytes());
            value.extend_from_slice(&perm.to_le_bytes());
            value.extend_from_slice(&id.to_le_bytes());
        }
        let flags = rustix::fs::XattrFlags::empty();
        rustix::fs::setxattr(&file, "system.posix_acl_access", &value, flags).unwrap();
        let read = access_acl_at(&file).unwrap();
        assert_eq!(read, Acl::from_xattr(&value).unwrap());
    }
    }
}
