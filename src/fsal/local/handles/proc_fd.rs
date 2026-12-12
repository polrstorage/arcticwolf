// What can only be done to an object held through /proc/self/fd
//
// Everything the backend does to an object it holds goes through the
// descriptor, with a call that takes one (`fstat`, `fchownat`,
// `readlinkat`, `fstatvfs`, and the `*at` calls on the entries of a
// directory). Four things have no such call for an `O_PATH` descriptor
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
use std::path::PathBuf;

use rustix::fs::{AtFlags, CWD};

use super::Pinned;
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
        name.as_str(),
        AtFlags::SYMLINK_FOLLOW,
    )?;
    Ok(())
}
