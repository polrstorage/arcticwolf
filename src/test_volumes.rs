//! Real filesystems on loop devices, for the tests that need one
//!
//! A test that makes a volume runs its body in a child process of its own
//! mount namespace ([`volume_test`]), and attaches
//! its images with autoclear set ([`Loop`]). Why both:
//!
//! - An unmount is refused as busy while any process holds a descriptor
//!   on the filesystem. Every process the test binary forks holds a copy
//!   of all of the binary's descriptors from the fork until it execs, its
//!   close-on-exec ones too; the tests run in threads, and several fork
//!   (`mkfs`, `mount`, the children of `test_environment`). A volume test
//!   closing its last descriptor and unmounting while another thread's
//!   child has not exec'ed yet met "target is busy" (seen, always on the
//!   short FAT test). In a child of its own, the test is the only thread:
//!   nothing else forks while it holds a descriptor, and no other test's
//!   child ever holds one, the volume being opened in no other process.
//! - The mounts are made in the child's namespace, private, so they never
//!   reach another namespace, and go with it: when the child ends, by a
//!   panic, an abort or a kill (it is killed when the test that started it
//!   goes), the namespace and its mounts go, and with them the last user
//!   of each loop device, which the kernel then detaches by itself
//!   (`LO_FLAGS_AUTOCLEAR`, set at attach: `mount -o loop` sets it too).
//!   Nothing is left on the host, whatever becomes of the test.
//! - The child is started by `unshare(1)` and `setpriv(1)`, which make
//!   the namespace and the death signal after they have exec'ed, so the
//!   test binary starts it with `posix_spawn` (no `pre_exec`): the copy of
//!   the binary's descriptors a new process holds until it execs lives
//!   for microseconds, not for the fork of a large process and a copy of
//!   its mount namespace. Done in `pre_exec`, that window was wide enough
//!   for another thread's test, which closes a file, removes it and
//!   expects its handle to be stale, to find it still held (seen twice in
//!   31 runs).

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A test whose body runs in a child of its own mount namespace (see the
/// top of this file): `volume_test! { /// docs  fn name() { body } }`,
/// an [`alone_test`](crate::test_children::alone_test) set up with
/// `Setup::MountNamespace`.
macro_rules! volume_test {
    ($(#[$($attr:tt)*])* fn $name:ident() $body:block) => {
        $crate::test_children::alone_test! {
            $crate::test_children::Setup::MountNamespace,
            $(#[$($attr)*])*
            fn $name(_) $body
        }
    };
}
pub(crate) use volume_test;

/// A loop device with an image attached, for as long as it lives: the
/// device is had from the kernel (`LOOP_CTL_GET_FREE` on
/// `/dev/loop-control`), its node made when the container's `/dev` does
/// not have it (block, major 7), and the image attached with autoclear
/// set (`LOOP_CONFIGURE`): the kernel detaches it when its last user goes,
/// this descriptor or a mount, however the process ends.
pub(crate) struct Loop {
    pub(crate) node: PathBuf,
    /// What keeps the device attached between an unmount and a mount.
    _device: fs::File,
}

impl Loop {
    const CONFIGURE: libc::Ioctl = 0x4c0a;
    const CTL_GET_FREE: libc::Ioctl = 0x4c82;
    const LO_FLAGS_AUTOCLEAR: u32 = 4;

    fn attach(image: &Path) -> Self {
        let rw = || {
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true);
            options
        };
        let control = rw().open("/dev/loop-control").unwrap_or_else(|e| {
            panic!("/dev/loop-control: {e}: the kernel has no loop driver here")
        });
        let image = rw()
            .open(image)
            .unwrap_or_else(|e| panic!("{}: {e}", image.display()));
        // `struct loop_config`: the image's descriptor, a block size (0:
        // the default), then `struct loop_info64`, whose `lo_flags` is at
        // byte 52 of it; 304 bytes in all.
        let mut config = [0u8; 304];
        config[..4].copy_from_slice(&u32::try_from(image.as_raw_fd()).unwrap().to_ne_bytes());
        config[60..64].copy_from_slice(&Self::LO_FLAGS_AUTOCLEAR.to_ne_bytes());
        // Another process can take the number between asking and
        // attaching: ask again.
        for _ in 0..64 {
            // SAFETY: a request with no argument, on an open descriptor.
            let number = unsafe { libc::ioctl(control.as_raw_fd(), Self::CTL_GET_FREE) };
            assert!(
                number >= 0,
                "LOOP_CTL_GET_FREE: {}",
                io::Error::last_os_error()
            );
            let node = PathBuf::from(format!("/dev/loop{number}"));
            match rustix::fs::mknodat(
                rustix::fs::CWD,
                &node,
                rustix::fs::FileType::BlockDevice,
                rustix::fs::Mode::from_raw_mode(0o660),
                rustix::fs::makedev(7, u32::try_from(number).unwrap()),
            ) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => panic!("mknod {}: {e}", node.display()),
            }
            let device = rw()
                .open(&node)
                .unwrap_or_else(|e| panic!("{}: {e}", node.display()));
            // SAFETY: LOOP_CONFIGURE reads a `struct loop_config` (304
            // bytes) through its pointer; both descriptors are open.
            let rc = unsafe { libc::ioctl(device.as_raw_fd(), Self::CONFIGURE, config.as_ptr()) };
            if rc == 0 {
                return Self {
                    node,
                    _device: device,
                };
            }
            let error = io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EBUSY),
                "LOOP_CONFIGURE {} (Linux 5.8 and later): {error}",
                node.display()
            );
        }
        panic!("no free loop device stayed free long enough to attach to");
    }
}

/// A filesystem image on a loop device of its own, mounted at a
/// directory, for as long as it lives. Made with the tools of the
/// filesystem's own project (`mkfs.ext4`, `mkfs.xfs`, `mkfs.btrfs`,
/// `mkfs.vfat`), which the test environment installs (Earthfile
/// `test-env`). Only in a test's own mount namespace (see the top of this
/// file).
pub(crate) struct Volume {
    kind: &'static str,
    image: PathBuf,
    pub(crate) at: PathBuf,
    mounted: bool,
    pub(crate) device: Loop,
}

impl Volume {
    fn run(command: &mut Command) -> String {
        let out = command
            .output()
            .unwrap_or_else(|e| panic!("{command:?}: {e} (is it installed?)"));
        assert!(
            out.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A fresh `kind` filesystem in `dir`, named `name`, mounted.
    pub(crate) fn make(kind: &'static str, dir: &Path, name: &str) -> Self {
        assert_eq!(
            crate::test_children::alone_as(),
            Some(crate::test_children::Setup::MountNamespace),
            "a volume is made only in a test's own mount namespace (a `volume_test!`)"
        );
        let image = dir.join(format!("{name}.img"));
        // Sparse: what mkfs writes is all it takes. XFS wants 300 MiB.
        fs::File::create(&image)
            .unwrap()
            .set_len(320 << 20)
            .unwrap();
        let quiet: &[&str] = match kind {
            "ext4" => &["-q", "-F"],
            "vfat" => &[],
            _ => &["-q", "-f"],
        };
        Self::run(Command::new(format!("mkfs.{kind}")).args(quiet).arg(&image));
        Self::of(kind, image, dir.join(name))
    }

    /// `image`, a `kind` filesystem, attached and mounted at `at`.
    fn of(kind: &'static str, image: PathBuf, at: PathBuf) -> Self {
        fs::create_dir(&at).unwrap();
        let device = Loop::attach(&image);
        let mut volume = Self {
            kind,
            image,
            at,
            mounted: false,
            device,
        };
        volume.mount();
        volume
    }

    /// A block-level copy of this volume's image, as `name` in `dir`,
    /// attached and mounted.
    pub(crate) fn copy(&self, dir: &Path, name: &str) -> Self {
        let image = dir.join(format!("{name}.img"));
        Self::run(
            Command::new("cp")
                .arg("--sparse=always")
                .arg(&self.image)
                .arg(&image),
        );
        Self::of(self.kind, image, dir.join(name))
    }

    pub(crate) fn mount(&mut self) {
        Self::run(
            Command::new("mount")
                .args(["-t", self.kind])
                .arg(&self.device.node)
                .arg(&self.at),
        );
        self.mounted = true;
    }

    pub(crate) fn unmount(&mut self) {
        Self::run(Command::new("umount").arg(&self.at));
        self.mounted = false;
    }

    /// The UUID `blkid` reads from the image.
    pub(crate) fn blkid(&self) -> String {
        Self::run(
            Command::new("blkid")
                .args(["-s", "UUID", "-o", "value"])
                .arg(&self.image),
        )
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        // Unmounted here, where nothing else holds the filesystem; were it
        // not, the namespace takes the mount when the process ends. The
        // device detaches when the mount and its descriptor are gone.
        if self.mounted {
            let _ = Command::new("umount").arg(&self.at).status();
        }
    }
}

/// A directory held as the scheme holds an export root
/// (`O_RDONLY | O_DIRECTORY`, not `O_PATH`): what the identity calls are
/// asked through. An `O_PATH` descriptor cannot be asked an `ioctl`
/// (EBADF), so a test asking through one would see less than the scheme.
pub(crate) fn held_as_a_root(path: &Path) -> std::os::fd::OwnedFd {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// What this kernel gives as the UUID, whole, of the filesystem `path` is
/// on, asked as the scheme asks (`FS_IOC_GETFSUUID` through
/// [`held_as_a_root`]): `None` where the kernel has no such call (ENOTTY:
/// before 6.9, or a filesystem that sets no UUID). Any other failure fails
/// the test.
pub(crate) fn whole_uuid(path: &Path) -> Option<[u8; 16]> {
    const FS_IOC_GETFSUUID: libc::Ioctl = 0x8011_1500;
    let held = held_as_a_root(path);
    // `struct fsuuid2 { __u8 len; __u8 uuid[16]; }`
    let mut answer = [0u8; 17];
    // SAFETY: FS_IOC_GETFSUUID writes a 17-byte `struct fsuuid2` through
    // its pointer; the descriptor is open.
    let rc = unsafe { libc::ioctl(held.as_raw_fd(), FS_IOC_GETFSUUID, answer.as_mut_ptr()) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ENOTTY),
            "FS_IOC_GETFSUUID: {error}"
        );
        return None;
    }
    assert_eq!(answer[0], 16, "FS_IOC_GETFSUUID gave {} bytes", answer[0]);
    Some(answer[1..].try_into().unwrap())
}

/// The text the scheme shows for the identity of the tmpfs `path` is on,
/// derived from what this kernel answers: the `statvfs` `f_fsid` (the
/// identity, 8 bytes), and, where the kernel gives the UUID whole, that
/// UUID, whose fold has to be the `f_fsid` (as `uuid_to_fsid` makes it).
pub(crate) fn tmpfs_shown(path: &Path) -> String {
    let fsid = rustix::fs::statvfs(path).unwrap().f_fsid;
    match whole_uuid(path) {
        None => format!("{fsid:016x} (statvfs f_fsid)"),
        Some(uuid) => {
            let half = |at: usize| u64::from_le_bytes(uuid[at..at + 8].try_into().unwrap());
            assert_eq!(half(0) ^ half(8), fsid, "the fold of {uuid:02x?}");
            let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
            format!(
                "{fsid:016x} (statvfs f_fsid; the fold of UUID {}-{}-{}-{}-{})",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where a volume would be made, refused: the panic `Volume::make`
    /// gives, or `None` if it made one.
    fn refused_here() -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let made = std::panic::catch_unwind(|| Volume::make("ext4", dir.path(), "refused"));
        made.err()
            .map(|panic| panic.downcast_ref::<String>().cloned().unwrap_or_default())
    }

    /// In the process all the tests share, no volume is made.
    #[test]
    fn no_volume_is_made_in_the_shared_process() {
        let said = refused_here().expect("a volume was made in the shared process");
        assert!(said.contains("own mount namespace"), "{said}");
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// Alone in a child, but in the mount namespace of the test binary (and
    /// with no death signal): no volume is made there either.
    fn no_volume_is_made_alone_in_the_shared_mount_namespace(_alone) {
        let said = refused_here().expect("a volume was made in the shared mount namespace");
        assert!(said.contains("own mount namespace"), "{said}");
    }
    }
}
