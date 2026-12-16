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
use std::os::fd::{AsRawFd, OwnedFd};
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

    pub(crate) fn attach(image: &Path) -> Self {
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
        Self::make_sized(kind, dir, name, 320, &[])
    }

    /// [`make`](Self::make), with `mkfs` given to the filesystem's `mkfs`
    /// besides.
    pub(crate) fn make_with(kind: &'static str, dir: &Path, name: &str, mkfs: &[&str]) -> Self {
        Self::make_sized(kind, dir, name, 320, mkfs)
    }

    /// [`make`](Self::make), on an image of `megabytes`.
    pub(crate) fn make_of(kind: &'static str, dir: &Path, name: &str, megabytes: u64) -> Self {
        Self::make_sized(kind, dir, name, megabytes, &[])
    }

    /// A fresh `kind` filesystem on an image of `megabytes` in `dir`, made
    /// with `mkfs` given to its `mkfs` besides, named `name`, mounted.
    fn make_sized(
        kind: &'static str,
        dir: &Path,
        name: &str,
        megabytes: u64,
        mkfs: &[&str],
    ) -> Self {
        assert_eq!(
            crate::test_children::alone_as(),
            Some(crate::test_children::Setup::MountNamespace),
            "a volume is made only in a test's own mount namespace (a `volume_test!`)"
        );
        let image = dir.join(format!("{name}.img"));
        // Sparse: what mkfs writes is all it takes. XFS wants 300 MiB.
        fs::File::create(&image)
            .unwrap()
            .set_len(megabytes << 20)
            .unwrap();
        let quiet: &[&str] = match kind {
            "ext4" => &["-q", "-F"],
            "vfat" => &[],
            _ => &["-q", "-f"],
        };
        Self::run(
            Command::new(format!("mkfs.{kind}"))
                .args(quiet)
                .args(mkfs)
                .arg(&image),
        );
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

    /// Mount it again with the mount options `options` (`-o`): it has to
    /// be unmounted ([`unmount`](Self::unmount)).
    pub(crate) fn mount_with(&mut self, options: &str) {
        Self::run(
            Command::new("mount")
                .args(["-t", self.kind, "-o", options])
                .arg(&self.device.node)
                .arg(&self.at),
        );
        self.mounted = true;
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

/// A filesystem on a device that can be made to lose what it has not yet
/// written, as a power cut loses it: an image on a loop device of its own
/// ([`Loop`]), under a device-mapper `flakey` target, mounted at a
/// directory. [`crash`](Self::crash) is the power cut: from that moment
/// the target drops every write, the filesystem is unmounted (what the
/// unmount writes is dropped too), and mounted again from a new target on
/// the same loop device, replaying its journal as after a crash. What a
/// test finds then is what had reached the device before the cut. This is
/// how xfstests tests fsync (`_flakey_drop_and_remount` in its
/// `common/dmflakey`), but for the new target: the kernel keeps a cache of
/// a block device's blocks, which the old target's still held what the
/// filesystem wrote and the device dropped (its superblock as a clean
/// unmount leaves it), and a mount read back from it now and then (seen
/// on ext4: "JBD2: Clearing recovery information on journal", and the
/// changes of the last synced operation gone). A new device starts with
/// none.
///
/// What it needs, besides what [`Volume`] does: the `dmsetup` program
/// (Earthfile `test-env`), and the kernel's `dm-flakey` module on the host
/// (the container's kernel is the host's), which the kernel loads by
/// itself when a table names the target, wherever the module is installed.
/// Where it is not, the test fails saying so ([`Flakey::make`]).
///
/// Unlike a loop device, a device-mapper device belongs to no process and
/// to no namespace: nothing takes it away when the test's child ends. So
/// it is removed on drop, the panic of a failed test included; and one a
/// killed child left behind is removed by the next test that makes one,
/// before it makes its own ([`sweep`](Self::sweep)). A target's name says
/// who made it ([`Owner`]: the process, its start time, its pid namespace,
/// and when), and its owner holds it open for as long as it lives (by a
/// descriptor, and by the mount). One is removed when nothing has it open
/// and its owner is gone: a process of this pid namespace that is not
/// there with that start time; or, the owner being in a pid namespace this
/// one cannot see into (another run's container on the same host), when
/// it was made more than a minute ago, which no live owner leaves open
/// nowhere but for the moment between making it and opening it. Removing
/// it lets the loop device under it go, which then detaches by itself
/// (`LO_FLAGS_AUTOCLEAR`).
pub(crate) struct Flakey {
    kind: &'static str,
    /// What the device-mapper names of its targets end with, after their
    /// owner ([`Owner::prefix`], taken anew for each target: a target says
    /// when it was made, not when its volume was).
    base: String,
    /// How many targets it has had: each power cut takes a new one.
    targets: u32,
    /// The device-mapper name of the target now.
    name: String,
    /// What holds the target now open, for as long as this lives: what
    /// tells a sweep that its owner is alive.
    held: Option<fs::File>,
    /// Where the nodes of its targets are made.
    dir: PathBuf,
    /// The node the filesystem is mounted from.
    node: PathBuf,
    /// The table that lets writes through (`allow`) and the one that drops
    /// them (`drop`).
    allow: String,
    drop: String,
    /// The loop device under it (`major:minor`) and its size in sectors,
    /// for the tables made later ([`slow_reads`](Self::slow_reads)).
    under: String,
    sectors: u64,
    pub(crate) at: PathBuf,
    mounted: bool,
    /// What takes its targets away should this process end without having
    /// done so.
    keeper: Keeper,
    /// Declared last: the loop device under the target, let go after it.
    _device: Loop,
}

/// What sees to the targets of a [`Flakey`] volume when the process that
/// made them ends without taking them away, however it ends: a test that
/// fails, a panic, a child killed with its parent (`setpriv --pdeathsig`),
/// a timeout that kills the whole test binary. A process of its own, in
/// a session of its own (a signal sent to the test's process group does
/// not reach it), which waits for the other end of a pipe to close: the
/// kernel closes it when the test's process is gone, whatever took it.
/// Then it resumes each target of the volume, unmounts the filesystem
/// (it shares the test's mount namespace, which lives on with it), and
/// removes the targets.
///
/// Why resume: a device left suspended blocks whoever has something to
/// write to it, as the unmount of its filesystem has, without end and
/// beyond the reach of any signal, and the first to do so is the dying
/// process itself, the last of its mount namespace. That is
/// how one killed test once kept a whole mutation run from ending (its
/// parent died of a mutant while it was between `dmsetup suspend` and
/// `resume`; the harness had it there then, see [`Flakey::load`]). The
/// harness no longer leaves a device suspended; this is for whatever
/// else may.
///
/// The end of the pipe this process holds is the lowest-numbered
/// descriptor the volume has, and its devices' descriptors are kept above
/// it ([`Keeper::above`]): a process that dies closes its descriptors in
/// the order of their numbers, so the keeper is told before the close of
/// a device can block.
struct Keeper {
    alive: Option<OwnedFd>,
    child: std::process::Child,
}

impl Keeper {
    /// The keeper of the targets `owner` makes for the volume `base`,
    /// whose filesystem is mounted at `at`.
    fn start(owner: Owner, base: &str, at: &Path) -> Self {
        const SCRIPT: &str = r#"read -r _
names=$(dmsetup ls --noudevsync 2>/dev/null | cut -f1 | grep -e "$1")
for name in $names; do dmsetup resume --noudevsync "$name"; done
umount "$2" 2>/dev/null || umount -l "$2" 2>/dev/null
for name in $names; do dmsetup remove --noudevsync --retry "$name"; done
"#;
        // Each target's name says when it was made, then who made it.
        let names = format!(
            "^{FLAKEY_PREFIX}[0-9]*-{}-{}-{}-{base}-[0-9]*$",
            owner.namespace, owner.pid, owner.start
        );
        let (told, alive) = std::io::pipe().unwrap();
        let child = Command::new("setsid")
            .args(["sh", "-c", SCRIPT, "sh", &names])
            .arg(at)
            .env("DM_DISABLE_UDEV", "1")
            .stdin(told)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("setsid sh (the keeper of a flakey volume): {e}"));
        // The lowest number free, which is at most the one the other end
        // had here until the keeper was started.
        let lowest = rustix::io::fcntl_dupfd_cloexec(&alive, 0).unwrap();
        assert!(lowest.as_raw_fd() < alive.as_raw_fd());
        Self {
            alive: Some(lowest),
            child,
        }
    }

    /// `device`, held by a descriptor numbered above the keeper's.
    fn above(&self, device: fs::File) -> fs::File {
        let floor = self.alive.as_ref().map_or(0, |alive| alive.as_raw_fd() + 1);
        if device.as_raw_fd() >= floor {
            return device;
        }
        fs::File::from(rustix::io::fcntl_dupfd_cloexec(&device, floor).unwrap())
    }
}

impl Drop for Keeper {
    /// The volume is gone, its targets with it, or about to be: the
    /// keeper is told, finds what is left, and is waited for.
    fn drop(&mut self) {
        self.alive = None;
        let _ = self.child.wait();
    }
}

/// The names of the device-mapper devices tests make start so.
const FLAKEY_PREFIX: &str = "arcticwolf-test-";

/// How old a target of an owner this process cannot see has to be, open
/// nowhere, before a sweep takes it: longer than the moment between making
/// a target and opening it.
const FLAKEY_FOREIGN_SECONDS: u64 = 60;

/// Who made a target, as its name says:
/// `arcticwolf-test-<made>-<pid namespace>-<pid>-<start>-<rest>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    /// When it was made, in seconds since the epoch.
    made: u64,
    /// The inode of the owner's pid namespace (`/proc/self/ns/pid`).
    namespace: u64,
    pid: u32,
    /// The owner's start time, in clock ticks since boot (`/proc/<pid>/stat`,
    /// field 22): a pid given to another process has another.
    start: u64,
}

impl Owner {
    /// This process, now.
    pub(crate) fn this() -> Self {
        let pid = std::process::id();
        Self {
            made: Flakey::now(),
            namespace: Self::namespace(),
            pid,
            start: Self::start_of(pid).unwrap(),
        }
    }

    /// The inode of this process's pid namespace.
    fn namespace() -> u64 {
        let link = fs::read_link("/proc/self/ns/pid").unwrap();
        let link = link.to_string_lossy();
        link.trim_start_matches("pid:[")
            .trim_end_matches(']')
            .parse()
            .unwrap()
    }

    /// The start time of the process `pid` of this pid namespace, if
    /// there is one.
    fn start_of(pid: u32) -> Option<u64> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // After the command's name, in parentheses, which may hold spaces.
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_whitespace().nth(19)?.parse().ok()
    }

    /// The prefix of the names of the targets it makes.
    pub(crate) fn prefix(&self) -> String {
        format!(
            "{FLAKEY_PREFIX}{}-{}-{}-{}-",
            self.made, self.namespace, self.pid, self.start
        )
    }

    /// Who made the target `name`, if one of ours.
    fn of(name: &str) -> Option<Self> {
        let mut fields = name.strip_prefix(FLAKEY_PREFIX)?.split('-');
        let mut next = || fields.next()?.parse::<u64>().ok();
        Some(Self {
            made: next()?,
            namespace: next()?,
            pid: u32::try_from(next()?).ok()?,
            start: next()?,
        })
    }

    /// Whether it is gone, as far as this process can tell.
    fn gone(&self) -> bool {
        if self.namespace == Self::namespace() {
            Self::start_of(self.pid) != Some(self.start)
        } else {
            Flakey::now().saturating_sub(self.made) > FLAKEY_FOREIGN_SECONDS
        }
    }
}

impl Flakey {
    /// `dmsetup` with `args`, without udev (a container has none to wait
    /// for): what it printed, or a panic saying what it said.
    fn dmsetup(args: &[&str]) -> String {
        Self::try_dmsetup(args).unwrap_or_else(|said| panic!("dmsetup {args:?}: {said}"))
    }

    fn try_dmsetup(args: &[&str]) -> Result<String, String> {
        let out = Command::new("dmsetup")
            .args(args)
            .arg("--noudevsync")
            .env("DM_DISABLE_UDEV", "1")
            .output()
            .map_err(|e| format!("{e} (is dmsetup installed? Earthfile test-env)"))?;
        let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() {
            Ok(said)
        } else {
            Err(format!("{said}{}", String::from_utf8_lossy(&out.stderr)))
        }
    }

    /// Seconds since the epoch.
    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Remove the targets killed tests left: of ours, open nowhere, and
    /// whose owner is gone ([`Owner::gone`]). Never one that is open, whose
    /// owner is alive. What it removed.
    pub(crate) fn sweep() -> Vec<String> {
        let listed = Self::try_dmsetup(&[
            "info",
            "-c",
            "--noheadings",
            "--separator",
            " ",
            "-o",
            "name,open",
        ])
        .unwrap_or_default();
        let mut removed = Vec::new();
        for line in listed.lines() {
            let mut fields = line.split_whitespace();
            let (Some(name), Some(open)) = (fields.next(), fields.next()) else {
                continue;
            };
            let Some(owner) = Owner::of(name) else {
                continue;
            };
            // `--retry`: the host's udev may have it open a moment, probing
            // it; one it keeps open, the next sweep takes.
            if open == "0"
                && owner.gone()
                && Self::try_dmsetup(&["remove", "--retry", name]).is_ok()
            {
                removed.push(name.to_string());
            }
        }
        removed
    }

    /// The node of `/dev/mapper/control`, made when the container's `/dev`
    /// does not have it (character, 10:236).
    fn control() {
        let control = Path::new("/dev/mapper/control");
        if control.exists() {
            return;
        }
        fs::create_dir_all("/dev/mapper").unwrap();
        match rustix::fs::mknodat(
            rustix::fs::CWD,
            control,
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::Mode::from_raw_mode(0o600),
            rustix::fs::makedev(10, 236),
        ) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => panic!("mknod /dev/mapper/control: {e}"),
        }
    }

    /// A fresh `kind` filesystem in `dir`, named `name`, on a flakey
    /// device, mounted.
    pub(crate) fn make(kind: &'static str, dir: &Path, name: &str) -> Self {
        Self::make_with(kind, dir, name, &[])
    }

    /// [`make`](Self::make), with `mkfs` given to the filesystem's `mkfs`
    /// besides.
    pub(crate) fn make_with(kind: &'static str, dir: &Path, name: &str, mkfs: &[&str]) -> Self {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            crate::test_children::alone_as(),
            Some(crate::test_children::Setup::MountNamespace),
            "a volume is made only in a test's own mount namespace (a `volume_test!`)"
        );
        Self::control();
        Self::sweep();
        let at = dir.join(name);
        // Before any device of the volume is opened: see `Keeper`.
        let keeper = Keeper::start(Owner::this(), name, &at);
        let image = dir.join(format!("{name}.img"));
        let size: u64 = 320 << 20;
        fs::File::create(&image).unwrap().set_len(size).unwrap();
        let quiet: &[&str] = match kind {
            "ext4" => &["-q", "-F"],
            _ => &["-q", "-f"],
        };
        Volume::run(
            Command::new(format!("mkfs.{kind}"))
                .args(quiet)
                .args(mkfs)
                .arg(&image),
        );
        let device = Loop::attach(&image);
        let rdev = fs::metadata(&device.node).unwrap().rdev();
        let under = format!("{}:{}", rustix::fs::major(rdev), rustix::fs::minor(rdev));
        let sectors = size / 512;
        let allow = format!("0 {sectors} flakey {under} 0 180 0");
        let drop = format!("0 {sectors} flakey {under} 0 0 180 1 drop_writes");
        fs::create_dir(&at).unwrap();
        let mut volume = Self {
            kind,
            base: name.to_string(),
            targets: 0,
            name: String::new(),
            held: None,
            dir: dir.to_path_buf(),
            node: PathBuf::new(),
            allow,
            drop,
            under,
            sectors,
            at,
            mounted: false,
            keeper,
            _device: device,
        };
        volume.target();
        volume.mount();
        volume
    }

    /// A new target over the loop device, which lets writes through, and
    /// a node for it.
    fn target(&mut self) {
        self.targets += 1;
        let name = format!("{}{}-{}", Owner::this().prefix(), self.base, self.targets);
        if let Err(said) = Self::try_dmsetup(&["create", &name, "--table", &self.allow]) {
            Self::missing("flakey", &said);
            panic!("dmsetup create {name}: {said}");
        }
        let numbers = Self::dmsetup(&[
            "info",
            "-c",
            "--noheadings",
            "--separator",
            " ",
            "-o",
            "major,minor",
            &name,
        ]);
        let mut numbers = numbers
            .split_whitespace()
            .map(|n| n.parse::<u32>().unwrap());
        let (major, minor) = (numbers.next().unwrap(), numbers.next().unwrap());
        let node = self.dir.join(format!("{name}.dm"));
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &node,
            rustix::fs::FileType::BlockDevice,
            rustix::fs::Mode::from_raw_mode(0o600),
            rustix::fs::makedev(major, minor),
        )
        .unwrap_or_else(|e| panic!("mknod {}: {e}", node.display()));
        let held = fs::File::open(&node).unwrap_or_else(|e| panic!("{}: {e}", node.display()));
        let held = self.keeper.above(held);
        (self.name, self.node, self.held) = (name, node, Some(held));
    }

    /// Take the target away. `--retry`: the host's udev may have it open
    /// a moment, probing it.
    fn untarget(&mut self) -> Result<String, String> {
        self.held = None;
        Self::try_dmsetup(&["remove", "--retry", &self.name])
    }

    /// Fails the test saying what is missing when the kernel has no
    /// `target` (a table naming it was refused, `said`); returns when it
    /// has one, and the refusal was something else.
    fn missing(target: &str, said: &str) {
        let targets = Self::try_dmsetup(&["targets"]).unwrap_or_default();
        if !targets.lines().any(|line| line.starts_with(target)) {
            panic!(
                "the kernel has no dm-{target} target (dmsetup targets: {targets:?}; \
                 dmsetup: {said}). The tests run on the host's kernel: install its \
                 module there (Ubuntu: linux-modules-extra-$(uname -r) where \
                 linux-modules lacks it) and load it (ci/dm-flakey.sh)"
            );
        }
    }

    /// Replace the table of the device with `table`, of the device-mapper
    /// target `target`, without freezing the filesystem (a freeze would
    /// write out what it holds).
    ///
    /// The table is staged (`load`) and put in place by one `resume`:
    /// inside that one call the kernel suspends the device, swaps the
    /// tables and resumes it (`do_resume`, drivers/md/dm-ioctl.c: "Suspend
    /// if it isn't already suspended"). The device is never suspended
    /// between two commands of this process, which may die between any
    /// two (a test is killed with its parent). It used to be: `suspend`,
    /// `load`, `resume`, and a test killed after the first left a device
    /// that blocked its own exit for ever ([`Keeper`]).
    fn load(&self, table: &str, target: &str) {
        if let Err(said) = Self::try_dmsetup(&["load", &self.name, "--table", table]) {
            Self::missing(target, &said);
            panic!("dmsetup load {}: {said}", self.name);
        }
        Self::dmsetup(&["resume", "--nolockfs", &self.name]);
    }

    /// From now on every read of the device waits `ms` milliseconds
    /// before it is made (a dm-delay target), and writes go through at
    /// once: a device that answers no read as fast as memory does. Until
    /// another table is loaded ([`heal`](Self::heal)).
    pub(crate) fn slow_reads(&self, ms: u32) {
        let (sectors, under) = (self.sectors, &self.under);
        let table = format!("0 {sectors} delay {under} 0 {ms} {under} 0 0");
        self.load(&table, "delay");
    }

    fn mount(&mut self) {
        Volume::run(
            Command::new("mount")
                .args(["-t", self.kind])
                .arg(&self.node)
                .arg(&self.at),
        );
        self.mounted = true;
    }

    /// The power cut: what has not reached the device by now is lost, and
    /// the filesystem is mounted again as after a crash, from a new target
    /// (see [`Flakey`]). Whatever holds the filesystem open (an export) has
    /// to be gone, or the unmount fails.
    pub(crate) fn crash(&mut self) {
        self.load(&self.drop, "flakey");
        Volume::run(Command::new("umount").arg(&self.at));
        self.mounted = false;
        if let Err(said) = self.untarget() {
            panic!("dmsetup remove {}: {said}", self.name);
        }
        self.target();
        self.mount();
    }

    /// From now on every write to the device fails (dm-flakey
    /// `error_writes`), as a device that has died: until [`crash`](Self::crash).
    pub(crate) fn fail_writes(&self) {
        let table = self.drop.replace("drop_writes", "error_writes");
        self.load(&table, "flakey");
    }

    /// What does [`fail_writes`](Self::fail_writes) when it is called, from
    /// another thread than the test's: for a device that dies in the
    /// middle of an operation, from a hook of it.
    pub(crate) fn failer(&self) -> impl Fn() + Send + Sync + 'static {
        let name = self.name.clone();
        let table = self.drop.replace("drop_writes", "error_writes");
        move || {
            Self::dmsetup(&["load", &name, "--table", &table]);
            Self::dmsetup(&["resume", "--nolockfs", &name]);
        }
    }

    /// Writes reach the device again, after [`fail_writes`](Self::fail_writes):
    /// a failure that passed. What was failed meanwhile stays lost.
    pub(crate) fn heal(&self) {
        self.load(&self.allow, "flakey");
    }

    /// Write out everything the filesystem holds: what a test sets up
    /// before the operations it checks.
    pub(crate) fn settle(&self) {
        let root = held_as_a_root(&self.at);
        rustix::fs::syncfs(&root).unwrap();
    }
}

impl Drop for Flakey {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("umount").arg(&self.at).status();
        }
        if let Err(said) = self.untarget() {
            eprintln!("dmsetup remove {}: {said}", self.name);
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

    /// Set, in the child that
    /// [`a_volume_whose_test_is_killed_is_resumed_and_taken_away`] kills,
    /// to the file it says its target's name in.
    const KILLED: &str = "ARCTICWOLF_TEST_KILLED_VOLUME";

    volume_test! {
    /// A test that is killed with a volume in its hands, its target
    /// suspended, leaves nothing behind and nothing blocked: the keeper
    /// resumes the target, unmounts its filesystem and takes it away.
    /// (Without a keeper the child never ends: it is the last process of
    /// its mount namespace, so its filesystem is unmounted as it goes, and
    /// an unmount writes to the device, which waits for a suspended one
    /// beyond the reach of the signal that killed the process.) The child
    /// kills itself as `--pdeathsig` kills a test whose parent is gone:
    /// SIGKILL, at a moment of its choosing.
    fn a_volume_whose_test_is_killed_is_resumed_and_taken_away() {
        use std::os::unix::process::ExitStatusExt;
        if let Some(said) = std::env::var_os(KILLED) {
            let base = tempfile::TempDir::with_prefix("killed-").unwrap();
            let volume = Flakey::make("ext4", base.path(), "killed");
            fs::write(volume.at.join("file"), b"not written out").unwrap();
            Flakey::dmsetup(&["suspend", "--nolockfs", &volume.name]);
            fs::write(said, &volume.name).unwrap();
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            );
            unreachable!("killed");
        }
        let dir = tempfile::TempDir::new().unwrap();
        let said = dir.path().join("target");
        let (ended, has_ended) = std::sync::mpsc::channel();
        let env_said = said.clone();
        // On a thread of this test's name, which is how a child is told
        // which test to run; and off this one, which is not to wait for
        // ever for a child that cannot end.
        let named = std::thread::Builder::new().name(crate::test_children::this_test());
        named
            .spawn(move || {
                let setup = crate::test_children::Setup::MountNamespace;
                let out = crate::test_children::run(setup, &[(KILLED, env_said.as_os_str())]);
                let _ = ended.send(out.status);
            })
            .unwrap();
        let status = has_ended.recv_timeout(std::time::Duration::from_secs(60));
        let name = fs::read_to_string(&said).unwrap_or_default();
        let Ok(status) = status else {
            // Let the child go before saying so.
            let _ = Flakey::try_dmsetup(&["resume", &name]);
            panic!("the killed test never ended: it waits for its suspended target {name}");
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
        assert!(name.starts_with(FLAKEY_PREFIX), "the child made no target: {name:?}");
        let mut there = true;
        for _ in 0..100 {
            there = Flakey::dmsetup(&["ls"]).lines().any(|line| line.starts_with(&name));
            if !there {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!there, "{name} is still there");
    }
    }

    volume_test! {
    /// A sweep takes the targets whose owner is gone, and leaves those
    /// whose owner may be alive: a dead owner of this pid namespace (a
    /// process that has exited, or a pid with another start time), now; one
    /// of a namespace it cannot see into, only when it was made more than a
    /// minute ago; never one that is open, or whose owner is alive. Targets
    /// of the `error` table, which every kernel has: no device under them.
    fn a_sweep_takes_what_a_killed_test_left_and_nothing_alive() {
        let this = Owner::this();
        let exited = {
            let mut child = Command::new("true").spawn().unwrap();
            child.wait().unwrap();
            child.id()
        };
        let named = |owner: Owner, what: &str| format!("{}sweep-{what}", owner.prefix());
        let cases = [
            ("exited", Owner { pid: exited, ..this }, true),
            ("restarted", Owner { start: this.start + 1, ..this }, true),
            ("alive", this, false),
            ("foreign-young", Owner { namespace: 1, ..this }, false),
            ("foreign-old", Owner { namespace: 1, made: 1, ..this }, true),
        ];
        Flakey::control();
        for (what, owner, _) in cases {
            Flakey::dmsetup(&["create", &named(owner, what), "--table", "0 8 error"]);
        }
        // An old one of a gone owner, but open: its owner is someone.
        let open = named(Owner { namespace: 1, made: 1, ..this }, "open");
        Flakey::dmsetup(&["create", &open, "--table", "0 8 error"]);
        let numbers = Flakey::dmsetup(&["info", "-c", "--noheadings", "-o", "major,minor", &open]);
        let mut numbers = numbers.split(':').map(|n| n.trim().parse::<u32>().unwrap());
        let node = tempfile::TempDir::new().unwrap();
        let path = node.path().join("open");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::BlockDevice,
            rustix::fs::Mode::from_raw_mode(0o600),
            rustix::fs::makedev(numbers.next().unwrap(), numbers.next().unwrap()),
        )
        .unwrap();
        let holder = fs::File::open(&path).unwrap();

        // The host's udev opens a new device a moment, probing it, which
        // a sweep leaves to the next: sweep until what is to go is gone,
        // or a few seconds have passed.
        let mut removed = Vec::new();
        let mut there = String::new();
        for _ in 0..50 {
            removed.extend(Flakey::sweep());
            there = Flakey::dmsetup(&["ls"]);
            let left = cases
                .iter()
                .any(|(what, owner, swept)| *swept && there.contains(&named(*owner, what)));
            if !left {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mut wrong = Vec::new();
        for (what, owner, swept) in cases {
            let name = named(owner, what);
            if there.contains(&name) == swept {
                wrong.push(format!("{what}: swept {}, wanted {swept}", !swept));
            }
        }
        if !there.contains(&open) {
            wrong.push("open: swept".to_string());
        }
        drop(holder);
        for (what, owner, _) in cases {
            let _ = Flakey::try_dmsetup(&["remove", &named(owner, what)]);
        }
        let _ = Flakey::try_dmsetup(&["remove", &open]);
        assert!(wrong.is_empty(), "{wrong:?} (removed {removed:?})");
    }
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
