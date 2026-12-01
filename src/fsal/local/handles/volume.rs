// Which filesystem an export root is on
//
// The identity of the filesystem (the volume) a held export root is on,
// which a handle's signature covers (see `super::kernel`): its UUID, as
// Linux nfsd and NFS-Ganesha identify a filesystem. Asked of the kernel
// through the descriptor the scheme holds the root by (`O_RDONLY |
// O_DIRECTORY`), with no capability: none of these calls checks one.
//
// What gives the UUID, by the sources (Linux v6.8, v6.9, v6.12) and by
// measurement on 6.8 (loop-mounted ext4, XFS and btrfs, and tmpfs: two
// fresh filesystems of each kind differ, one filesystem gives the same
// value across unmount and mount, the value is the UUID `blkid` shows,
// and it is given to an unprivileged process too):
//
// - `FS_IOC_GETFSUUID` (`fs/ioctl.c` `ioctl_getfsuuid`, since v6.9; not
//   in v6.8): the superblock's `s_uuid`, for any filesystem that sets its
//   length; ENOTTY otherwise. ext4 sets it from its superblock's UUID and
//   XFS from `sb_uuid`, the values of the calls below; btrfs (v6.12)
//   copies its fsid into `s_uuid` without its length, so it answers
//   ENOTTY there. Not run: no kernel newer than 6.8 was at hand. So it
//   is asked first but never trusted alone: where it answers, the
//   filesystem's own call has to answer too, with the same bytes where
//   the two are of one length, or the export is refused.
// - ext4: `statfs`'s `f_fsid`, on every kernel: 8 bytes, the fold of the
//   superblock's UUID. `ext4_statfs` has computed it the same way in every
//   version checked, v4.19, v5.4, v5.10, v5.15, v6.0, v6.8 and v6.12
//   (inline before v5.15, `uuid_to_fsid(es->s_uuid)` since): the UUID's
//   first 8 bytes and its last 8, each read as a little-endian u64, XORed
//   (`include/linux/statfs.h`); `f_fsid.val[0]` is the low 32 bits and
//   `val[1]` the high, and `statvfs` gives `val[0] | val[1] << 32`. The
//   UUID whole would be the better identity, but `EXT4_IOC_GETFSUUID`
//   (`fs/ext4/ioctl.c`) is only in v6.0 and later: an ext4 export has to
//   work on the 5.x kernels nodes still run, and its identity must not
//   change when a node's kernel is upgraded, so it is the fold on every
//   kernel. Where the UUID can be read whole (`FS_IOC_GETFSUUID`, else
//   `EXT4_IOC_GETFSUUID`), its fold has to equal `f_fsid`, or the export
//   is refused; it is shown beside the identity, as `blkid` shows it.
// - XFS: `XFS_IOC_FSGEOMETRY`, whose `uuid` is `sb_uuid`
//   (`libxfs/xfs_sb.c` `xfs_fs_geometry`), as request 126 (the 256-byte
//   geometry, v5.2 and later), else, where the kernel answers that ENOTTY,
//   as request 124 (`XFS_IOC_FSGEOMETRY_V4` since v5.2, the only one
//   before: the 112-byte geometry). Both fill the same structure from the
//   same `xfs_fs_geometry`, with `uuid` at byte 64 (v4.19 and v6.12 read;
//   both measured equal on 6.8), so an XFS volume has the same identity on
//   every kernel. The startup line names the request that answered. Never XFS's `statfs` `f_fsid`,
//   which is the device number (`xfs_fs_statfs`, `huge_encode_dev`), and
//   changes with the device.
// - btrfs: `BTRFS_IOC_FS_INFO`, its `fsid`: the UUID of the whole
//   filesystem, the same in every subvolume and snapshot (measured). A
//   subvolume or a snapshot is told apart by the root directory's kernel
//   handle, which carries the subvolume's id.
//
//   A temporary identity. Since v6.7 btrfs mounts a second device holding
//   a copy of a filesystem already mounted (a block-level copy: a disk
//   snapshot, `dd`) under a random fsid of its own (`temp_fsid`), which
//   `BTRFS_IOC_FS_INFO` then gives, and which is gone at its next mount.
//   Which device gets it depends only on the order of mounting: measured
//   on 6.8, the copy mounted first keeps the real UUID and the ORIGINAL,
//   mounted second, gets the random one; mounted alone again, it has its
//   own. Handles bound to a temporary identity would all be refused after
//   the next mount, so such a volume is refused. The kernel says which:
//   `/sys/fs/btrfs/<fsid>/temp_fsid` (`fs/btrfs/sysfs.c`, since v6.7; not
//   in v6.6) is 1 under a temporary fsid and 0 otherwise, and
//   `metadata_uuid` there is the volume's own UUID. Where the directory is
//   there and `temp_fsid` is not, the kernel predates temporary fsids and
//   the identity is the volume's own. Where `/sys/fs/btrfs/<fsid>` cannot
//   be read at all (no sysfs in the server's mount namespace), nothing is
//   guessed: the export is served, and the startup line says the check
//   was not made, next to the identity, which can be compared with what
//   `blkid` shows for the device.
// - tmpfs: `statvfs`'s `f_fsid`, which tmpfs folds from a UUID it makes at
//   each mount (`mm/shmem.c`: `uuid_gen`, `uuid_to_fsid`): 8 bytes, a new
//   value at every mount, as everything on a tmpfs is new at every mount.
//   Since v6.9 the generic call gives that UUID whole, and its fold has to
//   equal `f_fsid`, as for ext4.
//
// What each needs of the kernel, all said in one place: ext4 and tmpfs,
// nothing (`statfs`); XFS, nothing (request 124 is in every kernel
// checked, v4.19 on); btrfs, nothing (`BTRFS_IOC_FS_INFO` is in v4.19 and
// long before). Where a call is too new for the kernel (ENOTTY), the
// refusal says from which version it is there.
//
// Any other filesystem, or one whose own call fails, is refused, saying
// what was tried: nothing is put in place of an identity, and never a
// device number.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

// The requests, as `_IOR(type, nr, size)` of `asm-generic/ioctl.h` spells
// them: direction (2, read) in bits 30..32, size in 16..30, type in 8..16,
// number in 0..8. The tests take each apart again.

/// `FS_IOC_GETFSUUID`, `_IOR(0x15, 0, struct fsuuid2)`: `struct fsuuid2 {
/// __u8 len; __u8 uuid[16]; }`.
const FS_IOC_GETFSUUID: u32 = 0x8011_1500;
/// `EXT4_IOC_GETFSUUID`, `_IOR('f', 44, struct fsuuid)`: `struct fsuuid {
/// __u32 fsu_len; __u32 fsu_flags; __u8 fsu_uuid[]; }`, given room for 16
/// bytes.
const EXT4_IOC_GETFSUUID: u32 = 0x8008_662c;
/// `XFS_IOC_FSGEOMETRY`, `_IOR('X', 126, struct xfs_fsop_geom)`: 256
/// bytes, its `uuid` at byte 64.
const XFS_IOC_FSGEOMETRY: u32 = 0x8100_587e;
/// `XFS_IOC_FSGEOMETRY_V4`, `_IOR('X', 124, struct xfs_fsop_geom_v4)`:
/// 112 bytes, its `uuid` at byte 64; `XFS_IOC_FSGEOMETRY` itself before
/// v5.2.
const XFS_IOC_FSGEOMETRY_V4: u32 = 0x8070_587c;
/// `BTRFS_IOC_FS_INFO`, `_IOR(0x94, 31, struct btrfs_ioctl_fs_info_args)`:
/// 1024 bytes, its `fsid` at byte 16.
const BTRFS_IOC_FS_INFO: u32 = 0x8400_941f;

/// The size `request` encodes: what the kernel reads or writes through
/// its pointer.
const fn size_of(request: u32) -> u32 {
    (request >> 16) & 0x3fff
}

/// The filesystems by their `statfs` magic, as far as their identity goes.
const EXT4: i64 = 0xef53;
const XFS: i64 = 0x5846_5342;
const BTRFS: i64 = 0x9123_683e;
const TMPFS: i64 = 0x0102_1994;

/// The identity of a filesystem: the bytes a signature covers, and how
/// they were had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::fsal::local) struct Volume {
    pub(in crate::fsal::local) bytes: Vec<u8>,
    pub(in crate::fsal::local) source: &'static str,
    /// The UUID `bytes` is the fold of, where it could be read whole.
    pub(in crate::fsal::local) uuid: Option<Vec<u8>>,
    /// Whether it could not be checked to be the volume's own (btrfs,
    /// with `/sys/fs/btrfs` unread).
    pub(in crate::fsal::local) unchecked: bool,
}

impl Volume {
    /// What to warn of at startup, for where the other startup warnings
    /// go: an identity that could not be checked to be the volume's own.
    pub(in crate::fsal::local) fn warning(&self) -> Option<String> {
        self.unchecked.then(|| {
            format!(
                "btrfs could not be asked whether the identity {} is the volume's own: \
                 /sys/fs/btrfs cannot be read here. If a block-level copy of the volume was \
                 mounted before it, btrfs gave it a temporary identity, and every file \
                 handle will be stale after its next mount; compare the identity with the \
                 UUID `blkid` shows for its device",
                text(&self.bytes)
            )
        })
    }
}

/// `uuid_to_fsid` of `include/linux/statfs.h`, as `statvfs` gives it: the
/// first 8 bytes and the last 8 of a 16-byte UUID, each a little-endian
/// u64, XORed; big-endian, as the identity's bytes are.
fn fold(uuid: &[u8]) -> Option<Vec<u8>> {
    let (first, last) = uuid.split_first_chunk::<8>()?;
    let last: &[u8; 8] = last.try_into().ok()?;
    let fsid = u64::from_le_bytes(*first) ^ u64::from_le_bytes(*last);
    Some(fsid.to_be_bytes().to_vec())
}

/// `error`, from the call `name`, said with the kernel that has the call
/// where it is too new for this one.
fn told(name: &str, error: &io::Error) -> String {
    let since = match name {
        "FS_IOC_GETFSUUID" => "6.9",
        "EXT4_IOC_GETFSUUID" => "6.0",
        _ => return error.to_string(),
    };
    match error.raw_os_error() {
        Some(libc::ENOTTY) => format!("{error}: this kernel predates it, Linux {since}"),
        _ => error.to_string(),
    }
}

/// `bytes` as text: a UUID (16 bytes, the most an identity has) as
/// `blkid` and sysfs show it; tmpfs's 8 bytes as hex.
fn text(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    match (
        hex.get(..8),
        hex.get(8..12),
        hex.get(12..16),
        hex.get(16..20),
        hex.get(20..32),
    ) {
        (Some(a), Some(b), Some(c), Some(d), Some(e)) => format!("{a}-{b}-{c}-{d}-{e}"),
        _ => hex,
    }
}

impl std::fmt::Display for Volume {
    /// The identity, how it was had, and the UUID it is the fold of, where
    /// it was read, as `blkid` shows it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.uuid {
            Some(uuid) => write!(
                f,
                "{} ({}; the fold of UUID {})",
                text(&self.bytes),
                self.source,
                text(uuid)
            ),
            None => write!(f, "{} ({})", text(&self.bytes), self.source),
        }
    }
}

/// `ioctl(2)` `request` on `fd` into `buffer`, which holds what the
/// request reads and is as large as the request says it writes.
fn ioctl_into(fd: BorrowedFd<'_>, request: u32, buffer: &mut [u8]) -> io::Result<()> {
    let size = usize::try_from(size_of(request)).unwrap_or(usize::MAX);
    if buffer.len() < size {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `fd` is open for the length of the call; `buffer` is at least
    // as large as the size the request encodes, which is all the kernel
    // reads or writes through the pointer for these requests (ext4's has a
    // flexible array, given room for the 16 bytes asked for in its header).
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            request as libc::Ioctl,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `FS_IOC_GETFSUUID`.
fn generic(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let mut buffer = [0u8; 17];
    ioctl_into(fd, FS_IOC_GETFSUUID, &mut buffer)?;
    fsuuid2(&buffer)
}

/// The UUID a `struct fsuuid2` holds: `len` bytes of it, at least one.
fn fsuuid2(buffer: &[u8; 17]) -> io::Result<Vec<u8>> {
    let Some((&length, uuid)) = buffer.split_first() else {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    };
    uuid.get(..usize::from(length))
        .filter(|uuid| !uuid.is_empty())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// The bytes `from..from + 16` of what `request` writes into `size` bytes.
fn uuid_by(
    fd: BorrowedFd<'_>,
    request: u32,
    mut buffer: Vec<u8>,
    from: usize,
) -> io::Result<Vec<u8>> {
    ioctl_into(fd, request, &mut buffer)?;
    buffer
        .get(from..from + 16)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// The filesystem's own call, for the filesystem of `magic`: its name and
/// what it gave; `None` for a filesystem this does not know a call for.
fn specific(fd: BorrowedFd<'_>, magic: i64) -> Option<Answer> {
    match magic {
        XFS => Some(newer_else_older(
            (
                "XFS_IOC_FSGEOMETRY",
                uuid_by(fd, XFS_IOC_FSGEOMETRY, vec![0; 256], 64),
            ),
            || {
                (
                    "XFS_IOC_FSGEOMETRY_V4",
                    uuid_by(fd, XFS_IOC_FSGEOMETRY_V4, vec![0; 112], 64),
                )
            },
        )),
        BTRFS => Some((
            "BTRFS_IOC_FS_INFO",
            uuid_by(fd, BTRFS_IOC_FS_INFO, vec![0; 1024], 16),
        )),
        EXT4 | TMPFS => Some((
            "statvfs f_fsid",
            rustix::fs::fstatvfs(fd)
                .map(|stat| stat.f_fsid.to_be_bytes().to_vec())
                .map_err(io::Error::from),
        )),
        _ => None,
    }
}

/// A call's name, and what it answered.
type Answer = (&'static str, io::Result<Vec<u8>>);

/// What the newer call answered, unless the kernel has no such call
/// (ENOTTY): then what the older one answers; each with the name of the
/// call that answered.
fn newer_else_older(newer: Answer, older: impl FnOnce() -> Answer) -> Answer {
    match newer {
        (_, Err(error)) if error.raw_os_error() == Some(libc::ENOTTY) => older(),
        answered => answered,
    }
}

/// `EXT4_IOC_GETFSUUID`: ext4's UUID whole, on v6.0 and later.
fn ext4_uuid(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    // fsu_len = 16, fsu_flags = 0, then room for the UUID.
    let mut header = vec![0u8; 8 + 16];
    if let Some(length) = header.get_mut(..4) {
        length.copy_from_slice(&16u32.to_ne_bytes());
    }
    uuid_by(fd, EXT4_IOC_GETFSUUID, header, 8)
}

/// The identity of the filesystem the root `fd` holds is on, named
/// `filesystem` in what is said: see the top of this file. Fails, saying
/// what was tried and what each answered, when nothing gives a stable
/// identity, or when the generic call and the filesystem's own disagree.
pub(in crate::fsal::local) fn of(fd: BorrowedFd<'_>, filesystem: &str) -> Result<Volume, String> {
    let magic = rustix::fs::fstatfs(fd)
        .map(|stat| stat.f_type)
        .map_err(|error| format!("statfs failed: {}", io::Error::from(error)))?;
    // The UUID whole, where it can be read: the generic call, else ext4's.
    let whole = match (magic, generic(fd)) {
        (EXT4, Err(_)) => ("EXT4_IOC_GETFSUUID", ext4_uuid(fd)),
        (_, generic) => ("FS_IOC_GETFSUUID", generic),
    };
    let volume = decide(filesystem, whole, specific(fd, magic))?;
    if magic == BTRFS {
        btrfs_own(std::path::Path::new("/sys/fs/btrfs"), volume)
    } else {
        Ok(volume)
    }
}

/// `volume`, a btrfs identity, unless btrfs says (in `sysfs`, its
/// `/sys/fs/btrfs`) that it is a temporary one: see the top of this file.
fn btrfs_own(sysfs: &std::path::Path, volume: Volume) -> Result<Volume, String> {
    let fsid = text(&volume.bytes);
    let dir = sysfs.join(&fsid);
    let read = |name: &str| std::fs::read_to_string(dir.join(name));
    let devices = |dir: &std::path::Path| {
        std::fs::read_dir(dir.join("devices"))
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| format!("/dev/{}", entry.file_name().to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|error| format!("which, sysfs does not say ({error})"))
    };
    match read("temp_fsid") {
        Ok(flag) if flag.trim() == "0" => Ok(volume),
        Ok(flag) if flag.trim() == "1" => {
            let own = read("metadata_uuid")
                .map(|uuid| uuid.trim().to_string())
                .unwrap_or_else(|error| format!("unknown ({error})"));
            Err(format!(
                "btrfs runs this volume ({}) under a temporary identity, {fsid}, not its \
                 own UUID {own}: a copy of the same filesystem ({}) was mounted before it, \
                 and btrfs gave the volume mounted second a random identity, gone at its \
                 next mount, which would make every file handle stale. Unmount both, then \
                 mount this volume alone (or give the copy a UUID of its own with \
                 `btrfstune -u`)",
                devices(&dir),
                devices(&sysfs.join(&own)),
            ))
        }
        Ok(flag) => Err(format!(
            "btrfs says {:?} in {}, where it says 0 or 1; it cannot be told whether the \
             identity {fsid} is the volume's own",
            flag.trim(),
            dir.join("temp_fsid").display()
        )),
        // The kernel lists the filesystem but has no temporary fsids.
        Err(_) if dir.is_dir() => Ok(volume),
        Err(_) => Ok(Volume {
            source: "BTRFS_IOC_FS_INFO; not checked for a temporary identity, sysfs unread: \
                     compare with blkid",
            unchecked: true,
            ..volume
        }),
    }
}

/// What to make of the UUID read whole (`whole`: the call, and what it
/// answered) and the filesystem's own identity: the own one, which has to
/// be the whole UUID, or its fold, where that was read.
fn decide(
    filesystem: &str,
    whole: (&'static str, io::Result<Vec<u8>>),
    specific: Option<(&'static str, io::Result<Vec<u8>>)>,
) -> Result<Volume, String> {
    let (whole_name, whole) = whole;
    let tried = |specific: &str| {
        format!(
            "{filesystem} gives no stable identity to bind file handles to; tried \
             {whole_name} ({}) and {specific}",
            match &whole {
                Ok(_) => "answered, but it is not used alone".to_string(),
                Err(error) => told(whole_name, error),
            }
        )
    };
    match (&whole, specific) {
        (whole, Some((name, Ok(bytes)))) if bytes.iter().all(|b| *b == 0) => match (name, whole) {
            ("statvfs f_fsid", whole) if filesystem == "ext4" => Err(format!(
                "{filesystem} gives an identity of zeros: its f_fsid is the fold of its \
                     UUID{}, which is zero when the UUID's two halves are equal, and a zero \
                     cannot tell one volume from another. Give the filesystem another UUID \
                     (ext4: `tune2fs -U random` on the unmounted device)",
                match whole {
                    Ok(uuid) => format!(" {}", text(uuid)),
                    Err(_) => String::new(),
                }
            )),
            _ => Err(tried(&format!("{name} (an identity of zeros)"))),
        },
        (Ok(uuid), Some((name, Ok(bytes))))
            if *uuid != bytes && fold(uuid) != Some(bytes.clone()) =>
        {
            Err(format!(
                "{filesystem} gives two identities: {whole_name} and {name} disagree; \
                 file handles are not bound to either"
            ))
        }
        (whole, Some((name, Ok(bytes)))) => Ok(Volume {
            uuid: whole.as_ref().ok().filter(|uuid| **uuid != bytes).cloned(),
            bytes,
            source: name,
            unchecked: false,
        }),
        (_, Some((name, Err(error)))) => Err(tried(&format!("{name} ({})", told(name, &error)))),
        (_, None) => Err(tried("no call of its own known here")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each request, taken apart: `_IOR`, its type, number and size, as
    /// the kernel headers spell them.
    #[test]
    fn the_requests_are_the_kernels() {
        let parts = |request: u32| {
            (
                request >> 30,
                size_of(request),
                (request >> 8) & 0xff,
                request & 0xff,
            )
        };
        assert_eq!(parts(FS_IOC_GETFSUUID), (2, 17, 0x15, 0));
        assert_eq!(parts(EXT4_IOC_GETFSUUID), (2, 8, u32::from(b'f'), 44));
        assert_eq!(parts(XFS_IOC_FSGEOMETRY), (2, 256, u32::from(b'X'), 126));
        assert_eq!(parts(XFS_IOC_FSGEOMETRY_V4), (2, 112, u32::from(b'X'), 124));
        assert_eq!(parts(BTRFS_IOC_FS_INFO), (2, 1024, 0x94, 31));
    }

    /// A buffer smaller than the request's size is never handed to the
    /// kernel; what the kernel refuses is its error.
    #[test]
    fn an_ioctl_is_asked_only_with_room_and_its_refusal_is_told() {
        let dir = tempfile::TempDir::new().unwrap();
        let held = std::fs::File::open(dir.path()).unwrap();
        use std::os::fd::AsFd;
        let mut small = [0u8; 255];
        let error = ioctl_into(held.as_fd(), XFS_IOC_FSGEOMETRY, &mut small).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        // The tests' tmpfs is no XFS: the kernel says so.
        let mut room = [0u8; 256];
        let error = ioctl_into(held.as_fd(), XFS_IOC_FSGEOMETRY, &mut room).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTTY));
        // The generic call: ENOTTY where the kernel lacks it (before 6.9),
        // a UUID where it has it; never an empty or a made-up answer.
        match generic(held.as_fd()) {
            Err(error) => assert_eq!(error.raw_os_error(), Some(libc::ENOTTY)),
            Ok(uuid) => {
                assert_eq!(uuid.len(), 16);
                assert!(uuid.iter().any(|b| *b > 1), "{uuid:?}");
            }
        }
    }

    /// What a `struct fsuuid2` holds: `len` bytes, from one to 16.
    #[test]
    fn a_fsuuid2_is_read_by_its_length() {
        let mut buffer = [9u8; 17];
        buffer[0] = 16;
        assert_eq!(fsuuid2(&buffer).unwrap(), vec![9; 16]);
        buffer[0] = 8;
        assert_eq!(fsuuid2(&buffer).unwrap(), vec![9; 8]);
        for length in [0, 17] {
            buffer[0] = length;
            assert!(fsuuid2(&buffer).is_err(), "{length}");
        }
    }

    fn enotty() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOTTY)
    }

    /// What is decided from each pair of answers.
    #[test]
    fn the_answers_are_weighed() {
        let uuid = vec![7u8; 16];
        let other = vec![8u8; 16];
        let whole = |answer: io::Result<Vec<u8>>| ("WHOLE", answer);
        let own = |bytes: Vec<u8>| Some(("OWN", Ok(bytes)));
        // The filesystem's own call, alone or agreeing with the whole UUID.
        let alone = decide("x", whole(Err(enotty())), own(uuid.clone())).unwrap();
        assert_eq!((alone.source, alone.uuid), ("OWN", None));
        let agreeing = decide("x", whole(Ok(uuid.clone())), own(uuid.clone())).unwrap();
        assert_eq!((agreeing.bytes, agreeing.uuid), (uuid.clone(), None));
        // Disagreeing: refused.
        let said = decide("x", whole(Ok(other.clone())), own(uuid.clone())).unwrap_err();
        assert!(said.contains("WHOLE and OWN disagree"), "{said}");
        // ext4 and tmpfs: the own is the fold of the whole UUID, which is
        // kept beside it; another fold is a disagreement.
        let ext4 = decide("x", whole(Ok(MEASURED.to_vec())), own(FOLDED.to_vec())).unwrap();
        assert_eq!(
            (ext4.bytes, ext4.uuid),
            (FOLDED.to_vec(), Some(MEASURED.to_vec()))
        );
        let said = decide("x", whole(Ok(uuid.clone())), own(FOLDED.to_vec())).unwrap_err();
        assert!(said.contains("disagree"), "{said}");
        // The whole UUID alone, where the filesystem's own fails or is
        // unknown: never trusted, refused.
        let said = decide("x", whole(Ok(uuid.clone())), Some(("OWN", Err(enotty())))).unwrap_err();
        assert!(
            said.contains("WHOLE (answered, but it is not used alone)"),
            "{said}"
        );
        assert!(decide("x", whole(Ok(uuid.clone())), None).is_err());
        // Nothing, or zeros: refused, saying what was tried.
        let said = decide("zfs", whole(Err(enotty())), None).unwrap_err();
        assert!(said.starts_with("zfs gives no stable identity"), "{said}");
        assert!(said.contains("no call of its own known here"), "{said}");
        let said = decide("x", whole(Err(enotty())), Some(("OWN", Err(enotty())))).unwrap_err();
        assert!(
            said.contains("OWN (Inappropriate ioctl for device"),
            "{said}"
        );
        let said = decide("x", whole(Err(enotty())), own(vec![0; 16])).unwrap_err();
        assert!(said.contains("an identity of zeros"), "{said}");
        assert!(decide("x", whole(Ok(vec![0; 16])), None).is_err());
        // A call too new for the kernel says from which Linux it is there.
        let said = decide(
            "xfs",
            ("FS_IOC_GETFSUUID", Err(enotty())),
            Some(("XFS_IOC_FSGEOMETRY", Err(enotty()))),
        )
        .unwrap_err();
        assert!(
            said.contains("this kernel predates it, Linux 6.9"),
            "{said}"
        );
        assert!(!said.contains("Linux 5"), "{said}");
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        assert!(!told("EXT4_IOC_GETFSUUID", &eperm).contains("predates"));
        // A UUID of two equal halves (the reviewer's, measured: ext4's
        // f_fsid was 0): refused, saying why and what to do.
        let halves = [
            0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
            0xa7, 0xa8,
        ];
        assert_eq!(fold(&halves), Some(vec![0; 8]));
        let zeros = || Some(("statvfs f_fsid", Ok(vec![0; 8])));
        let said = decide("ext4", whole(Ok(halves.to_vec())), zeros()).unwrap_err();
        assert!(
            said.starts_with(
                "ext4 gives an identity of zeros: its f_fsid is the fold of its UUID \
                 a1a2a3a4-a5a6-a7a8-a1a2-a3a4a5a6a7a8, which is zero when"
            ),
            "{said}"
        );
        assert!(said.ends_with("(ext4: `tune2fs -U random` on the unmounted device)"));
        let said = decide("ext4", whole(Err(enotty())), zeros()).unwrap_err();
        assert!(
            said.starts_with(
                "ext4 gives an identity of zeros: its f_fsid is the fold of its UUID, which"
            ),
            "{said}"
        );
        // Another filesystem whose f_fsid is zero is told no more than that.
        let said = decide("tmpfs", whole(Ok(halves.to_vec())), zeros()).unwrap_err();
        assert!(
            said.starts_with("tmpfs gives no stable identity to bind file handles to"),
            "{said}"
        );
        assert!(
            said.ends_with("statvfs f_fsid (an identity of zeros)"),
            "{said}"
        );
        assert!(!said.contains("tune2fs"), "{said}");
        assert!(told("EXT4_IOC_GETFSUUID", &enotty()).ends_with("Linux 6.0"));
        assert!(!told("OWN", &enotty()).contains("predates"));
    }

    /// A UUID and the `f_fsid` ext4 gave for it, measured on Linux 6.8: a
    /// loop-mounted ext4 whose `blkid` UUID is
    /// d30da4a6-06c1-4564-a329-de2a6a89bf70, and whose `statvfs` `f_fsid`
    /// was 0x14fa486c8c7a2470.
    const MEASURED: [u8; 16] = [
        0xd3, 0x0d, 0xa4, 0xa6, 0x06, 0xc1, 0x45, 0x64, 0xa3, 0x29, 0xde, 0x2a, 0x6a, 0x89, 0xbf,
        0x70,
    ];
    const FOLDED: [u8; 8] = 0x14fa_486c_8c7a_2470u64.to_be_bytes();

    /// The fold is the kernel's: the measured pair, and nothing but 16
    /// bytes folds.
    #[test]
    fn a_uuid_folds_as_the_kernel_folds_it() {
        assert_eq!(fold(&MEASURED), Some(FOLDED.to_vec()));
        assert_eq!(fold(&[0; 15]), None);
        assert_eq!(fold(&[0; 17]), None);
    }

    /// What btrfs says in sysfs of an identity, each way: its own, a
    /// temporary one (refused, naming both devices and the own UUID), what
    /// is neither, a kernel before temporary identities, nothing to read.
    #[test]
    fn a_temporary_btrfs_identity_is_refused() {
        let sysfs = tempfile::TempDir::new().unwrap();
        let ours = Volume {
            bytes: (0..16).collect(),
            source: "BTRFS_IOC_FS_INFO",
            uuid: None,
            unchecked: false,
        };
        let fsid = "00010203-0405-0607-0809-0a0b0c0d0e0f";
        let own = "77cb8fd0-0911-410c-a409-0bb484310507";
        // Nothing to read: served, and said so.
        let unread = btrfs_own(sysfs.path(), ours.clone()).unwrap();
        assert_eq!(unread.bytes, ours.bytes);
        assert!(unread.source.contains("sysfs unread"), "{}", unread.source);
        let warned = unread.warning().unwrap();
        assert!(
            warned.starts_with(&format!(
                "btrfs could not be asked whether the identity {fsid} is the volume's own"
            )),
            "{warned}"
        );
        assert_eq!(ours.warning(), None);
        // The directory, without temp_fsid: a kernel before 6.7.
        let dir = sysfs.path().join(fsid);
        std::fs::create_dir_all(dir.join("devices/loop1")).unwrap();
        assert_eq!(btrfs_own(sysfs.path(), ours.clone()).unwrap(), ours);
        std::fs::write(dir.join("temp_fsid"), "0\n").unwrap();
        assert_eq!(btrfs_own(sysfs.path(), ours.clone()).unwrap(), ours);
        std::fs::write(dir.join("temp_fsid"), "2\n").unwrap();
        let said = btrfs_own(sysfs.path(), ours.clone()).unwrap_err();
        assert!(said.contains("\"2\""), "{said}");
        std::fs::write(dir.join("temp_fsid"), "1\n").unwrap();
        std::fs::write(dir.join("metadata_uuid"), format!("{own}\n")).unwrap();
        std::fs::create_dir_all(sysfs.path().join(own).join("devices/loop0")).unwrap();
        let said = btrfs_own(sysfs.path(), ours.clone()).unwrap_err();
        assert!(
            said.starts_with(&format!(
                "btrfs runs this volume (/dev/loop1) under a temporary identity, {fsid}, \
                 not its own UUID {own}: a copy of the same filesystem (/dev/loop0) was \
                 mounted before it"
            )),
            "{said}"
        );
    }

    /// XFS's newer geometry call, else, where the kernel has no such call,
    /// the older: nothing else falls through to it.
    #[test]
    fn the_older_call_is_asked_only_where_the_newer_is_not_there() {
        let older = || ("OLDER", Ok(vec![2]));
        let (name, answer) = newer_else_older(("NEWER", Ok(vec![1])), older);
        assert_eq!((name, answer.unwrap()), ("NEWER", vec![1]));
        let (name, answer) = newer_else_older(("NEWER", Err(enotty())), older);
        assert_eq!((name, answer.unwrap()), ("OLDER", vec![2]));
        let eperm = io::Error::from_raw_os_error(libc::EPERM);
        let (name, answer) = newer_else_older(("NEWER", Err(eperm)), older);
        assert_eq!(name, "NEWER");
        assert_eq!(answer.unwrap_err().raw_os_error(), Some(libc::EPERM));
    }

    use crate::test_volumes::volume_test;

    volume_test! {
    /// On a real XFS, the two geometry calls give the same UUID, the one
    /// `blkid` shows.
    fn both_xfs_geometry_calls_give_the_uuid() {
        use crate::test_volumes::Volume;
        use std::os::fd::AsFd;
        let base = tempfile::TempDir::with_prefix("loop-volume-").unwrap();
        let xfs = Volume::make("xfs", base.path(), "xfs");
        let root = std::fs::File::open(&xfs.at).unwrap();
        let newer = uuid_by(root.as_fd(), XFS_IOC_FSGEOMETRY, vec![0; 256], 64).unwrap();
        let older = uuid_by(root.as_fd(), XFS_IOC_FSGEOMETRY_V4, vec![0; 112], 64).unwrap();
        assert_eq!(newer, older);
        assert_eq!(text(&older), xfs.blkid());
    }
    }

    volume_test! {
    /// `EXT4_IOC_GETFSUUID` asked directly, on a real ext4, on every
    /// kernel: where the generic call answers (6.9 and later), `of` never
    /// asks it, so only this test does. It gives the UUID `blkid` shows,
    /// and the generic call's answer where this kernel has one. (Before
    /// 6.0 it does not exist; the tests run on later kernels.)
    fn ext4s_own_call_gives_the_uuid() {
        use crate::test_volumes::{Volume, held_as_a_root, whole_uuid};
        use std::os::fd::AsFd;
        let base = tempfile::TempDir::with_prefix("loop-volume-").unwrap();
        let ext4 = Volume::make("ext4", base.path(), "ext4");
        let own = ext4_uuid(held_as_a_root(&ext4.at).as_fd()).unwrap();
        assert_eq!(text(&own), ext4.blkid());
        if let Some(whole) = whole_uuid(&ext4.at) {
            assert_eq!(own, whole);
        }
    }
    }

    /// A UUID is shown as `blkid` shows it.
    #[test]
    fn a_volume_is_shown_as_blkid_shows_it() {
        let volume = Volume {
            bytes: (0..16).collect(),
            source: "OWN",
            uuid: None,
            unchecked: false,
        };
        assert_eq!(
            volume.to_string(),
            "00010203-0405-0607-0809-0a0b0c0d0e0f (OWN)"
        );
        let tmpfs = Volume {
            bytes: vec![0xab; 8],
            source: "statvfs f_fsid",
            uuid: None,
            unchecked: false,
        };
        assert_eq!(tmpfs.to_string(), "abababababababab (statvfs f_fsid)");
        let ext4 = Volume {
            bytes: FOLDED.to_vec(),
            source: "statvfs f_fsid",
            uuid: Some(MEASURED.to_vec()),
            unchecked: false,
        };
        assert_eq!(
            ext4.to_string(),
            "14fa486c8c7a2470 (statvfs f_fsid; the fold of UUID \
             d30da4a6-06c1-4564-a329-de2a6a89bf70)"
        );
    }
}
