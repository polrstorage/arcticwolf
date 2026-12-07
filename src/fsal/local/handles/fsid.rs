// The `fsid` of an export's objects: one per space of inode numbers
//
// What a client is told an object's filesystem is (`crate::fsal::Fsid`,
// NFSv4's two words, folded for NFSv3 where a `fattr3` is encoded). A
// client takes `(fsid, fileid)` for the object's name, and a directory
// whose `fsid` differs from its parent's for a filesystem mounted there,
// so the rule is: one `fsid` for each space of inode numbers, the same
// across a restart, a reboot and the volume attached to another node, and
// never the device number (`st_dev`), which a node gives a volume anew at
// each of those.
//
// The value, from the identity of the volume handles are bound to
// (`super::volume`), as `(major, minor)` and as NFSv3's fold:
//
// - ext4 and tmpfs: the identity is 8 bytes, `statfs`'s `f_fsid`, the
//   kernel's fold of the UUID (ext4's, or the one tmpfs makes at each
//   mount): `(f_fsid, 0)`, folded `f_fsid`. That fold is the 64 bits nfsd
//   sends NFSv3 for an ext4 export when mountd has given it the UUID
//   (fs/nfsd/nfs3xdr.c, `svcxdr_encode_fattr3`: the UUID's two halves,
//   read in the host's order, little-endian, XORed); the UUID whole is
//   not read, so that the value is the same on every kernel
//   (`super::volume` says why), and `minor` is 0 as nfsd's own `(fsid, 0)` for `fsid=`
//   (fs/nfsd/nfs4xdr.c, `nfsd4_encode_fattr4_fsid`).
// - XFS: the identity is the 16-byte UUID: its first 8 bytes and its last
//   8, each big-endian, which are the two words nfsd sends NFSv4 for it
//   (`nfsd4_encode_fattr4_fsid`, `FSIDSOURCE_UUID`: the UUID's bytes as
//   they are), folded `major ^ minor` (the byte-reversal of nfsd's NFSv3
//   value, which reads the halves little-endian).
// - btrfs: one filesystem holds many spaces of inode numbers, one per
//   subvolume or snapshot (each starts at 256), all with the one UUID. So
//   `major` is the UUID's first half and `minor` its second half XORed
//   with the id of the subvolume the object is in (its root's objectid):
//   `minor = uuid[8..16] ^ root`. The id is not read from btrfs directly:
//   `statfs` on any descriptor of the object, an `O_PATH` one too, gives
//   `f_fsid` with the UUID folded into two 32-bit words, big-endian, and
//   the id XORed in "to disambiguate subvols" (fs/btrfs/super.c,
//   `btrfs_statfs`, the same since 2008; the UUID read is the
//   `fs_devices->fsid` that `BTRFS_IOC_FS_INFO` gives, fs/btrfs/ioctl.c).
//   Its two words swapped, that is `major ^ uuid[8..16] ^ root`, so
//   `minor = rotate(f_fsid, 32) ^ major` ([`subvolume`]), and the fold is
//   `rotate(f_fsid, 32)`: the 8 bytes mountd prints for a btrfs export
//   (nfs-utils `support/export/cache.c`, `uuid_by_path`, `"%08x%08x"` of
//   `f_fsid`'s two words; it gives nfsd no blkid UUID for btrfs, whose
//   subvolumes share it). Each of the two is stable as the UUID and the
//   subvolume's id are.
//
// What cannot collide, by construction, as `(major, minor)` (what NFSv4
// sends; NFSv3's fold of it can, with the odds of any two 64-bit values
// for two pairs that differ): two subvolumes of one btrfs (one
// `major`, `minor`s apart by their ids); two XFS volumes of two UUIDs; an
// ext4 or a tmpfs (`minor` 0) and an XFS or a btrfs whose UUID is of the
// RFC 4122 variant, which mkfs.xfs and mkfs.btrfs make (its byte 8 has
// the top bit set, so `uuid[8..16]` is at least 2^63, and stays so XORed
// with a subvolume's id, which btrfs gives out upwards from 256). What
// can, and the odds: two ext4 volumes, or an ext4 and a tmpfs, whose
// UUIDs fold to one 64-bit value (2^-64 for a pair of random UUIDs); a
// btrfs and another btrfs or an XFS whose UUIDs share their first 8
// bytes (2^-60 for random ones, and then `minor` must match too); a UUID
// set by hand (`xfs_admin -U`, `tune2fs -U`), anything. A block-level
// copy of a volume (a disk snapshot, `dd`) keeps its UUID, and so the
// `fsid` of the original: two exports of the two are refused when the
// server starts, or when the second is added
// (`LocalFilesystem::one_fsid_for_two`); btrfs refuses such a copy itself
// (a temporary identity, `super::volume`).
//
// Which subvolume an object is in, and what is kept. A btrfs object's
// `st_dev` is the anonymous device its subvolume was given when it was
// read into memory (fs/btrfs/inode.c, `btrfs_getattr`: `root->anon_dev`;
// fs/btrfs/disk-io.c, `btrfs_init_fs_root`), given back when the
// subvolume is dropped from memory or deleted, and given to whatever asks
// next: not a key to keep anything by. One device number is kept: the
// export root's, with the root's `fsid`. The scheme holds the root open
// for as long as the export is served, and an open inode holds its
// subvolume in memory, so that number is the root's subvolume's for all
// that time, and no other subvolume has it: an object with it is in the
// root's space of numbers, and has the root's `fsid` without a call. The
// one way out is deleting the export root's own subvolume while it is
// served: btrfs gives its number back at once (fs/btrfs/inode.c,
// `btrfs_delete_subvolume`), a subvolume made afterwards can get it, and
// its objects are then told the deleted root's `fsid` (measured: a nested
// subvolume moved out of the root beforehand is still reached by the
// handles a client held, and a subvolume made in that one had the old
// number). The export is dead by then, its root handle STALE, and no two
// objects were found told one pair. An object with another
// number, on ext4, XFS or tmpfs, is on no filesystem of the export, and
// gets no `fsid` (an error; the scheme refuses a handle for it first); on
// btrfs it is in another subvolume or a snapshot, and its `fsid` is asked
// of its own descriptor, each time ([`Fsids::of`]). A listing asks for
// its directory's once and keeps it while it holds the directory
// ([`Fsids::anchored_at`]): an entry with the directory's number is in its
// subvolume, as long as the directory is held.
//
// The cost, in system calls beyond what a request made before, counted
// with strace per NFSv3 request: on ext4, XFS and tmpfs, none (a
// comparison of `st_dev`), and none on btrfs in the export root's own
// subvolume. In another subvolume or a snapshot, `fstatfs` calls: GETATTR
// 1; READ 2 and WRITE 2 (the handler's GETATTR for its permission check,
// `crate::nfs::read`, and the open file's attributes it answers with);
// READDIRPLUS 2 (the handler's GETATTR, `crate::nfs::readdirplus`, and the
// directory's, once for all its entries), and 1 more for each entry
// listed that is in a subvolume of its own. That is the first subvolume
// (id 256), whose root's inode number is 256 too: btrfs lists a
// subvolume's root in its parent under the subvolume's id, so the look
// takes it for its entry and gives it attributes and a handle, with its
// own `fsid` because each entry's device is compared, not assumed. Any
// later subvolume is listed under an id that is not its root's inode
// number (256), and the look refuses it (`super::super::look`). One call
// is about 0.4 microseconds; no thread hop is added (the `fsid` is had on
// the blocking pool with the object).

use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;

use super::volume::Volume;
use super::{ObjectId, Pinned};
use crate::fsal::Fsid;

/// btrfs, by its `statfs` magic.
const BTRFS: i64 = 0x9123_683e;

/// How the `fsid` of an export's objects is had: the root's, kept with
/// its device number, and, on btrfs, the UUID's first half, for the
/// objects of other subvolumes. See the top of this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::fsal::local) struct Fsids {
    /// The device number of the object whose `fsid` is kept.
    anchor_dev: u64,
    /// Its `fsid`, which every object with that device number has.
    anchor: Fsid,
    /// btrfs's `major`, where the filesystem is a btrfs.
    btrfs: Option<u64>,
}

impl Fsids {
    /// For the export whose root is held by `root` (the scheme holds it
    /// for as long as the export is served), on the filesystem of
    /// identity `volume`.
    pub(in crate::fsal::local) fn of_root(
        root: BorrowedFd<'_>,
        volume: &Volume,
    ) -> io::Result<Self> {
        let anchor_dev = fs::File::from(root.try_clone_to_owned()?).metadata()?.dev();
        // `f_type` is an i64 on the 64-bit Linux targets the server is
        // built for, as `startup::filesystem_of` reads it.
        let magic: i64 = rustix::fs::fstatfs(root)?.f_type;
        let no_fsid = || {
            io::Error::other(format!(
                "an identity of {} bytes gives no fsid",
                volume.bytes.len()
            ))
        };
        if magic == BTRFS {
            let major = halves(&volume.bytes).ok_or_else(no_fsid)?.0;
            let anchor = subvolume(major, rustix::fs::fstatvfs(root)?.f_fsid);
            Ok(Self {
                anchor_dev,
                anchor,
                btrfs: Some(major),
            })
        } else {
            Ok(Self {
                anchor_dev,
                anchor: of_volume(&volume.bytes).ok_or_else(no_fsid)?,
                btrfs: None,
            })
        }
    }

    /// The `fsid` kept and the device number it is kept with: the export
    /// root's, for an export's own (not one [`anchored_at`](Self::anchored_at)).
    pub(in crate::fsal::local) fn anchor(&self) -> (Fsid, u64) {
        (self.anchor, self.anchor_dev)
    }

    /// The `fsid` of the object held by `object`.
    pub(in crate::fsal::local) fn of(&self, object: &Pinned) -> io::Result<Fsid> {
        self.of_fd(object.fd(), object.meta())
    }

    /// The `fsid` of the object `meta` describes, open as `fd`: the kept
    /// one for an object with its device number, else on btrfs the one
    /// `fstatfs` of `fd` tells, else none.
    pub(in crate::fsal::local) fn of_fd(
        &self,
        fd: BorrowedFd<'_>,
        meta: &fs::Metadata,
    ) -> io::Result<Fsid> {
        if meta.dev() == self.anchor_dev {
            return Ok(self.anchor);
        }
        match self.btrfs {
            Some(major) => Ok(subvolume(major, rustix::fs::fstatvfs(fd)?.f_fsid)),
            None => Err(io::Error::other(format!(
                "{} is not on the filesystem of the export",
                ObjectId::of(meta)
            ))),
        }
    }

    /// These, keeping the `fsid` of `dir` instead of the root's: for the
    /// entries of a listing of `dir`, while it is held.
    pub(in crate::fsal::local) fn anchored_at(&self, dir: &Pinned) -> io::Result<Self> {
        Ok(Self {
            anchor_dev: dir.meta().dev(),
            anchor: self.of(dir)?,
            btrfs: self.btrfs,
        })
    }
}

/// The two halves of a 16-byte identity, each big-endian.
fn halves(bytes: &[u8]) -> Option<(u64, u64)> {
    let (first, last) = bytes.split_first_chunk::<8>()?;
    let last: &[u8; 8] = last.try_into().ok()?;
    Some((u64::from_be_bytes(*first), u64::from_be_bytes(*last)))
}

/// The `fsid` of every object of a filesystem with one space of inode
/// numbers whose identity is `bytes`: a UUID's two halves (XFS), or an
/// 8-byte fold as `major` (ext4, tmpfs). `None` for another length, which
/// `volume::of` never gives.
fn of_volume(bytes: &[u8]) -> Option<Fsid> {
    match bytes.len() {
        16 => halves(bytes).map(|(major, minor)| Fsid { major, minor }),
        8 => Some(Fsid {
            major: u64::from_be_bytes(bytes.try_into().ok()?),
            minor: 0,
        }),
        _ => None,
    }
}

/// The `fsid` of an object of a btrfs whose UUID's first half is `major`,
/// told by `statfs`'s `f_fsid` of the object (as `statvfs` gives it, the
/// first word low): `btrfs_statfs` gives the word `major ^ uuid[8..16] ^
/// root` with its 32-bit halves swapped, so `minor`, `uuid[8..16] ^
/// root`, is that word swapped back, XORed with `major`.
fn subvolume(major: u64, f_fsid: u64) -> Fsid {
    Fsid {
        major,
        minor: f_fsid.rotate_left(32) ^ major,
    }
}

#[cfg(test)]
impl Fsids {
    /// For tests of what keeps files open: the export whose root is the
    /// directory `dir`.
    pub(in crate::fsal::local) fn of_dir(dir: &std::path::Path) -> Self {
        let root = rustix::fs::open(
            dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let (filesystem, _) = super::startup::filesystem_of(std::os::fd::AsFd::as_fd(&root));
        let volume = super::volume::of(std::os::fd::AsFd::as_fd(&root), &filesystem).unwrap();
        Self::of_root(std::os::fd::AsFd::as_fd(&root), &volume).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An 8-byte identity is `major` (ext4's and tmpfs's fold, which is
    /// NFSv3's whole value); a 16-byte one is its two halves, big-endian;
    /// no other length gives one.
    #[test]
    fn a_volume_gives_its_identity_as_the_two_words() {
        let folded = 0x14fa_486c_8c7a_2470u64;
        assert_eq!(
            of_volume(&folded.to_be_bytes()),
            Some(Fsid {
                major: folded,
                minor: 0
            })
        );
        let uuid: Vec<u8> = (1..=16).collect();
        assert_eq!(
            of_volume(&uuid),
            Some(Fsid {
                major: 0x0102_0304_0506_0708,
                minor: 0x090a_0b0c_0d0e_0f10
            })
        );
        for length in [0, 4, 9, 15, 17] {
            assert_eq!(of_volume(&vec![1; length]), None, "{length} bytes");
        }
    }

    /// btrfs's `f_fsid`, made as `btrfs_statfs` makes it from a UUID and
    /// a subvolume's id, gives back the UUID's halves with the id in
    /// `minor`: for the top-level subvolume (5), a first one (256), one
    /// with an id past 32 bits; and two ids, two values.
    #[test]
    fn btrfs_statfs_gives_back_the_subvolume_id() {
        let uuid: [u8; 16] = [
            0xd3, 0x0d, 0xa4, 0xa6, 0x06, 0xc1, 0x45, 0x64, 0xa3, 0x29, 0xde, 0x2a, 0x6a, 0x89,
            0xbf, 0x70,
        ];
        let word = |at: usize| u32::from_be_bytes(uuid[at..at + 4].try_into().unwrap());
        let (major, second) = halves(&uuid).unwrap();
        for root in [5u64, 256, 0x1_0000_0101] {
            // fs/btrfs/super.c, `btrfs_statfs`, and `statvfs`'s
            // `val[0] | val[1] << 32`.
            let val0 = word(0) ^ word(8) ^ (root >> 32) as u32;
            let val1 = word(4) ^ word(12) ^ root as u32;
            let f_fsid = u64::from(val0) | (u64::from(val1) << 32);
            assert_eq!(
                subvolume(major, f_fsid),
                Fsid {
                    major,
                    minor: second ^ root
                },
                "subvolume {root}"
            );
        }
    }

    // ===== On real volumes =====

    use crate::fsal::listing::{self, DirCookie, collect::Collector};
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{FileHandle, FileType, Filesystem, HandleKey, ReadRange, WriteAt};
    use crate::test_volumes::{Volume, volume_test};
    use std::path::Path;

    /// The handle of `path` (`""` for the root) in the export `fs`.
    async fn at(fs: &LocalFilesystem, path: &str) -> FileHandle {
        let mut handle = fs.root_file_handle();
        for part in path.split('/').filter(|part| !part.is_empty()) {
            handle = fs.lookup(&handle, &checked_lookup(part)).await.unwrap();
        }
        handle
    }

    /// The `fsid` and `fileid` the export `fs` reports for `path`, the
    /// same by every way attributes are made, which this holds: GETATTR;
    /// the look of a listing (READDIRPLUS: a directory's own `.`, a file
    /// as an entry of its directory); and for a regular file what WRITE
    /// (of one byte at its end) and READ answer with.
    async fn reported(fs: &LocalFilesystem, path: &str) -> (Fsid, u64) {
        let handle = at(fs, path).await;
        let attrs = fs.getattr(&handle).await.unwrap();
        let (dir, name) = match attrs.ftype {
            FileType::Directory => (handle.clone(), "."),
            _ => {
                let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
                (at(fs, parent).await, name)
            }
        };
        let listed = listing::list(fs, &dir, DirCookie::START, Collector::looking(100))
            .await
            .unwrap();
        let seen = listed.sink.seen.iter().find(|seen| seen.name() == name);
        let looked = seen.unwrap().looked.clone().unwrap().unwrap().attributes;
        let mut ways = vec![("READDIRPLUS", looked.fsid, looked.fileid)];
        if attrs.ftype == FileType::RegularFile {
            let end = WriteAt::new(attrs.size, b"+").unwrap();
            let written = fs.write(&handle, end).await.unwrap();
            let after = written.after();
            ways.push(("WRITE", after.fsid, after.fileid));
            let (_, read) = fs
                .read(&handle, ReadRange::clamped(0, 1), Vec::new())
                .await
                .unwrap();
            ways.push(("READ", read.fsid, read.fileid));
        }
        for (way, fsid, fileid) in ways {
            assert_eq!((fsid, fileid), (attrs.fsid, attrs.fileid), "{path}: {way}");
        }
        (attrs.fsid, attrs.fileid)
    }

    /// The UUID `blkid` reads from `volume`'s image, as bytes.
    fn uuid_of(volume: &Volume) -> [u8; 16] {
        let hex: String = volume.blkid().chars().filter(|c| *c != '-').collect();
        let bytes: Vec<u8> = (0..16)
            .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// `btrfs` with `args`, which has to succeed: what it printed.
    fn btrfs(args: &[&str]) -> String {
        let out = std::process::Command::new("btrfs")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "btrfs {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// The id of the subvolume `path` is in, as `btrfs` tells it.
    fn subvolume_id(path: &Path) -> u64 {
        btrfs(&["inspect-internal", "rootid", path.to_str().unwrap()])
            .trim()
            .parse()
            .unwrap()
    }

    volume_test! {
    /// On btrfs, one `fsid` per subvolume: two exports that are two
    /// subvolumes (`a`, `b`), an export (`exp`) holding a subvolume
    /// (`sub`) and a snapshot of it (`snap`), and an export of the whole
    /// filesystem. Each object's is the UUID `blkid` shows, its second
    /// half XORed with the id `btrfs` gives its subvolume, by every way
    /// attributes are made, whichever export reaches it; two objects
    /// that are two report two `(fsid, fileid)` pairs, though their inode
    /// numbers are one (`a/f` and `b/f`, `sub/file` and `snap/file`), and
    /// the two names of one file (`file`, `file2`) one. The first
    /// subvolume, listed in its parent, is looked at there with its own.
    fn every_btrfs_subvolume_is_an_fsid_of_its_own() {
        use std::os::unix::fs::MetadataExt;
        let base = tempfile::TempDir::new().unwrap();
        let volume = Volume::make("btrfs", base.path(), "v");
        let top = volume.at.clone();
        let path = |at: &str| top.join(at).to_str().unwrap().to_string();
        btrfs(&["subvolume", "create", &path("a")]);
        btrfs(&["subvolume", "create", &path("b")]);
        std::fs::write(top.join("a/f"), b"A").unwrap();
        std::fs::write(top.join("b/f"), b"B").unwrap();
        std::fs::create_dir(top.join("exp")).unwrap();
        btrfs(&["subvolume", "create", &path("exp/sub")]);
        std::fs::create_dir(top.join("exp/sub/dir")).unwrap();
        std::fs::write(top.join("exp/sub/file"), b"data").unwrap();
        std::fs::hard_link(top.join("exp/sub/file"), top.join("exp/sub/file2")).unwrap();
        btrfs(&["subvolume", "snapshot", &path("exp/sub"), &path("exp/snap")]);
        std::fs::write(top.join("exp/snap/file"), b"changed in the snapshot").unwrap();
        let ino = |at: &str| std::fs::metadata(top.join(at)).unwrap().ino();
        assert_eq!(ino("a/f"), ino("b/f"));
        assert_eq!(ino("exp/sub/file"), ino("exp/snap/file"));

        let (major, second) = halves(&uuid_of(&volume)).unwrap();
        let expected = |at: &str| Fsid {
            major,
            minor: second ^ subvolume_id(&top.join(at)),
        };
        let serve = |at: &str, uid: u32| {
            LocalFilesystem::new(top.join(at), uid, HandleKey::for_test()).unwrap()
        };
        let exports = [
            (serve("a", 1), "a", vec!["", "f"]),
            (serve("b", 2), "b", vec!["", "f"]),
            (
                serve("exp", 3),
                "exp",
                vec![
                    "", "sub", "sub/dir", "sub/file", "sub/file2", "snap", "snap/dir",
                    "snap/file", "snap/file2",
                ],
            ),
            (serve("", 4), "", vec!["", "a", "a/f", "exp/sub/file", "exp/snap/file"]),
        ];
        let runtime = tokio::runtime::Runtime::new().unwrap();
        // Each object reached, by what it is on the server (its device
        // and inode number, while the test holds every subvolume), with
        // what it is reported as.
        let mut seen: Vec<((u64, u64), (Fsid, u64), String)> = Vec::new();
        runtime.block_on(async {
            for (fs, root, paths) in &exports {
                for at in paths {
                    let on_disk = Path::new(root).join(at);
                    let meta = std::fs::metadata(top.join(&on_disk)).unwrap();
                    let said = reported(fs, at).await;
                    let shown = on_disk.display().to_string();
                    assert_eq!(said.0, expected(&shown), "{shown}");
                    seen.push(((meta.dev(), meta.ino()), said, shown));
                }
            }
            // The first subvolume, `a` (id 256, its root's inode 256 as
            // well), is listed in the top directory under a number that is
            // its root's, so READDIRPLUS looks at it: with `a`'s `fsid`,
            // not the directory's; `b` (id 257) is listed under 257 and not
            // looked at.
            assert_eq!(subvolume_id(&top.join("a")), 256);
            let whole = &exports[3].0;
            let top_handle = at(whole, "").await;
            let listed = listing::list(whole, &top_handle, DirCookie::START, Collector::looking(100))
                .await
                .unwrap();
            let entry = |name: &str| {
                let seen = listed.sink.seen.iter().find(|seen| seen.name() == name);
                seen.unwrap().looked.clone().unwrap()
            };
            let a = entry("a").unwrap().attributes;
            assert_eq!((a.fsid, a.fileid), (expected("a"), 256));
            assert!(entry("b").is_err(), "b is listed under its id, 257");
        });
        for (object, said, shown) in &seen {
            for (other, other_said, other_shown) in &seen {
                assert_eq!(
                    object == other,
                    said == other_said,
                    "{shown} {said:x?} and {other_shown} {other_said:x?}"
                );
            }
        }
        assert_ne!(expected("a"), expected("b"));
        assert_ne!(expected("exp/sub"), expected("exp/snap"));
        assert_ne!(expected("exp"), expected("exp/sub"));
        drop(exports);
        drop(volume);
    }
    }

    volume_test! {
    /// On ext4 and XFS, one `fsid` per volume: two exports of one
    /// volume report the same for every object, the identity of the
    /// volume (ext4: its `statfs` `f_fsid` as `major`; XFS: the UUID
    /// `blkid` shows, its two halves), and the same again once the
    /// volume is unmounted and mounted again; another volume of the
    /// kind, another.
    fn one_fsid_per_ext4_or_xfs_volume_across_a_remount() {
        let base = tempfile::TempDir::new().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for kind in ["ext4", "xfs"] {
            let mut one = Volume::make(kind, base.path(), &format!("{kind}-one"));
            let two = Volume::make(kind, base.path(), &format!("{kind}-two"));
            std::fs::create_dir(one.at.join("d1")).unwrap();
            std::fs::create_dir(one.at.join("d2")).unwrap();
            std::fs::write(one.at.join("d1/file"), b"data").unwrap();
            let expected = match kind {
                "ext4" => Fsid {
                    major: rustix::fs::statvfs(&one.at).unwrap().f_fsid,
                    minor: 0,
                },
                _ => {
                    let (major, minor) = halves(&uuid_of(&one)).unwrap();
                    Fsid { major, minor }
                }
            };
            let serve = |at: &Path, uid: u32| {
                LocalFilesystem::new(at, uid, HandleKey::for_test()).unwrap()
            };
            runtime.block_on(async {
                let d1 = serve(&one.at.join("d1"), 1);
                let d2 = serve(&one.at.join("d2"), 2);
                let other = serve(&two.at, 3);
                for (fs, at) in [(&d1, ""), (&d1, "file"), (&d2, "")] {
                    assert_eq!(reported(fs, at).await.0, expected, "{kind} {at}");
                }
                assert_ne!(reported(&other, "").await.0, expected, "{kind}: two volumes");
            });
            one.unmount();
            one.mount();
            runtime.block_on(async {
                let again = serve(&one.at.join("d1"), 1);
                assert_eq!(reported(&again, "file").await.0, expected, "{kind}, remounted");
            });
        }
    }
    }
}
