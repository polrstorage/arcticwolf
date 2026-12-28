// The kernel's handles, sealed: the local backend's handle scheme
//
// See `KernelHandles`.

use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use anyhow::anyhow;
use rustix::fs::{Mode, OFlags};

use super::fh::{self, KernelFh};
use super::fsid::Fsids;
use super::volume::{self, Volume};
use super::wire::{self, Export, HandleKey, MAX_KERNEL_LEN, TooLong};
use super::{HOLD, HandleScheme, ObjectId, Pinned, Reached, Unopened, Within, journal, startup};
use crate::fsal::handle::{FileHandle, HandleError};
use crate::fsal::{Boundary, Requires};

/// How the export root is held for `open_by_handle_at(2)` to decode on: a
/// descriptor opened to read the directory. `fs/fhandle.c` takes that
/// descriptor with `fdget`, which refuses an `O_PATH` one.
const ROOT: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// The most steps up one LOOKUP of `..` takes to find the export root
/// above a directory, before it refuses ([`Boundary::TooDeep`]). It is a
/// limit on the work one request may cause: at most 2048 `openat(2)` and
/// `fstat(2)` calls (a few milliseconds), however deep the tree, and
/// however a client renames directories above the walk while it runs.
/// A directory can be deeper than that, and is made, entered and used
/// with one name at a time as any other (NFS sends one name a request);
/// what a client sees there is ACCES for `..` of a directory deeper than
/// 2048 levels below the export root. Linux clients ask the server for
/// `..` when they reconnect a handle whose path they lost, not as they
/// walk a path they know.
pub(in crate::fsal::local) const MAX_STEPS_UP: usize = 2048;

/// The scheme of the kernel's handles: a handle names an object by the
/// handle its filesystem gives it (`name_to_handle_at(2)`), and the object
/// is opened again by that handle (`open_by_handle_at(2)`) on a descriptor
/// of the export root the scheme holds, as NFS-Ganesha's VFS backend and
/// Linux nfsd do. Nothing is kept: no table, nothing that grows, nothing
/// lost at a restart.
///
/// # The handle a client holds
///
/// One format; every handle is signed:
///
/// | bytes      | what                                                    |
/// |------------|---------------------------------------------------------|
/// | 0..4       | the export's uid, big-endian (what the router goes by)  |
/// | 4          | format version: 1                                       |
/// | 5..9       | the kernel's handle type (`handle_type`), big-endian    |
/// | 9..9+n     | the kernel's handle bytes (`f_handle`), verbatim        |
/// | 9+n..25+n  | the signature: the first 16 bytes of HMAC-SHA256        |
///
/// What is under the MAC, in order:
///
/// 1. the length of bytes 0..9+n of the handle (1 byte), and those bytes
///    (uid, version, kernel handle type, kernel handle bytes);
/// 2. the length of the export's filesystem identity (1 byte: 16 for
///    XFS's and btrfs's UUID, 8 for ext4's and tmpfs's `f_fsid`), and the
///    identity (see `volume::of`);
/// 3. the export root's own kernel handle: its type (4 bytes,
///    big-endian), its length (1 byte) and its bytes.
///
/// Every part of a variable length follows its length, so no two inputs
/// read alike. Neither the identity nor the root's handle is in the
/// handle a client holds; the server has both, from the root it holds.
///
/// Three bindings, and what each protects and does not:
///
/// - The uid (in the handle): a handle is served only by the export it
///   names, under that export's `read_only` and `squash`. Alone it does
///   not survive a uid given to another export: the next two do that.
/// - The volume (the filesystem's identity): a handle is served only on
///   the filesystem it was issued on. Two filesystems of one kind can have
///   the same root kernel handle (ext4's root is inode 2, generation 0, on
///   every volume; measured on XFS and btrfs too), so without this a uid
///   whose export moved to another volume, or a volume replaced under the
///   same path, would serve the old handles there, naming whatever has
///   their inode numbers. It does not tell a block-level copy (a disk
///   snapshot, `dd`) from its original: the copy keeps the UUID and the
///   inodes, and handles stay valid on it, which is what a restored
///   volume wants. An administrator changing the UUID (`tune2fs -U`)
///   loses every handle. On btrfs it is the whole filesystem's UUID: a
///   subvolume or a snapshot is told apart by the next binding.
/// - The directory (the root's kernel handle): a handle is served only
///   under the export's own directory on that volume. It is the same
///   across a restart and when the volume moves to another node, and
///   another directory, or a btrfs subvolume or snapshot (whose handles
///   carry its id), has another. So after a restart in which an export's
///   path changed within its filesystem, or two exports swapped uids, the
///   handles clients hold for the old export do not verify and are refused
///   as not ours ([`crate::fsal::Unusable::NotOurs`]: NFS3ERR_STALE).
///
/// The version byte is 1; any other value is a malformed handle
/// ([`crate::fsal::Unusable::Malformed`]: NFS3ERR_BADHANDLE), as is a
/// length no handle of the format has: both are told without the key,
/// before the signature is checked (`wire::open`). It leaves room for a
/// later format (one that names which key signed it, say), which this one
/// does not read.
///
/// A handle is at most 64 bytes (`MAX_HANDLE_LEN`: NFSv3's limit, RFC 1813
/// 2.4, the smallest of the protocols served; NFSv4 allows 128), so `n` is
/// at most 39. What
/// filesystems give (`n`, and the handle's length):
///
/// - tmpfs: 12 bytes, type 1 (`shmem_encode_fh`: generation, and the
///   inode number in two words): 37. Measured, in the tests.
/// - ext4: 8 bytes, type 1 (`FILEID_INO32_GEN`; no parent is asked
///   for): 33. Measured on the CI's ext4 volumes.
/// - XFS: 8 bytes, type 1, or 12 bytes, type 0x81, with 64-bit inode
///   numbers (`xfs_fs_encode_fh`): 33 or 37. Read, not measured.
/// - btrfs: 20 bytes, type 0x4d (`FILEID_BTRFS_WITHOUT_PARENT`, a
///   `struct btrfs_fid` up to its parent fields): 45. Read, not measured.
///
/// An export whose root's handle does not fit is refused when it is
/// built, saying how long the handle is and on what filesystem; an
/// object of the export whose handle does not fit (a filesystem whose
/// handles differ in length) is refused when its handle is asked for.
///
/// # Why every handle is signed
///
/// With `CAP_DAC_READ_SEARCH`, which `open_by_handle_at` needs, a handle
/// made up by hand opens any object of the filesystem, not only one under
/// the export's directory (`fs/fhandle.c`; exports(5) says the same of
/// nfsd). Without a signature, anyone who can send requests could:
///
/// - open any object on the filesystem an export's directory is on, and
///   that filesystem is the one the directory is on: a Kubernetes
///   `emptyDir` or `hostPath`, or a `subPath`, is a directory of the
///   node's shared filesystem, not a volume of its own;
/// - do it under whichever export's uid they wrote in the handle, so one
///   export's `read_only` and `squash` would not protect its objects from
///   another export on the same filesystem;
/// - do it without guessing on ext4 and btrfs, which accept a generation
///   of 0 for any inode (the 6.12 ext4 source: "a generation of 0 means
///   accept any"; on ext4 inode 2 with generation 0 is the filesystem's
///   root). XFS and tmpfs check the generation.
///
/// Linux nfsd and NFS-Ganesha do not sign their handles by default; they
/// rely on restricting which hosts may mount, which this server does not
/// have yet. (Linux mainline documents an opt-in `sign_fh` export option
/// for nfsd after v6.19, in `Documentation/filesystems/nfs/exporting.rst`,
/// "Signed Filehandles"; it answers a handle that does not verify with
/// NFS[34]ERR_STALE.) So here a handle is checked, in constant time, before the kernel
/// is asked anything, and one the server did not issue is never opened.
///
/// # What a handle promises
///
/// It names the object, whatever becomes of its names: renamed, moved to
/// another directory, its directory renamed, after a restart with the
/// same key. Two hard links are one object and have
/// one handle. When the object is gone, its handle is stale
/// (`open_by_handle_at` fails with `ESTALE`, which keeps its kind, and the
/// NFS layer answers `NFS3ERR_STALE`); a new object made at its name has
/// another handle (another inode, or another generation of it). An object
/// whose last name is removed while some process still holds it open is
/// not gone yet: its handle keeps answering until the last holder lets
/// go, then it is stale (the Linux client's own "silly rename" relies on
/// this).
///
/// A known property, with its basis: an object moved out of the export's
/// directory, but still on its filesystem, is still reached by the handle
/// a client holds. That is what Linux nfsd does without `subtree_check`
/// (its default; exports(5)): checking a handle's object against the
/// export's subtree costs a walk up the tree on every request, and nfsd's
/// own documentation discourages it. What a client cannot do with such a
/// handle is climb: `..` of a directory that is not under the export root
/// is refused (see [`HandleScheme::parent`] below), where nfsd without
/// `subtree_check` gives the real parent, outside the export. What it
/// still learns is a number: a listing of such a directory gives its `..`
/// the fileid the filesystem has for it, which is that of the directory
/// outside the export it is in by then (only the export root's `..` is
/// answered otherwise, `crate::fsal::listing`). nfsd tells the same
/// number, moving a directory out takes someone on the server, and a
/// fileid opens nothing.
///
/// # NFSv4
///
/// What carries over to an NFSv4 front end (RFC 7530, RFC 8881), and what
/// would have to change; the sources are the RFCs and Linux nfsd v6.12
/// (`fs/nfsd/nfs4proc.c`, `nfs4xdr.c`, `nfsfh.c`, `vfs.c`).
///
/// - Size: a handle is at most 64 bytes, which `nfs_fh4` (at most
///   `NFS4_FHSIZE`, 128) takes as it is; one handle serves both protocols.
///   Nothing in the format names NFSv3.
/// - Persistence: these handles are what RFC 8881 4.2.2 calls persistent
///   (the same value for the life of the object, across restarts), so
///   `fh_expire_type` would be `FH4_PERSISTENT`, as nfsd answers with
///   `no_subtree_check`. A gone object is `ESTALE` here and
///   NFS4ERR_STALE there.
/// - A handle that does not open says why, in the FSAL's own type
///   ([`crate::fsal::Unusable`]), which NFSv4 answers as NFSv3 does:
///   malformed (a length or version byte no handle has, told without the
///   key) is NFS4ERR_BADHANDLE (RFC 8881 15.1.2.1, "failed internal
///   consistency checks"); a signature that does not verify, or another
///   export's uid, is NFS4ERR_STALE, as nfsd's opt-in `sign_fh` answers
///   it, and as RFC 8881 4.2.2 has a file system "removed from the
///   server's namespace" make its handles stale: a handle signed with a
///   key the server no longer has, or bound to an export root that has
///   changed, cannot be told from a forgery, and is not malformed.
/// - Keys: each export's scheme holds its own key (one server key today,
///   handed to every export); an NFSv4 pseudo filesystem, whose objects
///   belong to no export, would sign with the server's key in its own
///   scheme. Nothing global holds a key.
/// - Crossing into another export: the mount-id refusal is in
///   [`HandleScheme::handle`], below the router. NFSv4 walks from a
///   pseudo root into exports and across them (a change of fsid,
///   `mounted_on_fileid`); that switch belongs in the router, which would
///   answer [`Boundary::OtherFilesystem`] with the root handle of the
///   export mounted there (RFC 8881 7.7) instead of NFSv3's ACCES. The
///   scheme and its format need not change.
/// - The `fsid` attribute (RFC 8881 5.8.1.9: "unique file system
///   identifier for the file system holding this object", two `uint64`):
///   made from the identity handles are bound to, one per space of inode
///   numbers (`super::fsid`: on btrfs, per subvolume), and kept by the
///   FSAL as NFSv4's two words (`crate::fsal::Fsid`), which NFSv3 folds.
///   An NFSv4 client takes a change of `fsid` for a filesystem boundary,
///   as NFSv3's Linux client does: it meets one at a btrfs subvolume
///   inside an export, where NFSv4 also needs `mounted_on_fileid` (the
///   number the parent lists the entry under, which btrfs gives as the
///   subvolume's id), and not between two exports of one filesystem,
///   which share the `fsid` as they do with nfsd (`nfsd4_encode_fattr4_fsid`
///   sends the export's UUID, which is the filesystem's). A pseudo root
///   above the exports would need an `fsid` of its own.
/// - LOOKUPP: [`HandleScheme::parent`] serves it, with the bound on its
///   walk. At an export root it answers [`Boundary::ExportRoot`]: NFSv3's
///   LOOKUP turns that into the root's own handle, and NFSv4's LOOKUPP
///   would answer the pseudo filesystem's directory above it, or
///   NFS4ERR_NOENT at the top (RFC 8881 18.14.3).
///
/// # Mount points
///
/// A handle is only issued for an object on the mount the export root is
/// on: `name_to_handle_at` gives the mount's id, and an object reached
/// across a mount point (a filesystem mounted inside the export, or a
/// bind mount) has another. RFC 1813 3.3.3 says the server "will not
/// allow a LOOKUP operation to cross a mountpoint" and gives the
/// directory under the mount point instead; Linux nfsd, without
/// `crossmnt` or `nohide`, answers that way. A process cannot open the
/// directory a mount covers, so this server refuses the LOOKUP instead,
/// as [`Boundary::OtherFilesystem`], which the NFSv3 LOOKUP handler answers
/// `NFS3ERR_ACCES`.
/// A handle opened is always on the root's mount: `open_by_handle_at`
/// decodes on the descriptor the scheme holds.
pub(in crate::fsal::local) struct KernelHandles {
    export_uid: u32,
    key: HandleKey,
    /// The export root, held (see [`ROOT`]): what every handle is opened
    /// on, and what tells the root from every other directory; shared
    /// with the canary ([`HandleScheme::held_root`]).
    mount: std::sync::Arc<OwnedFd>,
    /// The identity of the root held.
    root_id: ObjectId,
    /// The kernel handle of the root held, which signatures cover.
    root_fh: KernelFh,
    /// The identity of the filesystem the root is on, which signatures
    /// cover.
    volume: Volume,
    /// How the `fsid` of the export's objects is had, from that identity
    /// and the root held.
    fsids: Fsids,
    /// What to warn of where it could not be told that an ext4 has a
    /// journal (`journal::required`).
    journal_unchecked: Option<String>,
    /// The id of the mount the root is reached through.
    root_mount_id: i32,
    /// The root's handle.
    root_handle: FileHandle,
    /// For tests: what to do once, right after the first step up of a
    /// walk for `..`.
    #[cfg(test)]
    step_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl KernelHandles {
    /// The scheme for the export `export_uid` whose root is at `root`, a
    /// canonical path, signing its handles with `key`.
    ///
    /// The check that the export can be served is [`confirm`]: the root is
    /// named by its kernel handle, the handle sealed and opened again, and
    /// the root opened by it, which has to be the root held. When a step
    /// fails the export is refused, saying why (`startup`).
    pub(in crate::fsal::local) fn new(
        export_uid: u32,
        root: &Path,
        key: HandleKey,
    ) -> anyhow::Result<Self> {
        let mount = rustix::fs::open(root, ROOT, Mode::empty()).map_err(|error| {
            anyhow!(
                "Failed to open root path {:?}: {}",
                root,
                io::Error::from(error)
            )
        })?;
        let (root_fh, root_mount_id) = fh::name_to_handle(mount.as_fd()).map_err(|error| {
            anyhow!(startup::explain(
                root,
                mount.as_fd(),
                "name_to_handle_at",
                &error
            ))
        })?;
        let (filesystem, _) = startup::filesystem_of(mount.as_fd());
        let volume = volume::of(mount.as_fd(), &filesystem).map_err(|why| {
            anyhow!(
                "The export {} cannot be served: {why}. Every file handle is bound to the \
                 identity of the filesystem it was issued on; export a directory of a \
                 filesystem this server can read one from (ext4, XFS, btrfs, tmpfs)",
                root.display()
            )
        })?;
        // An ext4 without a journal does not keep what the server answers:
        // such an export is refused here (`journal`, the one place).
        let journal_unchecked = journal::required(mount.as_fd(), &filesystem)
            .map_err(|why| anyhow!("The export {} cannot be served: {why}", root.display()))?;
        let export = Export {
            uid: export_uid,
            volume: &volume.bytes,
            root: &root_fh,
        };
        let root_handle = confirm(root, mount.as_fd(), export, &key)?;
        let fsids = Fsids::of_root(mount.as_fd(), &volume).map_err(|error| {
            anyhow!(
                "The export {} cannot be served: the fsid of its objects cannot be told \
                 ({error})",
                root.display()
            )
        })?;
        let root_id = ObjectId::of(&fs::File::from(mount.try_clone()?).metadata()?);
        Ok(Self {
            export_uid,
            key,
            mount: std::sync::Arc::new(mount),
            root_id,
            root_fh,
            volume,
            fsids,
            journal_unchecked,
            root_mount_id,
            root_handle,
            #[cfg(test)]
            step_hook: std::sync::Mutex::new(None),
        })
    }

    /// For tests: do `then` once, right after the first step up of the
    /// next walk for `..`.
    #[cfg(test)]
    pub(in crate::fsal::local) fn after_first_step_up(&self, then: impl FnOnce() + Send + 'static) {
        *self.step_hook.lock().unwrap() = Some(Box::new(then));
    }

    #[cfg(test)]
    fn after_first_step_up_hook(&self) {
        let hook = self.step_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The export handles are issued for.
    fn export(&self) -> Export<'_> {
        Export {
            uid: self.export_uid,
            volume: &self.volume.bytes,
            root: &self.root_fh,
        }
    }

    /// The directory `..` of `dir` leads to. A directory outside the
    /// mount it was reached through (a directory that left the subtree of
    /// a bind-mounted export root) has none the kernel will give:
    /// `ENOENT`, which is refused as any other way out of the export.
    fn up(dir: &Pinned) -> io::Result<Pinned> {
        let fd = rustix::fs::openat(dir.fd(), "..", HOLD, Mode::empty()).map_err(|error| {
            if error == rustix::io::Errno::NOENT {
                at(Boundary::OutsideExport)
            } else {
                io::Error::from(error)
            }
        })?;
        Pinned::from_fd(fd)
    }
}

/// That the export at `root`, held by `mount`, can be served with handles
/// signed with `key`: its root's kernel handle (`export.root`), sealed for
/// `export`, opened again, and opened by the kernel on `mount`, has to be
/// the very directory `mount` holds. Its sealed handle, or why not, in
/// words.
fn confirm(
    root: &Path,
    mount: BorrowedFd<'_>,
    export: Export<'_>,
    key: &HandleKey,
) -> anyhow::Result<FileHandle> {
    let root_fh = export.root;
    let sealed = wire::seal(export, root_fh, key).map_err(|TooLong(length)| {
        anyhow!(startup::too_long(root, mount, length, MAX_KERNEL_LEN))
    })?;
    let opened = wire::open(&sealed, export, key)
        .ok()
        .filter(|again| again == root_fh)
        .ok_or_else(|| {
            anyhow!(
                "The export {} cannot be served: the handle of its root, sealed, did not \
                 open again",
                root.display()
            )
        })?;
    let fd = fh::open_by_handle(mount, &opened, HOLD)
        .map_err(|error| anyhow!(startup::explain(root, mount, "open_by_handle_at", &error)))?;
    let held = Pinned::from_fd(fd)?;
    let root_id = ObjectId::of(&fs::File::from(mount.try_clone_to_owned()?).metadata()?);
    if held.id() != root_id {
        return Err(anyhow!(startup::another_object(root)));
    }
    Ok(sealed)
}

/// The bytes an object is locked by: the length of the filesystem's
/// identity (a byte), the identity, the kernel handle's type (4 bytes,
/// big-endian) and its bytes. The identity is at most 16 bytes, and the
/// handle's bytes come last, so no two objects read alike.
fn lock_key_bytes(volume: &[u8], kernel: &KernelFh) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + volume.len() + 4 + kernel.bytes.len());
    key.push(u8::try_from(volume.len()).unwrap_or(u8::MAX));
    key.extend_from_slice(volume);
    key.extend_from_slice(&kernel.handle_type.to_be_bytes());
    key.extend_from_slice(&kernel.bytes);
    key
}

/// The error for a boundary met: of the kind a refusal has, with the
/// boundary inside for a front end to act on.
fn at(boundary: Boundary) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, boundary)
}

impl HandleScheme for KernelHandles {
    fn held_root(&self) -> Option<std::sync::Arc<OwnedFd>> {
        Some(std::sync::Arc::clone(&self.mount))
    }

    fn root(&self) -> FileHandle {
        self.root_handle.clone()
    }

    /// A handle that does not open is malformed or not this export's
    /// (`wire::open`), before the kernel is asked anything. Of what the
    /// kernel answers, `ESTALE` alone (`open_by_handle_at(2)`: the object
    /// is gone) is [`Unusable::Gone`](crate::fsal::Unusable::Gone); any
    /// other failure (descriptors exhausted, a permission refused, the
    /// object of another kind than required) is about the object, by its
    /// kind. nfsd turns most failures to decode a handle it accepted into
    /// `-ESTALE` (`nfsd_set_fh_dentry`, nfsfh.c:246-254, all but `ENOMEM`
    /// and `ETIMEDOUT`); here they keep their kind, which the NFS layer
    /// answers by: those two asked again, the others IO. What the kernel
    /// could not decode for any reason but `ENOMEM` it says is `ESTALE`
    /// itself (`do_handle_to_path`, fs/fhandle.c), a timeout too.
    fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned, Unopened> {
        let kernel: KernelFh =
            wire::open(handle, self.export(), &self.key).map_err(Unopened::Handle)?;
        let context = format!(
            "Cannot use the object of the handle where {:?} is required",
            requires
        );
        fh::open_by_handle(self.mount.as_fd(), &kernel, HOLD)
            .and_then(Pinned::from_fd)
            .and_then(|held| {
                requires.check(super::ftype_of(held.meta().file_type()))?;
                Ok(held)
            })
            .map_err(|error| {
                let error = Within::wrap(context, error);
                if error.kind() == io::ErrorKind::StaleNetworkFileHandle {
                    Unopened::Handle(HandleError::gone(error))
                } else {
                    Unopened::Object(error)
                }
            })
    }

    fn check(&self, handle: &FileHandle) -> Result<(), HandleError> {
        wire::open(handle, self.export(), &self.key).map(|_| ())
    }

    /// The identity of the filesystem and the kernel's handle, from the
    /// handle once it verifies (`wire::open`): the inode, which is what
    /// Linux nfsd's locks are on (the VFS's lock list of the inode,
    /// fs/locks.c), whatever export or name reached it. The kernel gives
    /// one object one handle on one superblock, through any mount of it;
    /// the one exception known, a directory of an XFS mounted again with
    /// `inode32` (`Filesystem`'s doc), is no regular file, and only a
    /// regular file is locked.
    fn lock_key(&self, handle: &FileHandle) -> Result<Vec<u8>, HandleError> {
        let kernel = wire::open(handle, self.export(), &self.key)?;
        Ok(lock_key_bytes(&self.volume.bytes, &kernel))
    }

    fn reached(&self, reached: Reached) -> io::Result<Pinned> {
        Pinned::from_fd(reached.0)
    }

    /// The export root's parent is above the export: refused as
    /// [`Boundary::ExportRoot`], judged against the root the scheme holds
    /// (whatever stands at the root's path now), for the protocol layer to
    /// answer as its protocol says. Any other directory's parent is what
    /// `..` leads to, held once and returned as it was held, if the walk
    /// up from there, one `..` at a time, meets the root held: before the
    /// top of everything the process sees (where `..` is the directory
    /// itself), and within [`MAX_STEPS_UP`] steps. A directory not under
    /// the root (moved out of the export, which keeps its handle, see
    /// above) is refused as [`Boundary::OutsideExport`], so that it cannot
    /// be climbed out of; one too deep as [`Boundary::TooDeep`].
    ///
    /// The walk goes on across mounts and devices: a btrfs subvolume has
    /// a device number of its own on the same mount, and the export's
    /// directory is met, or not, by its identity alone. What the walk
    /// sees is racy as any walk of names is: a directory moved meanwhile
    /// is judged where the walk found it, and the bound ends the walk
    /// whatever is moved.
    fn parent(&self, dir: &Pinned) -> io::Result<Pinned> {
        if dir.id() == self.root_id {
            return Err(at(Boundary::ExportRoot));
        }
        let parent = Self::up(dir)?;
        #[cfg(test)]
        self.after_first_step_up_hook();
        let mut at_id = parent.id();
        let mut walking = None;
        for _ in 0..MAX_STEPS_UP {
            if at_id == self.root_id {
                return Ok(parent);
            }
            let above = Self::up(walking.as_ref().unwrap_or(&parent))?;
            if above.id() == at_id {
                return Err(at(Boundary::OutsideExport));
            }
            at_id = above.id();
            walking = Some(above);
        }
        Err(at(Boundary::TooDeep))
    }

    fn is_root(&self, dir: &Pinned) -> bool {
        dir.id() == self.root_id
    }

    fn handle(&self, object: &Pinned) -> io::Result<FileHandle> {
        let (kernel, mount_id) = fh::name_to_handle(object.fd())?;
        if mount_id != self.root_mount_id {
            return Err(at(Boundary::OtherFilesystem));
        }
        wire::seal(self.export(), &kernel, &self.key).map_err(|TooLong(length)| {
            io::Error::other(format!(
                "{} has a kernel handle of {length} bytes, more than fit in a file handle",
                object.id()
            ))
        })
    }

    fn changed(&self, _change: super::Change) -> io::Result<()> {
        Ok(())
    }

    /// The identity signatures cover (`volume::of`): the superblock's
    /// UUID or its fold, which btrfs gives the same in every subvolume,
    /// and which a bind mount shares with what it binds.
    fn filesystem(&self) -> Option<Vec<u8>> {
        Some(self.volume.bytes.clone())
    }

    fn volume(&self) -> String {
        self.volume.to_string()
    }

    fn fsids(&self) -> Fsids {
        self.fsids
    }

    fn volume_warning(&self) -> Option<String> {
        let warnings: Vec<String> = [self.volume.warning(), self.journal_unchecked.clone()]
            .into_iter()
            .flatten()
            .collect();
        (!warnings.is_empty()).then(|| warnings.join(" Also: "))
    }
}

#[cfg(test)]
pub(in crate::fsal::local) mod for_tests {
    use super::*;

    /// [`confirm`], for a test that hands it a kernel handle that is not
    /// the root's.
    pub(in crate::fsal::local) fn confirm_with(
        root: &Path,
        mount: BorrowedFd<'_>,
        root_fh: &KernelFh,
    ) -> anyhow::Result<FileHandle> {
        let export = Export {
            uid: 7,
            volume: &[1; 16],
            root: root_fh,
        };
        confirm(root, mount, export, &HandleKey::for_test())
    }
}
