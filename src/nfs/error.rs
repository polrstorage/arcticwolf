//! The statuses of NFSv3 for what the backend answered: the one mapping
//! from an OS error to a status ([`os_error_status`], nfsd's `nfserrno`),
//! what each kind of procedure answers otherwise around it, and the
//! statuses of a refused name or of a handle that reaches nothing. By the
//! type of the error and the OS error in it, never by its words, which
//! carry names the client chose.

use std::io::ErrorKind;

use crate::fsal::{EntryName, HandleError, LookupName, NameRefused, Refusal, Unkinded, Unusable};
use crate::protocol::v3::filename::filename3;
use crate::protocol::v3::nfs::nfsstat3;

/// The status of a change the backend made and could not sync
/// (`fsal::NotSynced`): the status of its sync's OS error, as nfsd answers
/// `nfserrno` of its commit's error (fs/nfsd/vfs.c), through the one
/// mapping ([`os_error_status`]; the sync's error is the first in the
/// chain): NFS3ERR_NOSPC, NFS3ERR_ROFS, NFS3ERR_DQUOT, NFS3ERR_JUKEBOX for
/// ENOMEM and EAGAIN ([`status_for_kind`] says what that means for a
/// change already made), or NFS3ERR_IO for EIO and what has no status of
/// its own. So a sync is answered alike by every procedure that asks this
/// and by those that answer by the one mapping directly (RENAME, LINK,
/// READ, WRITE, COMMIT). By the error's type, never its words: every
/// handler of a modifying procedure asks this first of a backend error.
pub(crate) fn not_synced_status(e: &anyhow::Error) -> Option<nfsstat3> {
    crate::fsal::not_synced(e).and_then(|_| os_error_status(e))
}

/// The status of a REMOVE or an RMDIR whose removal, once the backend's
/// checked call let it through its gate, came to `e`: a refusal by the
/// sticky rule judged on the entry held ([`refused_status`]: NFS3ERR_PERM),
/// a name too long for the filesystem ([`too_long`]), and otherwise the
/// status of the OS error, the removal's or its sync's, through the one
/// mapping ([`os_error_status`]), as nfsd answers `nfserrno` of what
/// `vfs_unlink` or `vfs_rmdir` gave it (`nfsd_unlink`, fs/nfsd/vfs.c):
/// EPERM (an immutable or append-only entry or directory) NFS3ERR_PERM,
/// EACCES NFS3ERR_ACCES, EOPNOTSUPP NFS3ERR_NOTSUPP, EAGAIN
/// NFS3ERR_JUKEBOX, and the rest as that mapping says; a failure with no
/// OS error in it NFS3ERR_IO. A directory given to REMOVE is
/// NFS3ERR_ISDIR, the answer of `unlink(2)`, which RFC 1813 does not list
/// among REMOVE's errors.
pub(crate) fn removal_status(e: &anyhow::Error) -> nfsstat3 {
    if let Some(refused) = e
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
    {
        return refused_status(*refused);
    }
    too_long(e)
        .or_else(|| os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

/// The status of the OS error a backend call failed with, the first in
/// the error's chain: the one mapping from an OS error to a status, which
/// the procedures that answer by the error share, each saying where it
/// calls this what it answers otherwise ([`io_error_status`],
/// [`creating_error_status`], [`removal_status`]). `None` for a failure that carries no OS
/// error. The statuses are nfsd's: `nfserrno` (fs/nfsd/vfs.c, v6.8 from
/// line 60, v7.0 from line 63), row for row; the test
/// `every_row_of_nfsds_nfserrno_is_answered_as_nfsd_answers_it` holds the
/// whole table, and says where and why this answers otherwise.
pub(crate) fn os_error_status(e: &anyhow::Error) -> Option<nfsstat3> {
    e.chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(os_status)
}

/// The status of one OS error ([`os_error_status`]). By its number where
/// Rust's kind does not tell nfsd's rows apart ([`Unkinded`]: `EPERM` has
/// the kind of `EACCES`, `ENOSYS` that of `EOPNOTSUPP`, and `ENOKEY`,
/// `ENXIO`, `ENODEV` and `ENFILE` none of their own); by its kind for the
/// rest ([`status_for_kind`], and `EOPNOTSUPP`'s, here and not there: a
/// gate's refusal never has it). The match has no catch-all: an error
/// told by its number that has no status here does not compile.
fn os_status(error: &std::io::Error) -> nfsstat3 {
    match Unkinded::of(error) {
        // Not permitted: not the owner, no privilege, an immutable file;
        // and a file encrypted with fscrypt whose key is not loaded.
        Some(Unkinded::NotPermitted | Unkinded::NoKey) => nfsstat3::NFS3ERR_PERM,
        // A system call the filesystem or kernel does not have: nfsd has
        // no row for it, its "non-standard errno", IO.
        Some(Unkinded::NoSuchCall) => nfsstat3::NFS3ERR_IO,
        Some(Unkinded::NoSuchAddress) => nfsstat3::NFS3ERR_NXIO,
        Some(Unkinded::NoSuchDevice) => nfsstat3::NFS3ERR_NODEV,
        Some(Unkinded::FileTableFull) => nfsstat3::NFS3ERR_SERVERFAULT,
        None => match error.kind() {
            ErrorKind::Unsupported => nfsstat3::NFS3ERR_NOTSUPP,
            kind => status_for_kind(kind),
        },
    }
}

/// The status of a READ, a WRITE or a COMMIT the backend failed: by the
/// type of its error and the OS error in it, never its words.
///
/// - A handle that reaches no object: [`handle_status`].
/// - The kernel's refusal of a WRITE made as the caller, which a backend
///   carries as a [`Refused`](crate::fsal::Refused): its status
///   ([`refused_status`]), EACCES NFS3ERR_ACCES, EPERM NFS3ERR_PERM.
/// - Any other: the status of the OS error the call failed with
///   ([`os_error_status`]), as nfsd answers `nfserrno` of what
///   `vfs_iter_write` or `vfs_iter_read` gave it (`nfsd_vfs_write`,
///   fs/nfsd/vfs.c): a `pwrite` refused ENOSPC is NFS3ERR_NOSPC, EDQUOT
///   NFS3ERR_DQUOT, EFBIG NFS3ERR_FBIG, EROFS NFS3ERR_ROFS, EACCES
///   NFS3ERR_ACCES, EPERM (a file made immutable) and ENOKEY (a file
///   encrypted whose key is not loaded) NFS3ERR_PERM, ENXIO NFS3ERR_NXIO,
///   ENOMEM and EAGAIN NFS3ERR_JUKEBOX, ENFILE NFS3ERR_SERVERFAULT; EIO,
///   ENOSYS, and what has no status of its own, NFS3ERR_IO. The EAGAIN of
///   the backend's own read without waiting (`RWF_NOWAIT`) never comes
///   here: that read is made again on the blocking pool. A change made
///   and not synced (a WRITE asked to be stable, a COMMIT) carries its
///   sync's error, and is answered by that.
///
/// What these three answer otherwise than the one mapping: they take no
/// name, so what is not found is what the handle names, NFS3ERR_STALE and
/// not NFS3ERR_NOENT; RFC 1813 lists NFS3ERR_NOTSUPP for none of them, so
/// an EOPNOTSUPP is NFS3ERR_IO; and so is a failure with no OS error in
/// it.
pub(crate) fn io_error_status(e: &anyhow::Error) -> nfsstat3 {
    if let Some(status) = handle_status(e) {
        return status;
    }
    // The kernel's refusal of a WRITE made as the caller (a file with the
    // set-uid or set-gid bit, `as_caller::pwrite` in the local backend):
    // EACCES and EPERM carried as a `Refused`, answered as the OS error
    // would be.
    if let Some(refused) = e
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
    {
        return refused_status(*refused);
    }
    match os_error_status(e) {
        Some(nfsstat3::NFS3ERR_NOENT) => nfsstat3::NFS3ERR_STALE,
        Some(nfsstat3::NFS3ERR_NOTSUPP) | None => nfsstat3::NFS3ERR_IO,
        Some(status) => status,
    }
}

/// The status of a change of attributes the backend could not make
/// (SETATTR's), by the type of the error and the OS error in it, never by
/// its words, in the order RENAME and LINK ask them:
///
/// - a change made and not synced: the status of its sync's error
///   ([`not_synced_status`]);
/// - a handle that reaches no object: [`handle_status`];
/// - any other: the status of the OS error, as nfsd answers `nfserrno` of
///   what `notify_change` gave it (`nfsd_setattr`, and `nfserrno` in
///   fs/nfsd/vfs.c v6.8, from line 60): of the four system calls the
///   change is made with (`ftruncate(2)`, `chmod(2)`, `fchownat(2)`,
///   `utimensat(2)`), EPERM NFS3ERR_PERM (a daemon without `CAP_CHOWN`, an
///   immutable or append-only file), EACCES NFS3ERR_ACCES, EROFS
///   NFS3ERR_ROFS, ENOSPC NFS3ERR_NOSPC, EDQUOT NFS3ERR_DQUOT (a chown that
///   moves the blocks to an owner over quota), EFBIG NFS3ERR_FBIG, EINVAL
///   NFS3ERR_INVAL, EOPNOTSUPP NFS3ERR_NOTSUPP, ENOMEM NFS3ERR_JUKEBOX,
///   EAGAIN NFS3ERR_JUKEBOX (the `ftruncate` breaking a delegation without
///   waiting), ENOKEY NFS3ERR_PERM (an encrypted file whose key is not
///   loaded), ETXTBSY (a file being run, reopened for writing to set its
///   size), ENOSYS, EIO and what has no status of its own NFS3ERR_IO
///   ([`os_error_status`]);
/// - a failure with no OS error in it: NFS3ERR_IO.
pub(crate) fn setattr_error_status(e: &anyhow::Error) -> nfsstat3 {
    // A sync's error first, as every procedure answers a change made and
    // not synced: through the same mapping as below, so the order does
    // not change the status, only says where it was decided.
    not_synced_status(e)
        .or_else(|| handle_status(e))
        .or_else(|| os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

/// The status of a creating procedure (CREATE, MKDIR, SYMLINK, MKNOD)
/// whose making failed with `e`: by the type of the error and the OS
/// error in it, never by the words around it, and alike for the four. The
/// statuses are nfsd's, `nfserrno` of what `vfs_create`, `vfs_mkdir`,
/// `vfs_symlink` or `vfs_mknod` gave it (`nfsd3_create_file`,
/// fs/nfsd/nfs3proc.c; `nfsd_create_locked` and `nfsd_symlink`,
/// fs/nfsd/vfs.c), which are RFC 1813's where it lists them for these
/// procedures:
///
/// - a handle that reaches nothing: [`handle_status`];
/// - `ENAMETOOLONG`: NFS3ERR_NAMETOOLONG ([`too_long`]);
/// - `EEXIST`: NFS3ERR_EXIST (a name that is taken; for CREATE, GUARDED,
///   or EXCLUSIVE of another file);
/// - `EPERM`: NFS3ERR_PERM (a device node, other than the whiteout,
///   asked by anyone but the superuser; an immutable directory). Rust
///   gives it the kind of `EACCES`, so it is told by its number
///   ([`os_error_status`]); and `ENOKEY` (a directory encrypted with
///   fscrypt whose key is not loaded);
/// - `EACCES`: NFS3ERR_ACCES (the caller may not add an entry to the
///   directory: its mode, or an ACL the handler's gate does not read);
/// - `EDQUOT`: NFS3ERR_DQUOT (the caller's quota, which the object is
///   charged to);
/// - `ENOSPC`: NFS3ERR_NOSPC; `EROFS`: NFS3ERR_ROFS;
/// - `EMLINK`: NFS3ERR_MLINK (a directory that can take no more
///   subdirectories; RFC 1813 does not list it for MKDIR, nfsd answers it);
/// - `ENOMEM`: NFS3ERR_JUKEBOX, "the client should wait and then try the
///   request with a new RPC transaction ID" (RFC 1813 2.6): the kernel had
///   no memory for the call, or for the caller's credentials it is made
///   with, which is how nfsd answers its own `nfsd_setuser` failing so
///   (fs/nfsd/auth.c; `nfserrno`); and `EAGAIN`, a call that would wait;
/// - `EOPNOTSUPP`: NFS3ERR_NOTSUPP (a filesystem that makes no such
///   object); `ENOENT`: NFS3ERR_NOENT, which RFC 1813 lists for none of
///   the four and nfsd answers (the directory was removed while it was
///   held: `may_create`, fs/namei.c, `IS_DEADDIR`);
/// - any other OS error, a sync's that failed after the change was made
///   among them: as the one mapping says ([`os_error_status`]);
/// - a failure with no OS error in it: NFS3ERR_IO.
pub(crate) fn creating_error_status(e: &anyhow::Error) -> nfsstat3 {
    handle_status(e)
        .or_else(|| too_long(e))
        .or_else(|| os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

/// The NFSv3 status of a gate's refusal (`crate::fsal::Gate::judge`):
/// an object of another kind by its kind ([`status_for_kind`]:
/// NFS3ERR_NOTDIR, NFS3ERR_ISDIR, NFS3ERR_INVAL, RFC 1813 2.6), a change
/// a read-only export refuses NFS3ERR_ROFS, a caller without the
/// permission NFS3ERR_ACCES; and the sticky rule's NFS3ERR_PERM, what
/// `unlink(2)` answers (EPERM), which RFC 1813 does not list for REMOVE
/// or RMDIR. Of a change of attributes (`crate::fsal::access::may_set`):
/// a change only the owner may make NFS3ERR_PERM, a size too large
/// NFS3ERR_FBIG, an object changed since the guard's ctime
/// NFS3ERR_NOT_SYNC (RFC 1813 3.3.2). Of a call made as the caller, the
/// kernel's refusal as nfsd's `nfserrno` answers it: EACCES
/// ([`Denied`](crate::fsal::Refused::Denied)) NFS3ERR_ACCES, EPERM
/// ([`NotPermitted`](crate::fsal::Refused::NotPermitted)) NFS3ERR_PERM.
pub(crate) fn refused_status(refused: crate::fsal::Refused) -> nfsstat3 {
    match refused {
        crate::fsal::Refused::Kind(kind, _) => status_for_kind(kind),
        crate::fsal::Refused::ReadOnly => nfsstat3::NFS3ERR_ROFS,
        crate::fsal::Refused::Denied => nfsstat3::NFS3ERR_ACCES,
        crate::fsal::Refused::Sticky
        | crate::fsal::Refused::NotPermitted
        | crate::fsal::Refused::NotOwner => nfsstat3::NFS3ERR_PERM,
        crate::fsal::Refused::TooLarge => nfsstat3::NFS3ERR_FBIG,
        crate::fsal::Refused::ChangedSince => nfsstat3::NFS3ERR_NOT_SYNC,
    }
}

/// The NFSv3 status that stands for an OS error of `kind`.
pub(crate) fn status_for_kind(kind: ErrorKind) -> nfsstat3 {
    match kind {
        ErrorKind::NotFound => nfsstat3::NFS3ERR_NOENT,
        ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
        ErrorKind::AlreadyExists => nfsstat3::NFS3ERR_EXIST,
        ErrorKind::CrossesDevices => nfsstat3::NFS3ERR_XDEV,
        ErrorKind::NotADirectory => nfsstat3::NFS3ERR_NOTDIR,
        ErrorKind::IsADirectory => nfsstat3::NFS3ERR_ISDIR,
        ErrorKind::InvalidInput => nfsstat3::NFS3ERR_INVAL,
        ErrorKind::FileTooLarge => nfsstat3::NFS3ERR_FBIG,
        ErrorKind::StorageFull => nfsstat3::NFS3ERR_NOSPC,
        ErrorKind::ReadOnlyFilesystem => nfsstat3::NFS3ERR_ROFS,
        ErrorKind::TooManyLinks => nfsstat3::NFS3ERR_MLINK,
        ErrorKind::InvalidFilename => nfsstat3::NFS3ERR_NAMETOOLONG,
        ErrorKind::DirectoryNotEmpty => nfsstat3::NFS3ERR_NOTEMPTY,
        ErrorKind::QuotaExceeded => nfsstat3::NFS3ERR_DQUOT,
        ErrorKind::StaleNetworkFileHandle => nfsstat3::NFS3ERR_STALE,
        // "The client should wait and then try the request with a new
        // RPC transaction ID" (RFC 1813 2.6): the kernel had no memory
        // for the call. RFC 1813 lists NFS3ERR_JUKEBOX for no procedure;
        // this is nfsd's reading (`nfserrno` gives ENOMEM
        // `nfserr_jukebox`, fs/nfsd/vfs.c), and it holds wherever this
        // mapping reaches: also for a change that was made and whose
        // sync failed for want of memory, which the client then asks for
        // again though it is made, as it does of nfsd.
        ErrorKind::OutOfMemory => nfsstat3::NFS3ERR_JUKEBOX,
        // The same, for a call that would have waited (EAGAIN) and one
        // that timed out (ETIMEDOUT, a filesystem over a network), as
        // `nfserrno` answers them.
        ErrorKind::WouldBlock | ErrorKind::TimedOut => nfsstat3::NFS3ERR_JUKEBOX,
        // E2BIG, as `nfserrno` answers it.
        ErrorKind::ArgumentListTooLong => nfsstat3::NFS3ERR_FBIG,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

/// Classify a failure to fetch what a handle names as `NFS3ERR_BADHANDLE`,
/// `NFS3ERR_STALE`, `NFS3ERR_JUKEBOX` or `NFS3ERR_IO`: for `getattr` and
/// `fs_stats`, the two fetches that take any kind of object, which is how
/// GETATTR answers and how every gate first meets a handle.
///
/// A handle that reaches no object, as the backend says by its type, is
/// answered by why ([`handle_status`]); what follows is for every other
/// failure.
///
/// `NFS3ERR_STALE` when the object the handle names is gone: "The file
/// referred to by that file handle no longer exists or access to it has
/// been revoked" (RFC 1813 section 2.6). The kernel's handles say that
/// with `ESTALE` (`StaleNetworkFileHandle`, from `open_by_handle_at(2)`);
/// `NotFound`, and `NotADirectory` as well (something on the way that was
/// a directory is one no more), are what a backend that reaches objects
/// by their names would say. These fetches ask for no kind of object,
/// so "not a directory" cannot be about the object itself here. Where an
/// operation does ask for a kind, its refusal is not classified here: it
/// goes through [`os_error_status`] and is `NFS3ERR_NOTDIR`, which
/// is defined for "a non-directory in a directory operation".
///
/// `NFS3ERR_JUKEBOX` ("The client should wait and then try the request
/// with a new RPC transaction ID", RFC 1813 section 2.6) for `ENOMEM` and
/// `ETIMEDOUT`, and for nothing else: the two failures to decode a handle
/// that nfsd does not make `-ESTALE` (`nfsd_set_fh_dentry`,
/// fs/nfsd/nfsfh.c, v6.12 and v7.0), which its `nfserrno` (vfs.c) answers
/// so. A Linux client asks again until it is answered otherwise
/// (`nfs3_rpc_wrapper`, fs/nfs/nfs3proc.c), so a failure that need not
/// pass must not be one of these.
///
/// `NFS3ERR_IO` for every other failure, which says nothing about the
/// handle. A daemon that may not search a directory on the way is not
/// `NFS3ERR_ACCES`: that status is about the caller's permission. A
/// daemon out of descriptors is IO as well: `EMFILE` and `ENFILE` are
/// limits an operator set, and last while what fills them does. So is
/// `EAGAIN`, which `nfserrno` answers `NFS3ERR_JUKEBOX`: in nfsd it is an
/// export mountd has not told of yet (`cache_check`,
/// net/sunrpc/cache.c), which this server has none of, and no fetch of
/// the local backend asks the kernel not to wait.
///
/// Walks the anyhow error chain looking for a `std::io::Error` so callers
/// like `LocalFilesystem::getattr` — which wrap the underlying io error in
/// a context string — are classified by its kind. An error that is neither
/// a [`HandleError`] nor carries an io::Error says nothing of the handle,
/// whatever its words, and is `NFS3ERR_IO`: a backend refuses a handle
/// with a `HandleError`, as the router and the local backend do.
pub(crate) fn classify_handle_error(e: &anyhow::Error) -> nfsstat3 {
    if let Some(status) = handle_status(e) {
        return status;
    }
    for cause in e.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                ErrorKind::NotFound
                | ErrorKind::NotADirectory
                | ErrorKind::StaleNetworkFileHandle => nfsstat3::NFS3ERR_STALE,
                ErrorKind::OutOfMemory | ErrorKind::TimedOut => nfsstat3::NFS3ERR_JUKEBOX,
                _ => nfsstat3::NFS3ERR_IO,
            };
        }
    }
    nfsstat3::NFS3ERR_IO
}

/// The status of a request that failed because a handle reaches no
/// object, by why ([`HandleError`], the FSAL's own type: never the words),
/// and `None` for any other failure. The dispatcher answers every request
/// that met one on a handle the client sent with it (`super::stale`), and
/// [`classify_handle_error`] too. Each with its basis:
///
/// - [`Unusable::Malformed`]: `NFS3ERR_BADHANDLE`, "Illegal NFS file
///   handle. The file handle failed internal consistency checks" (RFC
///   1813 section 2.6). nfsd answers `nfserr_badhandle` for a handle of
///   another version or too short for its header (`nfsd_set_fh_dentry`,
///   nfsfh.c), before it looks for the export.
/// - [`Unusable::NotOurs`]: `NFS3ERR_STALE`. The RFC does not say what a
///   handle the server never issued is; nfsd answers an export it cannot
///   find `nfserr_stale` (`rqst_exp_find` giving `-ENOENT`, the same
///   function), and its opt-in `sign_fh` a signature that does not
///   verify NFS[34]ERR_STALE (`Documentation/filesystems/nfs/exporting.rst`).
///   A handle signed with a key the server no longer has, or for an
///   export root that changed, is one of these, and a client told STALE
///   gives it up, as it should.
/// - [`Unusable::Gone`]: `NFS3ERR_STALE`, "The file referred to by that
///   file handle no longer exists or access to it has been revoked" (RFC
///   1813 section 2.6); nfsd turns a handle it cannot decode into
///   `-ESTALE`, `nfserr_stale`.
/// - [`Unusable::PortNotReserved`]: `NFS3ERR_PERM`, what nfsd answers a
///   call from a port of 1024 or more on an export without `insecure`
///   (`nfsd_setuser_and_check_port`, fs/nfsd/nfsfh.c, v6.12 and v7.0),
///   whatever the procedure: this is the one place it becomes a status,
///   for every procedure that takes a handle (`super::stale`).
///
/// The match has no catch-all: a fourth reason is one this does not
/// compile without.
pub(crate) fn handle_status(e: &anyhow::Error) -> Option<nfsstat3> {
    HandleError::of(e).map(|why| match why {
        Unusable::Malformed => nfsstat3::NFS3ERR_BADHANDLE,
        Unusable::NotOurs | Unusable::Gone => nfsstat3::NFS3ERR_STALE,
        Unusable::PortNotReserved => nfsstat3::NFS3ERR_PERM,
    })
}

/// The procedures that take the name of an entry (RFC 1813 section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameIn {
    Create,
    Mkdir,
    Symlink,
    Mknod,
    Remove,
    Rmdir,
    /// Either name: the two are answered alike.
    Rename,
    Link,
}

/// The name of an entry `procedure` was given, checked; or, when it is no
/// name of an entry, the status `procedure` answers for it. Every handler
/// that takes a name calls this (or [`lookup_name`]) first, before it
/// looks at a handle: the backend is only ever given a checked name. So a
/// refused name is answered before a malformed or stale handle (LOOKUP of
/// `a/b` is ACCES, CREATE of `.` EXIST, RENAME or LINK of `.` INVAL,
/// whatever the handle). RFC 1813 gives no order. nfsd refuses an empty
/// name, a `/` or a NUL while decoding the arguments, before any handle;
/// for `.` and `..` in RENAME and LINK it verifies both handles first
/// (`nfsd_rename`, vfs.c:1816-1830, and `nfsd_link`, vfs.c:1719-1732:
/// `fh_verify` of each, then `isdotent`), so there a request with a bad
/// handle and a dot name gets the handle's status from nfsd and the
/// name's here. The order was decided with the name checks, and is kept.
///
/// What a refused name is answered, with its basis. The project's rule is
/// RFC 1813 first, and Linux nfsd (v6.12) where the RFC is silent.
///
/// - Longer than `crate::limits::MAX_NAME`, 255 bytes:
///   `NFS3ERR_NAMETOOLONG` in every procedure, whatever its bytes, before
///   the handle, the export and the caller's permission are looked at
///   ([`too_long_name`]); checks of the other arguments keep their place
///   (MKNOD's type, CREATE's attributes, SYMLINK's target). RFC 1813
///   section 3.2, item 4; nfsd refuses it while decoding, before it
///   looks at the bytes (`svcxdr_decode_filename3`, a GARBAGE_ARGS
///   reply). The decoder keeps none of its bytes
///   (`protocol::v3::filename`).
/// - Empty, `/` or a NUL byte: `NFS3ERR_ACCES` in every procedure. RFC
///   1813 section 3.2, item 1 for the empty name ("The server should
///   return the error, NFS3ERR_ACCES"), item 5 for "characters that it can
///   not handle" ("the error, NFS3ERR_EACCES, should be returned"). nfsd
///   refuses all three while decoding (`svcxdr_decode_filename3` in
///   nfs3xdr.c, a GARBAGE_ARGS reply), and `lookup_one_len` (fs/namei.c)
///   with `EACCES`.
/// - `.` or `..` where an entry is made: `NFS3ERR_EXIST`. For MKDIR that
///   is RFC 3.3.9 ("Many server implementations will not allow the
///   filenames, "." or "..", to be used as targets in a MKDIR operation.
///   In this case, the server should return NFS3ERR_EXIST"). For CREATE,
///   SYMLINK and MKNOD the RFC is silent, and the basis is nfsd alone:
///   `nfsd3_create_file`, `nfsd_symlink` and `nfsd_create` (MKNOD's
///   path) answer `isdotent` with `nfserr_exist`.
/// - `.` or `..` in REMOVE: `NFS3ERR_ACCES`. The RFC is silent; nfsd's
///   `nfsd_unlink` answers `isdotent` with `nfserr_acces`.
/// - In RMDIR: `NFS3ERR_INVAL` for `.` and `NFS3ERR_EXIST` for `..`, as
///   RFC 3.3.13 says of the servers on which they are illegal. nfsd goes
///   through `nfsd_unlink` and answers `NFS3ERR_ACCES` for both.
/// - In RENAME, either name: `NFS3ERR_INVAL`, as RFC 3.3.14 says of the
///   servers on which they are illegal "as either from.name or to.name".
///   nfsd: `nfsd_rename` answers `nfserr_perm`.
/// - In LINK: `NFS3ERR_INVAL`. RFC 3.3.15: "The comments regarding the
///   target name applies as well", those of RENAME. nfsd: `nfsd_link`
///   answers `nfserr_exist`.
///
/// A name within the bound that is too long for the filesystem is not
/// refused here: the call that uses it fails with `ENAMETOOLONG`, and
/// [`too_long`] answers that.
pub(crate) fn entry_name(name: &filename3, procedure: NameIn) -> Result<EntryName, nfsstat3> {
    EntryName::new(too_long_name(name)?).map_err(|NameRefused(refusal)| {
        match (refusal, procedure) {
            (Refusal::Empty | Refusal::Slash | Refusal::Nul, _) => nfsstat3::NFS3ERR_ACCES,
            (_, NameIn::Create | NameIn::Mkdir | NameIn::Symlink | NameIn::Mknod) => {
                nfsstat3::NFS3ERR_EXIST
            }
            (_, NameIn::Remove) => nfsstat3::NFS3ERR_ACCES,
            (Refusal::Dot, NameIn::Rmdir) => nfsstat3::NFS3ERR_INVAL,
            (Refusal::DotDot, NameIn::Rmdir) => nfsstat3::NFS3ERR_EXIST,
            (_, NameIn::Rename | NameIn::Link) => nfsstat3::NFS3ERR_INVAL,
        }
    })
}

/// What LOOKUP is asked for, checked; or, as [`entry_name`] says,
/// `NFS3ERR_NAMETOOLONG` for a name longer than any name is and
/// `NFS3ERR_ACCES` for one that is empty or holds a `/` or a NUL byte.
/// LOOKUP takes `.` and `..` (RFC 1813 sections 3.2 and 3.3.3).
pub(crate) fn lookup_name(name: &filename3) -> Result<LookupName, nfsstat3> {
    LookupName::new(too_long_name(name)?).map_err(|_| nfsstat3::NFS3ERR_ACCES)
}

/// The bytes of `name`; `NFS3ERR_NAMETOOLONG` for a name the request gave
/// longer than `crate::limits::MAX_NAME`, which has none: the one way
/// from a request's name to its bytes.
fn too_long_name(name: &filename3) -> Result<&[u8], nfsstat3> {
    name.name().map_err(|_| nfsstat3::NFS3ERR_NAMETOOLONG)
}

/// `NFS3ERR_NAMETOOLONG` when the backend failed because a name was too
/// long for the filesystem (`ENAMETOOLONG`, the OS error kind
/// `InvalidFilename`), and `None` for any other failure, which the
/// handler answers as it always has. Every handler that takes a name asks
/// this first.
///
/// RFC 1813 section 3.2, item 4: with PATHCONF's `no_trunc` TRUE, which
/// is what this server reports, the operation "will fail with the error,
/// NFS3ERR_NAMETOOLONG". nfsd refuses a name longer than `NFS3_MAXNAMLEN`
/// (255) while decoding the arguments, like a slash (`svcxdr_decode_filename3`,
/// the length check: a GARBAGE_ARGS reply); a shorter name too long for the
/// filesystem gets `ENAMETOOLONG` from it, which `nfserrno` answers
/// NAMETOOLONG.
pub(crate) fn too_long(e: &anyhow::Error) -> Option<nfsstat3> {
    let too_long = e
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == ErrorKind::InvalidFilename);
    too_long.then_some(nfsstat3::NFS3ERR_NAMETOOLONG)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::nfs::nfsstat3;

    /// The kernel's refusal of a WRITE made as the caller, which the
    /// backend carries as a `Refused` with no OS error in it, is answered
    /// as nfsd answers the EACCES and EPERM of its own write (`nfserrno`):
    /// NFS3ERR_ACCES and NFS3ERR_PERM, not NFS3ERR_IO.
    #[test]
    fn a_write_the_kernel_refuses_the_caller_is_answered_by_the_refusal() {
        use crate::fsal::Refused;
        let refused = |refused| anyhow::Error::new(refused).context("Failed to write file");
        let answered =
            [Refused::Denied, Refused::NotPermitted].map(|r| io_error_status(&refused(r)));
        assert_eq!(answered, [nfsstat3::NFS3ERR_ACCES, nfsstat3::NFS3ERR_PERM]);
    }

    /// READ, WRITE and COMMIT answer a backend's failure by what it is: a
    /// change made and not synced by its sync's error, whatever the words
    /// around it; a handle that reaches nothing as one; an OS error by its
    /// kind, a missing object being the handle's, and so stale.
    #[test]
    fn an_io_failure_is_answered_by_what_it_is_and_never_by_its_words() {
        use crate::fsal::{HandleError, NotSynced};
        let os = |kind: ErrorKind| anyhow::Error::from(std::io::Error::from(kind));
        let words = "not found, Permission denied, No space, Read-only";
        for (error, status) in [
            (os(ErrorKind::StorageFull), nfsstat3::NFS3ERR_NOSPC),
            (os(ErrorKind::QuotaExceeded), nfsstat3::NFS3ERR_DQUOT),
            (os(ErrorKind::FileTooLarge), nfsstat3::NFS3ERR_FBIG),
            (os(ErrorKind::NotFound), nfsstat3::NFS3ERR_STALE),
            (os(ErrorKind::OutOfMemory), nfsstat3::NFS3ERR_JUKEBOX),
            (
                anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EPERM)),
                nfsstat3::NFS3ERR_PERM,
            ),
            (
                anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EACCES)),
                nfsstat3::NFS3ERR_ACCES,
            ),
            (
                anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EAGAIN)),
                nfsstat3::NFS3ERR_JUKEBOX,
            ),
            (
                anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENXIO)),
                nfsstat3::NFS3ERR_NXIO,
            ),
            (os(ErrorKind::Other), nfsstat3::NFS3ERR_IO),
            (os(ErrorKind::Unsupported), nfsstat3::NFS3ERR_IO),
            (anyhow::anyhow!("no OS error at all"), nfsstat3::NFS3ERR_IO),
            (
                os(ErrorKind::StorageFull).context(NotSynced("a write".into())),
                nfsstat3::NFS3ERR_NOSPC,
            ),
            (
                anyhow::Error::new(HandleError::malformed("too short")),
                nfsstat3::NFS3ERR_BADHANDLE,
            ),
        ] {
            let error = error.context(words);
            assert_eq!(io_error_status(&error), status, "{error:#}");
        }
    }

    /// How this server answers a row of nfsd's `nfserrno`.
    enum Here {
        /// As nfsd does.
        Same,
        /// Otherwise: this status, for this reason.
        Differs(nfsstat3, &'static str),
        /// A code of the kernel's own, which no system call returns to a
        /// process: this server answers it, were a backend ever to give
        /// it, as it answers what has no status of its own.
        Internal(nfsstat3),
    }

    /// Every row of nfsd's `nfserrno` (fs/nfsd/vfs.c: v6.8 from line 60,
    /// v7.0 from line 63), in its order, with nfsd's status and what this
    /// server answers for an OS error of that number through the one
    /// mapping ([`os_error_status`]), wrapped in words that name other
    /// errors. v7.0 drops 6.8's second `EMLINK` row (the first decides in
    /// both) and adds `EBADMSG`; the statuses are otherwise the same. An
    /// errno that is in neither table is nfsd's "non-standard errno",
    /// NFS3ERR_IO, as here.
    #[test]
    fn every_row_of_nfsds_nfserrno_is_answered_as_nfsd_answers_it() {
        use Here::*;
        // The kernel's own codes (include/linux/errno.h), not in libc.
        const ERESTARTSYS: i32 = 512;
        const EOPENSTALE: i32 = 518;
        const ETOOSMALL: i32 = 525;
        const ESERVERFAULT: i32 = 526;
        const ENOGRACE: i32 = 531;
        let table = [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM, Same),
            (libc::ENOENT, nfsstat3::NFS3ERR_NOENT, Same),
            (libc::EIO, nfsstat3::NFS3ERR_IO, Same),
            (libc::ENXIO, nfsstat3::NFS3ERR_NXIO, Same),
            (libc::E2BIG, nfsstat3::NFS3ERR_FBIG, Same),
            (
                libc::EBADF,
                nfsstat3::NFS3ERR_STALE,
                Differs(
                    nfsstat3::NFS3ERR_IO,
                    "the daemon's own descriptor is wrong, which says nothing \
                     of the handle: STALE would have the client give up a \
                     handle that is good",
                ),
            ),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES, Same),
            (libc::EEXIST, nfsstat3::NFS3ERR_EXIST, Same),
            (libc::EXDEV, nfsstat3::NFS3ERR_XDEV, Same),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK, Same),
            (libc::ENODEV, nfsstat3::NFS3ERR_NODEV, Same),
            (libc::ENOTDIR, nfsstat3::NFS3ERR_NOTDIR, Same),
            (libc::EISDIR, nfsstat3::NFS3ERR_ISDIR, Same),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL, Same),
            (libc::EFBIG, nfsstat3::NFS3ERR_FBIG, Same),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC, Same),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS, Same),
            (libc::ENAMETOOLONG, nfsstat3::NFS3ERR_NAMETOOLONG, Same),
            (libc::ENOTEMPTY, nfsstat3::NFS3ERR_NOTEMPTY, Same),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT, Same),
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE, Same),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX, Same),
            (
                ERESTARTSYS,
                nfsstat3::NFS3ERR_JUKEBOX,
                Internal(nfsstat3::NFS3ERR_IO),
            ),
            (libc::EAGAIN, nfsstat3::NFS3ERR_JUKEBOX, Same),
            // The same number as EAGAIN on Linux.
            (libc::EWOULDBLOCK, nfsstat3::NFS3ERR_JUKEBOX, Same),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX, Same),
            (libc::ETXTBSY, nfsstat3::NFS3ERR_IO, Same),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP, Same),
            (
                ETOOSMALL,
                nfsstat3::NFS3ERR_TOOSMALL,
                Internal(nfsstat3::NFS3ERR_IO),
            ),
            (
                ESERVERFAULT,
                nfsstat3::NFS3ERR_SERVERFAULT,
                Internal(nfsstat3::NFS3ERR_IO),
            ),
            (libc::ENFILE, nfsstat3::NFS3ERR_SERVERFAULT, Same),
            (libc::EREMOTEIO, nfsstat3::NFS3ERR_IO, Same),
            (
                EOPENSTALE,
                nfsstat3::NFS3ERR_STALE,
                Internal(nfsstat3::NFS3ERR_IO),
            ),
            (libc::EUCLEAN, nfsstat3::NFS3ERR_IO, Same),
            (libc::ENOKEY, nfsstat3::NFS3ERR_PERM, Same),
            // NFSv4's NFS4ERR_NO_GRACE; nfsd's own, not NFSv3's.
            (
                ENOGRACE,
                nfsstat3::NFS3ERR_IO,
                Internal(nfsstat3::NFS3ERR_IO),
            ),
            // v7.0 only; IO in v6.8 as well, by its default.
            (libc::EBADMSG, nfsstat3::NFS3ERR_IO, Same),
            // In neither table: nfsd's default, NFS3ERR_IO.
            (libc::ENOSYS, nfsstat3::NFS3ERR_IO, Same),
            (libc::ELOOP, nfsstat3::NFS3ERR_IO, Same),
            (libc::EBUSY, nfsstat3::NFS3ERR_IO, Same),
            (libc::EINTR, nfsstat3::NFS3ERR_IO, Same),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO, Same),
        ];
        for (errno, nfsd, here) in table {
            let wanted = match here {
                Same => nfsd,
                Differs(status, why) => {
                    assert_ne!(status, nfsd, "errno {errno}: {why}");
                    status
                }
                Internal(status) => status,
            };
            let error = anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
                .context("Operation not permitted, Permission denied, Not supported");
            assert_eq!(os_error_status(&error), Some(wanted), "errno {errno}");
        }
        assert_eq!(
            os_error_status(&anyhow::anyhow!("Operation not permitted")),
            None
        );
    }

    /// A change made and not synced is answered by its sync's error
    /// through the one mapping: alike by the procedures that ask
    /// [`not_synced_status`] first and by those that answer by
    /// [`os_error_status`] alone (RENAME, LINK); READ, WRITE and COMMIT
    /// then turn NFS3ERR_NOTSUPP, which RFC 1813 does not list for them,
    /// into NFS3ERR_IO.
    #[test]
    fn a_sync_is_answered_alike_by_every_procedure() {
        use crate::fsal::NotSynced;
        for (errno, status) in [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EAGAIN, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ENOKEY, nfsstat3::NFS3ERR_PERM),
            (libc::ENOSYS, nfsstat3::NFS3ERR_IO),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ] {
            let error = anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
                .context(NotSynced("a change".into()));
            assert_eq!(not_synced_status(&error), Some(status), "errno {errno}");
            assert_eq!(os_error_status(&error), Some(status), "errno {errno}");
            assert_eq!(setattr_error_status(&error), status, "errno {errno}");
            assert_eq!(creating_error_status(&error), status, "errno {errno}");
            let io = match status {
                nfsstat3::NFS3ERR_NOTSUPP => nfsstat3::NFS3ERR_IO,
                status => status,
            };
            assert_eq!(io_error_status(&error), io, "errno {errno}");
        }
        // A failure that is no change made and not synced is none of this.
        let made = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EIO));
        assert_eq!(not_synced_status(&made), None);
    }

    #[test]
    fn every_os_error_kind_has_its_status() {
        let expected = [
            (ErrorKind::NotFound, nfsstat3::NFS3ERR_NOENT),
            (ErrorKind::PermissionDenied, nfsstat3::NFS3ERR_ACCES),
            (ErrorKind::AlreadyExists, nfsstat3::NFS3ERR_EXIST),
            (ErrorKind::CrossesDevices, nfsstat3::NFS3ERR_XDEV),
            (ErrorKind::NotADirectory, nfsstat3::NFS3ERR_NOTDIR),
            (ErrorKind::IsADirectory, nfsstat3::NFS3ERR_ISDIR),
            (ErrorKind::InvalidInput, nfsstat3::NFS3ERR_INVAL),
            (ErrorKind::FileTooLarge, nfsstat3::NFS3ERR_FBIG),
            (ErrorKind::StorageFull, nfsstat3::NFS3ERR_NOSPC),
            (ErrorKind::ReadOnlyFilesystem, nfsstat3::NFS3ERR_ROFS),
            (ErrorKind::TooManyLinks, nfsstat3::NFS3ERR_MLINK),
            (ErrorKind::InvalidFilename, nfsstat3::NFS3ERR_NAMETOOLONG),
            (ErrorKind::DirectoryNotEmpty, nfsstat3::NFS3ERR_NOTEMPTY),
            (ErrorKind::QuotaExceeded, nfsstat3::NFS3ERR_DQUOT),
            (ErrorKind::StaleNetworkFileHandle, nfsstat3::NFS3ERR_STALE),
            (ErrorKind::OutOfMemory, nfsstat3::NFS3ERR_JUKEBOX),
            (ErrorKind::WouldBlock, nfsstat3::NFS3ERR_JUKEBOX),
            (ErrorKind::TimedOut, nfsstat3::NFS3ERR_JUKEBOX),
            (ErrorKind::ArgumentListTooLong, nfsstat3::NFS3ERR_FBIG),
            // No status of their own: a failing disk, an interrupted call.
            (ErrorKind::Other, nfsstat3::NFS3ERR_IO),
            (ErrorKind::Interrupted, nfsstat3::NFS3ERR_IO),
            (ErrorKind::UnexpectedEof, nfsstat3::NFS3ERR_IO),
        ];
        for (kind, status) in expected {
            assert_eq!(status_for_kind(kind), status, "{kind:?}");
        }
    }

    #[test]
    fn a_removal_is_answered_by_the_kind_through_context() {
        let os_error = std::io::Error::from(ErrorKind::DirectoryNotEmpty);
        let wrapped = anyhow::Error::from(os_error).context("Failed to remove directory");
        assert_eq!(removal_status(&wrapped), nfsstat3::NFS3ERR_NOTEMPTY);
    }

    #[test]
    fn a_removal_is_answered_whatever_the_message_says() {
        let os_error = std::io::Error::from(ErrorKind::NotFound);
        let wrapped = anyhow::Error::from(os_error)
            .context("Failed to remove directory: \"/export/not empty, Permission denied\"");
        assert_eq!(removal_status(&wrapped), nfsstat3::NFS3ERR_NOENT);
    }

    #[test]
    fn a_removal_without_an_os_error_is_io() {
        let error = anyhow::anyhow!("Invalid directory name: not found, Operation not supported");
        assert_eq!(removal_status(&error), nfsstat3::NFS3ERR_IO);
    }

    /// Words alone say nothing of a handle, those a stale one was once
    /// told by among them.
    #[test]
    fn classifies_words_alone_as_io() {
        for words in ["file not found", "Invalid handle", "permission denied"] {
            assert_eq!(
                classify_handle_error(&anyhow::anyhow!(words)),
                nfsstat3::NFS3ERR_IO,
                "{words}"
            );
        }
    }

    #[test]
    fn classifies_io_not_found_through_context() {
        use std::io;
        let io_err = io::Error::new(io::ErrorKind::NotFound, "no such file or directory");
        let anyhow_err: anyhow::Error =
            anyhow::Error::from(io_err).context("Failed to stat: \"/tmp/missing\"");
        assert_eq!(classify_handle_error(&anyhow_err), nfsstat3::NFS3ERR_STALE);
    }

    /// The path of a handle that no longer leads to its object: what
    /// was a directory on the way is one no more. The handle is stale,
    /// like one whose object was removed. The same kind of error from an
    /// operation that asks for a directory is that operation's to answer,
    /// and stays NFS3ERR_NOTDIR.
    #[test]
    fn classifies_a_path_that_leads_nowhere_as_stale() {
        use std::io;
        let through_context = |kind: ErrorKind| {
            anyhow::Error::from(io::Error::from(kind)).context("Cannot use \"/export/dir/entry\"")
        };

        for kind in [
            ErrorKind::NotFound,
            ErrorKind::NotADirectory,
            ErrorKind::StaleNetworkFileHandle,
        ] {
            assert_eq!(
                classify_handle_error(&through_context(kind)),
                nfsstat3::NFS3ERR_STALE,
                "{kind:?}"
            );
        }
        assert_eq!(
            os_error_status(&through_context(ErrorKind::NotADirectory)),
            Some(nfsstat3::NFS3ERR_NOTDIR)
        );
    }

    /// A server short of memory, and a device that did not answer in time,
    /// are asked again, as nfsd has it, whatever is around the error; and
    /// of the failures `nfserrno` answers alike elsewhere, or that are a
    /// limit reached, none is: a client asks again for as long as it is
    /// told to.
    #[test]
    fn classifies_what_passes_by_itself_as_jukebox() {
        use std::io;
        for (errno, status) in [
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
            (libc::ENFILE, nfsstat3::NFS3ERR_IO),
        ] {
            let error = io::Error::from_raw_os_error(errno);
            // As the local backend wraps what an open came to: by its kind.
            let wrapped = io::Error::new(error.kind(), "Cannot use the object");
            for error in [error, wrapped] {
                let error = anyhow::Error::from(error).context("Cannot use it");
                assert_eq!(classify_handle_error(&error), status, "{errno}");
            }
        }
    }

    /// No other failure to fetch what a handle names says anything about
    /// the handle or about the caller: each is NFS3ERR_IO, whatever status
    /// its kind has elsewhere.
    #[test]
    fn classifies_every_other_failure_as_io() {
        use std::io;
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::IsADirectory,
            ErrorKind::InvalidInput,
            ErrorKind::StorageFull,
            ErrorKind::Other,
        ] {
            let error = anyhow::Error::from(io::Error::from(kind)).context("Cannot use it");
            assert_eq!(
                classify_handle_error(&error),
                nfsstat3::NFS3ERR_IO,
                "{kind:?}"
            );
        }
        // Nor does a failure with no OS error in it.
        assert_eq!(
            classify_handle_error(&anyhow::anyhow!("spawn_blocking failed")),
            nfsstat3::NFS3ERR_IO
        );
    }

    /// A handle that reaches no object is answered by why, whatever its
    /// words and whatever context is around it: malformed is BADHANDLE,
    /// not ours and gone are STALE; any other failure is none of these.
    #[test]
    fn a_handle_is_answered_by_why_it_reaches_nothing() {
        use std::io;
        let cases = [
            (
                HandleError::malformed("permission denied"),
                nfsstat3::NFS3ERR_BADHANDLE,
            ),
            (
                HandleError::not_ours("permission denied"),
                nfsstat3::NFS3ERR_STALE,
            ),
            (
                HandleError::gone(io::Error::from(ErrorKind::PermissionDenied)),
                nfsstat3::NFS3ERR_STALE,
            ),
        ];
        for (error, status) in cases {
            let error = anyhow::Error::new(error).context("Cannot use it");
            assert_eq!(handle_status(&error), Some(status), "{error:#}");
            assert_eq!(classify_handle_error(&error), status, "{error:#}");
        }
        let raw = anyhow::Error::from(io::Error::from(ErrorKind::StaleNetworkFileHandle));
        assert_eq!(handle_status(&raw), Some(nfsstat3::NFS3ERR_STALE));
        let other = anyhow::Error::from(io::Error::from(ErrorKind::NotFound));
        assert_eq!(handle_status(&other), None);
        assert_eq!(handle_status(&anyhow::anyhow!("Invalid handle")), None);
    }

    #[test]
    fn classifies_io_permission_denied_as_io() {
        use std::io;
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
        let anyhow_err: anyhow::Error = anyhow::Error::from(io_err).context("Failed to read");
        assert_eq!(classify_handle_error(&anyhow_err), nfsstat3::NFS3ERR_IO);
    }

    /// A change of attributes refused with EPERM is NFS3ERR_PERM, as
    /// nfsd's `nfserrno` has it, wherever in the error it is; EACCES, of
    /// the same kind to Rust, stays NFS3ERR_ACCES; anything else is
    /// answered by its kind.
    #[test]
    fn a_change_of_attributes_refused_with_eperm_is_perm() {
        let os = |errno| {
            anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
                .context("Failed to chown")
                .context("Failed to set the attributes")
        };
        assert_eq!(
            setattr_error_status(&os(libc::EPERM)),
            nfsstat3::NFS3ERR_PERM
        );
        assert_eq!(
            setattr_error_status(&os(libc::EACCES)),
            nfsstat3::NFS3ERR_ACCES
        );
        assert_eq!(
            setattr_error_status(&os(libc::ENOSPC)),
            nfsstat3::NFS3ERR_NOSPC
        );
        assert_eq!(
            setattr_error_status(&anyhow::anyhow!("no OS error")),
            nfsstat3::NFS3ERR_IO
        );
    }

    /// A creating call's failure is answered by the error, whatever is
    /// said around it; one with no OS error in it is NFS3ERR_IO.
    #[test]
    fn a_creating_calls_refusal_is_answered_by_its_error() {
        let failed = |errno: i32| {
            anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
                .context("No space left, Read-only, Permission denied: \"a name\"")
        };
        for (errno, status) in [
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK),
            (libc::ENAMETOOLONG, nfsstat3::NFS3ERR_NAMETOOLONG),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EEXIST, nfsstat3::NFS3ERR_EXIST),
            (libc::ENOENT, nfsstat3::NFS3ERR_NOENT),
            (libc::ENOTDIR, nfsstat3::NFS3ERR_NOTDIR),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ] {
            assert_eq!(creating_error_status(&failed(errno)), status, "{errno}");
        }
        let malformed = anyhow::Error::new(HandleError::malformed("not found"));
        assert_eq!(
            creating_error_status(&malformed),
            nfsstat3::NFS3ERR_BADHANDLE
        );
        let no_os_error = anyhow::anyhow!("Permission denied, they say");
        assert_eq!(creating_error_status(&no_os_error), nfsstat3::NFS3ERR_IO);
        // A change made and not synced is answered by the sync's error.
        let not_synced = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EIO))
            .context(crate::fsal::NotSynced("CREATE".to_string()));
        assert_eq!(creating_error_status(&not_synced), nfsstat3::NFS3ERR_IO);
    }
}
