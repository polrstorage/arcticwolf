//! Shared NFS error mapping helpers.
//!
//! Phase 5 of #26 introduced multiple per-handle stat/info lookups that all
//! need to map FSAL-level anyhow errors into the appropriate nfsstat3 code.
//! This module exists so the few new call sites share a single mapping
//! function. The wider refactor — making FSAL return a typed error so
//! handlers stop string-matching — is tracked separately.

use std::io::ErrorKind;

use crate::fsal::{EntryName, LookupName, NameRefused, Refusal};
use crate::protocol::v3::nfs::nfsstat3;

/// The status for an operation the backend could not carry out.
///
/// Decided by the kind of the OS error underneath, never by the message:
/// messages carry names the client chose, so matching on their text lets a
/// file name pick the status. A failure with no OS error in it is
/// `NFS3ERR_IO`.
///
/// For a handle that does not resolve use [`classify_handle_error`]: there
/// a missing object means the handle is stale, not that an entry is absent.
pub(crate) fn backend_error_status(e: &anyhow::Error) -> nfsstat3 {
    e.chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map_or(nfsstat3::NFS3ERR_IO, |io_err| {
            status_for_kind(io_err.kind())
        })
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
        _ => nfsstat3::NFS3ERR_IO,
    }
}

/// Classify a failure to fetch what a handle names as `NFS3ERR_STALE` or
/// `NFS3ERR_IO`: for `getattr` and `fs_stats`, the two fetches that take
/// any kind of object, which is how GETATTR answers and how every gate
/// first meets a handle.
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
/// goes through [`backend_error_status`] and is `NFS3ERR_NOTDIR`, which
/// is defined for "a non-directory in a directory operation".
///
/// `NFS3ERR_IO` for every other failure, which says nothing about the
/// handle. A daemon that may not search a directory on the way is not
/// `NFS3ERR_ACCES`: that status is about the caller's permission. A
/// daemon out of descriptors (`EMFILE`, `ENFILE`) is IO as well; the
/// RFC's word for a request the server cannot finish for now is
/// `NFS3ERR_JUKEBOX` ("The client should wait and then try the request
/// with a new RPC transaction ID"), which nfsd's `nfserrno` (vfs.c) gives
/// to `ENOMEM` and `EAGAIN`, and `NFS3ERR_SERVERFAULT` to `ENFILE`, but
/// the backend does not name that failure for anyone to answer it.
///
/// Walks the anyhow error chain looking for a `std::io::Error` so callers
/// like `LocalFilesystem::getattr` — which wrap the underlying io error in
/// a context string that does not contain "not found" — are classified
/// by its kind. Falls back to substring matching for FSAL-internal anyhow
/// errors (e.g. the router's "Invalid handle: stale export uid X") that
/// don't carry an io::Error.
pub(crate) fn classify_handle_error(e: &anyhow::Error) -> nfsstat3 {
    for cause in e.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                ErrorKind::NotFound
                | ErrorKind::NotADirectory
                | ErrorKind::StaleNetworkFileHandle => nfsstat3::NFS3ERR_STALE,
                _ => nfsstat3::NFS3ERR_IO,
            };
        }
    }
    let s = e.to_string();
    if s.contains("not found") || s.contains("Invalid handle") {
        nfsstat3::NFS3ERR_STALE
    } else {
        nfsstat3::NFS3ERR_IO
    }
}

/// `NFS3ERR_STALE` when the backend failed because the object a handle
/// names is gone (`ESTALE`, the OS error kind `StaleNetworkFileHandle`,
/// which `open_by_handle_at(2)` gives for it), and `None` for any other
/// failure. The dispatcher answers every request that met one with it
/// (`super::stale`): "The file referred to by that file handle no longer
/// exists or access to it has been revoked" (RFC 1813 section 2.6);
/// nfsd's `nfserrno` answers `ESTALE` with `nfserr_stale`.
pub(crate) fn gone(e: &anyhow::Error) -> Option<nfsstat3> {
    let gone = e
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == ErrorKind::StaleNetworkFileHandle);
    gone.then_some(nfsstat3::NFS3ERR_STALE)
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
/// looks at a handle: the backend is only ever given a checked name. That
/// is nfsd's order too: it refuses a name while decoding the arguments,
/// or with `isdotent` before `fh_verify`; RFC 1813 gives no order.
///
/// What a refused name is answered, with its basis. The project's rule is
/// RFC 1813 first, and Linux nfsd (v6.12) where the RFC is silent.
///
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
/// A name too long for the filesystem is not refused here: the call that
/// uses it fails with `ENAMETOOLONG`, and [`too_long`] answers that.
pub(crate) fn entry_name(name: &str, procedure: NameIn) -> Result<EntryName, nfsstat3> {
    EntryName::new(name).map_err(|NameRefused(refusal)| match (refusal, procedure) {
        (Refusal::Empty | Refusal::Slash | Refusal::Nul, _) => nfsstat3::NFS3ERR_ACCES,
        (_, NameIn::Create | NameIn::Mkdir | NameIn::Symlink | NameIn::Mknod) => {
            nfsstat3::NFS3ERR_EXIST
        }
        (_, NameIn::Remove) => nfsstat3::NFS3ERR_ACCES,
        (Refusal::Dot, NameIn::Rmdir) => nfsstat3::NFS3ERR_INVAL,
        (Refusal::DotDot, NameIn::Rmdir) => nfsstat3::NFS3ERR_EXIST,
        (_, NameIn::Rename | NameIn::Link) => nfsstat3::NFS3ERR_INVAL,
    })
}

/// What LOOKUP is asked for, checked; or `NFS3ERR_ACCES` for a name that
/// is empty or holds a `/` or a NUL byte, as [`entry_name`] says. LOOKUP
/// takes `.` and `..` (RFC 1813 sections 3.2 and 3.3.3).
pub(crate) fn lookup_name(name: &str) -> Result<LookupName, nfsstat3> {
    LookupName::new(name).map_err(|_| nfsstat3::NFS3ERR_ACCES)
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
    fn backend_error_status_reads_the_kind_through_context() {
        let os_error = std::io::Error::from(ErrorKind::DirectoryNotEmpty);
        let wrapped = anyhow::Error::from(os_error).context("Failed to remove directory");
        assert_eq!(backend_error_status(&wrapped), nfsstat3::NFS3ERR_NOTEMPTY);
    }

    #[test]
    fn backend_error_status_ignores_what_the_message_says() {
        let os_error = std::io::Error::from(ErrorKind::NotFound);
        let wrapped = anyhow::Error::from(os_error)
            .context("Failed to remove directory: \"/export/not empty, Permission denied\"");
        assert_eq!(backend_error_status(&wrapped), nfsstat3::NFS3ERR_NOENT);
    }

    #[test]
    fn backend_error_without_an_os_error_is_io() {
        let error = anyhow::anyhow!("Invalid directory name: not found");
        assert_eq!(backend_error_status(&error), nfsstat3::NFS3ERR_IO);
    }

    #[test]
    fn classifies_stale_substrings() {
        assert_eq!(
            classify_handle_error(&anyhow::anyhow!("file not found")),
            nfsstat3::NFS3ERR_STALE
        );
        assert_eq!(
            classify_handle_error(&anyhow::anyhow!("Invalid handle: too short")),
            nfsstat3::NFS3ERR_STALE
        );
    }

    #[test]
    fn classifies_other_as_io() {
        assert_eq!(
            classify_handle_error(&anyhow::anyhow!("permission denied")),
            nfsstat3::NFS3ERR_IO
        );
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
            backend_error_status(&through_context(ErrorKind::NotADirectory)),
            nfsstat3::NFS3ERR_NOTDIR
        );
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
        // Nor does a failure with no OS error in it, unless it says the
        // handle is none.
        assert_eq!(
            classify_handle_error(&anyhow::anyhow!("spawn_blocking failed")),
            nfsstat3::NFS3ERR_IO
        );
    }

    #[test]
    fn classifies_io_permission_denied_as_io() {
        use std::io;
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
        let anyhow_err: anyhow::Error = anyhow::Error::from(io_err).context("Failed to read");
        assert_eq!(classify_handle_error(&anyhow_err), nfsstat3::NFS3ERR_IO);
    }
}
