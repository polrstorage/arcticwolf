//! Shared NFS error mapping helpers.
//!
//! Phase 5 of #26 introduced multiple per-handle stat/info lookups that all
//! need to map FSAL-level anyhow errors into the appropriate nfsstat3 code.
//! This module exists so the few new call sites share a single mapping
//! function. The wider refactor — making FSAL return a typed error so
//! handlers stop string-matching — is tracked separately.

use std::io::ErrorKind;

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

/// Classify a FSAL error as `NFS3ERR_STALE` or `NFS3ERR_IO`.
///
/// Walks the anyhow error chain looking for a `std::io::Error` so callers
/// like `LocalFilesystem::getattr` — which wrap the underlying io error in
/// a context string that does not contain "not found" — still get mapped
/// to `NFS3ERR_STALE` when the kind is `NotFound`. Falls back to substring
/// matching for FSAL-internal anyhow errors (e.g. the router's
/// "Invalid handle: stale export uid X") that don't carry an io::Error.
pub(crate) fn classify_handle_error(e: &anyhow::Error) -> nfsstat3 {
    for cause in e.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                std::io::ErrorKind::NotFound => nfsstat3::NFS3ERR_STALE,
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

    #[test]
    fn classifies_io_permission_denied_as_io() {
        use std::io;
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
        let anyhow_err: anyhow::Error = anyhow::Error::from(io_err).context("Failed to read");
        assert_eq!(classify_handle_error(&anyhow_err), nfsstat3::NFS3ERR_IO);
    }
}
