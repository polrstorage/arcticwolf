// What CREATE, MKDIR, SYMLINK and MKNOD answer of their checked call
//
// Each handler makes its object in one call of the backend
// (`Filesystem::create_checked` and the others): the directory held, the
// gate judged on it and again in the directory's section, the object made
// as the caller, the rest of what was sent set on it, and the directory's
// attributes around the change. This turns what that call came to into
// the reply, the same way for the four, but for what each answers by its
// own words: the status of a failed making, and whether the rest refused
// is a failure.

use tracing::{debug, warn};

use crate::fsal::{Changed, Durable, Made, Stopped};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::reply::{MadeReply, WccData};

/// What a reply does when the rest of what was sent could not be set on
/// the object made, nothing of it set ([`Made::not_set`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RestRefused {
    /// The status of the refusal, the object left as made (CREATE, MKDIR
    /// and MKNOD: nfsd answers what `nfsd_create_setattr` answered,
    /// `nfsd3_create_file` and `nfsd_create_locked` in fs/nfsd).
    Fails,
    /// A success, its attributes saying what the object has: SYMLINK, as
    /// nfsd's `nfsd_symlink` does not look at what `nfsd_create_setattr`
    /// answers (fs/nfsd/vfs.c).
    Succeeds,
}

/// The reply of a creating procedure whose checked call answered
/// `answer`:
///
/// - nothing done, the handle reaching nothing or the directory not to be
///   had: its status ([`stopped_status`](super::access_check::stopped_status)),
///   and neither side;
/// - refused by the gate, before the directory's section or again inside
///   it: its status, and the directory's attributes as the gate judged
///   them after, none before (nfsd's "neither" branch,
///   `svcxdr_encode_wcc_data` in fs/nfsd/nfs3xdr.c, sends fresh ones);
/// - anything once the section was had: the directory's attributes the
///   backend vouches for ([`crate::fsal::Around`]), with the status of
///   what the making came to: a refusal it carries (the kernel's of the
///   making as the caller, EACCES or EPERM, as nfsd's `nfserrno` answers
///   it; CREATE UNCHECKED's size of a file it found: its gate), a change
///   of the rest that set something and failed (`setattr_error_status`),
///   or any other failure as `failed` answers it; or the new object's
///   handle and attributes,
///   on stable storage, unless the rest was refused and `rest_refused`
///   says that fails.
///
/// A failure is logged at `debug` when it is a refusal it carries (the
/// kernel's of the caller among them: a client refused is no failure of
/// the server) or a name that is taken (a client's lock-file loop of
/// O_EXCL creates meets EXIST at each try), and otherwise at
/// `failed_at`, the level the procedure logged its failures at before
/// (CREATE `debug`, the others `warn`).
pub(super) fn made_reply(
    answer: Result<Changed<Durable<Made>>, Stopped>,
    failed: impl FnOnce(&anyhow::Error) -> nfsstat3,
    rest_refused: RestRefused,
    failed_at: tracing::Level,
) -> MadeReply {
    let Changed { around, done } = match answer {
        Err(Stopped::Refused { refused, seen }) => {
            let status = super::error::refused_status(refused);
            debug!("Refused: {:?}", status);
            let dir_wcc = WccData {
                before: None,
                after: seen.as_ref().map(NfsMessage::fsal_to_fattr3),
            };
            return MadeReply::failed(status, dir_wcc);
        }
        Err(stopped) => {
            let status = super::access_check::stopped_status(&stopped);
            return MadeReply::failed(status, WccData::none());
        }
        Ok(changed) => changed,
    };
    let dir_wcc = NfsMessage::wcc_of(&around);
    let made = match done {
        Ok(made) => made,
        Err(e) => {
            let expected = refusal(&e).is_some() || taken(&e);
            if expected || failed_at != tracing::Level::WARN {
                debug!("A making failed: {:#}", e);
            } else {
                warn!("A making failed: {:#}", e);
            }
            return MadeReply::failed(failure_status(&e, failed), dir_wcc);
        }
    };
    if let (Some(not_set), RestRefused::Fails) = (&made.not_set, rest_refused) {
        let status = rest_status(not_set);
        debug!("The rest of what was sent was refused: {:?}", status);
        return MadeReply::failed(status, dir_wcc);
    }
    if let Some(not_set) = &made.not_set {
        debug!("The rest of what was sent was not set: {:#}", not_set);
    }
    MadeReply {
        status: super::durable_ok(&made),
        obj: Some(made.handle.clone()),
        obj_attributes: made.attrs.as_ref().map(NfsMessage::fsal_to_fattr3),
        dir_wcc,
    }
}

/// The status of a making that failed with `e`: a refusal it carries by
/// its own status, a change of the rest that set something by SETATTR's
/// ([`super::error::setattr_error_status`]), anything else as the
/// procedure's `failed` says.
fn failure_status(e: &anyhow::Error, failed: impl FnOnce(&anyhow::Error) -> nfsstat3) -> nfsstat3 {
    if let Some(refused) = refusal(e) {
        super::error::refused_status(refused)
    } else if crate::fsal::applied(e).is_some() {
        super::error::setattr_error_status(e)
    } else {
        failed(e)
    }
}

/// The status of the rest refused with nothing set: a refusal by its own
/// status (a size on what is no regular file, NFS3ERR_ISDIR or
/// NFS3ERR_INVAL; one too large, NFS3ERR_FBIG), an OS error as SETATTR
/// answers it.
fn rest_status(e: &anyhow::Error) -> nfsstat3 {
    match refusal(e) {
        Some(refused) => super::error::refused_status(refused),
        None => super::error::setattr_error_status(e),
    }
}

/// Whether `e` says that the name is taken: an OS error of the kind
/// `AlreadyExists` in its chain.
fn taken(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
}

/// The refusal `e` carries, if any.
fn refusal(e: &anyhow::Error) -> Option<crate::fsal::Refused> {
    e.chain()
        .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::{FileType, Refused};
    use std::io::{Error, ErrorKind};

    /// The status of each refusal of the rest a creating call can carry
    /// (`Made::not_set`), and of each OS error that set nothing, as the
    /// reply answers it: a size on a directory NFS3ERR_ISDIR, on anything
    /// else no regular file NFS3ERR_INVAL, a size too large NFS3ERR_FBIG, a
    /// change only the owner may make NFS3ERR_PERM, no write permission
    /// NFS3ERR_ACCES; EPERM NFS3ERR_PERM, EINVAL NFS3ERR_INVAL.
    #[test]
    fn the_rest_refused_is_answered_by_what_refused_it() {
        let refused = |refused: Refused| anyhow::Error::new(refused);
        let table = [
            (
                refused(Refused::Kind(ErrorKind::IsADirectory, FileType::Directory)),
                nfsstat3::NFS3ERR_ISDIR,
            ),
            (
                refused(Refused::Kind(
                    ErrorKind::InvalidInput,
                    FileType::SymbolicLink,
                )),
                nfsstat3::NFS3ERR_INVAL,
            ),
            (refused(Refused::TooLarge), nfsstat3::NFS3ERR_FBIG),
            (refused(Refused::NotOwner), nfsstat3::NFS3ERR_PERM),
            (refused(Refused::Denied), nfsstat3::NFS3ERR_ACCES),
            (
                anyhow::Error::from(Error::from_raw_os_error(libc::EPERM)),
                nfsstat3::NFS3ERR_PERM,
            ),
            (
                anyhow::Error::from(Error::from_raw_os_error(libc::EINVAL)),
                nfsstat3::NFS3ERR_INVAL,
            ),
        ];
        for (error, wanted) in table {
            assert_eq!(rest_status(&error), wanted, "{error:#}");
        }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A making that failed is logged at `debug` when it is a refusal or a
    /// name that is taken (a lock-file loop meets EXIST at each try), and
    /// otherwise at the level the procedure gives (`warn` for MKDIR,
    /// SYMLINK and MKNOD, `debug` for CREATE).
    fn a_failed_making_is_logged_at_the_level_it_deserves(alone) {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Capture(buf.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        alone.install(subscriber);

        let failed = |error: anyhow::Error| {
            Ok(Changed {
                around: crate::fsal::Around::default(),
                done: Err(error),
            })
        };
        let other = |_: &anyhow::Error| nfsstat3::NFS3ERR_IO;
        let cases = [
            (anyhow::Error::from(Error::from(ErrorKind::AlreadyExists)), tracing::Level::WARN, "DEBUG"),
            (anyhow::Error::new(Refused::Denied), tracing::Level::WARN, "DEBUG"),
            (anyhow::Error::from(Error::from_raw_os_error(libc::ENOSPC)), tracing::Level::WARN, "WARN"),
            (anyhow::Error::from(Error::from_raw_os_error(libc::ENOSPC)), tracing::Level::DEBUG, "DEBUG"),
        ];
        for (error, failed_at, wanted) in cases {
            buf.lock().unwrap().clear();
            let shown = format!("{error:#}");
            made_reply(failed(error), other, RestRefused::Fails, failed_at);
            let logged = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
            let line = logged
                .lines()
                .find(|line| line.contains("A making failed"))
                .unwrap_or_else(|| panic!("{shown}: nothing logged: {logged}"));
            assert!(line.contains(wanted), "{shown} at {failed_at}: {line}");
        }
    }
    }

    /// A making that failed: a refusal it carries by its own status (the
    /// file's gate of CREATE UNCHECKED's size: no write permission, a
    /// read-only export; a change only the owner may make), a change of
    /// the rest that set something by SETATTR's, anything else as the
    /// procedure says.
    #[test]
    fn a_failed_making_is_answered_by_what_failed() {
        let other = |_: &anyhow::Error| nfsstat3::NFS3ERR_IO;
        let table = [
            (anyhow::Error::new(Refused::Denied), nfsstat3::NFS3ERR_ACCES),
            (
                anyhow::Error::new(Refused::ReadOnly),
                nfsstat3::NFS3ERR_ROFS,
            ),
            (
                anyhow::Error::new(Refused::NotOwner),
                nfsstat3::NFS3ERR_PERM,
            ),
            (
                anyhow::Error::from(Error::from_raw_os_error(libc::EPERM)).context(
                    crate::fsal::Applied(crate::fsal::SetAttributes {
                        size: Some(1),
                        ..Default::default()
                    }),
                ),
                nfsstat3::NFS3ERR_PERM,
            ),
            (
                anyhow::Error::from(Error::from_raw_os_error(libc::ENOSPC)),
                nfsstat3::NFS3ERR_IO,
            ),
        ];
        for (error, wanted) in table {
            assert_eq!(failure_status(&error, other), wanted, "{error:#}");
        }
    }
}
