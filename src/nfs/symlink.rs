// NFS SYMLINK Procedure (10) Handler
//
// Creates a symbolic link

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle SYMLINK procedure
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized SYMLINK3args
/// * `filesystem` - Filesystem implementation
///
/// # Returns
/// Serialized SYMLINK3res response
pub async fn handle_symlink(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS SYMLINK: xid={}", xid);

    // The target's length first, as the arguments claim it and before
    // anything is decoded or looked at, the handle included: one of no
    // length is NFS3ERR_INVAL and one longer than a link's text can be
    // NFS3ERR_NAMETOOLONG, as nfsd answers them before it copies the
    // target (`nfsd3_proc_symlink`, fs/nfsd/nfs3proc.c). So a target of a
    // whole record is never copied. Arguments the length cannot be read
    // from are the decoder's to answer.
    match NfsMessage::symlink3_target_length(args_data) {
        Some(0) => {
            debug!("SYMLINK refused a target of no length");
            return create_symlink_response(xid, nfsstat3::NFS3ERR_INVAL, None, None, None);
        }
        Some(length) if length > crate::limits::MAX_PATH => {
            debug!("SYMLINK refused a target of {length} bytes");
            return create_symlink_response(xid, nfsstat3::NFS3ERR_NAMETOOLONG, None, None, None);
        }
        _ => {}
    }

    // Parse arguments
    let args = NfsMessage::deserialize_symlink3args(args_data)?;

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let sent = match NfsMessage::sattr3_to_fsal(&args.symlink.symlink_attributes) {
        Ok(sent) => sent,
        Err(status) => {
            debug!("SYMLINK refused a value: {:?}", status);
            return create_symlink_response(xid, status, None, None, None);
        }
    };

    debug!(
        "  dir: {} bytes, name: {}, target: {}",
        args.where_dir.0.len(),
        args.name.0,
        args.symlink.symlink_data.0
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name.0, super::error::NameIn::Symlink) {
        Ok(name) => name,
        Err(status) => {
            debug!("SYMLINK refused the name: {:?}", status);
            return create_symlink_response(xid, status, None, None, None);
        }
    };

    // Creating an entry needs a directory, in an export that is not
    // read-only, and write + search permission on it: asked in that
    // order. The attributes double as the pre-op view for wcc_data and
    // ownership.
    let dir_before = match super::access_check::require(
        filesystem,
        &args.where_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        super::perm::WRITE | super::perm::EXEC,
    )
    .await
    {
        Ok(attrs) => attrs,
        Err(status) => {
            debug!("SYMLINK denied: {:?}", status);
            return create_symlink_response(xid, status, None, None, None);
        }
    };

    // Perform symlink operation; the backend hands the link to the caller.
    let owner =
        super::access_check::owner_for_new(filesystem, &args.where_dir.0, &dir_before, cred);
    match filesystem
        .symlink(
            &args.where_dir.0,
            &name,
            &args.symlink.symlink_data.0,
            Some(owner),
        )
        .await
    {
        Ok(made) => {
            debug!("SYMLINK OK: created symlink '{}'", args.name.0);

            // The rest of what it was sent, as nfsd sets it
            // (`access_check::set_on_new`): its times, and an owner the
            // superuser gives it; a link takes no mode. What cannot be set
            // leaves the link made and the reply a success, its attributes
            // saying what the link has: nfsd's `nfsd_symlink` does not
            // look at what `nfsd_create_setattr` answers (fs/nfsd/vfs.c,
            // `nfsd_symlink`). So here, for every refusal with nothing set
            // (by the rules, or by the backend: EPERM, EINVAL), which
            // hands back the link's own answer. Where we are stricter: a
            // SETATTR that set something and failed, or whose sync failed,
            // is answered its error, since a success would tell the client
            // that change is on stable storage, which it is not known to
            // be (nfsd answers success there, not looking). The reply is
            // made from the last change's answer.
            let new_symlink_handle =
                match super::access_check::set_on_new(filesystem, made, sent, cred).await {
                    Ok(set) => set,
                    Err(super::access_check::NotSet::Refused(status, made)) => {
                        debug!(
                            "SYMLINK: the new link's attributes were refused: {:?}",
                            status
                        );
                        made
                    }
                    Err(super::access_check::NotSet::Failed(status)) => {
                        debug!("SYMLINK: the new link's attributes failed: {:?}", status);
                        let dir_after = filesystem
                            .getattr(&args.where_dir.0)
                            .await
                            .ok()
                            .map(|attr| NfsMessage::fsal_to_fattr3(&attr));
                        return create_symlink_response(xid, status, None, None, dir_after);
                    }
                };

            // Get new symlink attributes
            let symlink_attr = match filesystem.getattr(&new_symlink_handle).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get symlink attributes: {}", e);
                    None
                }
            };

            // Get parent directory attributes after operation
            let dir_after = match filesystem.getattr(&args.where_dir.0).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get directory attributes after symlink: {}", e);
                    None
                }
            };

            create_symlink_response(
                xid,
                super::durable_ok(&new_symlink_handle),
                Some((*new_symlink_handle).clone()),
                symlink_attr,
                dir_after,
            )
        }
        Err(e) => {
            warn!("SYMLINK failed: {}", e);

            // The kind of OS error decides, not what the message says:
            // the message holds the name and the link text, which are the
            // client's to choose. A name that is taken is NFS3ERR_EXIST
            // whatever the link was to hold.
            let status = super::error::creating_error_status(&e)
                .unwrap_or_else(|| super::error::backend_error_status(&e));

            // Get parent directory attributes for failure case
            let dir_attr = Some(NfsMessage::fsal_to_fattr3(&dir_before));

            create_symlink_response(xid, status, None, None, dir_attr)
        }
    }
}

/// Create SYMLINK3res response
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `status` - NFS status code
/// * `symlink_handle` - New symlink file handle (post_op_fh3)
/// * `symlink_attr` - New symlink attributes (post_op_attr)
/// * `dir_attr` - Parent directory attributes (wcc_data)
fn create_symlink_response(
    xid: u32,
    status: nfsstat3,
    symlink_handle: Option<Vec<u8>>,
    symlink_attr: Option<crate::protocol::v3::nfs::fattr3>,
    dir_attr: Option<crate::protocol::v3::nfs::fattr3>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    // 2. For success case: post_op_fh3 (new symlink handle) + post_op_attr
    if status == nfsstat3::NFS3_OK {
        // post_op_fh3 (new symlink handle)
        match symlink_handle {
            Some(handle) => {
                true.pack(&mut buf)?;
                // Pack handle as fhandle3 (opaque)
                (handle.len() as u32).pack(&mut buf)?;
                buf.extend_from_slice(&handle);
                // Add padding to 4-byte boundary
                let padding = (4 - (handle.len() % 4)) % 4;
                buf.extend_from_slice(&vec![0u8; padding]);
            }
            None => {
                false.pack(&mut buf)?;
            }
        }

        // post_op_attr (new symlink attributes)
        match &symlink_attr {
            Some(attr) => {
                true.pack(&mut buf)?;
                attr.pack(&mut buf)?;
            }
            None => {
                false.pack(&mut buf)?;
            }
        }
    }

    // 3. wcc_data (parent directory)
    // pre_op_attr (we don't track this, so set to false)
    false.pack(&mut buf)?;

    // post_op_attr (parent directory)
    match &dir_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    let res_data = BytesMut::from(&buf[..]);
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// SYMLINK3args for a link `name`, in the directory `dir` names, that
    /// is to hold `text`, with no attribute set. Written by hand: xdrgen
    /// cannot pack the "leave it alone" arms of `sattr3`.
    fn symlink_args(dir: &[u8], name: &str, text: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        // mode, uid, gid, size, atime, mtime: all left alone.
        for _ in 0..6 {
            0u32.pack(&mut buf).unwrap();
        }
        xdr_codec::pack_opaque_flex(text.as_bytes(), None, &mut buf).unwrap();
        buf
    }

    /// The NFS status of a reply: it follows the 24-byte accepted RPC
    /// header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// A name that is taken is NFS3ERR_EXIST. What the link was to hold,
    /// and what the directory is called, are the client's to choose and
    /// decide nothing: each text here is one a status was once read from.
    #[tokio::test]
    async fn a_taken_name_is_exist_whatever_the_link_was_to_hold() {
        let root = TempDir::new().unwrap();
        for dir in ["", "not found", "Permission denied"] {
            let dir = root.path().join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("taken"), b"x").unwrap();
            // A link to nothing has its name as much as a file has.
            std::os::unix::fs::symlink("nothing", dir.join("dangling")).unwrap();
        }
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let directories = [
            top.clone(),
            fs.lookup(&top, &checked_lookup("not found")).await.unwrap(),
            fs.lookup(&top, &checked_lookup("Permission denied"))
                .await
                .unwrap(),
        ];

        for dir in &directories {
            for text in [
                "anywhere",
                "docs/No such file.txt",
                "a/not found/b",
                "already exists",
                "Permission denied",
                "Access denied",
                "Not a directory",
                "Name too long",
                "Read-only",
                "No space",
            ] {
                for name in ["taken", "dangling"] {
                    let args = symlink_args(dir, name, text);
                    let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                        .await
                        .unwrap();
                    assert_eq!(
                        status_of(&reply),
                        nfsstat3::NFS3ERR_EXIST as i32,
                        "{name} -> {text:?}"
                    );
                }
            }
        }

        // What had the names has them still.
        assert_eq!(std::fs::read(root.path().join("taken")).unwrap(), b"x");
        let dangling = std::fs::read_link(root.path().join("dangling")).unwrap();
        assert_eq!(dangling.to_str(), Some("nothing"));
    }

    /// The target's length decides before anything else does: none is
    /// NFS3ERR_INVAL and more than a link's text can be (4096 bytes)
    /// NFS3ERR_NAMETOOLONG, as nfsd answers them, from the handler, which
    /// never asks the backend (a call that reached it would fail as told
    /// here, NFS3ERR_IO) and never looks at the handle (which may be none
    /// the server issued). A target of exactly 4096 bytes is the
    /// backend's to answer: the kernel refuses it, NFS3ERR_NAMETOOLONG
    /// too, one byte past what it stores; 4095 bytes are stored.
    #[tokio::test]
    async fn a_target_of_no_length_or_too_long_is_refused_before_anything_is_made_of_it() {
        use crate::fsal::faulty::{FaultyBackend, Op};

        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let fs = FaultyBackend::new(fs);
        let no_handle = [0u8; 8];

        fs.fail(Op::Symlink, std::io::ErrorKind::Other);
        fs.fail(Op::Getattr, std::io::ErrorKind::Other);
        for dir in [&top[..], &no_handle[..]] {
            for (length, status) in [
                (0, nfsstat3::NFS3ERR_INVAL),
                (4097, nfsstat3::NFS3ERR_NAMETOOLONG),
                (65536, nfsstat3::NFS3ERR_NAMETOOLONG),
                (
                    crate::limits::MAX_DATA as usize,
                    nfsstat3::NFS3ERR_NAMETOOLONG,
                ),
            ] {
                let args = symlink_args(dir, "link", &"t".repeat(length));
                let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
                assert_eq!(status_of(&reply.unwrap()), status as i32, "{length}");
            }
        }
        // 4096 bytes get past the handler: the backend is asked.
        let fs = FaultyBackend::new(fs.into_inner());
        fs.fail(Op::Symlink, std::io::ErrorKind::Other);
        let args = symlink_args(&top, "link", &"t".repeat(4096));
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_IO as i32);

        // And the kernel refuses them; 4095 it stores.
        let fs = fs.into_inner();
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        let status = status_of(&reply.unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_NAMETOOLONG as i32);
        assert!(std::fs::symlink_metadata(root.path().join("link")).is_err());
        let args = symlink_args(&top, "link", &"t".repeat(4095));
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let stored = std::fs::read_link(root.path().join("link")).unwrap();
        assert_eq!(stored.as_os_str().len(), 4095);
    }

    /// What the filesystem refuses the caller that makes the object with
    /// is answered by its error: each errno the creating call can answer,
    /// from a backend made to fail with it, gets the status nfsd gives it
    /// (`nfserrno`, fs/nfsd/vfs.c), whatever the error's words; and a
    /// handle that names no directory is NFS3ERR_NOTDIR before the
    /// backend is asked.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_symlink_with_is_answered_by_its_error() {
        use crate::fsal::faulty::{FaultyBackend, Op};

        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("file"), b"x").unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let fs = FaultyBackend::new(fs);
        // What the filesystem answers the caller that makes the object,
        // and one it has no status of its own for.
        let refusals = [
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::ENAMETOOLONG, nfsstat3::NFS3ERR_NAMETOOLONG),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ];
        for (errno, status) in refusals {
            fs.fail_with(Op::Symlink, errno);
            let args = symlink_args(&root, "new", "anywhere");
            let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
            assert_eq!(status_of(&reply.unwrap()), status as i32, "{errno}");
        }
        let args = symlink_args(&file, "new", "anywhere");
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(std::fs::symlink_metadata(temp.path().join("new")).is_err());
    }

    /// A new link gets the times it was sent, its own and not its
    /// target's; what cannot be set on a link (a size) leaves it made, and
    /// the reply a success, as nfsd's SYMLINK does not look at it.
    #[tokio::test]
    async fn a_new_link_gets_the_times_it_was_sent() {
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime, set_mtime, set_size3};
        use std::os::unix::fs::MetadataExt;

        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("target"), b"x").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let target_mtime = std::fs::metadata(root.path().join("target"))
            .unwrap()
            .mtime();
        let with = |name: &str, sattr: sattr3| {
            let mut buf = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.root_file_handle(), None, &mut buf).unwrap();
            xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
            sattr.pack(&mut buf).unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut buf).unwrap();
            buf
        };
        let timed = sattr3 {
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 31,
                nseconds: 32,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 33,
                nseconds: 34,
            }),
            ..Default::default()
        };

        let reply = handle_symlink(1, &with("timed", timed), &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let link = std::fs::symlink_metadata(root.path().join("timed")).unwrap();
        assert_eq!((link.atime(), link.atime_nsec()), (31, 32));
        assert_eq!((link.mtime(), link.mtime_nsec()), (33, 34));
        let target = std::fs::metadata(root.path().join("target")).unwrap();
        assert_eq!(target.mtime(), target_mtime);

        let sized = sattr3 {
            size: set_size3::SET_SIZE(1),
            ..timed
        };
        let reply = handle_symlink(2, &with("sized", sized), &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert!(
            std::fs::symlink_metadata(root.path().join("sized"))
                .unwrap()
                .is_symlink()
        );
    }

    /// The backend's SETATTR of the times sent refused with nothing set
    /// (EPERM, EINVAL: here a backend told to fail it): the link is as it
    /// was made and synced, and the reply a success, as nfsd's SYMLINK
    /// does not look at `nfsd_create_setattr`.
    #[tokio::test]
    async fn a_setattr_refused_with_nothing_set_leaves_the_link_and_a_success() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime};

        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidInput,
        ] {
            let root = TempDir::new().unwrap();
            let fs = FaultyBackend::new(
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap(),
            );
            fs.fail(Op::Setattr, kind);
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.inner().root_file_handle(), None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(b"link", None, &mut args).unwrap();
            sattr3 {
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 31,
                    nseconds: 32,
                }),
                ..Default::default()
            }
            .pack(&mut args)
            .unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut args).unwrap();
            let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{kind:?}");
            assert!(
                std::fs::symlink_metadata(root.path().join("link"))
                    .unwrap()
                    .is_symlink()
            );
        }
    }
    /// A backend SETATTR that failed having set the times: an error, since
    /// what it set is not known to be on stable storage (stricter than
    /// nfsd); having set nothing, the link's own success.
    #[tokio::test]
    async fn a_setattr_failed_having_set_something_is_answered_its_error() {
        use crate::fsal::SetAttributes;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime};

        let times = SetAttributes {
            atime: crate::fsal::SetTime::ServerTime,
            ..Default::default()
        };
        for (set, expected) in [
            (times, nfsstat3::NFS3ERR_ACCES as i32),
            (SetAttributes::default(), nfsstat3::NFS3_OK as i32),
        ] {
            let root = TempDir::new().unwrap();
            let fs = FaultyBackend::new(
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap(),
            );
            fs.fail_having_set(Op::Setattr, std::io::ErrorKind::PermissionDenied, set);
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.inner().root_file_handle(), None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(b"link", None, &mut args).unwrap();
            sattr3 {
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 31,
                    nseconds: 32,
                }),
                ..Default::default()
            }
            .pack(&mut args)
            .unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut args).unwrap();
            let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), expected, "{set:?}");
        }
    }
}
