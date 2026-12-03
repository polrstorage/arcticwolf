// NFS MKNOD Procedure (11)
//
// Creates special files (device files, FIFOs, sockets)
//
// RFC 1813 Section 3.3.11:
// - Creates character devices, block devices, FIFOs (named pipes), or sockets
// - Requires appropriate permissions (typically root for device files)
// - Returns file handle and attributes of the created special file

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{FileType, NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS MKNOD procedure (11)
///
/// Creates a special file (device, FIFO, socket).
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized MKNOD3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized MKNOD3res wrapped in RPC reply
pub async fn handle_mknod(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS MKNOD: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_mknod3args(args_data)?;

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let sent = match NfsMessage::mknod3_attributes(&args) {
        Ok(sent) => sent,
        Err(status) => {
            debug!("MKNOD refused a value: {:?}", status);
            return create_mknod_response(xid, status, None, None, None);
        }
    };

    debug!(
        "  dir: {} bytes, name: {}, type: {:?}",
        args.where_dir.0.len(),
        args.name.0,
        args.what
    );

    // The name first, before the handle is looked at.
    let checked = match super::error::entry_name(&args.name.0, super::error::NameIn::Mknod) {
        Ok(name) => name,
        Err(status) => {
            debug!("MKNOD refused the name: {:?}", status);
            return create_mknod_response(xid, status, None, None, None);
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
            debug!("MKNOD denied: {:?}", status);
            return create_mknod_response(xid, status, None, None, None);
        }
    };

    // Extract file type and device numbers from union. The mode is the
    // one the caller sent, or 0 (`mode_for_new` says why).
    let mode =
        super::access_check::mode_for_new(filesystem, &args.where_dir.0, &dir_before, cred, &sent);
    let (file_type, rdev) = match &args.what {
        crate::protocol::v3::nfs::mknoddata3::NF3CHR(dev) => {
            debug!(
                "  Creating character device: major={}, minor={}",
                dev.major, dev.minor
            );
            (FileType::CharDevice, (dev.major, dev.minor))
        }
        crate::protocol::v3::nfs::mknoddata3::NF3BLK(dev) => {
            debug!(
                "  Creating block device: major={}, minor={}",
                dev.major, dev.minor
            );
            (FileType::BlockDevice, (dev.major, dev.minor))
        }
        crate::protocol::v3::nfs::mknoddata3::NF3SOCK(_) => {
            debug!("  Creating socket");
            (FileType::Socket, (0, 0))
        }
        crate::protocol::v3::nfs::mknoddata3::NF3FIFO(_) => {
            debug!("  Creating FIFO (named pipe)");
            (FileType::NamedPipe, (0, 0))
        }
    };

    // Device nodes need CAP_MKNOD; only (unsquashed) root gets them.
    if matches!(file_type, FileType::CharDevice | FileType::BlockDevice)
        && !super::access_check::identity_for(filesystem, &args.where_dir.0, cred).is_superuser()
    {
        debug!("MKNOD denied: device node requested by non-root caller");
        let dir_attr = Some(NfsMessage::fsal_to_fattr3(&dir_before));
        return create_mknod_response(xid, nfsstat3::NFS3ERR_PERM, None, None, dir_attr);
    }

    let name = &checked;

    // Perform mknod operation; the backend hands the node to the caller.
    let owner =
        super::access_check::owner_for_new(filesystem, &args.where_dir.0, &dir_before, cred);
    match filesystem
        .mknod(&args.where_dir.0, name, file_type, mode, rdev, Some(owner))
        .await
    {
        Ok(made) => {
            debug!("MKNOD OK: created {:?}", name);

            // The rest of what it was sent, as nfsd sets it
            // (`access_check::set_on_new`): a size is refused, as on any
            // object that is no regular file, and the node stays.
            // The reply is made from the last change's answer.
            let handle = match super::access_check::set_on_new(filesystem, made, sent, cred).await {
                Ok(set) => set,
                Err(refused) => {
                    let status = refused.status();
                    debug!(
                        "MKNOD: the new node's attributes were refused: {:?}",
                        status
                    );
                    // The node is made: the directory is sent as it is now,
                    // as nfsd's reply carries it (`fh_fill_post_attrs` after
                    // `vfs_mknod`, `nfsd_create`), whatever `set_on_new` met.
                    let dir_after = filesystem
                        .getattr(&args.where_dir.0)
                        .await
                        .ok()
                        .map(|attr| NfsMessage::fsal_to_fattr3(&attr));
                    return create_mknod_response(xid, status, None, None, dir_after);
                }
            };

            // Get attributes of the created special file
            let obj_attr = match filesystem.getattr(&handle).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get attributes after mknod: {}", e);
                    None
                }
            };

            // Get directory attributes after operation
            let dir_after = match filesystem.getattr(&args.where_dir.0).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get dir attributes after mknod: {}", e);
                    None
                }
            };

            create_mknod_response(
                xid,
                super::durable_ok(&handle),
                Some((*handle).clone()),
                obj_attr,
                dir_after,
            )
        }
        Err(e) => {
            warn!("MKNOD failed: {}", e);
            let status =
                super::error::creating_error_status(&e).unwrap_or_else(|| map_error_to_status(&e));
            let dir_attr = Some(NfsMessage::fsal_to_fattr3(&dir_before));
            create_mknod_response(xid, status, None, None, dir_attr)
        }
    }
}

/// Create MKNOD3res response
///
/// MKNOD3res structure (RFC 1813):
/// ```text
/// union MKNOD3res switch (nfsstat3 status) {
///     case NFS3_OK:
///         struct {
///             post_op_fh3   obj;
///             post_op_attr  obj_attributes;
///             wcc_data      dir_wcc;
///         } resok;
///     default:
///         struct {
///             wcc_data      dir_wcc;
///         } resfail;
/// };
/// ```
fn create_mknod_response(
    xid: u32,
    status: nfsstat3,
    obj_handle: Option<Vec<u8>>,
    obj_attr: Option<crate::protocol::v3::nfs::fattr3>,
    dir_attr: Option<crate::protocol::v3::nfs::fattr3>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    if status == nfsstat3::NFS3_OK {
        // Success case: obj + obj_attributes + dir_wcc

        // post_op_fh3 obj (new special file handle)
        match obj_handle {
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

        // post_op_attr obj_attributes
        match &obj_attr {
            Some(attr) => {
                true.pack(&mut buf)?;
                attr.pack(&mut buf)?;
            }
            None => {
                false.pack(&mut buf)?;
            }
        }
    }

    // dir_wcc (for both success and failure)
    // wcc_data: pre_op_attr + post_op_attr

    // pre_op_attr (we don't track this, so set to false)
    false.pack(&mut buf)?;

    // post_op_attr (directory attributes)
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

/// Map filesystem errors to NFS status codes
fn map_error_to_status(error: &anyhow::Error) -> nfsstat3 {
    if let Some(status) = super::error::not_synced_status(error) {
        return status;
    }
    let error_msg = error.to_string().to_lowercase();

    if error_msg.contains("not found") || error_msg.contains("no such file") {
        nfsstat3::NFS3ERR_NOENT // 2 - No such file or directory
    } else if error_msg.contains("permission denied")
        || error_msg.contains("access denied")
        || error_msg.contains("operation not permitted")
    {
        nfsstat3::NFS3ERR_ACCES // 13 - Permission denied
    } else if error_msg.contains("exists") || error_msg.contains("already") {
        nfsstat3::NFS3ERR_EXIST // 17 - File exists
    } else if error_msg.contains("not a directory") {
        nfsstat3::NFS3ERR_NOTDIR // 20 - Not a directory
    } else if error_msg.contains("read-only") {
        nfsstat3::NFS3ERR_ROFS // 30 - Read-only filesystem
    } else if error_msg.contains("not supported") || error_msg.contains("not fully supported") {
        nfsstat3::NFS3ERR_NOTSUPP // 10004 - Operation not supported
    } else {
        nfsstat3::NFS3ERR_IO // 5 - I/O error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use crate::protocol::v3::nfs::{
        nfstime3, sattr3, set_atime, set_gid3, set_mode3, set_mtime, set_size3,
    };
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// MKNOD3args for a FIFO `name` in the directory `dir` names, with
    /// `sattr`.
    fn fifo_with(dir: &[u8], name: &str, sattr: sattr3) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        7u32.pack(&mut buf).unwrap(); // NF3FIFO
        sattr.pack(&mut buf).unwrap();
        buf
    }

    /// The NFS status of a reply: it follows the 24-byte accepted RPC
    /// header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// What the filesystem refuses the caller that makes the object with
    /// is answered by its error: each errno the creating call can answer,
    /// from a backend made to fail with it, gets the status nfsd gives it
    /// (`nfserrno`, fs/nfsd/vfs.c), whatever the error's words; and a
    /// handle that names no directory is NFS3ERR_NOTDIR before the
    /// backend is asked.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_mknod_with_is_answered_by_its_error() {
        use crate::fsal::Filesystem;
        use crate::fsal::faulty::{FaultyBackend, Op};

        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("file"), b"x").unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let file = crate::fsal::name::checked_lookup("file");
        let file = fs.lookup(&root, &file).await.unwrap();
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
            fs.fail_with(Op::Mknod, errno);
            let args = fifo_with(&root, "new", sattr3::default());
            let reply = handle_mknod(1, &args, &fs, &Credentials::root()).await;
            assert_eq!(status_of(&reply.unwrap()), status as i32, "{errno}");
        }
        let args = fifo_with(&file, "new", sattr3::default());
        let reply = handle_mknod(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(!temp.path().join("new").exists());

        // A name that is taken, by the backend itself: NFS3ERR_EXIST.
        let fs = fs.into_inner();
        let args = fifo_with(&root, "file", sattr3::default());
        let reply = handle_mknod(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_EXIST as i32);
    }

    /// A new node gets the mode and times it was sent; a size, which is
    /// for a regular file, is NFS3ERR_INVAL, and the node stays made, as
    /// nfsd leaves it; a value that cannot be stored makes nothing.
    #[tokio::test]
    async fn a_new_node_gets_the_times_it_was_sent() {
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        let timed = sattr3 {
            mode: set_mode3::SET_MODE(0o640),
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 41,
                nseconds: 42,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 43,
                nseconds: 44,
            }),
            ..Default::default()
        };

        let reply = handle_mknod(
            1,
            &fifo_with(&dir, "timed", timed),
            &fs,
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let node = std::fs::symlink_metadata(root.path().join("timed")).unwrap();
        assert_eq!(node.mode() & 0o7777, 0o640);
        assert_eq!((node.atime(), node.atime_nsec()), (41, 42));
        assert_eq!((node.mtime(), node.mtime_nsec()), (43, 44));

        let sized = sattr3 {
            size: set_size3::SET_SIZE(0),
            ..timed
        };
        let reply = handle_mknod(
            2,
            &fifo_with(&dir, "sized", sized),
            &fs,
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
        assert!(root.path().join("sized").exists());

        let unstorable = sattr3 {
            gid: set_gid3::SET_GID(u32::MAX),
            ..timed
        };
        let reply = handle_mknod(
            3,
            &fifo_with(&dir, "never", unstorable),
            &fs,
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
        assert!(std::fs::symlink_metadata(root.path().join("never")).is_err());
    }

    /// When the node is made and the rest of its attributes then refused,
    /// the reply carries the directory as it is now, as nfsd's does, not
    /// as it was before the node was made.
    #[tokio::test]
    async fn a_refusal_after_the_node_is_made_sends_the_directory_as_it_is() {
        use crate::protocol::v3::nfs::fattr3;
        use xdr_codec::Unpack;

        let root = TempDir::new().unwrap();
        let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        std::fs::File::open(root.path())
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(long_ago))
            .unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let sized = sattr3 {
            mode: set_mode3::SET_MODE(0o640),
            size: set_size3::SET_SIZE(0),
            ..Default::default()
        };

        let reply = handle_mknod(
            1,
            &fifo_with(&fs.root_file_handle(), "sized", sized),
            &fs,
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
        let mut body = std::io::Cursor::new(&reply[28..]);
        assert_eq!(u32::unpack(&mut body).unwrap().0, 0, "no attributes before");
        assert_eq!(u32::unpack(&mut body).unwrap().0, 1, "the attributes after");
        let after = fattr3::unpack(&mut body).unwrap().0;
        let now = std::fs::metadata(root.path()).unwrap();
        assert_ne!(now.mtime(), 1000);
        assert_eq!(i64::from(after.mtime.seconds), now.mtime());
    }
}
