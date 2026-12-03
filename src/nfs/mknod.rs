// NFS MKNOD Procedure (11)
//
// Creates special files (device files, FIFOs, sockets)
//
// RFC 1813 Section 3.3.11:
// - Creates character devices, block devices, FIFOs (named pipes), or sockets
// - Requires appropriate permissions (typically root for device files)
// - Returns file handle and attributes of the created special file
//
// Every type the RFC defines is made; a type that is no special file is
// NFS3ERR_BADTYPE. NFS3ERR_NOTSUPP is answered only where the filesystem
// itself refuses to make the node (EOPNOTSUPP), as nfsd's `nfserrno`
// does. A socket is a name with
// nothing listening on it, which is what a client's bind(2) of a UNIX
// socket on the export needs of the server, made as nfsd makes it
// (`vfs_mknod` of an `S_IFSOCK`). NFSv4: CREATE4 takes NF4SOCK (and
// NF4FIFO, NF4CHR, NF4BLK) the same way, through the same backend call.

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{FileType, NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, devicedata3, mknoddata3, nfsstat3, sattr3};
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

    // The type and its device numbers first: a type MKNOD does not make
    // is NFS3ERR_BADTYPE, and device numbers Linux cannot hold
    // NFS3ERR_INVAL, before anything else is looked at (`node_type`).
    let (file_type, rdev, attributes) = match node_type(&args.what) {
        Ok(node) => node,
        Err(status) => {
            debug!("MKNOD refused the type: {:?}", status);
            return create_mknod_response(xid, status, None, None, None);
        }
    };

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let sent = match NfsMessage::sattr3_to_fsal(attributes) {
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
    // order. The attributes double as the pre-op view for wcc_data.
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

    // The mode is the one the caller sent, or 0 (`mode_for_new` says
    // why).
    let mode =
        super::access_check::mode_for_new(filesystem, &args.where_dir.0, &dir_before, cred, &sent);

    let name = &checked;

    // Who may make a device node is the kernel's to decide, as it is for
    // nfsd: the backend makes the node as the caller, and `vfs_mknod`
    // (fs/namei.c) refuses a caller without `CAP_MKNOD` with EPERM,
    // NFS3ERR_PERM, after a name that is taken (EEXIST, `may_create`).
    // nfsd's thread drops `CAP_MKNOD` for any caller but an unsquashed
    // root (fs/nfsd/auth.c, `nfsd_setuser`: `cap_drop_nfsd_set`), and so
    // does the thread here (`as_caller`: a uid that is not 0 has no
    // capabilities). One device is anyone's: the whiteout, a character
    // device 0:0 (`WHITEOUT_DEV`, include/linux/fs.h), for which
    // `vfs_mknod` does not ask for `CAP_MKNOD`. It has no driver behind
    // it, and means something only to overlayfs, were the exported tree
    // used as one of its layers. That is decided: the server does as the
    // kernel and nfsd do. Were it ever to refuse it, this is the one place:
    // a check here answering NFS3ERR_PERM for `FileType::CharDevice` with
    // `rdev == (0, 0)` from a caller `identity_for` does not make the
    // superuser.
    let made_as = super::access_check::caller_for_new(filesystem, &args.where_dir.0, cred);
    match filesystem
        .mknod(&args.where_dir.0, name, file_type, mode, rdev, &made_as)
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

/// The largest major and minor device numbers Linux holds: a `dev_t` of
/// the kernel is 32 bits, 12 of major and 20 of minor
/// (include/linux/kdev_t.h, `MINORBITS`).
const MAJOR_MAX: u32 = (1 << 12) - 1;
const MINOR_MAX: u32 = (1 << 20) - 1;

/// The kind of node `what` asks for, with its device numbers and the
/// attributes it carries; or the status that refuses the request before
/// anything else is looked at. The one place that decides the type.
///
/// As nfsd's `nfsd3_proc_mknod` (fs/nfsd/nfs3proc.c), ahead of
/// `nfsd_create`: a regular file, a directory or a symbolic link is
/// NFS3ERR_BADTYPE (RFC 1813 3.3.11: "if the server does not support the
/// target type or the target type is illegal"); a device whose numbers do
/// not survive `MKDEV` is NFS3ERR_INVAL, where they would otherwise be
/// cut to other numbers on the way to `mknodat(2)`, whose device is 32
/// bits (fs/namei.c, `do_mknodat`, `new_decode_dev`). A socket and a FIFO
/// have no device.
fn node_type(what: &mknoddata3) -> Result<(FileType, (u32, u32), &sattr3), nfsstat3> {
    let device = |kind, dev: &devicedata3| {
        if dev.major > MAJOR_MAX || dev.minor > MINOR_MAX {
            Err(nfsstat3::NFS3ERR_INVAL)
        } else {
            Ok((kind, (dev.major, dev.minor)))
        }
    };
    match what {
        mknoddata3::NF3CHR(dev) => device(FileType::CharDevice, dev)
            .map(|(kind, numbers)| (kind, numbers, &dev.dev_attributes)),
        mknoddata3::NF3BLK(dev) => device(FileType::BlockDevice, dev)
            .map(|(kind, numbers)| (kind, numbers, &dev.dev_attributes)),
        mknoddata3::NF3SOCK(attrs) => Ok((FileType::Socket, (0, 0), attrs)),
        mknoddata3::NF3FIFO(attrs) => Ok((FileType::NamedPipe, (0, 0), attrs)),
        mknoddata3::NF3REG | mknoddata3::NF3DIR | mknoddata3::NF3LNK => {
            Err(nfsstat3::NFS3ERR_BADTYPE)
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
    // A filesystem that does not make such a node (EOPNOTSUPP), as nfsd's
    // `nfserrno` answers it: by the error's kind, not its words.
    let kind = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind);
    if kind == Some(std::io::ErrorKind::Unsupported) {
        return nfsstat3::NFS3ERR_NOTSUPP;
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
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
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

    /// MKNOD3args for a node of the type `ftype` (`ftype3`) `name` in the
    /// directory `dir` names, with what that type carries after it: the
    /// attributes and device numbers of a device, the attributes of a
    /// socket or FIFO, nothing for any other type.
    fn node_with(dir: &[u8], name: &str, ftype: u32, sattr: sattr3, rdev: (u32, u32)) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        ftype.pack(&mut buf).unwrap();
        match ftype {
            3 | 4 => {
                sattr.pack(&mut buf).unwrap();
                rdev.0.pack(&mut buf).unwrap();
                rdev.1.pack(&mut buf).unwrap();
            }
            6 | 7 => {
                sattr.pack(&mut buf).unwrap();
            }
            _ => {}
        }
        buf
    }

    fn running_as_root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    /// Each type MKNOD makes is made as that type with the mode it was
    /// sent: a FIFO and a socket by anyone, a character and a block
    /// device by the superuser, with the device numbers sent, up to the
    /// largest Linux holds. A socket takes the times it is sent, as a FIFO
    /// does.
    #[tokio::test]
    async fn each_type_is_made_as_that_type_with_the_mode_sent() {
        use std::os::unix::fs::FileTypeExt;
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        let sattr = sattr3 {
            mode: set_mode3::SET_MODE(0o640),
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 51,
                nseconds: 52,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 53,
                nseconds: 54,
            }),
            ..Default::default()
        };
        let mut types: Vec<(&str, u32, (u32, u32))> =
            vec![("fifo", 7, (0, 0)), ("socket", 6, (0, 0))];
        if running_as_root() {
            types.extend([
                ("blk", 3, (7, 0)),
                ("chr", 4, (1, 3)),
                ("chr-largest", 4, (4095, 1_048_575)),
            ]);
        }
        for (name, ftype, rdev) in types {
            let args = node_with(&dir, name, ftype, sattr, rdev);
            let reply = handle_mknod(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{name}");
            let node = std::fs::symlink_metadata(root.path().join(name)).unwrap();
            let kind = node.file_type();
            let made_as = match ftype {
                3 => kind.is_block_device(),
                4 => kind.is_char_device(),
                6 => kind.is_socket(),
                _ => kind.is_fifo(),
            };
            assert!(made_as, "{name}: {kind:?}");
            assert_eq!(node.mode() & 0o7777, 0o640, "{name}");
            assert_eq!((node.mtime(), node.mtime_nsec()), (53, 54), "{name}");
            let numbers = (
                rustix::fs::major(node.rdev()),
                rustix::fs::minor(node.rdev()),
            );
            assert_eq!(numbers, rdev, "{name}");
        }
    }

    /// A regular file, a directory or a symbolic link is no type MKNOD
    /// makes: NFS3ERR_BADTYPE, before the directory is looked at (a
    /// handle of no object gets it too), and nothing is made.
    #[tokio::test]
    async fn a_type_that_is_no_special_file_is_badtype() {
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        for ftype in [1u32, 2, 5] {
            for handle in [&dir[..], &[0, 0, 0, 1][..]] {
                let args = node_with(handle, "never", ftype, sattr3::default(), (0, 0));
                let reply = handle_mknod(1, &args, &fs, &Credentials::root())
                    .await
                    .unwrap();
                assert_eq!(
                    status_of(&reply),
                    nfsstat3::NFS3ERR_BADTYPE as i32,
                    "{ftype}"
                );
            }
        }
        assert!(std::fs::symlink_metadata(root.path().join("never")).is_err());
    }

    /// Device numbers Linux cannot hold (a major above 12 bits, a minor
    /// above 20) are NFS3ERR_INVAL, as nfsd answers them, whoever asks and
    /// before the directory is looked at; nothing is made, where the
    /// numbers would otherwise be cut to others.
    #[tokio::test]
    async fn device_numbers_linux_cannot_hold_are_invalid() {
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        for ftype in [3u32, 4] {
            for rdev in [(4096, 0), (0, 1_048_576), (u32::MAX, u32::MAX)] {
                for handle in [&dir[..], &[0, 0, 0, 1][..]] {
                    let args = node_with(handle, "never", ftype, sattr3::default(), rdev);
                    let reply = handle_mknod(1, &args, &fs, &Credentials::root())
                        .await
                        .unwrap();
                    let status = status_of(&reply);
                    assert_eq!(status, nfsstat3::NFS3ERR_INVAL as i32, "{ftype} {rdev:?}");
                }
            }
        }
        assert!(std::fs::symlink_metadata(root.path().join("never")).is_err());
    }

    /// A caller who is not the superuser gets NFS3ERR_PERM for a device,
    /// and makes a FIFO and a socket, its own.
    #[tokio::test]
    async fn a_caller_who_is_not_the_superuser_makes_a_fifo_and_a_socket() {
        if !running_as_root() {
            eprintln!("skipping: needs root to make objects as another caller");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new().unwrap();
        std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o777)).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        let user = Credentials::sys(1000, 1000);
        for ftype in [3u32, 4] {
            let args = node_with(&dir, "device", ftype, sattr3::default(), (1, 3));
            let reply = handle_mknod(1, &args, &fs, &user).await.unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32, "{ftype}");
        }
        assert!(std::fs::symlink_metadata(root.path().join("device")).is_err());
        for (name, ftype) in [("fifo", 7u32), ("socket", 6)] {
            let args = node_with(&dir, name, ftype, sattr3::default(), (0, 0));
            let reply = handle_mknod(1, &args, &fs, &user).await.unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{name}");
            let node = std::fs::symlink_metadata(root.path().join(name)).unwrap();
            assert_eq!((node.uid(), node.gid()), (1000, 1000), "{name}");
        }
    }

    /// The kernel decides who makes a device, in its order: for a name
    /// that is taken, NFS3ERR_EXIST comes before NFS3ERR_PERM
    /// (`vfs_mknod`: `may_create`, then `CAP_MKNOD`), as nfsd answers.
    #[tokio::test]
    async fn a_name_that_is_taken_is_exist_before_a_device_is_refused() {
        if !running_as_root() {
            eprintln!("skipping: needs root to make objects as another caller");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new().unwrap();
        std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o777)).unwrap();
        std::fs::write(root.path().join("taken"), b"x").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        let user = Credentials::sys(1000, 1000);
        for ftype in [3u32, 4] {
            let args = node_with(&dir, "taken", ftype, sattr3::default(), (1, 3));
            let reply = handle_mknod(1, &args, &fs, &user).await.unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_EXIST as i32, "{ftype}");
        }
    }

    /// The whiteout, a character device 0:0, is anyone's to make: the
    /// kernel does not ask for `CAP_MKNOD` for it (fs/namei.c,
    /// `vfs_mknod`: `is_whiteout`), and nfsd makes it for any caller who
    /// may write the directory: the behaviour decided for this server.
    /// Made as that caller, its own.
    #[tokio::test]
    async fn the_whiteout_is_anyones_to_make() {
        use std::os::unix::fs::FileTypeExt;
        if !running_as_root() {
            eprintln!("skipping: needs root to make objects as another caller");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let root = TempDir::new().unwrap();
        std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o777)).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let args = node_with(&fs.root_file_handle(), "wh", 4, sattr3::default(), (0, 0));
        let reply = handle_mknod(1, &args, &fs, &Credentials::sys(1000, 1000))
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let node = std::fs::symlink_metadata(root.path().join("wh")).unwrap();
        assert!(node.file_type().is_char_device());
        assert_eq!(node.rdev(), 0);
        assert_eq!((node.uid(), node.gid()), (1000, 1000));
    }

    /// Every device but the whiteout is the unsquashed superuser's: block
    /// 0:0, character 1:3, block 7:0 and character 0:1 are NFS3ERR_PERM
    /// for a plain user, one whose group is 0, one with 0 among its
    /// groups, one whose ids are -1, an `AUTH_NONE` caller, and the
    /// superuser under `squash = "root"` and `"all"`; and are made by the
    /// superuser under `squash = "none"`.
    #[tokio::test]
    async fn every_other_device_is_the_unsquashed_superusers() {
        if !running_as_root() {
            eprintln!("skipping: needs root to make objects as another caller");
            return;
        }
        use crate::config::{BackendConfig, ExportConfig, Handles, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let exports: Vec<ExportConfig> = [("none", Squash::None), ("root", Squash::Root)]
            .into_iter()
            .chain([("all", Squash::All)])
            .enumerate()
            .map(|(index, (name, squash))| {
                let path = temp.path().join(name);
                std::fs::create_dir(&path).unwrap();
                std::fs::set_permissions(&path, PermissionsExt::from_mode(0o777)).unwrap();
                ExportConfig {
                    name: format!("/{name}"),
                    uid: index as u32 + 1,
                    read_only: false,
                    squash,
                    anonuid: crate::config::DEFAULT_ANON_ID,
                    anongid: crate::config::DEFAULT_ANON_ID,
                    backend: BackendConfig::Local {
                        path,
                        handles: Handles::Kernel,
                    },
                }
            })
            .collect();
        let fs =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .unwrap();
        let devices = [(3u32, (0, 0)), (4, (1, 3)), (3, (7, 0)), (4, (0, 1))];
        let sys = |uid, gid, gids: Vec<u32>| Credentials::Sys { uid, gid, gids };
        let refused = [
            ("none", sys(1000, 1000, vec![])),
            ("none", sys(1000, 0, vec![])),
            ("none", sys(1000, 1000, vec![0])),
            ("none", sys(u32::MAX, u32::MAX, vec![])),
            ("none", Credentials::Anonymous),
            ("root", Credentials::root()),
            ("all", Credentials::root()),
        ];
        for (export, cred) in &refused {
            let dir = fs.root_handle_for(&format!("/{export}")).unwrap();
            for (ftype, rdev) in devices {
                let args = node_with(&dir, "device", ftype, sattr3::default(), rdev);
                let reply = handle_mknod(1, &args, &fs, cred).await.unwrap();
                let what = format!("{export} {cred:?} {ftype} {rdev:?}");
                assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32, "{what}");
                assert!(!temp.path().join(export).join("device").exists(), "{what}");
            }
        }
        let dir = fs.root_handle_for("/none").unwrap();
        for (index, (ftype, rdev)) in devices.into_iter().enumerate() {
            let name = format!("device-{index}");
            let args = node_with(&dir, &name, ftype, sattr3::default(), rdev);
            let reply = handle_mknod(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(
                status_of(&reply),
                nfsstat3::NFS3_OK as i32,
                "{ftype} {rdev:?}"
            );
            let node = std::fs::symlink_metadata(temp.path().join("none").join(&name)).unwrap();
            let numbers = (
                rustix::fs::major(node.rdev()),
                rustix::fs::minor(node.rdev()),
            );
            assert_eq!(numbers, rdev);
        }
    }
}
