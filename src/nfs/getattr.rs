// NFS GETATTR Procedure (Procedure 1)
//
// Returns file attributes for a given file handle

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::protocol::v3::nfs::NfsMessage;
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

/// Handle NFS GETATTR procedure (procedure 1)
///
/// Returns file attributes for the given file handle.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized GETATTR3args (contains file handle)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with file attributes
pub async fn handle_getattr(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    // No permission check: attribute and link-target reads only need a
    // valid handle (RFC 1813 §4.4), so the credential is unused here.
    _cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS GETATTR called (xid={})", xid);

    // Deserialize arguments (file handle)
    let args = NfsMessage::deserialize_getattr3args(args_data)?;

    debug!("GETATTR: file handle = {} bytes", args.object.0.len());

    // Get file attributes from FSAL
    let fsal_attrs = match filesystem.getattr(&args.object.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("GETATTR failed: {}", e);
            // STALE for a handle whose path no longer leads to its
            // object, IO for any other failure: told STALE for all of
            // them, a client gives up handles that are good, the root's
            // included. The same classification as at every gate.
            let error_status = super::error::classify_handle_error(&e);
            let res_data = NfsMessage::create_getattr_error_response(error_status)?;

            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    debug!(
        "GETATTR success: type={:?}, size={}, mode={:o}",
        fsal_attrs.ftype, fsal_attrs.size, fsal_attrs.mode
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_attrs = NfsMessage::fsal_to_fattr3(&fsal_attrs);

    // Create successful response
    let response = NfsMessage::create_getattr_ok(nfs_attrs);

    // Serialize response
    let res_data = NfsMessage::serialize_getattr3res(&response)?;

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use crate::fsal::name::checked_lookup;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_getattr_root() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize the handle as GETATTR3args
        use crate::protocol::v3::nfs::{GETATTR3args, fhandle3};
        use xdr_codec::Pack;

        let args = GETATTR3args {
            object: fhandle3(root_handle.clone()),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call GETATTR
        let result = handle_getattr(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "GETATTR should succeed for root");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    /// The status of the reply to GETATTR of what `handle` names.
    async fn getattr_status(backend: &dyn NfsBackend, handle: Vec<u8>) -> i32 {
        use crate::protocol::v3::nfs::{GETATTR3args, fhandle3};
        use xdr_codec::Pack;

        let mut args = Vec::new();
        GETATTR3args {
            object: fhandle3(handle),
        }
        .pack(&mut args)
        .unwrap();
        let reply = handle_getattr(1, &args, backend, &Credentials::root())
            .await
            .unwrap();
        // The status follows the 24-byte accepted RPC header.
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// NFS3ERR_STALE tells a client to give the handle up, so it is for
    /// the handle whose path no longer leads to its object: the object
    /// was removed, a directory on the way to it became something else,
    /// or the handle is of the format and was never issued. One that is
    /// not of the format at all is NFS3ERR_BADHANDLE.
    #[tokio::test]
    async fn a_handle_whose_object_is_gone_is_stale() {
        use crate::fsal::Filesystem;
        use crate::protocol::v3::nfs::nfsstat3;

        let temp_dir = TempDir::new().unwrap();
        let path = |name: &str| temp_dir.path().join(name);
        std::fs::write(path("file"), b"data").unwrap();
        std::fs::create_dir(path("dir")).unwrap();
        std::fs::write(path("dir/entry"), b"data").unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let dir = fs.lookup(&root, &checked_lookup("dir")).await.unwrap();
        let entry = fs.lookup(&dir, &checked_lookup("entry")).await.unwrap();
        let ok = nfsstat3::NFS3_OK as i32;
        assert_eq!(getattr_status(fs.as_ref(), entry.clone()).await, ok);

        // The object is removed.
        std::fs::remove_file(path("file")).unwrap();
        let stale = nfsstat3::NFS3ERR_STALE as i32;
        assert_eq!(getattr_status(fs.as_ref(), file).await, stale);

        // The directory and its entry are removed, and a regular file is
        // made at the directory's name: both handles are stale, the new
        // file is another object. That is no "non-directory in a
        // directory operation" of the caller's.
        std::fs::remove_dir_all(path("dir")).unwrap();
        std::fs::write(path("dir"), b"a file now").unwrap();
        assert_eq!(getattr_status(fs.as_ref(), entry).await, stale);
        assert_eq!(getattr_status(fs.as_ref(), dir).await, stale);
        let now = fs.lookup(&root, &checked_lookup("dir")).await.unwrap();
        assert_eq!(getattr_status(fs.as_ref(), now).await, ok);

        // The handle was never issued: bytes made up, of no version a
        // handle has, are malformed; the root's, its signature changed,
        // are of the format and not ours.
        let badhandle = nfsstat3::NFS3ERR_BADHANDLE as i32;
        assert_eq!(getattr_status(fs.as_ref(), vec![0xAB; 32]).await, badhandle);
        let mut not_ours = root.clone();
        if let Some(last) = not_ours.last_mut() {
            *last ^= 1;
        }
        assert_eq!(getattr_status(fs.as_ref(), not_ours).await, stale);
    }

    /// No other failure says anything about the handle, and none is the
    /// caller's doing: a backend that cannot get at an object that is
    /// there (a failing disk, a daemon that may not search a directory on
    /// the way, no descriptor to spare) answers NFS3ERR_IO, and the client
    /// keeps its handles, the root's among them.
    #[tokio::test]
    async fn a_backend_that_cannot_get_at_the_object_is_io() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::nfsstat3;
        use std::io::ErrorKind;

        for kind in [
            ErrorKind::Other,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
        ] {
            let temp_dir = TempDir::new().unwrap();
            let config = BackendConfig::Local {
                path: temp_dir.path().to_path_buf(),
            };
            let fs = config.create_filesystem(1).unwrap();
            let root = fs.root_file_handle();
            let backend = FaultyBackend::new(*fs);
            backend.fail(Op::Getattr, kind);

            assert_eq!(
                getattr_status(&backend, root).await,
                nfsstat3::NFS3ERR_IO as i32,
                "{kind:?}"
            );
        }
    }

    /// GETATTR of an object the server could not get at for want of memory,
    /// or in time, is NFS3ERR_JUKEBOX, which a client asks again, as nfsd
    /// answers it; a server out of descriptors is NFS3ERR_IO, and so is
    /// EAGAIN, which nothing here should give.
    #[tokio::test]
    async fn a_server_short_of_memory_is_asked_again() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::nfsstat3;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let root = backend.inner().root_file_handle();
        for (errno, status) in [
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
        ] {
            backend.fail_with(Op::Getattr, errno);
            let answered = getattr_status(&backend, root.clone()).await;
            assert_eq!(answered, status as i32, "{errno}");
        }
    }

    /// Every field of the `fattr3` GETATTR sends, against the object
    /// itself, for an object of each type: `mode` is the permission bits
    /// alone (RFC 1813 2.5), and `rdev` the device's major and minor as
    /// `specdata1` and `specdata2` (the high and the low word of the
    /// `uint64` here). The devices have a major and a minor that a packed
    /// `dev_t` would not keep apart.
    #[tokio::test]
    async fn every_field_of_the_attributes_is_the_objects_own() {
        use crate::fsal::Filesystem;
        use crate::protocol::v3::nfs::{GETATTR3args, fattr3, fhandle3, ftype3};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use xdr_codec::{Pack, Unpack};

        let temp_dir = TempDir::new().unwrap();
        let path = |name: &str| temp_dir.path().join(name);
        std::fs::write(path("file"), b"some data").unwrap();
        std::fs::set_permissions(path("file"), PermissionsExt::from_mode(0o4751)).unwrap();
        std::fs::create_dir(path("dir")).unwrap();
        std::fs::set_permissions(path("dir"), PermissionsExt::from_mode(0o1777)).unwrap();
        std::os::unix::fs::symlink("file", path("link")).unwrap();
        std::os::unix::net::UnixListener::bind(path("socket")).unwrap();
        let node = |name: &str, kind, mode, dev| {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &path(name),
                kind,
                rustix::fs::Mode::from_raw_mode(mode),
                dev,
            )
            .unwrap()
        };
        node("fifo", rustix::fs::FileType::Fifo, 0o2640, 0);
        let (chr, blk) = ((4, 300), (259, 70_000));
        node(
            "chr",
            rustix::fs::FileType::CharacterDevice,
            0o620,
            rustix::fs::makedev(chr.0, chr.1),
        );
        node(
            "blk",
            rustix::fs::FileType::BlockDevice,
            0o660,
            rustix::fs::makedev(blk.0, blk.1),
        );
        // The modes they were made with, whatever the umask took away.
        for (name, mode) in [("fifo", 0o2640), ("chr", 0o620), ("blk", 0o660)] {
            std::fs::set_permissions(path(name), PermissionsExt::from_mode(mode)).unwrap();
        }
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        // Every object of the export is told one `fsid`: the test's
        // directory is on a tmpfs or an ext4, whose identity is its
        // `statfs` `f_fsid`, and whose NFSv3 `fsid` is that
        // (`fsal::local::handles::fsid`); never an object's `st_dev`.
        let fsid = rustix::fs::statvfs(temp_dir.path()).unwrap().f_fsid;

        // Each with its type, its device, and the mode it was made with,
        // set-id and sticky bits included (a socket's is the umask's).
        let objects = [
            ("file", ftype3::NF3REG, (0, 0), Some(0o4751)),
            ("dir", ftype3::NF3DIR, (0, 0), Some(0o1777)),
            ("link", ftype3::NF3LNK, (0, 0), Some(0o777)),
            ("socket", ftype3::NF3SOCK, (0, 0), None),
            ("fifo", ftype3::NF3FIFO, (0, 0), Some(0o2640)),
            ("chr", ftype3::NF3CHR, chr, Some(0o620)),
            ("blk", ftype3::NF3BLK, blk, Some(0o660)),
        ];
        for (name, type_, (major, minor), mode) in objects {
            let handle = fs.lookup(&root, &checked_lookup(name)).await.unwrap();
            let mut args = Vec::new();
            GETATTR3args {
                object: fhandle3(handle),
            }
            .pack(&mut args)
            .unwrap();
            let reply = handle_getattr(1, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(reply[24..28], [0, 0, 0, 0], "{name}: NFS3_OK");
            let mut body = std::io::Cursor::new(&reply[28..]);
            let sent = fattr3::unpack(&mut body).unwrap().0;
            assert_eq!(body.position() as usize, reply.len() - 28, "{name}");

            let meta = std::fs::symlink_metadata(path(name)).unwrap();
            let time = |seconds: i64, nseconds: i64| crate::protocol::v3::nfs::nfstime3 {
                seconds: seconds as u32,
                nseconds: nseconds as u32,
            };
            let expected = fattr3 {
                type_,
                mode: meta.mode() & 0o7777,
                nlink: meta.nlink() as u32,
                uid: meta.uid(),
                gid: meta.gid(),
                size: meta.size(),
                used: meta.blocks() * 512,
                rdev: (u64::from(major) << 32) | u64::from(minor),
                fsid,
                fileid: meta.ino(),
                atime: time(meta.atime(), meta.atime_nsec()),
                mtime: time(meta.mtime(), meta.mtime_nsec()),
                ctime: time(meta.ctime(), meta.ctime_nsec()),
            };
            assert_eq!(sent, expected, "{name}");
            if let Some(mode) = mode {
                assert_eq!(sent.mode, mode, "{name}");
            }
        }
    }
}
