// NFS FSSTAT Procedure (Procedure 18)
//
// Returns dynamic filesystem statistics

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::nfs::error::classify_handle_error;
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

/// Handle NFS FSSTAT procedure (procedure 18)
///
/// Returns dynamic filesystem information such as total/free space.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized FSSTAT3args (fsroot handle)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with filesystem statistics
pub async fn handle_fsstat(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    // No permission check: attribute and link-target reads only need a
    // valid handle (RFC 1813 §4.4), so the credential is unused here.
    _cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS FSSTAT called (xid={})", xid);

    // Deserialize arguments (fsroot handle)
    let args = NfsMessage::deserialize_fsstat3args(args_data)?;

    debug!("FSSTAT: fsroot_handle={} bytes", args.fsroot.0.len());

    // Get filesystem attributes
    let obj_attrs = match filesystem.getattr(&args.fsroot.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("FSSTAT failed: {}", e);
            let error_status = classify_handle_error(&e);
            let res_data = NfsMessage::create_fsstat_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Query the export's underlying filesystem for live capacity / inode
    // counts. The FsStats are per-export: a multi-export wrapper routes by
    // the uid prefix in `args.fsroot`, so two exports backed by different
    // mount points report different numbers from the same server.
    let stats = match filesystem.fs_stats(&args.fsroot.0).await {
        Ok(s) => s,
        Err(e) => {
            debug!("FSSTAT failed (fs_stats): {}", e);
            let error_status = classify_handle_error(&e);
            let res_data = NfsMessage::create_fsstat_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    let tbytes = stats.total_bytes;
    let fbytes = stats.free_bytes;
    let abytes = stats.avail_bytes;
    let tfiles = stats.total_files;
    let ffiles = stats.free_files;
    let afiles = stats.avail_files;
    // invarsec=0 advertises "filesystem may change at any time"; we have no
    // better estimate for a live export, so leave it at the spec-suggested
    // safe default.
    let invarsec = 0u32;

    debug!(
        "FSSTAT success: tbytes={}, fbytes={}, tfiles={}",
        tbytes, fbytes, tfiles
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_attrs = NfsMessage::fsal_to_fattr3(&obj_attrs);

    // Create FSSTAT response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. post_op_attr (obj_attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_attrs.pack(&mut buf)?;

    // 3. FSSTAT fields
    tbytes.pack(&mut buf)?;
    fbytes.pack(&mut buf)?;
    abytes.pack(&mut buf)?;
    tfiles.pack(&mut buf)?;
    ffiles.pack(&mut buf)?;
    afiles.pack(&mut buf)?;
    invarsec.pack(&mut buf)?;

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_fsstat_root() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize FSSTAT3args
        use crate::protocol::v3::nfs::FSSTAT3args;
        use xdr_codec::Pack;

        let args = FSSTAT3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(root_handle),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call FSSTAT
        let result = handle_fsstat(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "FSSTAT should succeed");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    #[tokio::test]
    async fn test_fsstat_invalid_handle() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Use invalid file handle
        use crate::protocol::v3::nfs::FSSTAT3args;
        use xdr_codec::Pack;

        let args = FSSTAT3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call FSSTAT
        let result = handle_fsstat(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "FSSTAT should return error response (not panic)"
        );
    }

    /// A filesystem that fails to say how full it is, or to give the
    /// attributes of the object asked about, is NFS3ERR_IO (RFC 1813 2.6
    /// and 3.3.18), as nfsd answers a `vfs_statfs` that fails
    /// (`nfsd_statfs`, fs/nfsd/vfs.c): no attributes and no figures follow.
    #[tokio::test]
    async fn a_failing_disk_is_io() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{FSSTAT3args, fhandle3};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        for failing in [Op::FsStats, Op::Getattr] {
            let config = BackendConfig::Local {
                path: temp_dir.path().to_path_buf(),
            };
            let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
            let mut args = Vec::new();
            FSSTAT3args {
                fsroot: fhandle3(backend.inner().root_file_handle()),
            }
            .pack(&mut args)
            .unwrap();
            backend.fail_with(failing, libc::EIO);

            let reply = handle_fsstat(1, &args, &backend, &Credentials::root())
                .await
                .unwrap();

            // The status follows the 24-byte accepted RPC header.
            let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
            assert_eq!(status, nfsstat3::NFS3ERR_IO as i32, "{failing:?}");
            assert_eq!(&reply[28..], &[0, 0, 0, 0], "{failing:?}");
        }
    }

    /// The object, or the handle opened again for the filesystem's own
    /// figures, not had for want of memory: NFS3ERR_JUKEBOX, which a client
    /// asks again, as nfsd answers it, with no attributes after it; a
    /// server out of descriptors stays NFS3ERR_IO.
    #[tokio::test]
    async fn a_server_short_of_memory_is_asked_again() {
        use crate::fsal::BackendConfig;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{FSSTAT3args, fhandle3};
        use xdr_codec::Pack;

        let temp_dir = tempfile::TempDir::new().unwrap();
        for failing in [Op::Getattr, Op::FsStats] {
            let config = BackendConfig::Local {
                path: temp_dir.path().to_path_buf(),
            };
            let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
            let mut args = Vec::new();
            FSSTAT3args {
                fsroot: fhandle3(backend.inner().root_file_handle()),
            }
            .pack(&mut args)
            .unwrap();
            for (errno, status) in [
                (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
                (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
                (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
                (libc::EMFILE, nfsstat3::NFS3ERR_IO),
            ] {
                backend.fail_with(failing, errno);
                let reply = handle_fsstat(1, &args, &backend, &Credentials::root())
                    .await
                    .unwrap();
                // The status follows the 24-byte accepted RPC header.
                let answered = i32::from_be_bytes(reply[24..28].try_into().unwrap());
                assert_eq!(answered, status as i32, "{failing:?} {errno}");
                assert_eq!(&reply[28..], &[0, 0, 0, 0], "{failing:?} {errno}");
            }
        }
    }
}
