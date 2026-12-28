// NFS ACCESS Procedure (Procedure 4)
//
// Checks file access permissions

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use crate::fsal::Requires;
use crate::fsal::access::{Gate, READ, Want, granted};

use super::access_check::identity_for;

/// Handle NFS ACCESS procedure (procedure 4)
///
/// Determines the access rights that a user has for a file system object.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized ACCESS3args (file handle + access bits)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with granted access rights
pub async fn handle_access(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS ACCESS called (xid={})", xid);

    // Deserialize arguments (file handle + requested access)
    let args = NfsMessage::deserialize_access3args(args_data)?;

    debug!(
        "ACCESS: file_handle={} bytes, requested_access={:#06x}",
        args.object.0.len(),
        args.access
    );

    // The object's attributes and the object as the caller is judged on
    // it, in one look, its ACL read there as for any permission asked
    // (nfsd's ACCESS asks each through `inode_permission`: `nfsd_access`,
    // fs/nfsd/vfs.c). The client caches this answer, so write-class bits
    // are also withheld on read-only exports instead of letting the
    // client discover ROFS later.
    let who = identity_for(filesystem, &args.object.0, cred);
    let read_only = filesystem.is_read_only(&args.object.0);
    let gate = Gate {
        kind: Requires::Any,
        read_only: false,
        who: who.clone(),
        want: Want::Bits(READ),
    };
    let (file_attrs, on) = match filesystem.look(&args.object.0, &gate).await {
        Ok(looked) => looked,
        Err(e) => {
            debug!("ACCESS failed: {}", e);
            // By the type of the error, as every gate answers a look that
            // failed: a handle that reaches nothing by why, and any other
            // failure (a disk, an ACL that could not be read) NFS3ERR_IO.
            // Never NFS3ERR_ACCES: RFC 1813 3.3.4 does not list it, and
            // what the caller may not do is a bit not granted in a
            // success.
            let error_status = super::error::classify_handle_error(&e);

            // Create ACCESS error response with post_op_attr format
            use xdr_codec::Pack;
            let mut buf = Vec::new();
            (error_status as i32).pack(&mut buf)?;
            false.pack(&mut buf)?; // attributes_follow = FALSE
            let res_data = BytesMut::from(&buf[..]);
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };
    let granted_access = granted(&on, &who, args.access, read_only);

    debug!(
        "ACCESS success: requested={:#06x}, granted={:#06x}",
        args.access, granted_access
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_attrs = NfsMessage::fsal_to_fattr3(&file_attrs);

    // Create successful ACCESS response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. post_op_attr (obj_attributes)
    // post_op_attr = bool (1 = present) + fattr3 (if present)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_attrs.pack(&mut buf)?;

    // 3. access (granted permissions)
    granted_access.pack(&mut buf)?;

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::access::{
        ACCESS_LOOKUP as ACCESS3_LOOKUP, ACCESS_MODIFY as ACCESS3_MODIFY,
        ACCESS_READ as ACCESS3_READ,
    };
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{BackendConfig, Filesystem};
    use std::fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_access_file() {
        // Create temp filesystem with a test file
        let temp_dir = TempDir::new().unwrap();
        let test_file = temp_dir.path().join("access_test.txt");
        fs::write(&test_file, b"test content").unwrap();

        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle and lookup the file
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("access_test.txt"))
            .await
            .unwrap();

        // Serialize ACCESS3args
        use crate::protocol::v3::nfs::ACCESS3args;
        use xdr_codec::Pack;

        let args = ACCESS3args {
            object: crate::protocol::v3::nfs::fhandle3(file_handle),
            access: ACCESS3_READ | ACCESS3_MODIFY,
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call ACCESS
        let result = handle_access(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "ACCESS should succeed for existing file");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    #[tokio::test]
    async fn test_access_directory() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle (which is a directory)
        let root_handle = fs.root_file_handle();

        // Serialize ACCESS3args with LOOKUP permission
        use crate::protocol::v3::nfs::ACCESS3args;
        use xdr_codec::Pack;

        let args = ACCESS3args {
            object: crate::protocol::v3::nfs::fhandle3(root_handle),
            access: ACCESS3_READ | ACCESS3_LOOKUP,
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call ACCESS
        let result = handle_access(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "ACCESS should succeed for directory");
    }

    #[tokio::test]
    async fn test_access_invalid_handle() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Use invalid file handle
        use crate::protocol::v3::nfs::ACCESS3args;
        use xdr_codec::Pack;

        let args = ACCESS3args {
            object: crate::protocol::v3::nfs::fhandle3(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            access: ACCESS3_READ,
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call ACCESS
        let result = handle_access(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "ACCESS should return error response (not panic)"
        );
    }

    /// ACCESS of a handle that reaches no object is answered by why, and
    /// of an object that could not be looked at by the error, whatever the
    /// words around either: malformed NFS3ERR_BADHANDLE, not the server's
    /// or its object gone NFS3ERR_STALE (RFC 1813 2.6), a server short of
    /// memory NFS3ERR_JUKEBOX, any other failure NFS3ERR_IO, the daemon's
    /// own EACCES too, which is no answer about the caller.
    #[tokio::test]
    async fn a_look_that_fails_is_answered_by_its_error() {
        use crate::fsal::Unusable;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let mut args = Vec::new();
        crate::protocol::v3::nfs::ACCESS3args {
            object: crate::protocol::v3::nfs::fhandle3(backend.inner().root_file_handle()),
            access: ACCESS3_READ,
        }
        .pack(&mut args)
        .unwrap();
        let answered = async || {
            let reply = handle_access(1, &args, &backend, &Credentials::root()).await;
            i32::from_be_bytes(reply.unwrap()[24..28].try_into().unwrap())
        };
        for (why, status) in [
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
            (Unusable::Gone, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.refuse(Op::Look, why);
            assert_eq!(answered().await, status as i32, "{why:?}");
        }
        for (errno, status) in [
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            (libc::ENOENT, nfsstat3::NFS3ERR_STALE),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::EACCES, nfsstat3::NFS3ERR_IO),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
        ] {
            backend.fail_with(Op::Look, errno);
            assert_eq!(answered().await, status as i32, "{errno}");
        }
    }

    /// A client told to ask again is sent what one told of an I/O error
    /// is, but for the status: no attributes, and nothing after them (RFC
    /// 1813 3.3.4, `ACCESS3resfail`).
    #[tokio::test]
    async fn a_reply_to_ask_again_is_an_error_reply_with_no_attributes() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let mut args = Vec::new();
        crate::protocol::v3::nfs::ACCESS3args {
            object: crate::protocol::v3::nfs::fhandle3(backend.inner().root_file_handle()),
            access: ACCESS3_READ,
        }
        .pack(&mut args)
        .unwrap();
        let mut replies = Vec::new();
        for errno in [libc::ENOMEM, libc::EIO] {
            backend.fail_with(Op::Look, errno);
            let reply = handle_access(1, &args, &backend, &Credentials::root()).await;
            replies.push(reply.unwrap());
        }
        let [again, io] = &replies[..] else {
            panic!("two replies")
        };
        // The status, 10008, follows the 24-byte accepted RPC header; then
        // attributes_follow, FALSE.
        assert_eq!(again[24..], [0, 0, 0x27, 0x18, 0, 0, 0, 0]);
        assert_eq!(io[24..], [0, 0, 0, 5, 0, 0, 0, 0]);
        assert_eq!(again[..24], io[..24]);
    }

    /// An object whose attributes, or whose ACL, a failing disk does not
    /// give is NFS3ERR_IO (RFC 1813 2.6 and 3.3.4), with no attributes and
    /// no access bits after it: not NFS3_OK with no bit granted, which the
    /// client would keep as a refusal. nfsd's `nfsd_access`
    /// (fs/nfsd/vfs.c) likewise answers an error of `nfsd_permission` that
    /// is no refusal with its status.
    #[tokio::test]
    async fn a_failing_disk_is_io() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{ACCESS3args, fhandle3};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let mut args = Vec::new();
        ACCESS3args {
            object: fhandle3(backend.inner().root_file_handle()),
            access: ACCESS3_READ | ACCESS3_LOOKUP,
        }
        .pack(&mut args)
        .unwrap();
        backend.fail_with(Op::Look, libc::EIO);

        let reply = handle_access(1, &args, &backend, &Credentials::root())
            .await
            .unwrap();

        // The status follows the 24-byte accepted RPC header.
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_IO as i32);
        assert_eq!(&reply[28..], &[0, 0, 0, 0]);
    }
}
