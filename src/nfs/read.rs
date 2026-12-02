// NFS READ Procedure (Procedure 6)
//
// Reads data from a file

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

/// Handle NFS READ procedure (procedure 6)
///
/// Reads data from a file at a specified offset.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized READ3args (file handle + offset + count)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with file data
pub async fn handle_read(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS READ called (xid={})", xid);

    // Deserialize arguments (file handle + offset + count)
    let args = NfsMessage::deserialize_read3args(args_data)?;

    debug!(
        "READ: file_handle={} bytes, offset={}, count={}",
        args.file.0.len(),
        args.offset,
        args.count
    );

    // A regular file, and read permission on it, with the owner override
    // of RFC 1813 §4.4, or execute permission (`perm::permit_read`).
    if let Err(status) = super::access_check::require_read(filesystem, &args.file.0, cred).await {
        debug!("READ denied: {:?}", status);
        let res_data = NfsMessage::create_read_error_response(status)?;
        return RpcMessage::create_success_reply_with_data(xid, res_data);
    }

    // Read data from the file
    let data = match filesystem.read(&args.file.0, args.offset, args.count).await {
        Ok(data) => data,
        Err(e) => {
            debug!("READ failed: {}", e);
            // Return appropriate NFS error
            let error_status = if e.to_string().contains("not found")
                || e.to_string().contains("Invalid handle")
            {
                nfsstat3::NFS3ERR_STALE
            } else if e.to_string().contains("Not a file") {
                nfsstat3::NFS3ERR_ISDIR
            } else if e.to_string().contains("Permission denied") {
                nfsstat3::NFS3ERR_ACCES
            } else {
                nfsstat3::NFS3ERR_IO
            };

            let res_data = NfsMessage::create_read_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Get file attributes (for the response)
    let file_attrs = match filesystem.getattr(&args.file.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("READ: failed to get file attributes: {}", e);
            // Still return error even if we read successfully but can't get attrs
            let error_status = nfsstat3::NFS3ERR_IO;
            let res_data = NfsMessage::create_read_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Determine if we've reached end of file
    let bytes_read = data.len() as u32;
    let eof = (args.offset + bytes_read as u64) >= file_attrs.size;

    debug!("READ success: read {} bytes, eof={}", bytes_read, eof);

    // Convert FSAL attributes to NFS fattr3
    let nfs_attrs = NfsMessage::fsal_to_fattr3(&file_attrs);

    // Create READ response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. post_op_attr (file_attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_attrs.pack(&mut buf)?;

    // 3. count (bytes read)
    bytes_read.pack(&mut buf)?;

    // 4. eof (end of file)
    eof.pack(&mut buf)?;

    // 5. data (opaque<>) - pack as variable-length opaque data
    // XDR opaque format: length (u32) + data + padding to 4-byte boundary
    let data_len = data.len() as u32;
    data_len.pack(&mut buf)?;
    buf.extend_from_slice(&data);

    // Add padding to align to 4-byte boundary
    let padding = (4 - (data.len() % 4)) % 4;
    buf.resize(buf.len() + padding, 0);

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{BackendConfig, Filesystem};
    use std::fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_read_file() {
        // Create temp filesystem with a test file
        let temp_dir = TempDir::new().unwrap();
        let test_file = temp_dir.path().join("readtest.txt");
        let test_content = b"Hello, NFS World! This is a test file.";
        fs::write(&test_file, test_content).unwrap();

        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle and lookup the file
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("readtest.txt"))
            .await
            .unwrap();

        // Serialize READ3args
        use crate::protocol::v3::nfs::READ3args;
        use xdr_codec::Pack;

        let args = READ3args {
            file: crate::protocol::v3::nfs::fhandle3(file_handle),
            offset: 0,
            count: 100, // Read more than file size to test
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call READ
        let result = handle_read(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "READ should succeed");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    #[tokio::test]
    async fn test_read_partial() {
        // Create temp filesystem with a test file
        let temp_dir = TempDir::new().unwrap();
        let test_file = temp_dir.path().join("partial.txt");
        let test_content = b"0123456789ABCDEFGHIJ"; // 20 bytes
        fs::write(&test_file, test_content).unwrap();

        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get file handle
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("partial.txt"))
            .await
            .unwrap();

        // Read middle section (offset 5, count 10)
        use crate::protocol::v3::nfs::READ3args;
        use xdr_codec::Pack;

        let args = READ3args {
            file: crate::protocol::v3::nfs::fhandle3(file_handle),
            offset: 5,
            count: 10,
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call READ
        let result = handle_read(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "Partial READ should succeed");
    }

    #[tokio::test]
    async fn test_read_nonexistent_handle() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Use invalid file handle
        use crate::protocol::v3::nfs::READ3args;
        use xdr_codec::Pack;

        let args = READ3args {
            file: crate::protocol::v3::nfs::fhandle3(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            offset: 0,
            count: 100,
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call READ
        let result = handle_read(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "READ should return error response (not panic)"
        );
    }

    /// What is neither a regular file, nor a directory, nor a link: a
    /// FIFO stands for it. RFC 1813 has no status of its own for it, so it
    /// is the "invalid argument" nfsd answers too, and it is answered
    /// without opening the FIFO, which would wait for a writer.
    #[tokio::test]
    async fn a_fifo_is_inval_and_is_not_opened() {
        use crate::fsal::FileType;
        use crate::fsal::local::answer_without_opening;
        use crate::protocol::v3::nfs::READ3args;
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let fifo = fs
            .mknod(
                &fs.root_file_handle(),
                &checked_entry("fifo"),
                FileType::NamedPipe,
                0o666,
                (0, 0),
                None,
            )
            .await
            .unwrap();

        let args = READ3args {
            file: crate::protocol::v3::nfs::fhandle3(fifo),
            offset: 0,
            count: 100,
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        let reply = answer_without_opening(
            &temp_dir.path().join("fifo"),
            handle_read(12345, &args_buf, fs.as_ref(), &Credentials::root()),
        )
        .await
        .unwrap();

        // The status follows the 24-byte accepted RPC header.
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_INVAL as i32);
    }

    /// A file the caller may only execute is read, so that it can be run
    /// over NFS (RFC 1813 4.4); one it may neither read nor execute is
    /// NFS3ERR_ACCES.
    #[tokio::test]
    async fn a_file_that_may_be_executed_is_read() {
        use crate::protocol::v3::nfs::{READ3args, fhandle3};
        use std::os::unix::fs::PermissionsExt;
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("program");
        fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::chown(&path, Some(1000), Some(1000)).unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("program"))
            .await
            .unwrap();
        let mut args = Vec::new();
        READ3args {
            file: fhandle3(file),
            offset: 0,
            count: 100,
        }
        .pack(&mut args)
        .unwrap();
        let stranger = Credentials::sys(2000, 2000);

        let (ok, acces) = (nfsstat3::NFS3_OK, nfsstat3::NFS3ERR_ACCES);
        for (mode, status) in [(0o711, ok), (0o701, ok), (0o700, acces), (0o744, ok)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let reply = handle_read(1, &args, fs.as_ref(), &stranger).await.unwrap();
            assert_eq!(
                i32::from_be_bytes(reply[24..28].try_into().unwrap()),
                status as i32,
                "{mode:o}"
            );
            if status == ok {
                // The data follows the attributes and the count and eof.
                assert!(reply.ends_with(b"#!/bin/sh\n\0\0"), "{mode:o}");
            }
        }
    }
}
