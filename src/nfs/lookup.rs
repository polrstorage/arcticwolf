// NFS LOOKUP Procedure (Procedure 3)
//
// Looks up a filename in a directory and returns its file handle

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::{Boundary, NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS LOOKUP procedure (procedure 3)
///
/// Looks up a filename in a directory and returns the file handle and attributes
/// for the named entry.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized LOOKUP3args (directory handle + filename)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with file handle and attributes
pub async fn handle_lookup(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS LOOKUP called (xid={})", xid);

    // Deserialize arguments (directory handle + filename)
    let args = NfsMessage::deserialize_lookup3args(args_data)?;

    // filename3 is a newtype wrapper around String
    let name = &args.name.0;

    debug!(
        "LOOKUP: dir_handle={} bytes, name={}",
        args.what_dir.0.len(),
        name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::lookup_name(name) {
        Ok(name) => name,
        Err(status) => {
            debug!("LOOKUP refused the name: {:?}", status);
            let res_data = NfsMessage::create_lookup_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // A directory, and search permission on it (POSIX: x bit).
    if let Err(status) = super::access_check::require(
        filesystem,
        &args.what_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Serves,
        super::perm::EXEC,
    )
    .await
    {
        debug!("LOOKUP denied: {:?}", status);
        let res_data = NfsMessage::create_lookup_error_response(status)?;
        return RpcMessage::create_success_reply_with_data(xid, res_data);
    }

    // Look up the file in the directory. `..` of the export root is the
    // root itself: NFSv3's convention, as nfsd's LOOKUP of `..` at an
    // export root answers. The backend says only that it is the root
    // (`Boundary::ExportRoot`); the answer is this protocol's.
    let file_handle = match filesystem.lookup(&args.what_dir.0, &name).await {
        Ok(handle) => handle,
        Err(e) if crate::fsal::boundary(&e) == Some(Boundary::ExportRoot) => {
            args.what_dir.0.clone()
        }
        Err(e) => {
            debug!("LOOKUP failed: {}", e);
            // Return appropriate NFS error. What the export does not let
            // a client reach is ACCES:
            // - a name across a mount point. RFC 1813 3.3.3 says a server
            //   "will not allow a LOOKUP operation to cross a mountpoint"
            //   and answers with the directory under the mount point, as
            //   nfsd does without `crossmnt`; a process cannot open the
            //   directory a mount covers, so this server refuses instead.
            // - `..` of a directory that is not under the export root (it
            //   was moved out, or is deeper than the walk up goes). nfsd
            //   without `subtree_check` gives the real parent, outside the
            //   export; this server does not let a client climb out.
            // ACCES is the RFC's status for a LOOKUP the server refuses.
            let error_status = if crate::fsal::boundary(&e).is_some() {
                nfsstat3::NFS3ERR_ACCES
            } else if e.to_string().contains("not found") {
                nfsstat3::NFS3ERR_NOENT
            } else if e.to_string().contains("Invalid filename") {
                nfsstat3::NFS3ERR_INVAL
            } else if e.to_string().contains("Not a directory") {
                nfsstat3::NFS3ERR_NOTDIR
            } else {
                nfsstat3::NFS3ERR_IO
            };
            // A name too long for the filesystem is NAMETOOLONG, whatever
            // the message says.
            let error_status = super::error::too_long(&e).unwrap_or(error_status);

            let res_data = NfsMessage::create_lookup_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Get attributes for the found file
    let obj_attrs = match filesystem.getattr(&file_handle).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("LOOKUP: failed to get attributes for found file: {}", e);
            let error_status = nfsstat3::NFS3ERR_IO;
            let res_data = NfsMessage::create_lookup_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Get attributes for the directory (optional but recommended)
    let dir_attrs = match filesystem.getattr(&args.what_dir.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("LOOKUP: failed to get directory attributes: {}", e);
            // We can still return success even if dir attrs fail
            // For now, use the obj_attrs as a placeholder
            // TODO: Make dir_attributes optional in response
            obj_attrs.clone()
        }
    };

    debug!(
        "LOOKUP success: {:?} -> handle, type={:?}, size={}",
        name, obj_attrs.ftype, obj_attrs.size
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_obj_attrs = NfsMessage::fsal_to_fattr3(&obj_attrs);
    let nfs_dir_attrs = NfsMessage::fsal_to_fattr3(&dir_attrs);

    // Wrap file_handle in fhandle3 (newtype wrapper)
    use crate::protocol::v3::nfs::fhandle3;
    let nfs_handle = fhandle3(file_handle);

    // Create LOOKUP response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. file handle (fhandle3)
    nfs_handle.pack(&mut buf)?;

    // 3. post_op_attr (obj_attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_obj_attrs.pack(&mut buf)?;

    // 4. post_op_attr (dir_attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_dir_attrs.pack(&mut buf)?;

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use std::fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_lookup_existing_file() {
        // Create temp filesystem with a test file
        let temp_dir = TempDir::new().unwrap();
        let test_file = temp_dir.path().join("testfile.txt");
        fs::write(&test_file, b"hello world").unwrap();

        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize LOOKUP3args
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::Pack;

        let args = LOOKUP3args {
            what_dir: fhandle3(root_handle.clone()),
            name: filename3("testfile.txt".to_string()),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call LOOKUP
        let result = handle_lookup(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "LOOKUP should succeed for existing file");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    #[tokio::test]
    async fn test_lookup_nonexistent_file() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize LOOKUP3args for non-existent file
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::Pack;

        let args = LOOKUP3args {
            what_dir: fhandle3(root_handle.clone()),
            name: filename3("nonexistent.txt".to_string()),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call LOOKUP
        let result = handle_lookup(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "LOOKUP should return error response (not panic)"
        );
    }

    /// A tmpfs mounted at a path, unmounted when this is dropped: on a
    /// panic too.
    struct Tmpfs(std::ffi::CString);

    impl Tmpfs {
        fn at(path: &std::path::Path) -> Self {
            let target = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: NUL-terminated strings, and no data.
            let mounted = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            assert_eq!(mounted, 0, "{}", std::io::Error::last_os_error());
            Self(target)
        }
    }

    impl Drop for Tmpfs {
        fn drop(&mut self) {
            // SAFETY: a NUL-terminated string.
            unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
        }
    }

    /// A caller without search permission on the directory is refused
    /// the LOOKUP of a name in it: ACCES (POSIX: x on the directory).
    #[tokio::test]
    async fn a_caller_who_may_not_search_the_directory_is_refused() {
        use crate::fsal::Filesystem;
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::new().unwrap();
        fs::create_dir(base.path().join("closed")).unwrap();
        fs::write(base.path().join("closed/entry"), b"").unwrap();
        fs::set_permissions(
            base.path().join("closed"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let config = BackendConfig::Local {
            path: base.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let closed = fs
            .lookup(&root, &crate::fsal::name::checked_lookup("closed"))
            .await
            .unwrap();
        let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(base.path()).unwrap());
        let stranger = Credentials::sys(owner + 1000, 4242);
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::{Pack, Unpack};
        let args = LOOKUP3args {
            what_dir: fhandle3(closed),
            name: filename3("entry".to_string()),
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();
        let reply = handle_lookup(1, &args_buf, fs.as_ref(), &stranger)
            .await
            .unwrap();
        let mut status = std::io::Cursor::new(&reply[24..28]);
        assert_eq!(
            nfsstat3::unpack(&mut status).unwrap().0,
            nfsstat3::NFS3ERR_ACCES
        );
    }

    /// The status of LOOKUP of `name` in `dir`.
    async fn lookup_status(fs: &crate::fsal::LocalFilesystem, dir: &[u8], name: &str) -> nfsstat3 {
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::{Pack, Unpack};
        let args = LOOKUP3args {
            what_dir: fhandle3(dir.to_vec()),
            name: filename3(name.to_string()),
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();
        let reply = handle_lookup(1, &args_buf, fs, &Credentials::root())
            .await
            .unwrap();
        let mut status = std::io::Cursor::new(&reply[24..28]);
        nfsstat3::unpack(&mut status).unwrap().0
    }

    /// What the export does not let a client reach is ACCES: a name across
    /// a mount point (RFC 1813 3.3.3), and `..` of a directory that was
    /// moved out of the export. What stays inside answers as it did.
    #[tokio::test]
    async fn what_the_export_does_not_reach_is_acces() {
        use crate::fsal::Filesystem;
        let base = TempDir::new().unwrap();
        let export = base.path().join("export");
        fs::create_dir_all(export.join("mnt")).unwrap();
        fs::create_dir_all(export.join("dir")).unwrap();
        let mounted = Tmpfs::at(&export.join("mnt"));
        let config = BackendConfig::Local {
            path: export.clone(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let dir = fs
            .lookup(&root, &crate::fsal::name::checked_lookup("dir"))
            .await
            .unwrap();

        let across = lookup_status(&fs, &root, "mnt").await;
        drop(mounted);
        assert_eq!(across, nfsstat3::NFS3ERR_ACCES);
        assert_eq!(lookup_status(&fs, &root, "mnt").await, nfsstat3::NFS3_OK);

        assert_eq!(lookup_status(&fs, &dir, "..").await, nfsstat3::NFS3_OK);
        // `..` of the export root is the root itself: NFSv3's convention,
        // this handler's to keep (the backend says only that it is the
        // root).
        {
            use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
            use xdr_codec::Pack;
            let args = LOOKUP3args {
                what_dir: fhandle3(root.clone()),
                name: filename3("..".to_string()),
            };
            let mut args_buf = Vec::new();
            args.pack(&mut args_buf).unwrap();
            let reply = handle_lookup(1, &args_buf, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(&reply[24..28], &[0, 0, 0, 0]);
            let length = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
            assert_eq!(&reply[32..32 + length], root.as_slice());
        }
        fs::rename(export.join("dir"), base.path().join("dir")).unwrap();
        assert_eq!(lookup_status(&fs, &dir, ".").await, nfsstat3::NFS3_OK);
        assert_eq!(
            lookup_status(&fs, &dir, "..").await,
            nfsstat3::NFS3ERR_ACCES
        );
    }
}
