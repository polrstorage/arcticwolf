// NFS RMDIR Procedure (13)
//
// Remove a directory from a parent directory

use tracing::{debug, warn};

use crate::fsal::NfsBackend;
use crate::protocol::v3::nfs::{NfsMessage, RMDIR3args, fattr3, nfsstat3};
use crate::protocol::v3::reply::{RmdirReply, WccData};
use crate::rpc::auth::Credentials;

/// Handle NFS RMDIR request
///
/// Removes a directory from the specified parent directory. The directory
/// must be empty to be removed successfully.
pub async fn handle_rmdir(
    args: &RMDIR3args,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> RmdirReply {
    debug!(
        "NFS RMDIR: parent dir handle: {} bytes, dirname: {}",
        args.dir.0.len(),
        args.name.0
    );

    // Reject rmdir against handles whose export is configured read_only.
    if let Err(status) = super::access_check::check_writable(filesystem, &args.dir.0) {
        debug!("RMDIR denied: parent dir belongs to a read-only export");
        return reply(status, None);
    }

    // Removing an entry needs write + search permission on the directory,
    // and ownership of the entry or directory when the sticky bit is set.
    let dir_attrs = match super::access_check::require(
        filesystem,
        &args.dir.0,
        cred,
        super::perm::WRITE | super::perm::EXEC,
    )
    .await
    {
        Ok(attrs) => attrs,
        Err(status) => {
            debug!("RMDIR denied: {:?}", status);
            return reply(status, None);
        }
    };
    if let Err(status) =
        super::access_check::check_sticky(filesystem, &args.dir.0, &dir_attrs, &args.name.0, cred)
            .await
    {
        debug!("RMDIR denied by sticky bit");
        return reply(status, Some(NfsMessage::fsal_to_fattr3(&dir_attrs)));
    }

    // Perform rmdir operation
    match filesystem.rmdir(&args.dir.0, &args.name.0).await {
        Ok(()) => {
            debug!("RMDIR OK: removed directory '{}'", args.name.0);

            // Get parent directory attributes after removal
            let dir_after = match filesystem.getattr(&args.dir.0).await {
                Ok(attr) => NfsMessage::fsal_to_fattr3(&attr),
                Err(e) => {
                    warn!("Failed to get parent dir attributes after rmdir: {}", e);
                    // Continue anyway, removal succeeded
                    return reply(nfsstat3::NFS3_OK, None);
                }
            };

            reply(nfsstat3::NFS3_OK, Some(dir_after))
        }
        Err(e) => {
            warn!("RMDIR failed for '{}': {}", args.name.0, e);

            // Determine appropriate error code
            let error_string = e.to_string();
            let status = if error_string.contains("not found") || error_string.contains("No such") {
                nfsstat3::NFS3ERR_NOENT
            } else if error_string.contains("permission") || error_string.contains("Permission") {
                nfsstat3::NFS3ERR_ACCES
            } else if error_string.contains("not empty")
                || error_string.contains("Directory not empty")
            {
                nfsstat3::NFS3ERR_NOTEMPTY
            } else if error_string.contains("not a directory")
                || error_string.contains("Not a directory")
            {
                nfsstat3::NFS3ERR_NOTDIR
            } else {
                // Try to get std::io::Error from anyhow::Error
                if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                    match io_err.kind() {
                        std::io::ErrorKind::NotFound => nfsstat3::NFS3ERR_NOENT,
                        std::io::ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
                        _ => nfsstat3::NFS3ERR_IO,
                    }
                } else {
                    nfsstat3::NFS3ERR_IO
                }
            };

            // Try to get current parent directory attributes for wcc_data
            let dir_after = filesystem
                .getattr(&args.dir.0)
                .await
                .ok()
                .map(|attr| NfsMessage::fsal_to_fattr3(&attr));

            reply(status, dir_after)
        }
    }
}

/// The reply for `status`. The directory's attributes from before the call
/// are never reported, only those from after it when they are known.
fn reply(status: nfsstat3, dir_after: Option<fattr3>) -> RmdirReply {
    RmdirReply {
        status,
        dir_wcc: WccData {
            before: None,
            after: dir_after,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::local::LocalFilesystem;
    use crate::protocol::v3::nfs::{fhandle3, filename3};
    use std::fs;
    use tempfile::TempDir;

    /// An export rooted in a fresh temporary directory.
    fn export() -> (TempDir, LocalFilesystem) {
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path().to_str().unwrap().to_string(), 1).unwrap();
        (root, fs)
    }

    /// RMDIR of `name` in the directory `dir` names.
    fn rmdir_args(dir: Vec<u8>, name: &str) -> RMDIR3args {
        RMDIR3args {
            dir: fhandle3(dir),
            name: filename3(name.to_string()),
        }
    }

    async fn rmdir_in_root(fs: &LocalFilesystem, name: &str) -> RmdirReply {
        let args = rmdir_args(fs.root_file_handle(), name);
        handle_rmdir(&args, fs, &Credentials::root()).await
    }

    #[tokio::test]
    async fn removes_an_empty_directory() {
        let (root, fs) = export();
        fs::create_dir(root.path().join("empty")).unwrap();

        let reply = rmdir_in_root(&fs, "empty").await;

        assert_eq!(reply.status, nfsstat3::NFS3_OK);
        assert!(!root.path().join("empty").exists());
        // The parent as it is once the entry is gone, for the client's cache.
        let parent = fs.getattr(&fs.root_file_handle()).await.unwrap();
        assert_eq!(
            reply.dir_wcc.after,
            Some(NfsMessage::fsal_to_fattr3(&parent))
        );
        assert_eq!(reply.dir_wcc.before, None);
    }

    #[tokio::test]
    async fn a_missing_directory_is_noent() {
        let (_root, fs) = export();

        let reply = rmdir_in_root(&fs, "does_not_exist").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT);
        // RFC 1813: wcc_data comes back on failure too.
        assert!(reply.dir_wcc.after.is_some());
    }

    #[tokio::test]
    async fn a_directory_with_entries_stays() {
        let (root, fs) = export();
        fs::create_dir(root.path().join("full")).unwrap();
        fs::write(root.path().join("full/file"), "data").unwrap();

        let reply = rmdir_in_root(&fs, "full").await;

        assert_ne!(reply.status, nfsstat3::NFS3_OK);
        assert!(root.path().join("full/file").exists());
    }

    #[tokio::test]
    async fn a_caller_without_write_permission_on_the_parent_is_denied() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (root, fs) = export();
        fs::create_dir(root.path().join("empty")).unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let owner = fs::metadata(root.path()).unwrap().uid();
        let stranger = Credentials::sys(owner + 1, owner + 1);

        let args = rmdir_args(fs.root_file_handle(), "empty");
        let reply = handle_rmdir(&args, &fs, &stranger).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ACCES);
        assert!(root.path().join("empty").exists());
    }

    #[tokio::test]
    async fn a_parent_handle_nobody_issued_is_stale() {
        let (_root, fs) = export();
        let args = rmdir_args(vec![0xAB; 32], "anything");

        let reply = handle_rmdir(&args, &fs, &Credentials::root()).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_STALE);
        assert_eq!(reply.dir_wcc.after, None);
    }
}
