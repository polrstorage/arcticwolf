// NFS RMDIR Procedure (13)
//
// Remove a directory from a parent directory

use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, RMDIR3args, fattr3, nfsstat3};
use crate::protocol::v3::reply::{RmdirReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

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
        args.name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Rmdir) {
        Ok(name) => name,
        Err(status) => {
            debug!("RMDIR refused the name: {:?}", status);
            return reply(status, None);
        }
    };

    // Removing an entry needs a directory, in an export that is not
    // read-only, write + search permission on it, asked in that order,
    // and ownership of the entry or directory when the sticky bit is set.
    let dir_attrs = match super::access_check::require(
        filesystem,
        &args.dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        super::perm::MODIFY_ENTRIES,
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
        super::access_check::check_sticky(filesystem, &args.dir.0, &dir_attrs, &name, cred).await
    {
        debug!("RMDIR denied by sticky bit");
        return reply(status, Some(NfsMessage::fsal_to_fattr3(&dir_attrs)));
    }

    // Perform rmdir operation
    match filesystem.rmdir(&args.dir.0, &name).await {
        Ok(done) => {
            debug!("RMDIR OK: removed directory {}", args.name);

            // Get parent directory attributes after removal
            let dir_after = match filesystem.getattr(&args.dir.0).await {
                Ok(attr) => NfsMessage::fsal_to_fattr3(&attr),
                Err(e) => {
                    warn!("Failed to get parent dir attributes after rmdir: {}", e);
                    // Continue anyway, removal succeeded
                    return reply(super::durable_ok(&done), None);
                }
            };

            reply(super::durable_ok(&done), Some(dir_after))
        }
        Err(e) => {
            warn!("RMDIR failed for {}: {}", args.name, e);

            let status = super::error::too_long(&e)
                .unwrap_or_else(|| super::error::backend_error_status(&e));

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
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::protocol::v3::nfs::{fhandle3, filename3};
    use std::fs;
    use tempfile::TempDir;

    /// An export rooted in a fresh temporary directory.
    fn export() -> (TempDir, LocalFilesystem) {
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(
            root.path().to_str().unwrap().to_string(),
            1,
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        (root, fs)
    }

    /// RMDIR of `name` in the directory `dir` names.
    fn rmdir_args(dir: Vec<u8>, name: &str) -> RMDIR3args {
        RMDIR3args {
            dir: fhandle3(dir),
            name: filename3::new(name),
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
    async fn a_directory_with_entries_is_notempty_and_stays() {
        let (root, fs) = export();
        fs::create_dir(root.path().join("full")).unwrap();
        fs::write(root.path().join("full/file"), "data").unwrap();

        let reply = rmdir_in_root(&fs, "full").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTEMPTY);
        assert!(root.path().join("full/file").exists());
    }

    #[tokio::test]
    async fn a_regular_file_is_notdir_and_stays() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();

        let reply = rmdir_in_root(&fs, "file").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTDIR);
        assert!(root.path().join("file").exists());
    }

    #[tokio::test]
    async fn the_name_of_the_entry_does_not_decide_the_status() {
        let (_root, fs) = export();

        // Nothing by these names exists. What they spell must not matter.
        for name in ["not empty", "Permission", "not a directory"] {
            let reply = rmdir_in_root(&fs, name).await;
            assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT, "{name:?}");
        }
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

    /// RMDIR3args as a client sends them, with a name of `length` bytes,
    /// decoded as the dispatcher decodes them.
    fn sent_args(dir: Vec<u8>, length: usize) -> RMDIR3args {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(&dir, None, &mut wire).unwrap();
        xdr_codec::pack_opaque_flex(&vec![b'x'; length], None, &mut wire).unwrap();
        NfsMessage::deserialize_rmdir3args(&wire).unwrap()
    }

    /// A directory with a name of 255 bytes is removed; a name of 256
    /// bytes, or of a mebibyte, is NFS3ERR_NAMETOOLONG with an empty
    /// `dir_wcc`, refused from the length the request claims before the
    /// handle is looked at (`crate::protocol::v3::filename`).
    #[tokio::test]
    async fn a_name_of_256_bytes_is_nametoolong() {
        let (root, fs) = export();
        fs::create_dir(root.path().join("x".repeat(255))).unwrap();
        let args = sent_args(fs.root_file_handle(), 255);
        let reply = handle_rmdir(&args, &fs, &Credentials::root()).await;
        assert_eq!(reply.status, nfsstat3::NFS3_OK);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        for length in [256, 1 << 20] {
            let args = sent_args(fs.root_file_handle(), length);
            let reply = handle_rmdir(&args, &fs, &Credentials::root()).await;
            assert_eq!(reply.status, nfsstat3::NFS3ERR_NAMETOOLONG, "{length}");
            assert_eq!((reply.dir_wcc.before, reply.dir_wcc.after), (None, None));
        }
    }

    /// RMDIR of the empty directory `empty`, with the backend failing the
    /// removal itself with an OS error of `kind`.
    async fn rmdir_when_the_backend_fails(kind: std::io::ErrorKind) -> (TempDir, RmdirReply) {
        let (root, fs) = export();
        fs::create_dir(root.path().join("empty")).unwrap();
        let args = rmdir_args(fs.root_file_handle(), "empty");
        let backend = FaultyBackend::new(fs);
        backend.fail(Op::Rmdir, kind);

        let reply = handle_rmdir(&args, &backend, &Credentials::root()).await;
        (root, reply)
    }

    #[tokio::test]
    async fn the_os_refusing_the_removal_is_acces() {
        let (root, reply) =
            rmdir_when_the_backend_fails(std::io::ErrorKind::PermissionDenied).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ACCES);
        assert!(root.path().join("empty").exists());
        // The parent did not change, and the client is shown that.
        assert!(reply.dir_wcc.after.is_some());
    }

    #[tokio::test]
    async fn a_failing_disk_is_io() {
        let (root, reply) = rmdir_when_the_backend_fails(std::io::ErrorKind::Other).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_IO);
        assert!(root.path().join("empty").exists());
    }

    /// A parent handle nobody issued: malformed (bytes of no version a
    /// handle has) is BADHANDLE, of the format and not ours (the root's,
    /// its signature broken) STALE.
    #[tokio::test]
    async fn a_parent_handle_nobody_issued_is_badhandle_or_stale() {
        let (_root, fs) = export();
        let mut not_ours = fs.root_file_handle();
        if let Some(last) = not_ours.last_mut() {
            *last ^= 1;
        }
        for (handle, status) in [
            (vec![0xAB; 32], nfsstat3::NFS3ERR_BADHANDLE),
            (not_ours, nfsstat3::NFS3ERR_STALE),
        ] {
            let args = rmdir_args(handle, "anything");
            let reply = handle_rmdir(&args, &fs, &Credentials::root()).await;
            assert_eq!(reply.status, status);
            assert_eq!(reply.dir_wcc.after, None);
        }
    }
}
