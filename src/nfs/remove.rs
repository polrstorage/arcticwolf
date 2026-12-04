// NFS REMOVE Procedure (12)
//
// Remove a file from a directory

use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, REMOVE3args, fattr3, nfsstat3};
use crate::protocol::v3::reply::{RemoveReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS REMOVE request
///
/// Removes a file from a directory. This operation is atomic - either the file
/// is removed successfully or the directory is unchanged.
pub async fn handle_remove(
    args: &REMOVE3args,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> RemoveReply {
    debug!(
        "NFS REMOVE: dir handle: {} bytes, filename: {}",
        args.dir.0.len(),
        args.name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Remove) {
        Ok(name) => name,
        Err(status) => {
            debug!("REMOVE refused the name: {:?}", status);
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
            debug!("REMOVE denied: {:?}", status);
            return reply(status, None);
        }
    };
    if let Err(status) =
        super::access_check::check_sticky(filesystem, &args.dir.0, &dir_attrs, &name, cred).await
    {
        debug!("REMOVE denied by sticky bit");
        return reply(status, Some(NfsMessage::fsal_to_fattr3(&dir_attrs)));
    }

    // Perform remove operation
    match filesystem.remove(&args.dir.0, &name).await {
        Ok(done) => {
            debug!("REMOVE OK: removed file {}", args.name);

            // Get directory attributes after removal
            let dir_after = match filesystem.getattr(&args.dir.0).await {
                Ok(attr) => NfsMessage::fsal_to_fattr3(&attr),
                Err(e) => {
                    warn!("Failed to get dir attributes after remove: {}", e);
                    // Continue anyway, removal succeeded
                    return reply(super::durable_ok(&done), None);
                }
            };

            reply(super::durable_ok(&done), Some(dir_after))
        }
        Err(e) => {
            warn!("REMOVE failed for {}: {}", args.name, e);

            // The kind of OS error decides, not what the message says. A
            // directory comes out as NFS3ERR_ISDIR, the answer of unlink(2),
            // which RFC 1813 does not list among REMOVE's errors.
            let status = super::error::too_long(&e)
                .unwrap_or_else(|| super::error::backend_error_status(&e));

            // Try to get current directory attributes for wcc_data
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
fn reply(status: nfsstat3, dir_after: Option<fattr3>) -> RemoveReply {
    RemoveReply {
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
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{FileHandle, Filesystem};
    use crate::protocol::v3::nfs::{fhandle3, filename3};
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{Duration, SystemTime};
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

    /// REMOVE of `name` in the directory `dir` names.
    fn remove_args(dir: Vec<u8>, name: &str) -> REMOVE3args {
        REMOVE3args {
            dir: fhandle3(dir),
            name: filename3::new(name),
        }
    }

    async fn remove_in_root(fs: &LocalFilesystem, name: &str) -> RemoveReply {
        let args = remove_args(fs.root_file_handle(), name);
        handle_remove(&args, fs, &Credentials::root()).await
    }

    /// What `handle` names, as a client would be shown it now.
    async fn attributes(fs: &LocalFilesystem, handle: &FileHandle) -> fattr3 {
        NfsMessage::fsal_to_fattr3(&fs.getattr(handle).await.unwrap())
    }

    /// The export's root as a client would be shown it now.
    async fn root_attributes(fs: &LocalFilesystem) -> fattr3 {
        attributes(fs, &fs.root_file_handle()).await
    }

    /// The names in the export's root, sorted. Listing a directory may move
    /// its access time, so read `root_attributes` first.
    fn entries(root: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn removes_the_file_and_nothing_else() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        fs::write(root.path().join("other"), "data").unwrap();
        // Last changed long ago, so that the removal visibly changes it.
        let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        fs::File::open(root.path())
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        let parent_before = root_attributes(&fs).await;

        let reply = remove_in_root(&fs, "file").await;

        assert_eq!(reply.status, nfsstat3::NFS3_OK);
        // The parent as it is once the entry is gone, for the client's cache.
        let parent_after = root_attributes(&fs).await;
        assert_ne!(parent_after.mtime, parent_before.mtime);
        assert_eq!(reply.dir_wcc.after, Some(parent_after));
        assert_eq!(reply.dir_wcc.before, None);
        assert_eq!(entries(&root), ["other"]);
    }

    #[tokio::test]
    async fn a_missing_file_is_noent() {
        let (root, fs) = export();
        fs::write(root.path().join("other"), "data").unwrap();
        let parent = root_attributes(&fs).await;

        let reply = remove_in_root(&fs, "does_not_exist").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT);
        // RFC 1813: wcc_data comes back on failure too.
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["other"]);
    }

    #[tokio::test]
    async fn the_name_of_a_missing_file_does_not_decide_the_status() {
        let (_root, fs) = export();

        // Nothing by these names exists. What they spell must not matter.
        let mut statuses = Vec::new();
        for name in [
            "Permission denied",
            "permission.txt",
            "Is a directory",
            "directory",
        ] {
            statuses.push(remove_in_root(&fs, name).await.status);
        }

        assert_eq!(statuses, [nfsstat3::NFS3ERR_NOENT; 4]);
    }

    /// RFC 1813 leaves it to the server whether REMOVE takes a directory.
    /// This one refuses, as `unlink(2)` does, and says why with a status
    /// the RFC does not list for REMOVE.
    #[tokio::test]
    async fn a_directory_is_isdir_and_stays() {
        let (root, fs) = export();

        // The second name must not turn the answer into "no such entry".
        let mut statuses = Vec::new();
        for name in ["dir", "not found"] {
            fs::create_dir(root.path().join(name)).unwrap();
            let parent = root_attributes(&fs).await;

            let reply = remove_in_root(&fs, name).await;

            statuses.push(reply.status);
            // The parent did not change, and the client is shown that.
            assert_eq!(reply.dir_wcc.after, Some(parent), "{name:?}");
        }

        assert_eq!(statuses, [nfsstat3::NFS3ERR_ISDIR; 2]);
        assert_eq!(entries(&root), ["dir", "not found"]);
    }

    /// REMOVE3args as a client sends them, with a name of `length` bytes,
    /// decoded as the dispatcher decodes them.
    fn sent_args(dir: Vec<u8>, length: usize) -> REMOVE3args {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(&dir, None, &mut wire).unwrap();
        xdr_codec::pack_opaque_flex(&vec![b'x'; length], None, &mut wire).unwrap();
        NfsMessage::deserialize_remove3args(&wire).unwrap()
    }

    /// A file with a name of 255 bytes is removed; a name of 256 bytes,
    /// or of a mebibyte, is NFS3ERR_NAMETOOLONG with an empty `dir_wcc`,
    /// refused from the length the request claims before the handle is
    /// looked at (`crate::protocol::v3::filename`). (Before the bound the
    /// filesystem refused it, and the reply carried the directory's
    /// attributes.)
    #[tokio::test]
    async fn a_name_of_256_bytes_is_nametoolong() {
        let (root, fs) = export();
        fs::write(root.path().join("x".repeat(255)), b"x").unwrap();
        let args = sent_args(fs.root_file_handle(), 255);
        let reply = handle_remove(&args, &fs, &Credentials::root()).await;
        assert_eq!(reply.status, nfsstat3::NFS3_OK);
        assert!(entries(&root).is_empty());

        for length in [256, 1 << 20] {
            let args = sent_args(fs.root_file_handle(), length);
            let reply = handle_remove(&args, &fs, &Credentials::root()).await;
            assert_eq!(reply.status, nfsstat3::NFS3ERR_NAMETOOLONG, "{length}");
            assert_eq!((reply.dir_wcc.before, reply.dir_wcc.after), (None, None));
        }
    }

    /// A parent that is not a directory is NFS3ERR_NOTDIR whatever its mode
    /// and whoever asks: what kind of object the handle names is settled
    /// before the permission on it. A regular file's x bit is not search
    /// permission, and a 0644 file is no more NFS3ERR_ACCES than a 0755
    /// one. The request never reaches the backend, so like every refusal
    /// at the gate it comes without attributes.
    #[tokio::test]
    async fn a_regular_file_as_the_parent_is_notdir_whatever_its_mode() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        let owner = fs::metadata(root.path()).unwrap().uid();
        let callers = [Credentials::root(), Credentials::sys(owner + 1, owner + 1)];

        for mode in [0o755, 0o644, 0o600] {
            fs::set_permissions(root.path().join("file"), fs::Permissions::from_mode(mode))
                .unwrap();
            for caller in &callers {
                let args = remove_args(file.clone(), "anything");
                let reply = handle_remove(&args, &fs, caller).await;

                assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTDIR, "{mode:o}");
                assert_eq!(reply.dir_wcc.after, None, "{mode:o}");
            }
        }
        assert_eq!(entries(&root), ["file"]);
    }

    /// What the handler saw as a directory can be something else by the
    /// time the backend acts on it. The "not a directory" of the OS is
    /// NFS3ERR_NOTDIR then as well, with the attributes of what the handle
    /// names.
    #[tokio::test]
    async fn the_os_saying_the_parent_is_no_directory_is_notdir() {
        let (root, parent, reply) = remove_when_the_backend_fails(ErrorKind::NotADirectory).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTDIR);
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
    }

    #[tokio::test]
    async fn a_caller_without_write_and_search_permission_on_the_parent_is_denied() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        let owner = fs::metadata(root.path()).unwrap().uid();
        let stranger = Credentials::sys(owner + 1, owner + 1);
        let args = remove_args(fs.root_file_handle(), "file");

        // What is left for others: search without write, write without search.
        for mode in [0o755, 0o752] {
            fs::set_permissions(root.path(), fs::Permissions::from_mode(mode)).unwrap();

            let reply = handle_remove(&args, &fs, &stranger).await;

            assert_eq!(reply.status, nfsstat3::NFS3ERR_ACCES, "{mode:o}");
            assert_eq!(entries(&root), ["file"], "{mode:o}");
        }
    }

    /// The status is the one `unlink(2)` gives. RFC 1813 does not list it
    /// for REMOVE.
    #[tokio::test]
    async fn in_a_sticky_directory_a_stranger_cannot_remove_the_owners_file() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        // Anyone may change the entries, but only their own.
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o1777)).unwrap();
        let owner = fs::metadata(root.path()).unwrap().uid();
        let stranger = Credentials::sys(owner + 1, owner + 1);
        let parent = root_attributes(&fs).await;

        let args = remove_args(fs.root_file_handle(), "file");
        let reply = handle_remove(&args, &fs, &stranger).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_PERM);
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
    }

    #[tokio::test]
    async fn an_export_configured_read_only_is_rofs() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let root = TempDir::new().unwrap();
        fs::write(root.path().join("file"), "data").unwrap();
        let backend = MultiExportFilesystem::build_from_config(
            &[ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: true,
                squash: Default::default(),
                anonuid: DEFAULT_ANON_ID,
                anongid: DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: root.path().to_path_buf(),
                    handles: crate::config::Handles::Kernel,
                },
            }],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();

        let args = remove_args(backend.root_handle_for("/data").unwrap(), "file");
        let reply = handle_remove(&args, &backend, &Credentials::root()).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ROFS);
        assert_eq!(entries(&root), ["file"]);
    }

    /// REMOVE of the existing `file`, with the backend failing the removal
    /// itself with an OS error of `kind`. Comes with the parent's
    /// attributes, which a removal that never happened leaves as they were.
    async fn remove_when_the_backend_fails(kind: ErrorKind) -> (TempDir, fattr3, RemoveReply) {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        let parent = root_attributes(&fs).await;
        let args = remove_args(fs.root_file_handle(), "file");
        let backend = FaultyBackend::new(fs);
        backend.fail(Op::Remove, kind);

        let reply = handle_remove(&args, &backend, &Credentials::root()).await;
        (root, parent, reply)
    }

    #[tokio::test]
    async fn the_os_refusing_the_removal_is_acces() {
        let (root, parent, reply) =
            remove_when_the_backend_fails(ErrorKind::PermissionDenied).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ACCES);
        // The parent did not change, and the client is shown that.
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
    }

    #[tokio::test]
    async fn a_failing_disk_is_io() {
        let (root, parent, reply) = remove_when_the_backend_fails(ErrorKind::Other).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_IO);
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
    }

    #[tokio::test]
    async fn a_filesystem_mounted_read_only_is_rofs() {
        let (root, parent, reply) =
            remove_when_the_backend_fails(ErrorKind::ReadOnlyFilesystem).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ROFS);
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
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
            let args = remove_args(handle, "anything");
            let reply = handle_remove(&args, &fs, &Credentials::root()).await;
            assert_eq!(reply.status, status);
            assert_eq!(reply.dir_wcc.after, None);
        }
    }
}
