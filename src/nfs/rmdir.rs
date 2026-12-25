// NFS RMDIR Procedure (13)
//
// Remove a directory from a parent directory

use tracing::debug;

use crate::fsal::{NfsBackend, Requires, Want};
use crate::protocol::v3::nfs::{RMDIR3args, nfsstat3};
use crate::protocol::v3::reply::{RmdirReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS RMDIR request
///
/// Removes a directory from the specified parent directory, which must be
/// empty, in one call of the backend (`Filesystem::rmdir_checked`), as
/// REMOVE removes a file (`super::remove`): the parent's `wcc_data`
/// before and after, from the backend's section.
///
/// A failed removal is answered by its OS error through the one mapping
/// (`super::error::removal_status`): EPERM (an immutable directory, or an
/// immutable or append-only parent) NFS3ERR_PERM, EOPNOTSUPP
/// NFS3ERR_NOTSUPP, as nfsd answers them. What RMDIR answers otherwise
/// than that mapping: a name it refuses before the handle (`.` INVAL, `..`
/// EXIST, `super::error::entry_name`); a gate's refusal, the sticky rule's
/// NFS3ERR_PERM among them, by its status; a name too long for the
/// filesystem NFS3ERR_NAMETOOLONG; a failure with no OS error in it
/// NFS3ERR_IO.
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
            return reply(status, WccData::none());
        }
    };

    // Removing an entry needs a directory, in an export that is not
    // read-only, write + search permission on it, asked in that order,
    // and ownership of the entry or directory when the sticky bit is set
    // (the backend asks that of the entry it holds).
    let gate = super::access_check::gate(
        filesystem,
        &args.dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        Want::Bits(super::perm::MODIFY_ENTRIES),
    );
    let answer = filesystem.rmdir_checked(&args.dir.0, gate, &name).await;
    match super::remove::removed(answer) {
        super::remove::Removed::Done(done, dir_wcc) => reply(super::durable_ok(&done), dir_wcc),
        super::remove::Removed::Not(status, dir_wcc) => {
            debug!("RMDIR of {}: {:?}", args.name, status);
            reply(status, dir_wcc)
        }
    }
}

/// The reply for `status`, with the parent's `wcc_data`.
fn reply(status: nfsstat3, dir_wcc: WccData) -> RmdirReply {
    RmdirReply { status, dir_wcc }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::protocol::v3::nfs::{NfsMessage, fhandle3, filename3};
    use crate::protocol::v3::reply::WccAttr;
    use std::fs;
    use tempfile::TempDir;

    /// The parent's `wcc_attr` as it is now: what a reply vouched for
    /// before the request is held to.
    async fn root_before(fs: &LocalFilesystem) -> WccAttr {
        NfsMessage::fsal_to_wcc_attr(&fs.getattr(&fs.root_file_handle()).await.unwrap())
    }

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
        let before = root_before(&fs).await;

        let reply = rmdir_in_root(&fs, "empty").await;

        assert_eq!(reply.status, nfsstat3::NFS3_OK);
        assert!(!root.path().join("empty").exists());
        // The parent as it is once the entry is gone, for the client's
        // cache, and as it was before, vouched for: only this RMDIR came
        // between.
        let parent = fs.getattr(&fs.root_file_handle()).await.unwrap();
        assert_eq!(
            reply.dir_wcc.after,
            Some(NfsMessage::fsal_to_fattr3(&parent))
        );
        assert_eq!(reply.dir_wcc.before, Some(before.clone()));
    }

    #[tokio::test]
    async fn a_missing_directory_is_noent() {
        let (_root, fs) = export();
        let before = root_before(&fs).await;

        let reply = rmdir_in_root(&fs, "does_not_exist").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT);
        // RFC 1813: wcc_data comes back on failure too: the directory
        // after, unchanged, and nothing before, as nfsd answers it.
        assert_eq!(reply.dir_wcc.before, None);
        let after = reply.dir_wcc.after.unwrap();
        assert_eq!(
            (after.size, after.mtime, after.ctime),
            (before.size, before.mtime, before.ctime)
        );
    }

    #[tokio::test]
    async fn a_directory_with_entries_is_notempty_and_stays() {
        let (root, fs) = export();
        fs::create_dir(root.path().join("full")).unwrap();
        fs::write(root.path().join("full/file"), "data").unwrap();
        let before = root_before(&fs).await;

        let reply = rmdir_in_root(&fs, "full").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTEMPTY);
        assert_eq!(reply.dir_wcc.before, Some(before.clone()));
        assert!(reply.dir_wcc.after.is_some());
        assert!(root.path().join("full/file").exists());
    }

    #[tokio::test]
    async fn a_regular_file_is_notdir_and_stays() {
        let (root, fs) = export();
        fs::write(root.path().join("file"), "data").unwrap();
        let before = root_before(&fs).await;

        let reply = rmdir_in_root(&fs, "file").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOTDIR);
        assert_eq!(reply.dir_wcc.before, Some(before.clone()));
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
        // Refused by the gate: the parent as the gate judged it after,
        // nothing before.
        let parent = fs.getattr(&fs.root_file_handle()).await.unwrap();
        assert_eq!(reply.dir_wcc.before, None);
        assert_eq!(
            reply.dir_wcc.after,
            Some(NfsMessage::fsal_to_fattr3(&parent))
        );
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

    /// A removal the OS refuses is answered by its error's number as
    /// nfsd's `nfserrno` answers it, whatever the words around it: EPERM
    /// NFS3ERR_PERM (it was NFS3ERR_ACCES), EOPNOTSUPP NFS3ERR_NOTSUPP (it
    /// was NFS3ERR_IO), EAGAIN NFS3ERR_JUKEBOX, ENOKEY NFS3ERR_PERM; EACCES
    /// stays NFS3ERR_ACCES. The directory stays.
    #[tokio::test]
    async fn a_removal_the_os_refuses_is_answered_by_its_errno() {
        for (errno, status) in [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::EAGAIN, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ENOKEY, nfsstat3::NFS3ERR_PERM),
        ] {
            let (root, fs) = export();
            fs::create_dir(root.path().join("empty")).unwrap();
            let args = rmdir_args(fs.root_file_handle(), "empty");
            let backend = FaultyBackend::new(fs);
            backend.fail_with(Op::Rmdir, errno);
            let reply = handle_rmdir(&args, &backend, &Credentials::root()).await;
            assert_eq!(reply.status, status, "errno {errno}");
            assert!(reply.dir_wcc.after.is_some(), "errno {errno}");
            assert!(root.path().join("empty").exists(), "errno {errno}");
        }
    }

    #[tokio::test]
    async fn a_failing_disk_is_io() {
        let (root, reply) = rmdir_when_the_backend_fails(std::io::ErrorKind::Other).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_IO);
        assert!(root.path().join("empty").exists());
    }

    /// An export configured read-only refuses RMDIR at the gate, before
    /// the backend acts: NFS3ERR_ROFS, with the parent's attributes as the
    /// gate judged them after and none before.
    #[tokio::test]
    async fn an_export_configured_read_only_is_rofs() {
        use crate::config::ExportConfig;
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let root = TempDir::new().unwrap();
        fs::create_dir(root.path().join("empty")).unwrap();
        let backend = MultiExportFilesystem::build_from_config(
            &[ExportConfig {
                read_only: true,
                ..ExportConfig::local("/data", 1, root.path().to_path_buf())
            }],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let top = backend.root_handle_for("/data").unwrap();
        let parent = NfsMessage::fsal_to_fattr3(&backend.getattr(&top).await.unwrap());

        let args = rmdir_args(top, "empty");
        let reply = handle_rmdir(&args, &backend, &Credentials::root()).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_ROFS);
        assert_eq!(reply.dir_wcc.before, None);
        assert_eq!(reply.dir_wcc.after, Some(parent));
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

    /// RMDIR of `.` is NFS3ERR_INVAL and of `..` NFS3ERR_EXIST, the
    /// statuses RFC 1813 3.3.13 gives the servers on which those names are
    /// illegal. nfsd answers NFS3ERR_ACCES for both (`nfsd_unlink`,
    /// fs/nfsd/vfs.c); no Linux client depends on either, its kernel
    /// refusing both names before a request is made (`do_rmdir`,
    /// fs/namei.c). The name is refused before the handle is looked at, so
    /// `dir_wcc` is empty, and the empty directory they are asked in stays.
    #[tokio::test]
    async fn dot_is_inval_and_dot_dot_is_exist() {
        use crate::fsal::name::checked_lookup;
        let (root, fs) = export();
        fs::create_dir(root.path().join("dir")).unwrap();
        let top = fs.root_file_handle();
        let dir = fs.lookup(&top, &checked_lookup("dir")).await.unwrap();
        for (name, status) in [
            (".", nfsstat3::NFS3ERR_INVAL),
            ("..", nfsstat3::NFS3ERR_EXIST),
        ] {
            let args = rmdir_args(dir.clone(), name);
            let reply = handle_rmdir(&args, &fs, &Credentials::root()).await;
            assert_eq!(reply.status, status, "{name}");
            assert_eq!((reply.dir_wcc.before, reply.dir_wcc.after), (None, None));
            assert!(root.path().join("dir").exists(), "{name}");
        }
    }
}
