// NFS REMOVE Procedure (12)
//
// Remove a file from a directory

use tracing::{debug, warn};

use crate::fsal::{Changed, Durable, NfsBackend, Requires, Stopped, Want};
use crate::protocol::v3::nfs::{NfsMessage, REMOVE3args, nfsstat3};
use crate::protocol::v3::reply::{RemoveReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS REMOVE request
///
/// Removes a file from a directory, in one call of the backend
/// (`Filesystem::remove_checked`): the directory held, the gate judged on
/// it, the entry held and the sticky rule judged on it, the removal, and
/// the directory's attributes around it, read in the section that every
/// change of the directory the server makes takes. So the reply's
/// `wcc_data` carries the directory before and after (RFC 1813 2.6), and
/// the client that sees only its own change keeps what it cached.
///
/// A failed removal is answered by its OS error through the one mapping
/// (`super::error::removal_status`), as nfsd answers `nfserrno` of what
/// `vfs_unlink` gave it: EPERM (an immutable or append-only file or
/// parent) NFS3ERR_PERM, EOPNOTSUPP NFS3ERR_NOTSUPP, a directory
/// NFS3ERR_ISDIR (`unlink(2)`'s EISDIR, which RFC 1813 does not list for
/// REMOVE). What REMOVE answers otherwise than that mapping: a name it
/// refuses before the handle (`.` and `..` ACCES,
/// `super::error::entry_name`); a gate's refusal, the sticky rule's
/// NFS3ERR_PERM among them, by its status; a name too long for the
/// filesystem NFS3ERR_NAMETOOLONG; a removal made and not synced by its
/// sync's error, through the same mapping; a failure with no OS error in
/// it NFS3ERR_IO.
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
    let answer = filesystem.remove_checked(&args.dir.0, gate, &name).await;
    match removed(answer) {
        Removed::Done(done, dir_wcc) => reply(super::durable_ok(&done), dir_wcc),
        Removed::Not(status, dir_wcc) => {
            debug!("REMOVE of {}: {:?}", args.name, status);
            reply(status, dir_wcc)
        }
    }
}

/// What a removal came to, as a handler answers it ([`removed`]).
pub(super) enum Removed {
    /// Made, on stable storage, with the directory's `wcc_data`.
    Done(Durable<()>, WccData),
    /// Not made, or not known to be on stable storage: the status and the
    /// directory's `wcc_data` the reply carries.
    Not(nfsstat3, WccData),
}

/// What a removal's checked call came to (REMOVE's, RMDIR's): the change
/// on stable storage and the directory's `wcc_data`; or the status and
/// the `wcc_data` it is answered with:
///
/// - nothing done, the handle reaching nothing or the directory not to be
///   had: its status, and neither side;
/// - refused by the gate: its status, and the directory's attributes as
///   the gate judged them after, none before (nfsd's "neither" branch,
///   `svcxdr_encode_wcc_data` in fs/nfsd/nfs3xdr.c, sends fresh ones);
/// - anything once the backend's section was had, a refusal by the sticky
///   rule and a failed removal or sync included: what the backend vouches
///   for ([`crate::fsal::Around`]): both sides, but for an entry that is
///   not there, NFS3ERR_NOENT with the directory's attributes after and
///   none before, as nfsd answers it (its lookup fails before
///   `fh_fill_pre_attrs`, `nfsd_unlink` in fs/nfsd/vfs.c).
pub(super) fn removed(answer: Result<Changed<Durable<()>>, Stopped>) -> Removed {
    match answer {
        Err(Stopped::Refused { refused, seen }) => {
            let after = seen.as_ref().map(NfsMessage::fsal_to_fattr3);
            let status = super::error::refused_status(refused);
            Removed::Not(
                status,
                WccData {
                    before: None,
                    after,
                },
            )
        }
        Err(stopped) => Removed::Not(
            super::access_check::stopped_status(&stopped),
            WccData::none(),
        ),
        Ok(Changed { around, done }) => {
            let dir_wcc = NfsMessage::wcc_of(&around);
            match done {
                Ok(done) => Removed::Done(done, dir_wcc),
                Err(e) => {
                    warn!("A removal failed: {:#}", e);
                    Removed::Not(super::error::removal_status(&e), dir_wcc)
                }
            }
        }
    }
}

/// The reply for `status`, with the directory's `wcc_data`.
fn reply(status: nfsstat3, dir_wcc: WccData) -> RemoveReply {
    RemoveReply { status, dir_wcc }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{FileHandle, Filesystem};
    use crate::protocol::v3::nfs::{fattr3, fhandle3, filename3};
    use crate::protocol::v3::reply::WccAttr;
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

    /// The `wcc_attr` of what `attrs` describe.
    fn wcc(attrs: &fattr3) -> WccAttr {
        WccAttr {
            size: attrs.size,
            mtime: attrs.mtime,
            ctime: attrs.ctime,
        }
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
        // And as it was before, vouched for: only this REMOVE came between.
        assert_eq!(reply.dir_wcc.before, Some(wcc(&parent_before)));
        assert_eq!(entries(&root), ["other"]);
    }

    #[tokio::test]
    async fn a_missing_file_is_noent() {
        let (root, fs) = export();
        fs::write(root.path().join("other"), "data").unwrap();
        let parent = root_attributes(&fs).await;

        let reply = remove_in_root(&fs, "does_not_exist").await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT);
        // RFC 1813: wcc_data comes back on failure too: the directory
        // after, and nothing before, as nfsd answers it (its lookup fails
        // before it reads the attributes before).
        assert_eq!(reply.dir_wcc.before, None);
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
            assert_eq!(reply.dir_wcc.before, Some(wcc(&parent)), "{name:?}");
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
    /// one. Like every refusal at the gate it comes with the attributes
    /// the gate judged, of the file, after, and none before (nfsd's
    /// "neither" branch of `svcxdr_encode_wcc_data`).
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
                assert_eq!(reply.dir_wcc.before, None, "{mode:o}");
                let judged = attributes(&fs, &file).await;
                assert_eq!(reply.dir_wcc.after, Some(judged), "{mode:o}");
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
            assert_eq!(reply.dir_wcc.before, None, "{mode:o}");
            let parent = root_attributes(&fs).await;
            assert_eq!(reply.dir_wcc.after, Some(parent), "{mode:o}");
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
        // Judged on the entry held, in the backend's section: both sides,
        // as nfsd answers `may_delete`'s EPERM from inside its lock.
        assert_eq!(reply.dir_wcc.before, Some(wcc(&parent)));
        assert_eq!(reply.dir_wcc.after, Some(parent));
        assert_eq!(entries(&root), ["file"]);
    }

    /// In a sticky directory a stranger's REMOVE of a name that is not
    /// there is NFS3ERR_NOENT, the directory after and nothing before: the
    /// sticky rule, which has to see the entry, lets "not there" through
    /// to the removal, and fails closed on nothing else.
    #[tokio::test]
    async fn in_a_sticky_directory_a_strangers_remove_of_nothing_is_noent() {
        let (root, fs) = export();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o1777)).unwrap();
        let owner = fs::metadata(root.path()).unwrap().uid();
        let stranger = Credentials::sys(owner + 1, owner + 1);
        let parent = root_attributes(&fs).await;

        let args = remove_args(fs.root_file_handle(), "missing");
        let reply = handle_remove(&args, &fs, &stranger).await;

        assert_eq!(reply.status, nfsstat3::NFS3ERR_NOENT);
        assert_eq!(reply.dir_wcc.before, None);
        assert_eq!(reply.dir_wcc.after, Some(parent));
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
        assert_eq!(reply.dir_wcc.before, None);
        assert!(reply.dir_wcc.after.is_some());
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

    /// A removal the OS refuses is answered by its error's number as
    /// nfsd's `nfserrno` answers it, whatever the words around it: EPERM
    /// NFS3ERR_PERM (it was NFS3ERR_ACCES, the kind it shares with
    /// EACCES), EOPNOTSUPP NFS3ERR_NOTSUPP (it was NFS3ERR_IO), EAGAIN
    /// NFS3ERR_JUKEBOX, ENOKEY NFS3ERR_PERM; EACCES stays NFS3ERR_ACCES.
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
            fs::write(root.path().join("file"), "data").unwrap();
            let parent = root_attributes(&fs).await;
            let args = remove_args(fs.root_file_handle(), "file");
            let backend = FaultyBackend::new(fs);
            backend.fail_with(Op::Remove, errno);
            let reply = handle_remove(&args, &backend, &Credentials::root()).await;
            assert_eq!(reply.status, status, "errno {errno}");
            assert_eq!(reply.dir_wcc.after, Some(parent), "errno {errno}");
            assert_eq!(entries(&root), ["file"], "errno {errno}");
        }
    }

    /// A real refusal, by the filesystem under the local backend: REMOVE
    /// of an immutable file, and RMDIR of an immutable directory, are
    /// refused by `unlinkat(2)` with EPERM, NFS3ERR_PERM, what `rm` on a
    /// local filesystem and through nfsd says ("Operation not
    /// permitted"); the entries stay. The superuser asks, so no gate
    /// refuses first. The test binary's TMPDIR is a tmpfs, which keeps
    /// such flags since Linux 6.0.
    #[tokio::test]
    async fn an_immutable_entry_is_not_permitted_to_go() {
        use std::os::fd::AsRawFd;
        const FS_IMMUTABLE_FL: libc::c_int = 0x10;
        let set_flags = |path: &std::path::Path, flags: libc::c_int| {
            let file = fs::File::open(path).unwrap();
            // SAFETY: the descriptor is open for the call, and the
            // argument points at an int, as FS_IOC_SETFLAGS reads.
            unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
        };
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping: needs root to make a file immutable");
            return;
        }
        let (root, fs) = export();
        let (file, dir) = (root.path().join("file"), root.path().join("dir"));
        fs::write(&file, "data").unwrap();
        fs::create_dir(&dir).unwrap();
        assert!(
            set_flags(&file, FS_IMMUTABLE_FL) && set_flags(&dir, FS_IMMUTABLE_FL),
            "the test directory's filesystem keeps no inode flags"
        );
        let removed = handle_remove(
            &remove_args(fs.root_file_handle(), "file"),
            &fs,
            &Credentials::root(),
        )
        .await;
        let args = crate::protocol::v3::nfs::RMDIR3args {
            dir: fhandle3(fs.root_file_handle()),
            name: filename3::new("dir"),
        };
        let rmdir = super::super::rmdir::handle_rmdir(&args, &fs, &Credentials::root()).await;
        assert!(set_flags(&file, 0) && set_flags(&dir, 0));
        assert_eq!(removed.status, nfsstat3::NFS3ERR_PERM);
        assert_eq!(rmdir.status, nfsstat3::NFS3ERR_PERM);
        assert!(removed.dir_wcc.after.is_some());
        assert_eq!(entries(&root), ["dir", "file"]);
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
