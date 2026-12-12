// NFS LINK Procedure (15)
//
// Creates a hard link to an existing file.
//
// RFC 1813 Section 3.3.15:
// - Creates a new directory entry (link) pointing to the same inode
// - Returns updated file attributes (link count increases)
// - Returns wcc_data for the target directory

use tracing::{debug, warn};

use crate::fsal::{Durable, Linked, NfsBackend, Requires, Stopped, StoppedAt, Want, Which};
use crate::protocol::v3::nfs::{LINK3args, NfsMessage, nfsstat3};
use crate::protocol::v3::reply::{LinkReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS LINK procedure (15)
///
/// Creates a hard link from `link_dir/name` pointing to `file`, in one
/// call of the backend (`Filesystem::link_checked`): the directory and the
/// file held and judged by their gates, the link made in the directory's
/// section, the directory's attributes around it read there and the
/// file's after it.
pub async fn handle_link(
    args: &LINK3args,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> LinkReply {
    debug!(
        "  file: {} bytes, link_dir: {} bytes, name: {}",
        args.file.0.len(),
        args.link_dir.0.len(),
        args.name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Link) {
        Ok(name) => name,
        Err(status) => {
            debug!("LINK refused the name: {:?}", status);
            return LinkReply {
                status,
                file_attributes: None,
                linkdir_wcc: WccData::none(),
            };
        }
    };

    // LINK writes a new directory entry into `link_dir` and bumps `file`'s
    // nlink, so a read-only export refuses it for either handle. Creating
    // an entry needs a directory, in an export that is not read-only, and
    // write + search permission on it: asked in that order. What gets the
    // second name is the object `file` names, whatever it is except a
    // directory: a symbolic link itself, not what it points at, in an
    // export that is not read-only; nfsd asks nothing more of it
    // (`nfsd_link` in vfs.c: `NFSD_MAY_NOP`), and verifies it after the
    // directory, as the backend does. Two exports are NFS3ERR_XDEV once
    // both gates let the request through (the router).
    let dir_gate = super::access_check::gate(
        filesystem,
        &args.link_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        Want::Bits(super::perm::WRITE | super::perm::EXEC),
    );
    let file_gate = super::access_check::gate(
        filesystem,
        &args.file.0,
        cred,
        Requires::NotDirectory,
        ReadOnly::Refuses,
        Want::Nothing,
    );
    let answer = filesystem
        .link_checked(&args.file.0, file_gate, &args.link_dir.0, dir_gate, &name)
        .await;
    linked(answer)
}

/// The reply to what LINK's checked call came to:
///
/// - stopped by the directory or the file (refused by its gate, or not
///   to be had): its status; what stopped it with the attributes its gate
///   judged, if any, and the directory, when the file stopped it, with
///   the attributes its own gate judged; none before. nfsd sends fresh
///   attributes for a handle it verified and none for one it never
///   reached (`svcxdr_encode_post_op_attr`, `svcxdr_encode_wcc_data`,
///   fs/nfsd/nfs3xdr.c);
/// - anything once both gates let it through, a name that is taken and a
///   link that failed included: the file's attributes as they are after
///   the attempt, and both sides of the directory from the backend's
///   section ([`crate::fsal::Linked`]), as nfsd sends them (`nfsd_link`,
///   fs/nfsd/vfs.c v6.8: `fh_fill_pre_attrs` and `fh_fill_post_attrs`
///   around `vfs_link`, whatever it came to). Never attributes read
///   before the attempt as attributes after.
fn linked(answer: Result<Linked<Durable<()>>, StoppedAt>) -> LinkReply {
    let fattr = |attrs: Option<&crate::fsal::FileAttributes>| attrs.map(NfsMessage::fsal_to_fattr3);
    match answer {
        Err(StoppedAt { at, stopped, other }) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("LINK stopped at the {:?} object: {:?}", at, status);
            let seen = match &stopped {
                Stopped::Refused { seen, .. } => seen.as_ref(),
                Stopped::Failed(_) => None,
            };
            let (file_attributes, dir) = match at {
                Which::First => (None, seen),
                Which::Second => (fattr(seen), other.as_ref()),
            };
            LinkReply {
                status,
                file_attributes,
                linkdir_wcc: WccData {
                    before: None,
                    after: fattr(dir),
                },
            }
        }
        Ok(Linked { file, dir, done }) => {
            let status = match done {
                Ok(done) => super::durable_ok(&done),
                Err(e) => {
                    warn!("LINK failed: {:#}", e);
                    link_error_status(&e)
                }
            };
            LinkReply {
                status,
                file_attributes: fattr(file.as_ref()),
                linkdir_wcc: NfsMessage::wcc_of(&dir),
            }
        }
    }
}

/// The status of a link the backend failed: by the type of the error and
/// the OS error in it, never by its words, which carry the name the
/// client chose. In the order RENAME asks them (`rename_error_status`):
///
/// - a name too long for the filesystem: NFS3ERR_NAMETOOLONG
///   ([`too_long`]);
/// - a handle that reaches no object: [`handle_status`];
/// - any other, a link made and not synced included: the status of the
///   OS error, as nfsd answers `nfserrno` of what `vfs_link` gave it
///   (`nfsd_link`, and `nfserrno` in fs/nfsd/vfs.c v6.8, from line 60):
///   EPERM NFS3ERR_PERM (an immutable or append-only file, a filesystem
///   that has no links), EACCES NFS3ERR_ACCES, EEXIST NFS3ERR_EXIST (a
///   name taken, link(2)'s own), EMLINK NFS3ERR_MLINK, ENOSPC
///   NFS3ERR_NOSPC, EDQUOT NFS3ERR_DQUOT, EROFS NFS3ERR_ROFS, EXDEV
///   NFS3ERR_XDEV (and the router's two exports), ENOENT NFS3ERR_NOENT
///   (an object with no name left), EOPNOTSUPP NFS3ERR_NOTSUPP, ENOMEM and
///   EAGAIN NFS3ERR_JUKEBOX, ENOKEY (a directory encrypted whose key is
///   not loaded) NFS3ERR_PERM, EIO, ENOSYS and what has no status of its
///   own NFS3ERR_IO ([`os_error_status`]);
/// - a failure with no OS error in it: NFS3ERR_IO.
///
/// [`too_long`]: super::error::too_long
/// [`handle_status`]: super::error::handle_status
/// [`os_error_status`]: super::error::os_error_status
fn link_error_status(e: &anyhow::Error) -> nfsstat3 {
    super::error::too_long(e)
        .or_else(|| super::error::handle_status(e))
        .or_else(|| super::error::os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;

    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    /// LINK with the XDR `args`, through the handler, as the dispatcher
    /// sends it: the whole RPC reply.
    async fn handle_link(
        xid: u32,
        args: &[u8],
        filesystem: &dyn NfsBackend,
        cred: &Credentials,
    ) -> anyhow::Result<bytes::BytesMut> {
        let args = NfsMessage::deserialize_link3args(args)?;
        let reply = super::handle_link(&args, filesystem, cred).await;
        crate::protocol::v3::reply::to_rpc_reply(xid, &reply)
    }

    /// LINK3args: a second name `name`, in the directory `dir` names, for
    /// what `file` names.
    fn link_args(file: &[u8], dir: &[u8], name: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(file, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        buf
    }

    /// The status of the reply to LINK with `args`, sent as root.
    async fn link_status(backend: &dyn NfsBackend, args: &[u8]) -> i32 {
        let reply = handle_link(1, args, backend, &Credentials::root())
            .await
            .unwrap();
        // The status follows the 24-byte accepted RPC header.
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// A name that is taken is NFS3ERR_EXIST, whatever the directory it
    /// is in is called: each name here is one a status was once read from.
    #[tokio::test]
    async fn a_taken_name_is_exist_whatever_the_directory_is_called() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        for name in [
            "plain",
            "not found",
            "no such file",
            "permission denied",
            "not a directory",
            "is a directory",
            "cross-device",
            "invalid",
        ] {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("taken"), b"x").unwrap();
            // A link to nothing has its name as much as a file has.
            std::os::unix::fs::symlink("nothing", dir.join("dangling")).unwrap();
            std::fs::create_dir(dir.join("a-dir")).unwrap();
            let dir = fs.lookup(&top, &checked_lookup(name)).await.unwrap();

            for taken in ["taken", "a-dir", "dangling"] {
                let status = link_status(&fs, &link_args(&file, &dir, taken)).await;
                assert_eq!(status, nfsstat3::NFS3ERR_EXIST as i32, "{name}/{taken}");
            }
        }
        // The file has the one name it had.
        let names = std::fs::metadata(root.path().join("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// A caller who may not write in the directory gets no new name there:
    /// NFS3ERR_ACCES ("Permission denied. The caller does not have the
    /// correct permission to perform the requested operation", RFC 1813
    /// section 2.6), and the file keeps the one name it had.
    #[tokio::test]
    async fn a_caller_who_may_not_write_in_the_directory_is_acces() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        std::fs::create_dir(root.path().join("closed")).unwrap();
        let closed = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(root.path().join("closed"), closed).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();
        let dir = fs.lookup(&top, &checked_lookup("closed")).await.unwrap();
        // Someone who owns neither, and is no superuser.
        let owner = std::fs::metadata(root.path().join("closed")).unwrap();
        let stranger = Credentials::sys(owner.uid() + 1, owner.gid() + 1);

        let reply = handle_link(1, &link_args(&file, &dir, "second"), &fs, &stranger)
            .await
            .unwrap();
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());

        assert_eq!(status, nfsstat3::NFS3ERR_ACCES as i32);
        assert!(!root.path().join("closed/second").exists());
        let names = std::fs::metadata(root.path().join("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// A name that is none is answered as `crate::nfs::error::entry_name`
    /// says: a path is ACCES (RFC 1813 section 3.2, item 5), `..` INVAL
    /// (section 3.3.15, by RENAME's target name).
    #[tokio::test]
    async fn a_name_that_is_no_name_is_refused() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        for (name, status) in [
            ("a/b", nfsstat3::NFS3ERR_ACCES),
            ("..", nfsstat3::NFS3ERR_INVAL),
        ] {
            let said = link_status(&fs, &link_args(&file, &top, name)).await;
            assert_eq!(said, status as i32, "{name:?}");
        }
    }

    /// A second name of 255 bytes is made; one of 256 bytes, or of a
    /// mebibyte, is NFS3ERR_NAMETOOLONG with no file attributes, an empty
    /// `linkdir_wcc` and nothing after them, and nothing is made: refused
    /// from the length the request claims
    /// (`crate::protocol::v3::filename`).
    #[tokio::test]
    async fn a_name_of_256_bytes_is_nametoolong() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        let longest = "l".repeat(255);
        let said = link_status(&fs, &link_args(&file, &top, &longest)).await;
        assert_eq!(said, nfsstat3::NFS3_OK as i32);
        for length in [256, 1 << 20] {
            let args = link_args(&file, &top, &"m".repeat(length));
            let reply = handle_link(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
            assert_eq!(status, nfsstat3::NFS3ERR_NAMETOOLONG as i32, "{length}");
            assert_eq!(&reply[28..], &[0; 12], "{length}");
        }
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
    }

    /// A file of one export and a directory of another: the router's
    /// refusal has the kind of link(2)'s own EXDEV.
    #[tokio::test]
    async fn handles_of_two_exports_are_xdev() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let (data, backup) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        std::fs::write(data.path().join("file"), b"data").unwrap();
        let export = |name: &str, uid: u32, dir: &TempDir| ExportConfig {
            name: name.to_string(),
            uid,
            read_only: false,
            squash: Squash::None,
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: dir.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        };
        let router = MultiExportFilesystem::build_from_config(
            &[export("/data", 1, &data), export("/backup", 2, &backup)],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let file = router
            .lookup(
                &router.root_handle_for("/data").unwrap(),
                &checked_lookup("file"),
            )
            .await
            .unwrap();
        let other = router.root_handle_for("/backup").unwrap();

        let status = link_status(&router, &link_args(&file, &other, "again")).await;

        assert_eq!(status, nfsstat3::NFS3ERR_XDEV as i32);
        assert!(!backup.path().join("again").exists());
    }

    /// The directory's gate, in its order: a directory handle that names
    /// a file is NFS3ERR_NOTDIR, and one of a read-only export
    /// NFS3ERR_ROFS (the file in it too); nothing is linked.
    #[tokio::test]
    async fn a_directory_that_is_none_or_read_only_is_refused() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let (data, ro) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        for dir in [&data, &ro] {
            std::fs::write(dir.path().join("file"), b"data").unwrap();
        }
        let export = |name: &str, uid: u32, dir: &TempDir, read_only: bool| ExportConfig {
            name: name.to_string(),
            uid,
            read_only,
            squash: Squash::None,
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: dir.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        };
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/data", 1, &data, false),
                export("/ro", 2, &ro, true),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let (top, ro_top) = (
            router.root_handle_for("/data").unwrap(),
            router.root_handle_for("/ro").unwrap(),
        );
        let file = router.lookup(&top, &checked_lookup("file")).await.unwrap();
        let ro_file = router
            .lookup(&ro_top, &checked_lookup("file"))
            .await
            .unwrap();

        let status = link_status(&router, &link_args(&file, &file, "again")).await;
        assert_eq!(status, nfsstat3::NFS3ERR_NOTDIR as i32);
        let status = link_status(&router, &link_args(&ro_file, &ro_top, "again")).await;
        assert_eq!(status, nfsstat3::NFS3ERR_ROFS as i32);
        assert!(!ro.path().join("again").exists());
        let names = std::fs::metadata(data.path().join("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// What link(2) fails with is answered as nfsd's `nfserrno` answers
    /// it (fs/nfsd/vfs.c v6.8, from line 60), for every errno link(2) can
    /// give: through the trait's default body, whose link is told to fail
    /// with each. EPERM is NFS3ERR_PERM (it was NFS3ERR_ACCES, from the
    /// kind EPERM shares with EACCES) and EOPNOTSUPP NFS3ERR_NOTSUPP (it
    /// was NFS3ERR_IO).
    #[tokio::test]
    async fn what_link_fails_with_is_answered_as_nfsd_answers_it() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let table = [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EEXIST, nfsstat3::NFS3ERR_EXIST),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::EXDEV, nfsstat3::NFS3ERR_XDEV),
            (libc::ENOENT, nfsstat3::NFS3ERR_NOENT),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
        ];
        for (errno, wanted) in table {
            let root = TempDir::new().unwrap();
            std::fs::write(root.path().join("file"), b"data").unwrap();
            let local =
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
            let top = local.root_file_handle();
            let file = local.lookup(&top, &checked_lookup("file")).await.unwrap();
            let backend = FaultyBackend::new(local);
            backend.fail_with(Op::Link, errno);
            let status = link_status(&backend, &link_args(&file, &top, "second")).await;
            assert_eq!(status, wanted as i32, "errno {errno}");
        }
    }

    /// Through the trait's default body too, LINK of a directory is
    /// NFS3ERR_ISDIR and LINK of a file of a read-only export
    /// NFS3ERR_ROFS, as the local backend answers them, and nothing is
    /// linked.
    #[tokio::test]
    async fn a_link_by_parts_refuses_what_the_backend_refuses() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Squash};
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let ro = TempDir::new().unwrap();
        std::fs::write(ro.path().join("file"), b"data").unwrap();

        let config = ExportConfig {
            name: "/ro".to_string(),
            uid: 1,
            read_only: true,
            squash: Squash::None,
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: ro.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        };
        let router =
            MultiExportFilesystem::build_from_config(&[config], crate::fsal::HandleKey::for_test())
                .unwrap();
        let top = router.root_handle_for("/ro").unwrap();
        let file = router.lookup(&top, &checked_lookup("file")).await.unwrap();
        let backend = FaultyBackend::new(router);
        backend.answer_by_parts(Op::LinkChecked);
        // In one export, the directory's gate meets the read-only flag
        // first; the file's own gate, with its kind, on a writable export
        // below (a file of a read-only export and a directory of a
        // writable one are two exports: the router's,
        // `multi_export::a_read_only_export_refuses_a_rename_and_a_link…`).
        let status = link_status(&backend, &link_args(&file, &top, "again")).await;
        assert_eq!(status, nfsstat3::NFS3ERR_ROFS as i32);
        assert!(!ro.path().join("again").exists());

        let rw = TempDir::new().unwrap();
        std::fs::create_dir(rw.path().join("dir")).unwrap();
        let local = LocalFilesystem::new(rw.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        let dir_rw = local.lookup(&top, &checked_lookup("dir")).await.unwrap();
        let backend = FaultyBackend::new(local);
        backend.answer_by_parts(Op::LinkChecked);
        let status = link_status(&backend, &link_args(&dir_rw, &top, "again")).await;
        assert_eq!(status, nfsstat3::NFS3ERR_ISDIR as i32);
        assert!(!rw.path().join("again").exists());
    }
}
