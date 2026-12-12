// NFS RENAME Procedure (14)
//
// Rename a file or directory

use tracing::{debug, warn};

use crate::fsal::{
    Durable, NfsBackend, RenameEnd, Renamed, Requires, Stopped, StoppedAt, Want, Which,
};
use crate::protocol::v3::nfs::{NfsMessage, RENAME3args, nfsstat3};
use crate::protocol::v3::reply::{RenameReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS RENAME request
///
/// Renames or moves a file/directory from one location to another, in one
/// call of the backend (`Filesystem::rename_checked`): both directories
/// held and judged by their gates, the rename (made as the caller, which
/// the kernel judges, in the local backend; after the rules on the
/// entries, by parts) in the section of both directories, and each
/// directory's attributes around it, read in that section. So the reply's
/// two `wcc_data` carry each directory before and after (RFC 1813 2.6),
/// and a client that sees only its own change keeps what it cached.
pub async fn handle_rename(
    args: &RENAME3args,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> RenameReply {
    debug!(
        "NFS RENAME: from dir {} bytes, name {}; to dir {} bytes, name {}",
        args.from_dir.0.len(),
        args.from_name,
        args.to_dir.0.len(),
        args.to_name
    );

    // The name first, before the handle is looked at.
    let from_name = match super::error::entry_name(&args.from_name, super::error::NameIn::Rename) {
        Ok(name) => name,
        Err(status) => {
            debug!("RENAME refused the name: {:?}", status);
            return reply(status);
        }
    };

    // The name first, before the handle is looked at.
    let to_name = match super::error::entry_name(&args.to_name, super::error::NameIn::Rename) {
        Ok(name) => name,
        Err(status) => {
            debug!("RENAME refused the name: {:?}", status);
            return reply(status);
        }
    };

    // Both handles have to name directories, and both are written: a
    // directory, in an export that is not read-only, with write + search
    // permission on it, asked in that order of the source and then of the
    // target, as nfsd verifies one handle and then the other
    // (`nfsd_rename` in vfs.c: `NFSD_MAY_REMOVE`, then `NFSD_MAY_CREATE`,
    // both write and search). POSIX rename(2) writes both directories, so
    // a read-only source export rejects the operation even when the target
    // export would accept the write. Each gate is the identity its own
    // export leaves the caller; the rules on the entries (the sticky
    // rule on the entry moved and on the entry replaced, write permission
    // on a directory moved to another parent) are the kernel's, judged on
    // the rename made as the source's caller (by parts, the backend's
    // rules, as that caller). Two exports are NFS3ERR_XDEV once both gates let
    // the request through (the router: `MultiExportFilesystem`).
    let gate = |dir: &crate::fsal::FileHandle| {
        super::access_check::gate(
            filesystem,
            dir,
            cred,
            Requires::Directory,
            ReadOnly::Refuses,
            Want::Bits(super::perm::WRITE | super::perm::EXEC),
        )
    };
    let from = RenameEnd {
        dir: &args.from_dir.0,
        gate: gate(&args.from_dir.0),
        name: &from_name,
    };
    let to = RenameEnd {
        dir: &args.to_dir.0,
        gate: gate(&args.to_dir.0),
        name: &to_name,
    };
    renamed(filesystem.rename_checked(from, to).await)
}

/// The reply to what RENAME's checked call came to:
///
/// - stopped by a directory (refused by its gate, before the backend's
///   section or in it, or not to be had): its status; the directory that
///   stopped it with the attributes its gate judged, if any, and the
///   source, when the target stopped it, with the attributes its own gate
///   judged; none before. nfsd sends a fresh `post_op_attr` for a handle
///   it verified and nothing for one it never reached
///   (`svcxdr_encode_wcc_data`, fs/nfsd/nfs3xdr.c);
/// - anything once both gates let it through, a refusal (by a rule, or
///   by the kernel of a rename made as the caller) and a rename that
///   failed included: what the backend vouches for of each
///   directory ([`crate::fsal::Renamed`]), both sides of both, as nfsd
///   sends them from under `lock_rename`. That includes a source that is
///   not there (NFS3ERR_NOENT): `nfsd_rename` fills both directories'
///   attributes before ahead of its lookup of the source (fs/nfsd/vfs.c
///   v6.8, lines 1838, 1841 and 1850), where REMOVE's `nfsd_unlink` looks
///   the entry up first and sends none before for one that is not there.
fn renamed(answer: Result<Renamed<Durable<()>>, StoppedAt>) -> RenameReply {
    let after = |attrs: Option<&crate::fsal::FileAttributes>| WccData {
        before: None,
        after: attrs.map(NfsMessage::fsal_to_fattr3),
    };
    match answer {
        Err(StoppedAt { at, stopped, other }) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("RENAME stopped at the {:?} directory: {:?}", at, status);
            let seen = match &stopped {
                Stopped::Refused { seen, .. } => seen.as_ref(),
                Stopped::Failed(_) => None,
            };
            let (fromdir_wcc, todir_wcc) = match at {
                Which::First => (after(seen), WccData::none()),
                Which::Second => (after(other.as_ref()), after(seen)),
            };
            RenameReply {
                status,
                fromdir_wcc,
                todir_wcc,
            }
        }
        Ok(Renamed { from, to, done }) => {
            let (fromdir_wcc, todir_wcc) = (NfsMessage::wcc_of(&from), NfsMessage::wcc_of(&to));
            let status = match done {
                Ok(done) => super::durable_ok(&done),
                Err(e) => {
                    let status = rename_error_status(&e);
                    if refused(&e).is_some() {
                        debug!("RENAME refused: {:?}: {:#}", status, e);
                    } else {
                        warn!("RENAME failed: {:#}", e);
                    }
                    status
                }
            };
            RenameReply {
                status,
                fromdir_wcc,
                todir_wcc,
            }
        }
    }
}

/// The refusal (`crate::fsal::Refused`) an error carries, if it is one:
/// a rule's, or the kernel's of a rename made as the caller, which the
/// backend gives as one. A refusal is logged at `debug`, as the gates'
/// are; a failure at `warn`.
fn refused(e: &anyhow::Error) -> Option<crate::fsal::Refused> {
    e.chain()
        .find_map(|cause| cause.downcast_ref::<crate::fsal::Refused>())
        .copied()
}

/// The status of a rename the backend failed: by the type of the error
/// and the OS error in it, never by its words, which carry the two names
/// the client chose (a file called "Directory not empty" picked
/// NFS3ERR_NOTEMPTY for any failure, and the words a real ENOTEMPTY was
/// wrapped in hid it: NFS3ERR_IO).
///
/// - A refusal by a rule the backend judged on the entries, or by the
///   kernel of a rename made as the caller ([`crate::fsal::Refused`] in
///   the error): its status ([`refused_status`]): the sticky rule
///   NFS3ERR_PERM, as `may_delete` answers EPERM; write permission on a
///   directory moved to another parent NFS3ERR_ACCES, as `vfs_rename`
///   answers EACCES; the kernel's EPERM NFS3ERR_PERM and EACCES
///   NFS3ERR_ACCES, as nfsd's `nfserrno` answers them.
/// - A handle that reaches no object: [`handle_status`] (a malformed
///   one, which carries no OS error, NFS3ERR_BADHANDLE; another export's,
///   NFS3ERR_STALE).
/// - Any other, a rename made and not synced included: the status of the OS error `renameat(2)` failed with
///   ([`os_error_status`]), as nfsd answers `nfserrno` of what
///   `vfs_rename` gave it (`nfsd_rename`, fs/nfsd/vfs.c): ENOENT
///   NFS3ERR_NOENT, EEXIST NFS3ERR_EXIST and ENOTEMPTY NFS3ERR_NOTEMPTY
///   (a directory replaced that is not empty: Linux filesystems answer
///   ENOTEMPTY, POSIX lets them answer EEXIST, and either is passed on),
///   ENOTDIR NFS3ERR_NOTDIR, EISDIR NFS3ERR_ISDIR, EINVAL NFS3ERR_INVAL
///   (a directory moved under itself), EXDEV NFS3ERR_XDEV (no handle
///   crosses a mount point, so not from that: from btrfs, an entry that
///   is no subvolume moved between subvolumes, and from XFS, between two
///   project-quota trees), EMLINK NFS3ERR_MLINK, ENOSPC
///   NFS3ERR_NOSPC, EDQUOT NFS3ERR_DQUOT, EROFS NFS3ERR_ROFS, EACCES
///   NFS3ERR_ACCES, EPERM NFS3ERR_PERM, ENAMETOOLONG NFS3ERR_NAMETOOLONG,
///   ENOMEM and EAGAIN NFS3ERR_JUKEBOX, ENOKEY (a directory encrypted
///   whose key is not loaded) NFS3ERR_PERM; EIO, EBUSY (a mount point),
///   ENOSYS, and what has no status of its own, NFS3ERR_IO, as `nfserrno`
///   gives them.
/// - A failure with no OS error in it: NFS3ERR_IO.
///
///
/// A rename made and not synced is not asked of [`not_synced_status`]
/// first, as other handlers do: its error carries the sync's OS error,
/// the first in the chain, which [`not_synced_status`] answers through
/// [`os_error_status`] too, so the order changes nothing.
///
/// [`handle_status`]: super::error::handle_status
/// [`not_synced_status`]: super::error::not_synced_status
/// [`os_error_status`]: super::error::os_error_status
/// [`refused_status`]: super::error::refused_status
fn rename_error_status(e: &anyhow::Error) -> nfsstat3 {
    if let Some(refused) = refused(e) {
        return super::error::refused_status(refused);
    }
    super::error::handle_status(e)
        .or_else(|| super::error::os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

/// The reply for a name refused, before any handle is looked at: neither
/// side of either directory.
fn reply(status: nfsstat3) -> RenameReply {
    RenameReply {
        status,
        fromdir_wcc: WccData::none(),
        todir_wcc: WccData::none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use std::fs;
    use std::io::Write;

    /// RENAME with the XDR `args`, through the handler, as the dispatcher
    /// sends it: the whole RPC reply.
    async fn handle_rename(
        xid: u32,
        args: &[u8],
        filesystem: &dyn NfsBackend,
        cred: &Credentials,
    ) -> anyhow::Result<bytes::BytesMut> {
        let args = NfsMessage::deserialize_rename3args(args)?;
        let reply = super::handle_rename(&args, filesystem, cred).await;
        crate::protocol::v3::reply::to_rpc_reply(xid, &reply)
    }

    #[tokio::test]
    async fn test_rename_file() {
        // Create test directory
        let temp = tempfile::TempDir::new().unwrap();
        let test_dir = temp.path().join("nfs_test_rename");
        fs::create_dir_all(&test_dir).unwrap();

        // Create a test file
        let mut file = fs::File::create(test_dir.join("oldname.txt")).unwrap();
        file.write_all(b"test content").unwrap();

        // Create filesystem
        let fs = LocalFilesystem::new(&test_dir, 1, crate::fsal::HandleKey::for_test()).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Create RENAME3args manually
        use xdr_codec::Pack;
        let mut args_buf = Vec::new();

        // from_dir (fhandle3)
        let fhandle = crate::protocol::v3::nfs::fhandle3(root_handle.clone());
        fhandle.pack(&mut args_buf).unwrap();

        // from_name (filename3)
        let from_name = crate::protocol::v3::nfs::filename3::new("oldname.txt");
        from_name.pack(&mut args_buf).unwrap();

        // to_dir (fhandle3) - same directory
        fhandle.pack(&mut args_buf).unwrap();

        // to_name (filename3)
        let to_name = crate::protocol::v3::nfs::filename3::new("newname.txt");
        to_name.pack(&mut args_buf).unwrap();

        // Call RENAME
        let result = handle_rename(12345, &args_buf, &fs, &Credentials::root()).await;
        assert!(result.is_ok(), "RENAME should succeed");

        // Verify file was renamed
        assert!(
            !test_dir.join("oldname.txt").exists(),
            "Old file should not exist"
        );
        assert!(
            test_dir.join("newname.txt").exists(),
            "New file should exist"
        );

        // Cleanup
        fs::remove_dir_all(&test_dir).unwrap();
    }

    #[tokio::test]
    async fn test_rename_directory() {
        // Create test directory
        let temp = tempfile::TempDir::new().unwrap();
        let test_dir = temp.path().join("nfs_test_rename_dir");
        fs::create_dir_all(&test_dir).unwrap();

        // Create a test subdirectory
        fs::create_dir(test_dir.join("olddir")).unwrap();

        // Create filesystem
        let fs = LocalFilesystem::new(&test_dir, 1, crate::fsal::HandleKey::for_test()).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Create RENAME3args manually
        use xdr_codec::Pack;
        let mut args_buf = Vec::new();

        let fhandle = crate::protocol::v3::nfs::fhandle3(root_handle.clone());
        fhandle.pack(&mut args_buf).unwrap();

        let from_name = crate::protocol::v3::nfs::filename3::new("olddir");
        from_name.pack(&mut args_buf).unwrap();

        fhandle.pack(&mut args_buf).unwrap();

        let to_name = crate::protocol::v3::nfs::filename3::new("newdir");
        to_name.pack(&mut args_buf).unwrap();

        // Call RENAME
        let result = handle_rename(12346, &args_buf, &fs, &Credentials::root()).await;
        assert!(result.is_ok(), "RENAME should succeed");

        // Verify directory was renamed
        assert!(
            !test_dir.join("olddir").exists(),
            "Old directory should not exist"
        );
        assert!(
            test_dir.join("newdir").exists(),
            "New directory should exist"
        );

        // Cleanup
        fs::remove_dir_all(&test_dir).unwrap();
    }

    /// RENAME3args for a rename within `dir`.
    fn rename_args(dir: &crate::fsal::FileHandle, from: &str, to: &str) -> Vec<u8> {
        use crate::protocol::v3::nfs::{fhandle3, filename3};
        use xdr_codec::Pack;
        let mut buf = Vec::new();
        fhandle3(dir.clone()).pack(&mut buf).unwrap();
        filename3::new(from).pack(&mut buf).unwrap();
        fhandle3(dir.clone()).pack(&mut buf).unwrap();
        filename3::new(to).pack(&mut buf).unwrap();
        buf
    }

    /// NFS status of a reply: it follows the 24-byte accepted RPC header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// A name within the bound that the filesystem finds too long (an
    /// export whose limit is under 255 bytes: `ENAMETOOLONG` from the
    /// backend) is NFS3ERR_NAMETOOLONG too, as the filesystem says it.
    #[tokio::test]
    async fn a_name_the_filesystem_finds_too_long_is_nametoolong() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp = tempfile::TempDir::new().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let local =
            LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let backend = FaultyBackend::new(local);
        backend.fail_with(Op::Rename, libc::ENAMETOOLONG);
        let args = rename_args(
            &backend.inner().root_file_handle(),
            "file",
            &"t".repeat(200),
        );
        let reply = handle_rename(1, &args, &backend, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_NAMETOOLONG as i32);
        assert!(temp.path().join("file").exists());
    }

    /// Each error the filesystem can refuse a rename with is answered by
    /// its number, as nfsd answers `nfserrno` of it (fs/nfsd/vfs.c): every
    /// status RFC 1813 lists for RENAME that `renameat(2)` gives, and the
    /// two nfsd adds (EPERM, ENOMEM); EBUSY has none, NFS3ERR_IO. Nothing
    /// is renamed, and both directories' attributes come after.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_rename_with_is_answered_by_its_number() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp = tempfile::TempDir::new().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let local =
            LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let backend = FaultyBackend::new(local);
        let args = rename_args(&backend.inner().root_file_handle(), "file", "other");
        let refusals = [
            (libc::ENOENT, nfsstat3::NFS3ERR_NOENT),
            (libc::EEXIST, nfsstat3::NFS3ERR_EXIST),
            (libc::ENOTEMPTY, nfsstat3::NFS3ERR_NOTEMPTY),
            (libc::ENOTDIR, nfsstat3::NFS3ERR_NOTDIR),
            (libc::EISDIR, nfsstat3::NFS3ERR_ISDIR),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL),
            (libc::EXDEV, nfsstat3::NFS3ERR_XDEV),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::ENAMETOOLONG, nfsstat3::NFS3ERR_NAMETOOLONG),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::EBUSY, nfsstat3::NFS3ERR_IO),
        ];
        for (errno, status) in refusals {
            backend.fail_with(Op::Rename, errno);
            let reply = handle_rename(1, &args, &backend, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), status as i32, "errno {errno}");
            // fromdir_wcc and todir_wcc: no attributes before, and after.
            assert_eq!(&reply[28..32], &[0; 4], "errno {errno}");
            assert_eq!(&reply[32..36], &[0, 0, 0, 1], "errno {errno}");
        }
        assert!(temp.path().join("file").exists());
        assert!(!temp.path().join("other").exists());
    }

    /// A backend that finds a directory's handle reaches no object answers
    /// by why: malformed NFS3ERR_BADHANDLE, though the failure carries no
    /// OS error; another export's NFS3ERR_STALE.
    #[tokio::test]
    async fn a_handle_the_backend_finds_unusable_is_answered_by_why() {
        use crate::fsal::Unusable;
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp = tempfile::TempDir::new().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let local =
            LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let backend = FaultyBackend::new(local);
        let args = rename_args(&backend.inner().root_file_handle(), "file", "other");
        for (why, status) in [
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.refuse(Op::Rename, why);
            let reply = handle_rename(1, &args, &backend, &Credentials::root()).await;
            assert_eq!(status_of(&reply.unwrap()), status as i32, "{why:?}");
        }
        assert!(temp.path().join("file").exists());
    }

    /// What a real filesystem refuses, answered as nfsd answers it: a
    /// directory onto one that is not empty is NFS3ERR_NOTEMPTY (pjdfstest
    /// rename/20.t, which takes EEXIST as well); a file onto a directory
    /// NFS3ERR_ISDIR; a directory onto a file NFS3ERR_NOTDIR; a directory
    /// into a directory under it NFS3ERR_INVAL; a name that is not there
    /// NFS3ERR_NOENT. And a name is only a name: one spelled as an
    /// error's words picks nothing.
    #[tokio::test]
    async fn what_a_filesystem_refuses_is_answered_by_the_error_not_the_names() {
        use crate::fsal::Filesystem;
        let temp = tempfile::TempDir::new().unwrap();
        let path = |name: &str| temp.path().join(name);
        fs::create_dir_all(path("dir/sub")).unwrap();
        fs::create_dir_all(path("full/entry")).unwrap();
        fs::write(path("file"), b"x").unwrap();
        fs::create_dir(path("Directory not empty")).unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let dir = fs
            .lookup(&root, &crate::fsal::name::checked_lookup("dir"))
            .await
            .unwrap();
        let rename = |args: Vec<u8>| {
            let fs = &fs;
            async move {
                let reply = handle_rename(1, &args, fs, &Credentials::root()).await;
                status_of(&reply.unwrap())
            }
        };
        let onto_full = rename_args(&root, "dir", "full");
        assert_eq!(rename(onto_full).await, nfsstat3::NFS3ERR_NOTEMPTY as i32);
        let file_onto_dir = rename_args(&root, "file", "dir");
        assert_eq!(rename(file_onto_dir).await, nfsstat3::NFS3ERR_ISDIR as i32);
        let dir_onto_file = rename_args(&root, "dir", "file");
        assert_eq!(rename(dir_onto_file).await, nfsstat3::NFS3ERR_NOTDIR as i32);
        let under_itself = rename_between(&root, "dir", &dir, "sub2");
        assert_eq!(rename(under_itself).await, nfsstat3::NFS3ERR_INVAL as i32);
        // Names spelled as errors: the words of EEXIST and EISDIR for a
        // name that is not there, of ENOTEMPTY for an empty directory
        // moved onto a file.
        let not_there = rename_args(&root, "File exists", "Is a directory");
        assert_eq!(rename(not_there).await, nfsstat3::NFS3ERR_NOENT as i32);
        let worded = rename_args(&root, "Directory not empty", "file");
        assert_eq!(rename(worded).await, nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(path("dir/sub").is_dir() && path("full/entry").is_dir());
        assert!(path("file").is_file() && !path("dir/sub2").exists());
        assert!(path("Directory not empty").is_dir());
    }

    /// Either name of 255 bytes is renamed from or to; either of 256
    /// bytes, or of a mebibyte, is NFS3ERR_NAMETOOLONG with both
    /// `wcc_data` empty and nothing after them, and nothing is renamed:
    /// refused from the length the request claims
    /// (`crate::protocol::v3::filename`).
    #[tokio::test]
    async fn either_name_of_256_bytes_is_nametoolong() {
        let temp = tempfile::TempDir::new().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let dir = fs.root_file_handle();
        let args = |from: &[u8], to: &[u8]| {
            let mut buf = Vec::new();
            for name in [from, to] {
                xdr_codec::pack_opaque_flex(&dir, None, &mut buf).unwrap();
                xdr_codec::pack_opaque_flex(name, None, &mut buf).unwrap();
            }
            buf
        };
        let rename = |args: Vec<u8>| {
            let fs = &fs;
            async move {
                handle_rename(1, &args, fs, &Credentials::root())
                    .await
                    .unwrap()
            }
        };
        let longest = vec![b'l'; 255];
        let reply = rename(args(b"file", &longest)).await;
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let reply = rename(args(&longest, b"file")).await;
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        for length in [256, 1 << 20] {
            let long = vec![b'm'; length];
            for (from, to) in [(&long[..], &b"other"[..]), (&b"file"[..], &long[..])] {
                let reply = rename(args(from, to)).await;
                let what = format!("{} to {} bytes", from.len(), to.len());
                assert_eq!(
                    status_of(&reply),
                    nfsstat3::NFS3ERR_NAMETOOLONG as i32,
                    "{what}"
                );
                assert_eq!(&reply[28..], &[0; 16], "{what}");
            }
        }
        assert!(temp.path().join("file").exists());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn test_rename_sticky_dir_protects_the_replaced_entry() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = tempfile::TempDir::new().unwrap();
        let dir = temp_dir.path();
        // A root-owned 1777 directory holding entries of two plain users.
        fs::set_permissions(dir, PermissionsExt::from_mode(0o1777)).unwrap();
        for (name, uid) in [("mine", 1000), ("mine2", 1000), ("theirs", 2000)] {
            let path = dir.join(name);
            fs::write(&path, name).unwrap();
            let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0);
        }
        let fs = LocalFilesystem::new(dir, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root_handle = fs.root_file_handle();
        let cred = Credentials::sys(1000, 1000);

        // Renaming over another user's entry is refused and changes nothing.
        let reply = handle_rename(1, &rename_args(&root_handle, "mine", "theirs"), &fs, &cred)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
        assert_eq!(fs::read(dir.join("theirs")).unwrap(), b"theirs");
        assert!(dir.join("mine").exists());

        // Over the caller's own entry it goes through.
        let reply = handle_rename(2, &rename_args(&root_handle, "mine", "mine2"), &fs, &cred)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(dir.join("mine2")).unwrap(), b"mine");
        assert!(!dir.join("mine").exists());
    }

    /// Each entry is judged by the sticky rule of its own directory: from
    /// a plain directory onto another's entry in a sticky one is
    /// NFS3ERR_PERM and nothing moves; from a sticky directory, an entry
    /// the caller owns, onto another's entry in a plain one, NFS3_OK.
    #[tokio::test]
    async fn the_sticky_rule_of_each_directory_is_its_own() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("plain"), Some(0o777), 0);
        made(&top.join("sticky"), Some(0o1777), 0);
        made(&top.join("plain/mine"), None, 1000);
        made(&top.join("plain/theirs"), None, 2000);
        made(&top.join("sticky/mine"), None, 1000);
        made(&top.join("sticky/theirs"), None, 2000);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let at = |name: &'static str| {
            let (fs, root) = (&fs, &root);
            async move {
                let name = crate::fsal::name::checked_lookup(name);
                crate::fsal::Filesystem::lookup(fs, root, &name)
                    .await
                    .unwrap()
            }
        };
        let (plain, sticky) = (at("plain").await, at("sticky").await);
        let user = Credentials::sys(1000, 1000);
        let args = rename_between(&plain, "mine", &sticky, "theirs");
        let reply = handle_rename(1, &args, &fs, &user).await.unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
        assert!(top.join("plain/mine").exists());
        assert_eq!(fs::read(top.join("sticky/theirs")).unwrap(), b"x");
        let args = rename_between(&sticky, "mine", &plain, "theirs");
        let reply = handle_rename(2, &args, &fs, &user).await.unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert!(!top.join("sticky/mine").exists() && top.join("plain/theirs").exists());
    }

    /// RENAME3args from `from`'s entry `f` to `to`'s entry `t`.
    fn rename_between(
        from: &crate::fsal::FileHandle,
        f: &str,
        to: &crate::fsal::FileHandle,
        t: &str,
    ) -> Vec<u8> {
        use crate::protocol::v3::nfs::{fhandle3, filename3};
        use xdr_codec::Pack;
        let mut buf = Vec::new();
        fhandle3(from.clone()).pack(&mut buf).unwrap();
        filename3::new(f).pack(&mut buf).unwrap();
        fhandle3(to.clone()).pack(&mut buf).unwrap();
        filename3::new(t).pack(&mut buf).unwrap();
        buf
    }

    /// Make `path` (a directory with the mode `dir` gives, or a file) and
    /// give it to `uid`:`uid`.
    fn made(path: &std::path::Path, dir: Option<u32>, uid: u32) {
        use std::os::unix::fs::PermissionsExt;
        match dir {
            Some(mode) => {
                fs::create_dir(path).unwrap();
                fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
            }
            None => fs::write(path, b"x").unwrap(),
        }
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0);
    }

    fn running_as_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// A directory moved to another parent has to be writable by the
    /// caller (its `..` changes; fs/namei.c, `vfs_rename`): one of another
    /// user's, or the caller's own without the write bit, is NFS3ERR_ACCES,
    /// moved to a name that is free or onto an empty directory, and stays
    /// where it was. Within one directory it moves; so does a directory
    /// the caller may write, its own or anyone's, and a regular file the
    /// caller may not write, which has no `..`; and the unsquashed root
    /// moves any. Onto a target that is no directory it is refused, but
    /// not by this check: the kernel answers ENOTDIR first.
    #[tokio::test]
    async fn a_directory_moved_to_another_parent_has_to_be_writable() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("a"), Some(0o777), 0);
        made(&top.join("b"), Some(0o777), 0);
        made(&top.join("a/theirs"), Some(0o755), 2000);
        made(&top.join("a/mine-ro"), Some(0o555), 1000);
        made(&top.join("a/mine"), Some(0o755), 1000);
        made(&top.join("a/open"), Some(0o777), 2000);
        made(&top.join("a/file"), None, 2000);
        made(&top.join("b/empty"), Some(0o755), 1000);
        made(&top.join("b/plain"), None, 1000);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let lookup = |name: &str| {
            let name = crate::fsal::name::checked_lookup(name);
            let (fs, root) = (&fs, &root);
            async move {
                crate::fsal::Filesystem::lookup(fs, root, &name)
                    .await
                    .unwrap()
            }
        };
        let (a, b) = (lookup("a").await, lookup("b").await);
        let user = Credentials::sys(1000, 1000);
        let status = |args: Vec<u8>, cred: Credentials| {
            let fs = &fs;
            async move { status_of(&handle_rename(1, &args, fs, &cred).await.unwrap()) }
        };
        let acces = nfsstat3::NFS3ERR_ACCES as i32;
        let ok = nfsstat3::NFS3_OK as i32;

        for (from, to) in [
            ("theirs", "moved"),
            ("theirs", "empty"),
            ("mine-ro", "moved"),
        ] {
            let args = rename_between(&a, from, &b, to);
            assert_eq!(status(args, user.clone()).await, acces, "{from} -> {to}");
            assert!(top.join("a").join(from).is_dir(), "{from}");
        }
        assert!(top.join("b/empty").is_dir() && !top.join("b/moved").exists());
        // Onto a target that is no directory the kernel answers ENOTDIR
        // before it asks for the write permission: that is the backend's
        // rename(2) to answer, not this check, and it is NFS3ERR_NOTDIR.
        let args = rename_between(&a, "theirs", &b, "plain");
        let refused = status(args, user.clone()).await;
        assert_eq!(refused, nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(top.join("a/theirs").is_dir() && top.join("b/plain").is_file());

        let args = rename_between(&a, "theirs", &a, "theirs-2");
        assert_eq!(status(args, user.clone()).await, ok);
        for name in ["mine", "open", "file"] {
            let args = rename_between(&a, name, &b, name);
            assert_eq!(status(args, user.clone()).await, ok, "{name}");
            assert!(top.join("b").join(name).exists(), "{name}");
        }
        let args = rename_between(&a, "theirs-2", &b, "by-root");
        assert_eq!(status(args, Credentials::root()).await, ok);
        assert!(top.join("b/by-root").is_dir());
    }

    /// A caller who may not write the source's parent, or the target's,
    /// is NFS3ERR_ACCES whatever it moves, a file as much as a directory
    /// (RFC 1813 3.3.14; nfsd's `fh_verify` of both parents), and nothing
    /// moves.
    #[tokio::test]
    async fn a_parent_the_caller_may_not_write_is_acces() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("open"), Some(0o777), 0);
        made(&top.join("shut"), Some(0o755), 0);
        made(&top.join("open/file"), None, 1000);
        made(&top.join("open/dir"), Some(0o755), 1000);
        made(&top.join("shut/file"), None, 1000);
        made(&top.join("shut/dir"), Some(0o755), 1000);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let entry = crate::fsal::name::checked_lookup;
        let open = crate::fsal::Filesystem::lookup(&fs, &root, &entry("open"))
            .await
            .unwrap();
        let shut = crate::fsal::Filesystem::lookup(&fs, &root, &entry("shut"))
            .await
            .unwrap();
        let user = Credentials::sys(1000, 1000);
        for name in ["file", "dir"] {
            for (from, to, place) in [(&shut, &open, "source"), (&open, &shut, "target")] {
                let args = rename_between(from, name, to, "moved");
                let reply = handle_rename(1, &args, &fs, &user).await.unwrap();
                let acces = nfsstat3::NFS3ERR_ACCES as i32;
                assert_eq!(status_of(&reply), acces, "{name}, {place} parent");
            }
        }
        for (dir, name) in [
            ("open", "file"),
            ("open", "dir"),
            ("shut", "file"),
            ("shut", "dir"),
        ] {
            assert!(top.join(dir).join(name).exists(), "{dir}/{name}");
        }
    }

    /// RENAME between two exports is NFS3ERR_XDEV, once both directories
    /// are verified and before anything about the entries is looked at,
    /// as `nfsd_rename` answers it: a directory the caller may not write
    /// moved to the other export is XDEV, not ACCES.
    #[tokio::test]
    async fn two_exports_are_xdev_before_the_entries_are_looked_at() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        use crate::config::{BackendConfig, ExportConfig, Handles, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};
        let temp = tempfile::TempDir::new().unwrap();
        let exports: Vec<ExportConfig> = ["one", "two"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                made(&temp.path().join(name), Some(0o777), 0);
                ExportConfig {
                    name: format!("/{name}"),
                    uid: index as u32 + 1,
                    read_only: false,
                    squash: Squash::None,
                    anonuid: crate::config::DEFAULT_ANON_ID,
                    anongid: crate::config::DEFAULT_ANON_ID,
                    backend: BackendConfig::Local {
                        path: temp.path().join(name),
                        handles: Handles::Kernel,
                    },
                }
            })
            .collect();
        made(&temp.path().join("one/theirs"), Some(0o755), 2000);
        made(&temp.path().join("one/file"), None, 1000);
        let fs =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .unwrap();
        let one = fs.root_handle_for("/one").unwrap();
        let two = fs.root_handle_for("/two").unwrap();
        for name in ["theirs", "file"] {
            let args = rename_between(&one, name, &two, name);
            let reply = handle_rename(1, &args, &fs, &Credentials::sys(1000, 1000))
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_XDEV as i32, "{name}");
            assert!(temp.path().join("one").join(name).exists(), "{name}");
        }
    }

    /// The cases where the backend's rules, judged before a rename the
    /// daemon made, answered otherwise than nfsd, now answered as nfsd
    /// answers them: the rename is made as the caller, so the kernel's own
    /// order decides. Each as Linux nfsd 7.0 answered it (measured: raw
    /// NFSv3 RPCs, AUTH_SYS, ext4; 6.8 checks in the same order), and
    /// where in fs/namei.c the answer comes from:
    ///
    /// - onto the source's own parent: NFS3ERR_NOTEMPTY (as before);
    /// - onto a deeper ancestor of the source: NFS3ERR_NOTEMPTY, was
    ///   NFS3ERR_ACCES (the rule on a directory moved); the lookup's trap,
    ///   "target is an ancestor of source", before `vfs_rename` (v6.8
    ///   `do_renameat2`, lines 5023-5024; v7.0 `__start_renaming`, lines
    ///   3880-3885);
    /// - into the source's own subtree: NFS3ERR_INVAL, was NFS3ERR_ACCES;
    ///   "source is an ancestor of target" (v6.8 lines 5018-5019; v7.0
    ///   lines 3874-3877);
    /// - an immutable source, or an append-only target directory:
    ///   NFS3ERR_PERM, was NFS3ERR_ACCES; `may_delete` of each answers
    ///   EPERM (v6.8 lines 2989-2991; v7.0 `may_delete_dentry`, lines
    ///   3680-3682) before `vfs_rename` asks write on a directory moved
    ///   (v6.8 lines 4805-4807, v7.0 lines 5946-5948);
    /// - a source that is not there, onto another's entry in a sticky
    ///   directory: NFS3ERR_NOENT, was NFS3ERR_PERM (the sticky rule on
    ///   the entry replaced); the lookup of the source fails first (v6.8
    ///   line 4987; v7.0 `__start_renaming`, `lookup_one_qstr_excl`).
    ///
    /// The export's root is 0777: a `TempDir` is 0700 and root's, and the
    /// target directory's gate would refuse ACCES before any of these
    /// (the two rows moved onto `up` and into the root hid behind it).
    #[tokio::test]
    async fn where_the_order_is_not_nfsds() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        fs::set_permissions(top, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        // top/up (0777) / mid (2000, 0777) / theirs (2000, 0755) / sub
        made(&top.join("up"), Some(0o777), 0);
        made(&top.join("up/mid"), Some(0o777), 2000);
        made(&top.join("up/mid/theirs"), Some(0o755), 2000);
        made(&top.join("up/mid/theirs/sub"), Some(0o777), 2000);
        made(&top.join("elsewhere"), Some(0o777), 0);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let at = |path: &'static str| {
            let (fs, root) = (&fs, &root);
            async move {
                let mut handle = root.clone();
                for part in path.split('/') {
                    let name = crate::fsal::name::checked_lookup(part);
                    handle = crate::fsal::Filesystem::lookup(fs, &handle, &name)
                        .await
                        .unwrap();
                }
                handle
            }
        };
        let (up, mid, sub) = (
            at("up").await,
            at("up/mid").await,
            at("up/mid/theirs/sub").await,
        );
        let user = Credentials::sys(1000, 1000);
        let status = |args: Vec<u8>| {
            let (fs, user) = (&fs, &user);
            async move { status_of(&handle_rename(1, &args, fs, user).await.unwrap()) }
        };
        let notempty = nfsstat3::NFS3ERR_NOTEMPTY as i32;

        // Onto its own parent, `mid`, from `up`.
        let onto_parent = status(rename_between(&mid, "theirs", &up, "mid")).await;
        assert_eq!(onto_parent, notempty);
        assert!(top.join("up/mid/theirs").is_dir());
        // Onto `up`, a deeper ancestor.
        let onto_ancestor = status(rename_between(&mid, "theirs", &root, "up")).await;
        assert_eq!(onto_ancestor, notempty);
        // Into its own subtree.
        let into_subtree = status(rename_between(&mid, "theirs", &sub, "moved")).await;
        assert_eq!(into_subtree, nfsstat3::NFS3ERR_INVAL as i32);
        assert!(top.join("up/mid/theirs/sub").is_dir());

        // An immutable source, then an append-only target. The test
        // binary's TMPDIR is a tmpfs, which keeps such flags since Linux
        // 6.0.
        let theirs = top.join("up/mid/theirs");
        assert!(
            set_flags(&theirs, FS_IMMUTABLE_FL),
            "the test directory's filesystem keeps no inode flags"
        );
        let immutable = status(rename_between(&mid, "theirs", &root, "elsewhere-2")).await;
        assert!(set_flags(&theirs, 0));
        assert_eq!(immutable, nfsstat3::NFS3ERR_PERM as i32);
        made(&top.join("elsewhere/target"), Some(0o777), 1000);
        let target = top.join("elsewhere/target");
        assert!(set_flags(&target, FS_APPEND_FL));
        let elsewhere = at("elsewhere").await;
        let append_only = status(rename_between(&mid, "theirs", &elsewhere, "target")).await;
        assert!(set_flags(&target, 0));
        assert_eq!(append_only, nfsstat3::NFS3ERR_PERM as i32);
        assert!(theirs.is_dir());

        // A source that is not there, onto another's entry in a sticky
        // directory.
        made(&top.join("st"), Some(0o1777), 0);
        made(&top.join("st/theirs"), None, 2000);
        let st = at("st").await;
        let missing = status(rename_between(&st, "none", &st, "theirs")).await;
        assert_eq!(missing, nfsstat3::NFS3ERR_NOENT as i32);
        assert!(top.join("st/theirs").is_file());
    }

    /// A RENAME costs no look of its own, counted by the objects the
    /// backend takes hold of by a handle for one RENAME: the two
    /// directories, and nothing else, whoever moves what where (an
    /// unsquashed root or a user, to a free name or onto an empty
    /// directory, from a sticky parent or another). The entries are held
    /// in the backend's one trip by their names, never by a handle and a
    /// LOOKUP of the handler's own.
    #[tokio::test]
    async fn a_rename_costs_no_look_of_its_own() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        use std::sync::atomic::Ordering;
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("plain"), Some(0o777), 0);
        made(&top.join("sticky"), Some(0o1777), 0);
        made(&top.join("to"), Some(0o777), 0);
        for name in [
            "by-root",
            "by-user",
            "free",
            "onto",
            "from-sticky",
            "from-plain",
        ] {
            let parent = if name == "from-sticky" {
                "sticky"
            } else {
                "plain"
            };
            made(&top.join(parent).join(name), Some(0o755), 1000);
        }
        made(&top.join("to/empty"), Some(0o755), 1000);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let at = |name: &'static str| {
            let (fs, root) = (&fs, &root);
            async move {
                let name = crate::fsal::name::checked_lookup(name);
                crate::fsal::Filesystem::lookup(fs, root, &name)
                    .await
                    .unwrap()
            }
        };
        let (plain, sticky, to) = (at("plain").await, at("sticky").await, at("to").await);
        let pins = fs.count_pins();
        let user = Credentials::sys(1000, 1000);
        let cost =
            |from: &crate::fsal::FileHandle, name: &str, target: &str, cred: &Credentials| {
                let args = rename_between(from, name, &to, target);
                let (fs, pins, cred) = (&fs, &pins, cred.clone());
                async move {
                    pins.store(0, Ordering::SeqCst);
                    let reply = handle_rename(1, &args, fs, &cred).await.unwrap();
                    assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
                    pins.load(Ordering::SeqCst)
                }
            };
        let by_root = cost(&plain, "by-root", "by-root", &Credentials::root()).await;
        let by_user = cost(&plain, "by-user", "by-user", &user).await;
        let free = cost(&plain, "free", "free-2", &user).await;
        let onto = cost(&plain, "onto", "empty", &user).await;
        let from_sticky = cost(&sticky, "from-sticky", "s", &user).await;
        let from_plain = cost(&plain, "from-plain", "p", &user).await;
        let costs = [by_root, by_user, free, onto, from_sticky, from_plain];
        assert_eq!(costs, [2; 6], "root, a user, free, onto, sticky, plain");
    }

    /// Give `path` the access ACL `entries` ((tag, perm, id), in the
    /// kernel's order: `USER_OBJ` 1, `USER` 2, `GROUP_OBJ` 4, `GROUP` 8,
    /// `MASK` 0x10, `OTHER` 0x20), as `setfacl` does: the
    /// `system.posix_acl_access` attribute, version 2. The kernel then sets
    /// the mode's group bits to the mask. Whether the filesystem took it.
    fn set_acl(path: &std::path::Path, entries: &[(u16, u16, u32)]) -> bool {
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let name = c"system.posix_acl_access";
        // SAFETY: the path and the name are C strings, the value a buffer
        // of its length, all alive for the call.
        let rc = unsafe {
            libc::setxattr(
                c.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        rc == 0
    }

    /// What the kernel judges, of a rename made as the caller, that the
    /// backend's rules (dropped) did not, and the other way round, each
    /// now answered as nfsd answers it (measured, Linux 7.0). uid 1000
    /// moves directories of uid 2000 from `a` to `b` (both 0777), and
    /// renames one name of a file onto another:
    ///
    /// - `granted` (0755, and an ACL that gives uid 1000 rwx: mode 0775):
    ///   moved, NFS3_OK, was NFS3ERR_ACCES (the rule read other's r-x);
    ///   `vfs_rename`'s write check on a directory moved goes through
    ///   `inode_permission`, which reads the ACL (fs/namei.c v6.8 lines
    ///   4805-4807; v7.0 lines 5946-5948);
    /// - `denied` (0777, and an ACL that gives uid 1000 r-x: mode 0777):
    ///   NFS3ERR_ACCES, the same check refusing EACCES (it moved, made as
    ///   the daemon with the rule reading other's rwx);
    /// - in a sticky directory of root's, `one` and `two`, two names of
    ///   one file of uid 2000, `one` renamed onto `two`: NFS3_OK, both
    ///   names stay, was NFS3ERR_PERM (the sticky rule); `vfs_rename`
    ///   returns 0 before it asks anything when source and target are one
    ///   inode (v6.8 line 4778; v7.0 line 5919).
    #[tokio::test]
    async fn what_the_kernel_judges_and_the_rules_do_not() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("a"), Some(0o777), 0);
        made(&top.join("b"), Some(0o777), 0);
        made(&top.join("a/granted"), Some(0o755), 2000);
        made(&top.join("a/denied"), Some(0o777), 2000);
        let granted = [
            (1, 7, 0),
            (2, 7, 1000),
            (4, 5, 0),
            (0x10, 7, 0),
            (0x20, 5, 0),
        ];
        let denied = [
            (1, 7, 0),
            (2, 5, 1000),
            (4, 7, 0),
            (0x10, 7, 0),
            (0x20, 7, 0),
        ];
        assert!(set_acl(&top.join("a/granted"), &granted), "no ACL taken");
        assert!(set_acl(&top.join("a/denied"), &denied), "no ACL taken");
        made(&top.join("st"), Some(0o1777), 0);
        made(&top.join("st/one"), None, 2000);
        fs::hard_link(top.join("st/one"), top.join("st/two")).unwrap();
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let at = |name: &'static str| {
            let (fs, root) = (&fs, &root);
            async move {
                let name = crate::fsal::name::checked_lookup(name);
                crate::fsal::Filesystem::lookup(fs, root, &name)
                    .await
                    .unwrap()
            }
        };
        let (a, b, st) = (at("a").await, at("b").await, at("st").await);
        let user = Credentials::sys(1000, 1000);
        let status = |args: Vec<u8>| {
            let (fs, user) = (&fs, &user);
            async move { status_of(&handle_rename(1, &args, fs, user).await.unwrap()) }
        };
        let granted = status(rename_between(&a, "granted", &b, "granted")).await;
        let denied = status(rename_between(&a, "denied", &b, "denied")).await;
        let twin = status(rename_between(&st, "one", &st, "two")).await;
        let (ok, acces) = (nfsstat3::NFS3_OK as i32, nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!((granted, denied, twin), (ok, acces, ok));
        assert!(top.join("b/granted").is_dir() && top.join("a/denied").is_dir());
        assert!(top.join("st/one").exists() && top.join("st/two").exists());
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The kernel's refusal of a rename made as the caller is a refusal:
    /// logged at `debug`, not `warn`, and answered by its status. An
    /// immutable file in a directory the caller may write is EPERM from
    /// `may_delete` (fs/namei.c), NFS3ERR_PERM. The daemon's own EACCES (a
    /// rename the backend made as itself and failed, here told to fail)
    /// is a failure, logged at `warn`, whatever its number.
    fn the_kernels_refusal_is_logged_as_a_refusal(alone) {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Capture(buf.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        alone.install(subscriber);
        let logged = || {
            let lines = String::from_utf8(std::mem::take(&mut *buf.lock().unwrap())).unwrap();
            lines
                .lines()
                .filter(|line| line.contains("RENAME refused") || line.contains("RENAME failed"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let temp = tempfile::TempDir::new().unwrap();
            let top = temp.path();
            made(&top.join("d"), Some(0o777), 0);
            made(&top.join("d/fixed"), None, 1000);
            assert!(set_flags(&top.join("d/fixed"), FS_IMMUTABLE_FL), "no inode flags");
            let local = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
            let backend = FaultyBackend::new(local);
            let root = backend.inner().root_file_handle();
            let name = crate::fsal::name::checked_lookup("d");
            let d = crate::fsal::Filesystem::lookup(&backend, &root, &name)
                .await
                .unwrap();
            let user = Credentials::sys(1000, 1000);
            let args = rename_between(&d, "fixed", &d, "moved");
            let refused = status_of(&handle_rename(1, &args, &backend, &user).await.unwrap());
            let refused_said = logged();
            backend.fail_with(Op::Rename, libc::EACCES);
            let args = rename_between(&d, "fixed", &d, "moved");
            let failed = status_of(&handle_rename(1, &args, &backend, &user).await.unwrap());
            let failed_said = logged();
            assert!(set_flags(&top.join("d/fixed"), 0));
            assert_eq!(refused, nfsstat3::NFS3ERR_PERM as i32);
            assert_eq!(refused_said.len(), 1, "{refused_said:?}");
            assert!(refused_said[0].contains("DEBUG"), "{refused_said:?}");
            assert!(refused_said[0].contains("RENAME refused"), "{refused_said:?}");
            assert_eq!(failed, nfsstat3::NFS3ERR_ACCES as i32);
            assert_eq!(failed_said.len(), 1, "{failed_said:?}");
            assert!(failed_said[0].contains("WARN"), "{failed_said:?}");
            assert!(failed_said[0].contains("RENAME failed"), "{failed_said:?}");
            assert!(top.join("d/fixed").exists() && !top.join("d/moved").exists());
        });
    }
    }

    const FS_IMMUTABLE_FL: libc::c_int = 0x10;
    const FS_APPEND_FL: libc::c_int = 0x20;

    /// Set the inode flags of `path` (`FS_IOC_SETFLAGS`) to `flags`;
    /// whether the filesystem took them.
    fn set_flags(path: &std::path::Path, flags: libc::c_int) -> bool {
        use std::os::fd::AsRawFd;
        let file = fs::File::open(path).unwrap();
        // SAFETY: the descriptor is open for the call, and the argument
        // points at an int, as FS_IOC_SETFLAGS reads.
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
    }

    crate::test_volumes::volume_test! {
    /// Whether a directory moves to another parent is judged by the
    /// handles of the two parents, not by the attributes reported of
    /// them: on btrfs, a subvolume of root's (0755) moved by uid 2000
    /// from `a/parent` to `b/parent`, two directories of two subvolumes
    /// that have one inode number, is NFS3ERR_ACCES and stays where it
    /// was. So it is with the attributes the backend reports, and so it
    /// stays when they are changed to give both parents one `fsid` (as a
    /// first attempt at a stable `fsid` did, measured): `(fsid, fileid)`
    /// is then one pair for the two, and a check that compared it would
    /// let the move through (it did).
    fn a_move_between_subvolumes_is_judged_by_handles_not_attributes() {
        use crate::fsal::Filesystem;
        use crate::fsal::faulty::FaultyBackend;
        use crate::test_volumes::Volume;
        use std::os::unix::fs::MetadataExt;
        let base = tempfile::TempDir::new().unwrap();
        let volume = Volume::make("btrfs", base.path(), "v");
        let top = volume.at.clone();
        let subvolume = |at: &str| {
            let out = std::process::Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(top.join(at))
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        };
        let mode = |at: &str, mode: u32, uid: u32| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(top.join(at), PermissionsExt::from_mode(mode)).unwrap();
            std::os::unix::fs::chown(top.join(at), Some(uid), Some(uid)).unwrap();
        };
        mode("", 0o755, 0);
        for at in ["a", "b"] {
            subvolume(at);
            mode(at, 0o755, 0);
            made(&top.join(at).join("parent"), Some(0o777), 2000);
        }
        subvolume("a/parent/moved");
        mode("a/parent/moved", 0o755, 0);
        let ino = |at: &str| fs::metadata(top.join(at)).unwrap().ino();
        assert_eq!(ino("a/parent"), ino("b/parent"), "one inode number");

        let local = LocalFilesystem::new(&top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let backend = FaultyBackend::new(local);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let at = |path: &'static str| {
                let backend = &backend;
                async move {
                    let mut handle = backend.inner().root_file_handle();
                    for part in path.split('/') {
                        let name = crate::fsal::name::checked_lookup(part);
                        handle = backend.lookup(&handle, &name).await.unwrap();
                    }
                    handle
                }
            };
            let (from, to) = (at("a/parent").await, at("b/parent").await);
            let user = Credentials::sys(2000, 2000);
            let reported = |handle: crate::fsal::FileHandle| {
                let backend = &backend;
                async move {
                    let attrs = backend.getattr(&handle).await.unwrap();
                    (attrs.fsid, attrs.fileid)
                }
            };
            for one_fsid in [false, true] {
                if one_fsid {
                    backend.attributes_as(|attrs| {
                        attrs.fsid = crate::fsal::Fsid { major: 7, minor: 0 }
                    });
                    assert_eq!(reported(from.clone()).await, reported(to.clone()).await);
                }
                let args = rename_between(&from, "moved", &to, "moved");
                let reply = handle_rename(1, &args, &backend, &user).await.unwrap();
                assert_eq!(
                    status_of(&reply),
                    nfsstat3::NFS3ERR_ACCES as i32,
                    "one fsid reported: {one_fsid}"
                );
                assert!(top.join("a/parent/moved").is_dir());
                assert!(!top.join("b/parent/moved").exists());
            }
        });
        drop(backend);
        drop(volume);
    }
    }

    /// Under `squash = "root"` a root caller is the anonymous id, and
    /// moves a directory to another parent only where that id may write
    /// it.
    #[tokio::test]
    async fn a_squashed_root_moves_a_directory_as_the_anonymous_id() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        use crate::config::{BackendConfig, ExportConfig, Handles, Squash};
        use crate::fsal::{ExportRegistry, Filesystem, MultiExportFilesystem};
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("a"), Some(0o777), 0);
        made(&top.join("b"), Some(0o777), 0);
        made(&top.join("a/theirs"), Some(0o755), 2000);
        made(&top.join("a/open"), Some(0o777), 2000);
        let export = ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Squash::Root,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: top.to_path_buf(),
                handles: Handles::Kernel,
            },
        };
        let fs =
            MultiExportFilesystem::build_from_config(&[export], crate::fsal::HandleKey::for_test())
                .unwrap();
        let root = fs.root_handle_for("/data").unwrap();
        let entry = crate::fsal::name::checked_lookup;
        let a = fs.lookup(&root, &entry("a")).await.unwrap();
        let b = fs.lookup(&root, &entry("b")).await.unwrap();

        let args = rename_between(&a, "theirs", &b, "theirs");
        let reply = handle_rename(1, &args, &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ACCES as i32);
        let args = rename_between(&a, "open", &b, "open");
        let reply = handle_rename(2, &args, &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
    }

    /// The directory scenarios of pjdfstest's rename/09.t, by its names:
    /// a sticky directory `n0` (01777) owned by the caller, 65534, holds a
    /// directory `n2`; `n1` (0755) is the caller's. When `n2` is the
    /// caller's it moves to `n1`, and onto an empty directory there. When
    /// it is another's (0 or 65533, mode 0755), it is refused there
    /// (EACCES, which the test accepts), and moves within `n0`, onto an
    /// empty directory there too.
    #[tokio::test]
    async fn the_directory_scenarios_of_pjdfstest_rename_09() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
        made(&top.join("n0"), Some(0o1777), 65534);
        made(&top.join("n1"), Some(0o755), 65534);
        let fs = LocalFilesystem::new(top, 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let lookup = |name: &str| {
            let name = crate::fsal::name::checked_lookup(name);
            let (fs, root) = (&fs, &root);
            async move {
                crate::fsal::Filesystem::lookup(fs, root, &name)
                    .await
                    .unwrap()
            }
        };
        let (n0, n1) = (lookup("n0").await, lookup("n1").await);
        let caller = Credentials::sys(65534, 65534);
        let status = |args: Vec<u8>| {
            let (fs, caller) = (&fs, &caller);
            async move { status_of(&handle_rename(1, &args, fs, caller).await.unwrap()) }
        };
        let (ok, acces) = (nfsstat3::NFS3_OK as i32, nfsstat3::NFS3ERR_ACCES as i32);

        // The caller's own: moves to n1, and onto an empty directory there.
        made(&top.join("n0/n2"), Some(0o755), 65534);
        assert_eq!(status(rename_between(&n0, "n2", &n1, "n3")).await, ok);
        assert_eq!(status(rename_between(&n1, "n3", &n0, "n2")).await, ok);
        made(&top.join("n1/n3"), Some(0o755), 65534);
        assert_eq!(status(rename_between(&n0, "n2", &n1, "n3")).await, ok);
        fs::remove_dir(top.join("n1/n3")).unwrap();

        for id in [0, 65533] {
            made(&top.join("n0/n2"), Some(0o755), id);
            assert_eq!(status(rename_between(&n0, "n2", &n1, "n3")).await, acces);
            assert!(top.join("n0/n2").is_dir() && !top.join("n1/n3").exists());
            assert_eq!(status(rename_between(&n0, "n2", &n0, "n3")).await, ok);
            assert_eq!(status(rename_between(&n0, "n3", &n0, "n2")).await, ok);
            made(&top.join("n1/n3"), Some(0o755), 65534);
            assert_eq!(status(rename_between(&n0, "n2", &n1, "n3")).await, acces);
            assert!(top.join("n0/n2").is_dir());
            fs::remove_dir(top.join("n1/n3")).unwrap();
            made(&top.join("n0/n3"), Some(0o755), 65534);
            assert_eq!(status(rename_between(&n0, "n2", &n0, "n3")).await, ok);
            fs::remove_dir(top.join("n0/n3")).unwrap();
        }
    }
}
