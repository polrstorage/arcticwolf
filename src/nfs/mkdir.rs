// NFS MKDIR Procedure (9)
//
// Create a directory in a parent directory

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::{NfsBackend, Requires, SetAttributes, Want};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::reply::{MadeReply, WccData, to_rpc_reply};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;
use super::making::{RestRefused, made_reply};

/// Handle NFS MKDIR request
///
/// Creates a new directory in the specified parent directory, in one call
/// of the backend (`Filesystem::mkdir_checked`): the directory held, the
/// gate judged on it and again in its section, the new directory made as
/// the caller with the mode it was sent, the rest of what was sent set on
/// it, and the parent's attributes around the change. Once the making was
/// attempted the reply carries the parent before and after, a failure
/// included, as nfsd sends them (`nfsd_create`, fs/nfsd/vfs.c).
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized MKDIR3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with MKDIR3res
pub async fn handle_mkdir(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS MKDIR: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_mkdir3args(args_data)?;

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let sent = match NfsMessage::sattr3_to_fsal(&args.attributes) {
        Ok(sent) => sent,
        Err(status) => {
            debug!("MKDIR refused a value: {:?}", status);
            return to_rpc_reply(xid, &MadeReply::failed(status, WccData::none()));
        }
    };

    debug!(
        "  parent dir handle: {} bytes, dirname: {}",
        args.where_dir.0.len(),
        args.name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Mkdir) {
        Ok(name) => name,
        Err(status) => {
            debug!("MKDIR refused the name: {:?}", status);
            return to_rpc_reply(xid, &MadeReply::failed(status, WccData::none()));
        }
    };

    // Creating an entry needs a directory, in an export that is not
    // read-only, and write + search permission on it: asked in that
    // order.
    let gate = super::access_check::gate(
        filesystem,
        &args.where_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        Want::Bits(super::perm::MODIFY_ENTRIES),
    );
    // The rest of what it was sent, but any size: nfsd drops it from
    // MKDIR (`nfsd3_proc_mkdir`, fs/nfsd/nfs3proc.c).
    let sent = SetAttributes { size: None, ..sent };
    let answer = filesystem
        .mkdir_checked(&args.where_dir.0, gate, &name, sent)
        .await;
    let reply = made_reply(
        answer,
        mkdir_status,
        RestRefused::Fails,
        tracing::Level::WARN,
    );
    debug!("MKDIR of {}: {:?}", args.name, reply.status);
    to_rpc_reply(xid, &reply)
}

/// The status of a MKDIR whose making failed with `e`: what the
/// filesystem answers the caller that makes an object, by the error
/// ([`super::error::creating_error_status`]), and anything else by the
/// one mapping ([`super::error::os_error_status`]: a name that is taken
/// NFS3ERR_EXIST, EOPNOTSUPP NFS3ERR_NOTSUPP, as nfsd answers `nfserrno`
/// of what `vfs_mkdir` gave it), as SYMLINK answers it; a failure with no
/// OS error in it NFS3ERR_IO. Never by the words of the error, which hold
/// the name the client chose (issue #28).
fn mkdir_status(e: &anyhow::Error) -> nfsstat3 {
    super::error::creating_error_status(e)
        .or_else(|| super::error::os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use std::fs;

    #[tokio::test]
    async fn test_mkdir() {
        // Create test directory
        let temp = tempfile::TempDir::new().unwrap();
        let test_dir = temp.path().join("nfs_test_mkdir");
        fs::create_dir_all(&test_dir).unwrap();

        // Create filesystem
        let fs = LocalFilesystem::new(&test_dir, 1, crate::fsal::HandleKey::for_test()).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Create MKDIR3args manually
        use xdr_codec::Pack;
        let mut args_buf = Vec::new();

        // where_dir (fhandle3)
        let fhandle = crate::protocol::v3::nfs::fhandle3(root_handle.clone());
        fhandle.pack(&mut args_buf).unwrap();

        // name (filename3)
        let dirname = crate::protocol::v3::nfs::filename3::new("testdir");
        dirname.pack(&mut args_buf).unwrap();

        // attributes (sattr3)
        let sattr = crate::protocol::v3::nfs::sattr3 {
            mode: crate::protocol::v3::nfs::set_mode3::SET_MODE(0o755),
            uid: crate::protocol::v3::nfs::set_uid3::SET_UID(0),
            gid: crate::protocol::v3::nfs::set_gid3::SET_GID(0),
            size: crate::protocol::v3::nfs::set_size3::SET_SIZE(0),
            atime: crate::protocol::v3::nfs::set_atime::SET_TO_CLIENT_TIME(
                crate::protocol::v3::nfs::nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                },
            ),
            mtime: crate::protocol::v3::nfs::set_mtime::SET_TO_CLIENT_TIME(
                crate::protocol::v3::nfs::nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                },
            ),
        };
        sattr.pack(&mut args_buf).unwrap();

        // Call MKDIR
        let result = handle_mkdir(12345, &args_buf, &fs, &Credentials::root()).await;
        assert!(result.is_ok(), "MKDIR should succeed");

        // Verify directory was created
        let new_dir = test_dir.join("testdir");
        assert!(new_dir.exists(), "Directory should be created");
        assert!(new_dir.is_dir(), "Should be a directory");

        // Cleanup
        fs::remove_dir_all(&test_dir).unwrap();
    }

    #[tokio::test]
    async fn test_mkdir_already_exists() {
        // Create test directory
        let temp = tempfile::TempDir::new().unwrap();
        let test_dir = temp.path().join("nfs_test_mkdir_exists");
        fs::create_dir_all(&test_dir).unwrap();

        // Create the directory beforehand
        fs::create_dir(test_dir.join("existingdir")).unwrap();

        // Create filesystem
        let fs = LocalFilesystem::new(&test_dir, 1, crate::fsal::HandleKey::for_test()).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Create MKDIR3args manually
        use xdr_codec::Pack;
        let mut args_buf = Vec::new();

        let fhandle = crate::protocol::v3::nfs::fhandle3(root_handle.clone());
        fhandle.pack(&mut args_buf).unwrap();

        let dirname = crate::protocol::v3::nfs::filename3::new("existingdir");
        dirname.pack(&mut args_buf).unwrap();

        let sattr = crate::protocol::v3::nfs::sattr3 {
            mode: crate::protocol::v3::nfs::set_mode3::SET_MODE(0o755),
            uid: crate::protocol::v3::nfs::set_uid3::SET_UID(0),
            gid: crate::protocol::v3::nfs::set_gid3::SET_GID(0),
            size: crate::protocol::v3::nfs::set_size3::SET_SIZE(0),
            atime: crate::protocol::v3::nfs::set_atime::SET_TO_CLIENT_TIME(
                crate::protocol::v3::nfs::nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                },
            ),
            mtime: crate::protocol::v3::nfs::set_mtime::SET_TO_CLIENT_TIME(
                crate::protocol::v3::nfs::nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                },
            ),
        };
        sattr.pack(&mut args_buf).unwrap();

        // Call MKDIR
        let result = handle_mkdir(12345, &args_buf, &fs, &Credentials::root()).await;
        assert!(result.is_ok(), "MKDIR should return response (not crash)");

        // TODO: Parse response and verify status is NFS3ERR_EXIST

        // Cleanup
        fs::remove_dir_all(&test_dir).unwrap();
    }

    /// MKDIR3args for `name` in the directory `dir` names, with `sattr`.
    /// What the filesystem refuses the caller that makes the object with
    /// is answered by its error: each errno the creating call can answer,
    /// from a backend made to fail with it, gets the status nfsd gives it
    /// (`nfserrno`, fs/nfsd/vfs.c), whatever the error's words; and a
    /// handle that names no directory is NFS3ERR_NOTDIR before the
    /// backend is asked.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_mkdir_with_is_answered_by_its_error() {
        use crate::fsal::Filesystem;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::sattr3;

        let temp = tempfile::TempDir::new().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let file = crate::fsal::name::checked_lookup("file");
        let file = fs.lookup(&root, &file).await.unwrap();
        let fs = FaultyBackend::new(fs);
        let status_of = |reply: &[u8]| i32::from_be_bytes(reply[24..28].try_into().unwrap());
        // What the filesystem answers the caller that makes the object,
        // and one it has no status of its own for.
        let refusals = [
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::ENAMETOOLONG, nfsstat3::NFS3ERR_NAMETOOLONG),
            (libc::EMLINK, nfsstat3::NFS3ERR_MLINK),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            // By the one mapping, past what a creating call answers: a
            // filesystem that makes no directory here (it was
            // NFS3ERR_IO).
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::ENXIO, nfsstat3::NFS3ERR_NXIO),
        ];
        for (errno, status) in refusals {
            fs.fail_with(Op::Mkdir, errno);
            let args = mkdir_with(&root, "new", sattr3::default());
            let reply = handle_mkdir(1, &args, &fs, &Credentials::root()).await;
            assert_eq!(status_of(&reply.unwrap()), status as i32, "{errno}");
        }
        let args = mkdir_with(&file, "new", sattr3::default());
        let reply = handle_mkdir(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(!temp.path().join("new").exists());

        // A name that is taken, by the backend itself: NFS3ERR_EXIST.
        let fs = fs.into_inner();
        let args = mkdir_with(&root, "file", sattr3::default());
        let reply = handle_mkdir(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_EXIST as i32);
    }

    fn mkdir_with(dir: &[u8], name: &str, sattr: crate::protocol::v3::nfs::sattr3) -> Vec<u8> {
        use xdr_codec::Pack;
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        sattr.pack(&mut buf).unwrap();
        buf
    }

    /// A new directory gets the times it was sent, and the superuser's
    /// owner; a size is dropped, as nfsd drops it from MKDIR.
    #[tokio::test]
    async fn a_new_directory_gets_the_times_it_was_sent_and_no_size() {
        use crate::protocol::v3::nfs::{
            nfstime3, sattr3, set_atime, set_gid3, set_mode3, set_mtime, set_size3, set_uid3,
        };
        use std::os::unix::fs::MetadataExt;

        let temp = tempfile::TempDir::new().unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let sent = sattr3 {
            mode: set_mode3::SET_MODE(0o750),
            uid: set_uid3::SET_UID(1234),
            gid: set_gid3::SET_GID(4321),
            size: set_size3::SET_SIZE(7),
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 21,
                nseconds: 22,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 23,
                nseconds: 24,
            }),
        };

        let args = mkdir_with(&fs.root_file_handle(), "made", sent);
        let reply = handle_mkdir(1, &args, &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK");
        let meta = fs::metadata(temp.path().join("made")).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o750);
        assert_eq!((meta.uid(), meta.gid()), (1234, 4321));
        assert_eq!((meta.atime(), meta.atime_nsec()), (21, 22));
        assert_eq!((meta.mtime(), meta.mtime_nsec()), (23, 24));
    }
}
