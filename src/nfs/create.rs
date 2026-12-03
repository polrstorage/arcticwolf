// NFS CREATE Procedure (Procedure 8)
//
// Creates a new file

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::{
    Durable, EntryName, FileHandle, FileType, LookupName, NfsBackend, Requires, SetAttributes,
};
use crate::protocol::v3::nfs::{CreateHow, NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS CREATE procedure (procedure 8)
///
/// Creates a new regular file.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized CREATE3args (dir handle + filename + how)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with new file handle
pub async fn handle_create(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS CREATE called (xid={})", xid);
    debug!(
        "CREATE: args_data = {} bytes, hex: {:02x?}",
        args_data.len(),
        args_data
    );

    // Deserialize arguments
    let args = NfsMessage::deserialize_create3args(args_data)?;

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let how = match NfsMessage::create3_how(&args) {
        Ok(how) => how,
        Err(status) => {
            debug!("CREATE refused a value: {:?}", status);
            let res_data = NfsMessage::create_create_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    let filename = &args.name.0;
    debug!(
        "CREATE: dir_handle={} bytes, filename={}",
        args.where_dir.0.len(),
        filename
    );

    // The name first, before the handle is looked at.
    let filename = match super::error::entry_name(filename, super::error::NameIn::Create) {
        Ok(name) => name,
        Err(status) => {
            debug!("CREATE refused the name: {:?}", status);
            let res_data = NfsMessage::create_create_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Creating an entry needs a directory, in an export that is not
    // read-only, and write + search permission on it: asked in that
    // order. The attributes double as the pre-op view for ownership
    // inheritance.
    let dir_before = match super::access_check::require(
        filesystem,
        &args.where_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        super::perm::WRITE | super::perm::EXEC,
    )
    .await
    {
        Ok(attrs) => attrs,
        Err(status) => {
            debug!("CREATE denied: {:?}", status);
            let res_data = NfsMessage::create_create_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // The backend hands the new object to the caller itself, through the
    // descriptor it created it with, so nothing a concurrent rename swaps
    // into the directory meanwhile can be handed over by mistake.
    let owner =
        super::access_check::owner_for_new(filesystem, &args.where_dir.0, &dir_before, cred);
    let created = match how {
        CreateHow::Unchecked(sent) | CreateHow::Guarded(sent) => {
            let mode = super::access_check::mode_for_new(
                filesystem,
                &args.where_dir.0,
                &dir_before,
                cred,
                &sent,
            );
            filesystem
                .create(&args.where_dir.0, &filename, mode, Some(owner))
                .await
        }
        // EXCLUSIVE stores the verifier in the file's times, so a
        // retransmit with the same verifier finds its file and succeeds.
        CreateHow::Exclusive(verifier) => {
            filesystem
                .create_exclusive(&args.where_dir.0, &filename, Some(owner), verifier)
                .await
        }
    };

    // A name that is already taken is NFS3ERR_EXIST for GUARDED and for an
    // EXCLUSIVE create with another verifier; UNCHECKED keeps that file as
    // it is (see `reuse_existing`).
    //
    // Syncs: the backend's create syncs the new file, then the directory
    // (two fsyncs); the rest of what was sent, set after, syncs the file
    // again (a third), which covers the file's first sync but not the
    // directory's. The create cannot know a SETATTR follows: that one
    // fsync too many is on a CREATE sent a size or times, which Linux
    // clients do not send (they set times with a SETATTR of their own).
    let file_handle = match created {
        Ok(handle) => {
            // The rest of what an UNCHECKED or GUARDED create was sent,
            // as nfsd sets it (`access_check::set_on_new`): "A newly
            // created file already has a file size of zero", so a size
            // of 0 is not set again (`nfsd3_create_file`, fs/nfsd/nfs3proc.c).
            // EXCLUSIVE was sent nothing; its times hold the verifier.
            // What the reply is made from is the last change's answer
            // (`set_on_new`).
            match how {
                CreateHow::Unchecked(sent) | CreateHow::Guarded(sent) => {
                    let sent = SetAttributes {
                        size: sent.size.filter(|size| *size != 0),
                        ..sent
                    };
                    match super::access_check::set_on_new(filesystem, handle, sent, cred).await {
                        Ok(set) => set,
                        Err(refused) => {
                            let status = refused.status();
                            debug!(
                                "CREATE: the new file's attributes were refused: {:?}",
                                status
                            );
                            // The file is made: the directory is sent as it
                            // is now, as nfsd's reply carries it
                            // (`fh_fill_post_attrs` after `vfs_create`,
                            // `nfsd3_create_file`).
                            let dir_after = filesystem.getattr(&args.where_dir.0).await.ok();
                            return failure_with_directory(xid, status, dir_after);
                        }
                    }
                }
                CreateHow::Exclusive(_) => handle,
            }
        }
        Err(e) if is_exists(&e) => match how {
            CreateHow::Unchecked(sent) => {
                match reuse_existing(filesystem, &args.where_dir.0, &filename, &sent, cred).await {
                    Ok(handle) => handle,
                    Err(status) => {
                        debug!("CREATE (UNCHECKED) on existing file denied: {:?}", status);
                        let res_data = NfsMessage::create_create_error_response(status)?;
                        return RpcMessage::create_success_reply_with_data(xid, res_data);
                    }
                }
            }
            CreateHow::Guarded(_) | CreateHow::Exclusive(_) => {
                debug!("CREATE failed: {:?} exists", filename);
                let res_data = NfsMessage::create_create_error_response(nfsstat3::NFS3ERR_EXIST)?;
                return RpcMessage::create_success_reply_with_data(xid, res_data);
            }
        },
        Err(e) => {
            debug!("CREATE failed: {}", e);
            let error_status = if e.to_string().contains("not found") {
                nfsstat3::NFS3ERR_NOENT
            } else if e.to_string().contains("Not a directory") {
                nfsstat3::NFS3ERR_NOTDIR
            } else if e.to_string().contains("Permission denied") {
                nfsstat3::NFS3ERR_ACCES
            } else if e.to_string().contains("No space") {
                nfsstat3::NFS3ERR_NOSPC
            } else if e.to_string().contains("Read-only") {
                nfsstat3::NFS3ERR_ROFS
            } else {
                nfsstat3::NFS3ERR_IO
            };
            // What the filesystem answers the caller that makes an object
            // (a name too long, no permission, no room, a quota) is
            // answered by the error, whatever the message says.
            let error_status = super::error::creating_error_status(&e).unwrap_or(error_status);
            let res_data = NfsMessage::create_create_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Get file attributes
    let file_attrs = match filesystem.getattr(&file_handle).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("CREATE: failed to get file attributes: {}", e);
            let error_status = nfsstat3::NFS3ERR_IO;
            let res_data = NfsMessage::create_create_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Get directory attributes after create
    let dir_attrs = match filesystem.getattr(&args.where_dir.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("CREATE: failed to get dir attributes: {}", e);
            let error_status = nfsstat3::NFS3ERR_IO;
            let res_data = NfsMessage::create_create_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    debug!(
        "CREATE success: new file handle {} bytes",
        file_handle.len()
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_file_attrs = NfsMessage::fsal_to_fattr3(&file_attrs);
    let nfs_dir_attrs = NfsMessage::fsal_to_fattr3(&dir_attrs);

    // Create CREATE response
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0), the file and its directory being
    // on stable storage
    (super::durable_ok(&file_handle) as i32).pack(&mut buf)?;

    // 2. CREATE3resok
    // obj: post_op_fh3 (optional file handle)
    true.pack(&mut buf)?; // handle_follows = TRUE

    // file handle (variable-length opaque)
    let handle_len = file_handle.len() as u32;
    handle_len.pack(&mut buf)?;
    buf.extend_from_slice(&file_handle);
    // Add padding
    let padding = (4 - (file_handle.len() % 4)) % 4;
    buf.resize(buf.len() + padding, 0);

    // obj_attributes: post_op_attr (optional attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_file_attrs.pack(&mut buf)?;

    // dir_wcc: wcc_data (directory weak cache consistency)
    // pre_op_attr
    false.pack(&mut buf)?; // pre_op_attr = FALSE

    // post_op_attr
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_dir_attrs.pack(&mut buf)?;

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

/// A CREATE3resfail of `status` whose `dir_wcc` has the directory's
/// attributes after, `dir_after`, when there are any, and none before.
fn failure_with_directory(
    xid: u32,
    status: nfsstat3,
    dir_after: Option<crate::fsal::FileAttributes>,
) -> Result<BytesMut> {
    use crate::protocol::v3::reply::{CreateFailure, WccData, to_rpc_reply};
    let dir_wcc = WccData {
        before: None,
        after: dir_after.map(|attrs| NfsMessage::fsal_to_fattr3(&attrs)),
    };
    to_rpc_reply(xid, &CreateFailure { status, dir_wcc })
}

/// Did the backend refuse `create` because the name is already taken?
fn is_exists(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
}

/// UNCHECKED on a name that already exists (RFC 1813 §3.3.8).
///
/// The file stays as it is, owner and mode included: the sattr3 describes
/// the file the client meant to create, not a chmod of this one. Only a
/// requested size is applied, as knfsd does, and only to a regular file
/// the caller may write (owner override included, as for WRITE).
///
/// A regular file found is synced, then its directory, before the answer,
/// as nfsd commits them for UNCHECKED on a regular file whether or not
/// anything was set (`nfsd3_create_file` goes to `nfsd_create_setattr`:
/// "Callers expect new file metadata to be committed even if the
/// attributes have not changed"): the file may be what an earlier CREATE
/// made, whose sync failed and which was answered so. A SETATTR of nothing
/// changes nothing and syncs the object ([`Filesystem::setattr`]). What is
/// not a regular file nfsd leaves as it is, synced or not
/// (fs/nfsd/nfs3proc.c, `if (!d_is_reg(child)) break;`): so do we, and
/// answer it unchanged ([`Durable::unchanged`]).
///
/// [`Filesystem::setattr`]: crate::fsal::Filesystem::setattr
async fn reuse_existing(
    filesystem: &dyn NfsBackend,
    dir_handle: &FileHandle,
    name: &EntryName,
    attrs: &SetAttributes,
    cred: &Credentials,
) -> Result<Durable<FileHandle>, nfsstat3> {
    let found = LookupName::Entry(name.clone());
    let handle = filesystem.lookup(dir_handle, &found).await.map_err(|e| {
        debug!("CREATE: {:?} vanished after reporting EEXIST: {}", name, e);
        nfsstat3::NFS3ERR_IO
    })?;
    let existing = filesystem
        .getattr(&handle)
        .await
        .map_err(|e| super::error::classify_handle_error(&e))?;
    if existing.ftype != FileType::RegularFile {
        return Ok(Durable::unchanged(handle));
    }
    let mut change = SetAttributes::default();
    if let Some(size) = attrs.size {
        let who = super::access_check::identity_for(filesystem, &handle, cred);
        super::perm::permit_io(&existing, &who, Requires::RegularFile, super::perm::WRITE)?;
        change.size = Some(size);
    }
    // The file, then its directory; the answer is the directory's, the
    // last sync.
    let file = filesystem.setattr(&handle, &change).await.map_err(|e| {
        debug!(
            "CREATE: failed to truncate or sync existing {:?}: {}",
            name, e
        );
        super::error::not_synced_status(&e).unwrap_or(nfsstat3::NFS3ERR_IO)
    })?;
    let directory = filesystem
        .setattr(dir_handle, &SetAttributes::default())
        .await
        .map_err(|e| {
            debug!("CREATE: failed to sync the directory of {:?}: {}", name, e);
            super::error::not_synced_status(&e).unwrap_or(nfsstat3::NFS3ERR_IO)
        })?;
    Ok(file.after(directory).carrying(handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use crate::fsal::local::LocalFilesystem;
    use crate::protocol::v3::nfs::{
        CREATE3args, createhow3, createverf3, fhandle3, filename3, nfstime3, sattr3, set_atime,
        set_gid3, set_mode3, set_mtime, set_size3, set_uid3,
    };
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// A world-writable export root, so non-root callers may create in it.
    fn open_export() -> (Box<LocalFilesystem>, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        fs::set_permissions(temp_dir.path(), PermissionsExt::from_mode(0o777)).unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        (config.create_filesystem(1).unwrap(), temp_dir)
    }

    fn sattr(mode: u32, size: u64) -> sattr3 {
        sattr3 {
            mode: set_mode3::SET_MODE(mode),
            uid: set_uid3::SET_UID(0),
            gid: set_gid3::SET_GID(0),
            size: set_size3::SET_SIZE(size),
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 0,
                nseconds: 0,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 0,
                nseconds: 0,
            }),
        }
    }

    /// CREATE3args for UNCHECKED without a size. xdrgen cannot pack the
    /// `default` arm of `set_size3`, so the DONT_SET_SIZE discriminator
    /// is written by hand.
    fn unchecked_without_size_args(dir: &FileHandle, name: &str, mode: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        fhandle3(dir.clone()).pack(&mut buf).unwrap();
        filename3(name.to_string()).pack(&mut buf).unwrap();
        0i32.pack(&mut buf).unwrap(); // createhow3: UNCHECKED
        set_mode3::SET_MODE(mode).pack(&mut buf).unwrap();
        set_uid3::SET_UID(0).pack(&mut buf).unwrap();
        set_gid3::SET_GID(0).pack(&mut buf).unwrap();
        0i32.pack(&mut buf).unwrap(); // set_size3: DONT_SET_SIZE
        let epoch = nfstime3 {
            seconds: 0,
            nseconds: 0,
        };
        set_atime::SET_TO_CLIENT_TIME(epoch.clone())
            .pack(&mut buf)
            .unwrap();
        set_mtime::SET_TO_CLIENT_TIME(epoch).pack(&mut buf).unwrap();
        buf
    }

    fn create_args(dir: &FileHandle, name: &str, how: createhow3) -> Vec<u8> {
        let args = CREATE3args {
            where_dir: fhandle3(dir.clone()),
            name: filename3(name.to_string()),
            how,
        };
        let mut buf = Vec::new();
        args.pack(&mut buf).unwrap();
        buf
    }

    /// NFS status of a reply: it follows the 24-byte accepted RPC header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    fn running_as_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn chown(path: &std::path::Path, uid: u32, gid: u32) {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, gid) }, 0);
    }

    #[tokio::test]
    async fn test_create_hands_file_to_caller() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let (fs, temp_dir) = open_export();
        let root_handle = fs.root_file_handle();
        let args = create_args(
            &root_handle,
            "mine.txt",
            createhow3::UNCHECKED(sattr(0o644, 0)),
        );

        // LocalFilesystem's registry view never squashes, so uid 1000 stays.
        let reply = handle_create(1, &args, fs.as_ref(), &Credentials::sys(1000, 1001))
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let meta = fs::metadata(temp_dir.path().join("mine.txt")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (1000, 1001));
    }

    #[tokio::test]
    async fn test_create_file() {
        let (fs, temp_dir) = open_export();
        let root_handle = fs.root_file_handle();
        let args = create_args(
            &root_handle,
            "new_file.txt",
            createhow3::UNCHECKED(sattr(0o644, 0)),
        );

        let reply = handle_create(12345, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert!(temp_dir.path().join("new_file.txt").exists());
    }

    #[tokio::test]
    async fn test_create_existing_file_unchecked() {
        let (fs, temp_dir) = open_export();
        let existing = temp_dir.path().join("existing.txt");
        fs::write(&existing, b"old content").unwrap();
        let root_handle = fs.root_file_handle();

        // UNCHECKED on an existing name succeeds and applies the size.
        let args = create_args(
            &root_handle,
            "existing.txt",
            createhow3::UNCHECKED(sattr(0o644, 0)),
        );
        let reply = handle_create(12345, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::metadata(&existing).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_create_unchecked_keeps_owner_and_mode_of_existing_file() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let (fs, temp_dir) = open_export();
        let theirs = temp_dir.path().join("theirs");
        fs::write(&theirs, b"keep").unwrap();
        fs::set_permissions(&theirs, PermissionsExt::from_mode(0o666)).unwrap();
        chown(&theirs, 2000, 2000);
        let root_handle = fs.root_file_handle();

        // A writable file is truncated for uid 1000, but neither the mode
        // from the sattr3 nor the caller's identity are applied to it.
        let args = create_args(
            &root_handle,
            "theirs",
            createhow3::UNCHECKED(sattr(0o600, 0)),
        );
        let reply = handle_create(1, &args, fs.as_ref(), &Credentials::sys(1000, 1000))
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let meta = fs::metadata(&theirs).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (2000, 2000));
        assert_eq!(meta.mode() & 0o777, 0o666);
        assert_eq!(meta.len(), 0);
    }

    #[tokio::test]
    async fn test_create_unchecked_needs_write_to_truncate_existing_file() {
        let (fs, temp_dir) = open_export();
        let theirs = temp_dir.path().join("theirs");
        fs::write(&theirs, b"keep").unwrap();
        fs::set_permissions(&theirs, PermissionsExt::from_mode(0o644)).unwrap();
        let root_handle = fs.root_file_handle();
        // Anyone but the file's owner (the test process) and root.
        let owner = fs::metadata(&theirs).unwrap().uid();
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);

        // Asking for a size needs write permission on the file.
        let args = create_args(
            &root_handle,
            "theirs",
            createhow3::UNCHECKED(sattr(0o644, 0)),
        );
        let reply = handle_create(1, &args, fs.as_ref(), &stranger)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!(fs::read(&theirs).unwrap(), b"keep");
        assert_eq!(fs::metadata(&theirs).unwrap().mode() & 0o777, 0o644);

        // Without a size there is nothing to apply, so it just succeeds.
        let args = unchecked_without_size_args(&root_handle, "theirs", 0o600);
        let reply = handle_create(2, &args, fs.as_ref(), &stranger)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&theirs).unwrap(), b"keep");
        assert_eq!(fs::metadata(&theirs).unwrap().mode() & 0o777, 0o644);
    }

    #[tokio::test]
    async fn test_create_guarded_and_exclusive_refuse_existing_file() {
        let (fs, temp_dir) = open_export();
        let existing = temp_dir.path().join("existing.txt");
        fs::write(&existing, b"old content").unwrap();
        let root_handle = fs.root_file_handle();

        for how in [
            createhow3::GUARDED(sattr(0o644, 0)),
            createhow3::EXCLUSIVE(createverf3([0; 8])),
        ] {
            let args = create_args(&root_handle, "existing.txt", how);
            let reply = handle_create(1, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_EXIST as i32);
            assert_eq!(fs::read(&existing).unwrap(), b"old content");
        }
    }

    #[tokio::test]
    async fn test_create_exclusive_retransmit_is_accepted() {
        let (fs, temp_dir) = open_export();
        let root_handle = fs.root_file_handle();
        // The first attempt creates the file; a retransmit with the same
        // verifier finds it and succeeds again instead of NFS3ERR_EXIST.
        for xid in [1, 2] {
            let verf = createverf3([9, 8, 7, 6, 5, 4, 3, 2]);
            let args = create_args(&root_handle, "excl", createhow3::EXCLUSIVE(verf));
            let reply = handle_create(xid, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "attempt {xid}");
        }
        assert_eq!(fs::metadata(temp_dir.path().join("excl")).unwrap().len(), 0);

        // Another client's verifier is a real collision.
        let args = create_args(
            &root_handle,
            "excl",
            createhow3::EXCLUSIVE(createverf3([0; 8])),
        );
        let reply = handle_create(3, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_EXIST as i32);
    }

    // ===== The rest of the attributes sent =====

    /// CREATE3args for an UNCHECKED (`mode` 0) or GUARDED (1) create with
    /// `sattr`, packed by hand.
    /// What the filesystem refuses the caller that makes the object with
    /// is answered by its error: each errno the creating call can answer,
    /// from a backend made to fail with it, gets the status nfsd gives it
    /// (`nfserrno`, fs/nfsd/vfs.c), whatever the error's words; and a
    /// handle that names no directory is NFS3ERR_NOTDIR before the
    /// backend is asked.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_create_with_is_answered_by_its_error() {
        use crate::fsal::Filesystem;
        use crate::fsal::faulty::{FaultyBackend, Op};

        let (fs, temp_dir) = open_export();
        fs::write(temp_dir.path().join("file"), b"x").unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &LookupName::Entry(name("file"))).await;
        let file = file.unwrap();
        let fs = FaultyBackend::new(*fs);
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
        ];
        let exclusive = || createhow3::EXCLUSIVE(createverf3([5; 8]));
        for (errno, status) in refusals {
            fs.fail_with(Op::Create, errno);
            fs.fail_with(Op::CreateExclusive, errno);
            for (mode, how) in [
                ("UNCHECKED", createhow3::UNCHECKED(sattr(0o644, 0))),
                ("GUARDED", createhow3::GUARDED(sattr(0o644, 0))),
                ("EXCLUSIVE", exclusive()),
            ] {
                let args = create_args(&root, "new", how);
                let reply = handle_create(1, &args, &fs, &Credentials::root()).await;
                assert_eq!(status_of(&reply.unwrap()), status as i32, "{mode} {errno}");
            }
        }
        let args = create_args(&file, "new", exclusive());
        let reply = handle_create(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(!temp_dir.path().join("new").exists());
    }

    fn name(text: &str) -> EntryName {
        crate::fsal::name::checked_entry(text)
    }

    fn create_with(dir: &FileHandle, name: &str, mode: u32, sattr: sattr3) -> Vec<u8> {
        let mut buf = Vec::new();
        fhandle3(dir.clone()).pack(&mut buf).unwrap();
        filename3(name.to_string()).pack(&mut buf).unwrap();
        mode.pack(&mut buf).unwrap();
        sattr.pack(&mut buf).unwrap();
        buf
    }

    /// (atime, mtime) of the file at `path`.
    fn times_of(path: &std::path::Path) -> ((i64, i64), (i64, i64)) {
        let meta = fs::metadata(path).unwrap();
        (
            (meta.atime(), meta.atime_nsec()),
            (meta.mtime(), meta.mtime_nsec()),
        )
    }

    /// A new file gets the rest of what it was sent, as nfsd sets it: the
    /// size and the times; the uid and gid only from the superuser, anyone
    /// else's file is theirs.
    #[tokio::test]
    async fn a_new_file_gets_the_size_and_times_it_was_sent() {
        let (fs, temp_dir) = open_export();
        let root_handle = fs.root_file_handle();
        let sent = sattr3 {
            mode: set_mode3::SET_MODE(0o640),
            uid: set_uid3::SET_UID(0),
            gid: set_gid3::SET_GID(0),
            size: set_size3::SET_SIZE(5),
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 11,
                nseconds: 12,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 13,
                nseconds: 14,
            }),
        };

        for (name, how) in [("unchecked", 0), ("guarded", 1)] {
            let args = create_with(&root_handle, name, how, sent);
            let reply = handle_create(1, &args, fs.as_ref(), &Credentials::sys(2000, 2001))
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{name}");
            let path = temp_dir.path().join(name);
            let meta = fs::metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0o640, "{name}");
            assert_eq!((meta.uid(), meta.gid()), (2000, 2001), "{name}");
            assert_eq!(meta.len(), 5, "{name}");
            assert_eq!(times_of(&path), ((11, 12), (13, 14)), "{name}");
        }

        // The superuser's uid and gid are set.
        let owned = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            uid: set_uid3::SET_UID(1234),
            gid: set_gid3::SET_GID(4321),
            ..Default::default()
        };
        let args = create_with(&root_handle, "given", 1, owned);
        let reply = handle_create(2, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let meta = fs::metadata(temp_dir.path().join("given")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (1234, 4321));
    }

    /// A create that is sent nothing but a mode (what a Linux client
    /// sends) sets nothing after it makes the file: it does not even ask.
    #[tokio::test]
    async fn a_create_sent_only_a_mode_sets_nothing_after() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let (local, temp_dir) = open_export();
        let root_handle = local.root_file_handle();
        let backend = FaultyBackend::new(*local);
        backend.fail(Op::Setattr, std::io::ErrorKind::Other);
        let sent = sattr3 {
            mode: set_mode3::SET_MODE(0o644),
            size: set_size3::SET_SIZE(0),
            ..Default::default()
        };

        let args = create_with(&root_handle, "plain", 1, sent);
        let reply = handle_create(1, &args, &backend, &Credentials::sys(2000, 2000))
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert!(temp_dir.path().join("plain").is_file());

        // With a time it asks, and the backend's failure is the answer;
        // the file stays, as nfsd leaves it.
        let timed = sattr3 {
            mtime: set_mtime::SET_TO_SERVER_TIME,
            ..sent
        };
        let args = create_with(&root_handle, "timed", 1, timed);
        let reply = handle_create(2, &args, &backend, &Credentials::sys(2000, 2000))
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_IO as i32);
        assert!(temp_dir.path().join("timed").is_file());
    }

    /// A value that cannot be stored refuses the create before anything is
    /// made.
    #[tokio::test]
    async fn a_value_that_cannot_be_stored_makes_nothing() {
        let (fs, temp_dir) = open_export();
        let sent = sattr3 {
            mode: set_mode3::SET_MODE(0o644),
            uid: set_uid3::SET_UID(u32::MAX),
            ..Default::default()
        };
        let args = create_with(&fs.root_file_handle(), "never", 0, sent);
        let reply = handle_create(1, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
        assert!(!temp_dir.path().join("never").exists());
    }

    /// A file asked to be group-executable and set-gid, in a set-gid
    /// directory of a group the caller is not in, is made without the
    /// set-gid bit, with the directory's group (`mode_strip_sgid`); a
    /// member, by a supplementary gid, gets it.
    #[tokio::test]
    async fn a_new_file_takes_a_setgid_bit_only_from_a_member_of_the_group() {
        use crate::fsal::Filesystem;
        let (fs, temp_dir) = open_export();
        let dir = temp_dir.path().join("shared");
        fs::create_dir(&dir).unwrap();
        chown(&dir, 0, 4321);
        fs::set_permissions(&dir, PermissionsExt::from_mode(0o2777)).unwrap();
        let shared = fs
            .lookup(
                &fs.root_file_handle(),
                &crate::fsal::name::checked_lookup("shared"),
            )
            .await
            .unwrap();
        let member = Credentials::Sys {
            uid: 2000,
            gid: 2000,
            gids: vec![4321],
        };
        for (name, caller, mode) in [
            ("outsider", Credentials::sys(2000, 2000), 0o0755),
            ("member", member, 0o2755),
        ] {
            let sent = sattr3 {
                mode: set_mode3::SET_MODE(0o2755),
                ..Default::default()
            };
            let reply = handle_create(
                1,
                &create_with(&shared, name, 1, sent),
                fs.as_ref(),
                &caller,
            )
            .await
            .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{name}");
            let meta = fs::metadata(dir.join(name)).unwrap();
            assert_eq!(meta.mode() & 0o7777, mode, "{name}");
            assert_eq!((meta.uid(), meta.gid()), (2000, 4321), "{name}");
        }
    }
}
