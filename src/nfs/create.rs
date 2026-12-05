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

    let filename = &args.name;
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

    // A directory, and search permission on it: what nfsd asks before it
    // looks the name up (`nfsd3_create_file`, fs/nfsd/nfs3proc.c:
    // `fh_verify(rqstp, fhp, S_IFDIR, NFSD_MAY_EXEC)`). A read-only export
    // and write permission are asked only of a request that is to make a
    // file (`access_check::may_make_in`): a name that is taken asks
    // nothing more of the directory, so the owner of a file in a directory
    // it cannot write may still CREATE (UNCHECKED) it, which is how a
    // Linux client from 6.10 on opens it with O_CREAT (`echo x >> file`:
    // fs/nfs/dir.c, `nfs_atomic_open_v23`, sends CREATE without a LOOKUP).
    let dir_before = match super::access_check::require(
        filesystem,
        &args.where_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Serves,
        super::perm::EXEC,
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

    let made = make_or_find(
        filesystem,
        &args.where_dir.0,
        &filename,
        how,
        &dir_before,
        cred,
    );
    let file_handle = match made.await {
        Ok(handle) => handle,
        Err(Refused::Before(status)) => {
            let res_data = NfsMessage::create_create_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
        Err(Refused::AfterMaking(status)) => {
            // The file is made: the directory is sent as it is now, as
            // nfsd's reply carries it (`fh_fill_post_attrs` after
            // `vfs_create`, `nfsd3_create_file`).
            let dir_after = filesystem.getattr(&args.where_dir.0).await.ok();
            return failure_with_directory(xid, status, dir_after);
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

/// Why [`make_or_find`] answers no file.
enum Refused {
    /// Nothing was made.
    Before(nfsstat3),
    /// The file was made, and what else it was sent was refused after.
    AfterMaking(nfsstat3),
}

/// The file the request answers with: the one it makes, or the one the
/// name already names, as RFC 1813 section 3.3.8 and nfsd decide by the
/// mode (`nfsd3_create_file`, fs/nfsd/nfs3proc.c):
///
/// - UNCHECKED on a name that is taken answers that object as it is,
///   only a requested size applied to a regular file ([`reuse_existing`]);
/// - GUARDED on a name that is taken is NFS3ERR_EXIST;
/// - EXCLUSIVE on a name that is taken answers the file a request with
///   the same verifier made, and is NFS3ERR_EXIST otherwise (the backend's
///   `create_exclusive` tells which).
///
/// None of the three needs write permission on the directory, nor an
/// export that is not read-only, for a name that is taken: nfsd asks
/// those (`NFSD_MAY_CREATE`) only of a negative dentry. So a request the
/// directory would refuse ([`access_check::may_make_in`]) looks the name
/// up before it is answered with that refusal. A request the directory
/// lets in goes straight to the backend, which refuses a name that is
/// taken (`AlreadyExists`), and then the same rules apply. Either way the
/// answer is the one nfsd gives; only where the lookup happens differs,
/// and the common case, a caller who may write, does not pay for one.
///
/// One case differs from nfsd: EXCLUSIVE on a taken name in a read-only
/// export is NFS3ERR_EXIST even when the file carries the request's
/// verifier (nfsd answers NFS3_OK), because what tells the two apart is
/// the backend's creating call, which is never made in a read-only
/// export. Such a file was made before the export was made read-only, by
/// the request whose retransmit this is.
///
/// [`access_check::may_make_in`]: super::access_check::may_make_in
async fn make_or_find(
    filesystem: &dyn NfsBackend,
    dir: &FileHandle,
    filename: &EntryName,
    how: CreateHow,
    dir_before: &crate::fsal::FileAttributes,
    cred: &Credentials,
) -> Result<Durable<FileHandle>, Refused> {
    if let Err(refused) = super::access_check::may_make_in(filesystem, dir, dir_before, cred) {
        // Any failure of this LOOKUP counts as "the name is free", and the
        // request is answered with the directory's refusal (ACCES or
        // ROFS): not only no such entry, but also a name that is a mount
        // point (no handle crosses one) and a directory handle gone stale
        // since the gate. Neither is a file to answer with, and the
        // refusal is what the caller was owed for making one.
        let found = LookupName::Entry(filename.clone());
        let Ok(existing) = filesystem.lookup(dir, &found).await else {
            debug!("CREATE denied: {:?}", refused);
            return Err(Refused::Before(refused));
        };
        match how {
            CreateHow::Unchecked(sent) => {
                return reuse_existing(filesystem, dir, filename, existing, &sent, cred)
                    .await
                    .map_err(|status| {
                        debug!("CREATE (UNCHECKED) on existing file denied: {:?}", status);
                        Refused::Before(status)
                    });
            }
            CreateHow::Guarded(_) => {
                debug!("CREATE failed: {:?} exists", filename);
                return Err(Refused::Before(nfsstat3::NFS3ERR_EXIST));
            }
            CreateHow::Exclusive(_) if refused == nfsstat3::NFS3ERR_ROFS => {
                debug!("CREATE failed: {:?} exists in a read-only export", filename);
                return Err(Refused::Before(nfsstat3::NFS3ERR_EXIST));
            }
            // The backend tells a retransmit from a collision. It makes
            // the file as the caller, so should the name be removed since
            // the lookup, the filesystem refuses the caller the directory.
            CreateHow::Exclusive(_) => {}
        }
    }

    // The backend makes the new object as the caller: it is the caller's
    // from the moment it exists, and the filesystem's own rules are
    // applied to the caller, whatever the gate above let through.
    let made_as = super::access_check::caller_for_new(filesystem, dir, cred);
    let created = match how {
        CreateHow::Unchecked(sent) | CreateHow::Guarded(sent) => {
            let mode = super::access_check::mode_for_new(filesystem, dir, dir_before, cred, &sent);
            filesystem.create(dir, filename, mode, &made_as).await
        }
        // EXCLUSIVE stores the verifier in the file's times, so a
        // retransmit with the same verifier finds its file and succeeds.
        CreateHow::Exclusive(verifier) => {
            filesystem
                .create_exclusive(dir, filename, &made_as, verifier)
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
    match created {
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
                    super::access_check::set_on_new(filesystem, handle, sent, cred)
                        .await
                        .map_err(|refused| {
                            let status = refused.status();
                            debug!(
                                "CREATE: the new file's attributes were refused: {:?}",
                                status
                            );
                            Refused::AfterMaking(status)
                        })
                }
                CreateHow::Exclusive(_) => Ok(handle),
            }
        }
        Err(e) if is_exists(&e) => match how {
            CreateHow::Unchecked(sent) => {
                let found = LookupName::Entry(filename.clone());
                let existing = filesystem.lookup(dir, &found).await.map_err(|e| {
                    debug!(
                        "CREATE: {:?} vanished after reporting EEXIST: {}",
                        filename, e
                    );
                    Refused::Before(nfsstat3::NFS3ERR_IO)
                })?;
                reuse_existing(filesystem, dir, filename, existing, &sent, cred)
                    .await
                    .map_err(|status| {
                        debug!("CREATE (UNCHECKED) on existing file denied: {:?}", status);
                        Refused::Before(status)
                    })
            }
            CreateHow::Guarded(_) | CreateHow::Exclusive(_) => {
                debug!("CREATE failed: {:?} exists", filename);
                Err(Refused::Before(nfsstat3::NFS3ERR_EXIST))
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
            Err(Refused::Before(error_status))
        }
    }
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
/// the caller may write (owner override included, as for WRITE) in an
/// export that is not read-only. The directory is asked nothing beyond
/// the search permission that found the name: its `handle` is given.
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
    handle: FileHandle,
    attrs: &SetAttributes,
    cred: &Credentials,
) -> Result<Durable<FileHandle>, nfsstat3> {
    let existing = filesystem
        .getattr(&handle)
        .await
        .map_err(|e| super::error::classify_handle_error(&e))?;
    if existing.ftype != FileType::RegularFile {
        return Ok(Durable::unchanged(handle));
    }
    let mut change = SetAttributes::default();
    if let Some(size) = attrs.size {
        // What a SETATTR of the size asks of the file (`nfsd_setattr`,
        // fs/nfsd/vfs.c: `NFSD_MAY_SATTR | NFSD_MAY_WRITE |
        // NFSD_MAY_OWNER_OVERRIDE`): a read-only export is NFS3ERR_ROFS,
        // then the caller needs write permission, the owner override
        // included. Nothing is asked of the directory.
        super::access_check::require_io(
            filesystem,
            &handle,
            cred,
            Requires::RegularFile,
            ReadOnly::Refuses,
            super::perm::WRITE,
        )
        .await?;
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
        filename3::new(name).pack(&mut buf).unwrap();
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
            name: filename3::new(name),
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

    // ===== A name that is taken, in a directory the caller cannot write =====

    /// A directory `shut` of the export that its files' owner may search
    /// but not write (0555), holding `own`, a file of that owner (0644)
    /// with "old" in it: the caller each test asks as is that owner, the
    /// test process itself or, run as root, uid 2000. Back to 0755 when
    /// the guard is dropped, so the export can be removed.
    struct Shut {
        fs: Box<LocalFilesystem>,
        dir: std::path::PathBuf,
        handle: FileHandle,
        owner: Credentials,
        _export: TempDir,
    }

    impl Drop for Shut {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.dir, PermissionsExt::from_mode(0o755));
        }
    }

    async fn shut_directory() -> Shut {
        use crate::fsal::Filesystem;
        let (fs, export) = open_export();
        let dir = export.path().join("shut");
        fs::create_dir(&dir).unwrap();
        let own = dir.join("own");
        fs::write(&own, b"old").unwrap();
        fs::set_permissions(&own, PermissionsExt::from_mode(0o644)).unwrap();
        let owner = if running_as_root() {
            chown(&dir, 2000, 2000);
            chown(&own, 2000, 2000);
            2000
        } else {
            fs::metadata(&own).unwrap().uid()
        };
        fs::set_permissions(&dir, PermissionsExt::from_mode(0o555)).unwrap();
        let root = fs.root_file_handle();
        let handle = fs.lookup(&root, &LookupName::Entry(name("shut"))).await;
        Shut {
            fs,
            dir,
            handle: handle.unwrap(),
            owner: Credentials::sys(owner, owner),
            _export: export,
        }
    }

    /// `echo x >> own` from a Linux client since 6.10 is a CREATE
    /// (UNCHECKED, no size) of `own` without a LOOKUP before it, and with
    /// O_TRUNC a size of 0 (fs/nfs/dir.c, `nfs_atomic_open_v23` and
    /// `nfs_do_create`). For the owner of `own`, in a directory it cannot
    /// write, both succeed, as with nfsd, which asks the directory for
    /// search permission alone when the name is taken
    /// (`nfsd3_create_file`); the size is the owner's to set; the file
    /// is the same file.
    #[tokio::test]
    async fn the_owner_of_a_file_may_create_it_unchecked_in_a_directory_it_cannot_write() {
        let shut = shut_directory().await;
        let own = shut.dir.join("own");
        let ino = fs::metadata(&own).unwrap().ino();

        let append = unchecked_without_size_args(&shut.handle, "own", 0o644);
        let reply = handle_create(1, &append, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&own).unwrap(), b"old");

        let truncate = create_args(&shut.handle, "own", createhow3::UNCHECKED(sattr(0o600, 0)));
        let reply = handle_create(2, &truncate, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let meta = fs::metadata(&own).unwrap();
        assert_eq!(
            (meta.len(), meta.ino(), meta.mode() & 0o777),
            (0, ino, 0o644)
        );
    }

    /// In the same directory, a name that is free is still a file to make,
    /// and refused, NFS3ERR_ACCES; GUARDED and EXCLUSIVE on the taken name
    /// answer that it exists, as nfsd does, not that the directory is
    /// shut; and nothing is made.
    #[tokio::test]
    async fn in_a_directory_the_caller_cannot_write_only_a_free_name_is_acces() {
        let shut = shut_directory().await;
        let ask = |xid, name: &str, how| {
            let args = create_args(&shut.handle, name, how);
            let (fs, owner) = (shut.fs.as_ref(), shut.owner.clone());
            async move { status_of(&handle_create(xid, &args, fs, &owner).await.unwrap()) }
        };

        let free = ask(1, "new", createhow3::UNCHECKED(sattr(0o644, 0))).await;
        assert_eq!(free, nfsstat3::NFS3ERR_ACCES as i32);
        let free = ask(2, "new", createhow3::EXCLUSIVE(createverf3([1; 8]))).await;
        assert_eq!(free, nfsstat3::NFS3ERR_ACCES as i32);
        let guarded = ask(3, "own", createhow3::GUARDED(sattr(0o644, 0))).await;
        assert_eq!(guarded, nfsstat3::NFS3ERR_EXIST as i32);
        let exclusive = ask(4, "own", createhow3::EXCLUSIVE(createverf3([1; 8]))).await;
        assert_eq!(exclusive, nfsstat3::NFS3ERR_EXIST as i32);

        assert!(!shut.dir.join("new").exists());
        assert_eq!(fs::read(shut.dir.join("own")).unwrap(), b"old");
    }

    /// What refuses a free name in that directory is the handler's gate,
    /// before the backend is asked: a backend that would fail every
    /// create with NFS3ERR_IO is never reached.
    #[tokio::test]
    async fn a_free_name_is_refused_before_the_backend_is_asked() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let shut = shut_directory().await;
        // A second backend of the same export, which knows its handles.
        let local = BackendConfig::Local {
            path: shut._export.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*local.create_filesystem(1).unwrap());
        let (handle, owner) = (&shut.handle, &shut.owner);
        backend.fail(Op::Create, std::io::ErrorKind::Other);
        backend.fail(Op::CreateExclusive, std::io::ErrorKind::Other);
        for how in [
            createhow3::UNCHECKED(sattr(0o644, 0)),
            createhow3::GUARDED(sattr(0o644, 0)),
            createhow3::EXCLUSIVE(createverf3([1; 8])),
        ] {
            let args = create_args(handle, "new", how);
            let reply = handle_create(1, &args, &backend, owner).await;
            assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_ACCES as i32);
        }
    }

    /// A stranger to `own` (0644) in that directory: the taken name lets
    /// it through to the file, and the file decides. Without a size there
    /// is nothing to ask and it succeeds; a size needs write permission on
    /// the file, which it has not: NFS3ERR_ACCES, the file as it was.
    #[tokio::test]
    async fn on_a_taken_name_the_file_decides_a_size_not_the_directory() {
        let shut = shut_directory().await;
        let Credentials::Sys { uid, .. } = shut.owner else {
            unreachable!()
        };
        let stranger = Credentials::sys(uid + 1, uid + 1);

        let append = unchecked_without_size_args(&shut.handle, "own", 0o644);
        let reply = handle_create(1, &append, shut.fs.as_ref(), &stranger).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let truncate = create_args(&shut.handle, "own", createhow3::UNCHECKED(sattr(0o644, 0)));
        let reply = handle_create(2, &truncate, shut.fs.as_ref(), &stranger).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!(fs::read(shut.dir.join("own")).unwrap(), b"old");
    }

    /// The owner truncates its own file though the file is 0444: a size on
    /// a taken name is asked as a SETATTR of the size asks it, with the
    /// owner override (`nfsd_setattr`: `NFSD_MAY_OWNER_OVERRIDE`). Anyone
    /// else is refused, NFS3ERR_ACCES, and the file is as it was.
    #[tokio::test]
    async fn the_owner_truncates_its_read_only_file_and_no_one_else_does() {
        if !running_as_root() {
            eprintln!("skipping: the daemon truncates a 0444 file it does not own");
            return;
        }
        let shut = shut_directory().await;
        let own = shut.dir.join("own");
        fs::set_permissions(&own, PermissionsExt::from_mode(0o444)).unwrap();
        let truncate = create_args(&shut.handle, "own", createhow3::UNCHECKED(sattr(0o644, 0)));

        let stranger = Credentials::sys(2001, 2001);
        let reply = handle_create(1, &truncate, shut.fs.as_ref(), &stranger).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!(fs::read(&own).unwrap(), b"old");

        let reply = handle_create(2, &truncate, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::metadata(&own).unwrap().len(), 0);
    }

    /// A directory the caller may not search hides whether a name is
    /// taken: NFS3ERR_ACCES for a taken name as for a free one (nfsd's
    /// first check, `fh_verify` with `NFSD_MAY_EXEC`).
    #[tokio::test]
    async fn without_search_permission_a_taken_name_is_acces_too() {
        let shut = shut_directory().await;
        fs::set_permissions(&shut.dir, PermissionsExt::from_mode(0o444)).unwrap();
        for (xid, name) in [(1, "own"), (2, "new")] {
            let args = unchecked_without_size_args(&shut.handle, name, 0o644);
            let reply = handle_create(xid, &args, shut.fs.as_ref(), &shut.owner).await;
            assert_eq!(
                status_of(&reply.unwrap()),
                nfsstat3::NFS3ERR_ACCES as i32,
                "{name}"
            );
        }
    }

    /// A retransmit of an EXCLUSIVE create that made its file finds it,
    /// NFS3_OK, though the directory has since been shut to the caller;
    /// another verifier is NFS3ERR_EXIST.
    #[tokio::test]
    async fn an_exclusive_retransmit_finds_its_file_in_a_directory_since_shut() {
        let shut = shut_directory().await;
        fs::set_permissions(&shut.dir, PermissionsExt::from_mode(0o777)).unwrap();
        let verifier = createverf3([3, 1, 4, 1, 5, 9, 2, 6]);
        let args = create_args(&shut.handle, "excl", createhow3::EXCLUSIVE(verifier));
        let reply = handle_create(1, &args, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        fs::set_permissions(&shut.dir, PermissionsExt::from_mode(0o555)).unwrap();

        let reply = handle_create(2, &args, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let other = create_args(
            &shut.handle,
            "excl",
            createhow3::EXCLUSIVE(createverf3([0; 8])),
        );
        let reply = handle_create(3, &other, shut.fs.as_ref(), &shut.owner).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_EXIST as i32);
    }

    /// In a read-only export a taken name is no file to make either: the
    /// export refuses what would change it, a size (NFS3ERR_ROFS, as a
    /// SETATTR of the size), and nothing else. UNCHECKED without a size
    /// answers the file; GUARDED and EXCLUSIVE that it exists; a free name
    /// is NFS3ERR_ROFS.
    #[tokio::test]
    async fn in_a_read_only_export_a_taken_name_is_refused_only_a_size() {
        use crate::config::{DEFAULT_ANON_ID, ExportConfig, Handles, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let export = TempDir::new().unwrap();
        fs::write(export.path().join("file"), b"old").unwrap();
        // A file an EXCLUSIVE create made while the directory was served
        // writable, carrying its verifier.
        let verifier = [2, 7, 1, 8, 2, 8, 1, 8];
        let writable = BackendConfig::Local {
            path: export.path().to_path_buf(),
        };
        let writable = writable.create_filesystem(2).unwrap();
        let made = create_args(
            &writable.root_file_handle(),
            "excl",
            createhow3::EXCLUSIVE(createverf3(verifier)),
        );
        let (local, root_caller) = (writable.as_ref(), Credentials::root());
        let reply = handle_create(1, &made, local, &root_caller).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let router = MultiExportFilesystem::build_from_config(
            &[ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: true,
                squash: Squash::None,
                anonuid: DEFAULT_ANON_ID,
                anongid: DEFAULT_ANON_ID,
                backend: crate::config::BackendConfig::Local {
                    path: export.path().to_path_buf(),
                    handles: Handles::Kernel,
                },
            }],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let ask = |xid, args: Vec<u8>| {
            let router = &router;
            async move {
                let reply = handle_create(xid, &args, router, &Credentials::root()).await;
                status_of(&reply.unwrap())
            }
        };

        let append = unchecked_without_size_args(&root, "file", 0o644);
        assert_eq!(ask(1, append).await, nfsstat3::NFS3_OK as i32);
        let truncate = create_args(&root, "file", createhow3::UNCHECKED(sattr(0o644, 0)));
        assert_eq!(ask(2, truncate).await, nfsstat3::NFS3ERR_ROFS as i32);
        let guarded = create_args(&root, "file", createhow3::GUARDED(sattr(0o644, 0)));
        assert_eq!(ask(3, guarded).await, nfsstat3::NFS3ERR_EXIST as i32);
        let exclusive = create_args(&root, "file", createhow3::EXCLUSIVE(createverf3([0; 8])));
        assert_eq!(ask(4, exclusive).await, nfsstat3::NFS3ERR_EXIST as i32);
        let free = create_args(&root, "new", createhow3::UNCHECKED(sattr(0o644, 0)));
        assert_eq!(ask(5, free).await, nfsstat3::NFS3ERR_ROFS as i32);
        // Its retransmit, now that the export is read-only, is EXIST: what
        // tells it from a collision is the backend's creating call, which
        // a read-only export is not sent (`make_or_find`; nfsd: NFS3_OK).
        let retransmit = createhow3::EXCLUSIVE(createverf3(verifier));
        let retransmit = create_args(&root, "excl", retransmit);
        assert_eq!(ask(6, retransmit).await, nfsstat3::NFS3ERR_EXIST as i32);

        assert_eq!(fs::read(export.path().join("file")).unwrap(), b"old");
        assert!(!export.path().join("new").exists());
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
        filename3::new(name).pack(&mut buf).unwrap();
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
        // The directory's wcc_data after it, which the file made changed:
        // no attributes before, its attributes after (`fileid` at byte 52
        // of the fattr3).
        assert_eq!(&reply[28..36], &[0, 0, 0, 0, 0, 0, 0, 1]);
        let fileid = u64::from_be_bytes(reply[88..96].try_into().unwrap());
        assert_eq!(fileid, fs::metadata(temp_dir.path()).unwrap().ino());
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
