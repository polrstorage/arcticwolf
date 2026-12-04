// NFS RENAME Procedure (14)
//
// Rename a file or directory

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS RENAME request
///
/// Renames or moves a file/directory from one location to another.
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized RENAME3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with RENAME3res
pub async fn handle_rename(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS RENAME: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_rename3args(args_data)?;

    debug!(
        "  from: dir {} bytes, name {}",
        args.from_dir.0.len(),
        args.from_name
    );
    debug!(
        "  to: dir {} bytes, name {}",
        args.to_dir.0.len(),
        args.to_name
    );

    // The name first, before the handle is looked at.
    let from_name = match super::error::entry_name(&args.from_name, super::error::NameIn::Rename) {
        Ok(name) => name,
        Err(status) => {
            debug!("RENAME refused the name: {:?}", status);
            return create_rename_response(xid, status, None, None);
        }
    };

    // The name first, before the handle is looked at.
    let to_name = match super::error::entry_name(&args.to_name, super::error::NameIn::Rename) {
        Ok(name) => name,
        Err(status) => {
            debug!("RENAME refused the name: {:?}", status);
            return create_rename_response(xid, status, None, None);
        }
    };

    // Both handles have to name directories, and both are written: a
    // directory, in an export that is not read-only, with write + search
    // permission on it, asked in that order of the source and then of the
    // target, as nfsd verifies one handle and then the other
    // (`nfsd_rename` in vfs.c). POSIX rename(2) writes both directories,
    // so a read-only source export rejects the operation even when the
    // target export would accept the write. Then comes the sticky-bit
    // ownership rule on the source entry and on the target entry it would
    // replace — the backend's rename(2) runs as the daemon and would
    // otherwise overwrite it regardless of its owner.
    let from_attrs = match super::access_check::require(
        filesystem,
        &args.from_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        super::perm::WRITE | super::perm::EXEC,
    )
    .await
    {
        Ok(attrs) => attrs,
        Err(status) => {
            debug!("RENAME denied on source dir: {:?}", status);
            return create_rename_response(xid, status, None, None);
        }
    };
    let to_attrs = if args.from_dir.0 == args.to_dir.0 {
        from_attrs.clone()
    } else {
        match super::access_check::require(
            filesystem,
            &args.to_dir.0,
            cred,
            Requires::Directory,
            ReadOnly::Refuses,
            super::perm::WRITE | super::perm::EXEC,
        )
        .await
        {
            Ok(attrs) => attrs,
            Err(status) => {
                debug!("RENAME denied on target dir: {:?}", status);
                return create_rename_response(xid, status, None, None);
            }
        }
    };
    // Two exports: NFS3ERR_XDEV, after both handles are verified and
    // before anything about the entries, as `nfsd_rename` answers it.
    // The handles say their exports; nothing is asked of the kernel.
    if filesystem.export_for_handle(&args.from_dir.0)
        != filesystem.export_for_handle(&args.to_dir.0)
    {
        debug!("RENAME refused: the two directories are of two exports");
        return create_rename_response(xid, nfsstat3::NFS3ERR_XDEV, None, None);
    }
    // The entry moved, looked up once, and only where the sticky rule or
    // the check on a directory moved to another parent needs it.
    let who = super::access_check::identity_for(filesystem, &args.from_dir.0, cred);
    let source = if super::access_check::sticky_needs_entry(&from_attrs, &who)
        || super::access_check::moved_needs_entry(&from_attrs, &to_attrs, &who)
    {
        super::access_check::entry_attrs(filesystem, &args.from_dir.0, &from_name).await
    } else {
        None
    };
    if let Err(status) = super::access_check::sticky_rule(&from_attrs, source.as_ref(), &who) {
        debug!("RENAME denied by sticky bit on the source entry");
        return create_rename_response(xid, status, None, None);
    }
    if let Err(status) =
        super::access_check::check_sticky(filesystem, &args.to_dir.0, &to_attrs, &to_name, cred)
            .await
    {
        debug!("RENAME denied by sticky bit on the target entry");
        return create_rename_response(xid, status, None, None);
    }
    // Then write permission on a directory moved to another parent, whose
    // `..` changes, as `vfs_rename` asks it after the checks above
    // (`access_check::check_moved_directory`, which says when and why).
    let from = super::access_check::RenameEnd {
        dir: &args.from_dir.0,
        attrs: &from_attrs,
        name: &from_name,
    };
    let to = super::access_check::RenameEnd {
        dir: &args.to_dir.0,
        attrs: &to_attrs,
        name: &to_name,
    };
    if let Err(status) =
        super::access_check::check_moved_directory(filesystem, from, to, source.as_ref(), &who)
            .await
    {
        debug!("RENAME denied: the directory moved is not writable");
        return create_rename_response(xid, status, None, None);
    }

    // Perform rename operation
    match filesystem
        .rename(&args.from_dir.0, &from_name, &args.to_dir.0, &to_name)
        .await
    {
        Ok(done) => {
            debug!("RENAME OK: {} -> {}", args.from_name, args.to_name);

            // Get source directory attributes after operation
            let fromdir_after = match filesystem.getattr(&args.from_dir.0).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get source dir attributes after rename: {}", e);
                    None
                }
            };

            // Get target directory attributes after operation
            let todir_after = if args.from_dir.0 == args.to_dir.0 {
                fromdir_after // Same directory (Copy type)
            } else {
                match filesystem.getattr(&args.to_dir.0).await {
                    Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                    Err(e) => {
                        warn!("Failed to get target dir attributes after rename: {}", e);
                        None
                    }
                }
            };

            create_rename_response(xid, super::durable_ok(&done), fromdir_after, todir_after)
        }
        Err(e) => {
            warn!("RENAME failed for {}: {}", args.from_name, e);

            // Determine appropriate error code
            let error_string = e.to_string();
            let status = if error_string.contains("not found") || error_string.contains("No such") {
                nfsstat3::NFS3ERR_NOENT
            } else if error_string.contains("already exists")
                || error_string.contains("File exists")
            {
                nfsstat3::NFS3ERR_EXIST
            } else if error_string.contains("permission") || error_string.contains("Permission") {
                nfsstat3::NFS3ERR_ACCES
            } else if error_string.contains("not a directory")
                || error_string.contains("Not a directory")
            {
                nfsstat3::NFS3ERR_NOTDIR
            } else if error_string.contains("is a directory")
                || error_string.contains("Is a directory")
            {
                nfsstat3::NFS3ERR_ISDIR
            } else if error_string.contains("not empty")
                || error_string.contains("Directory not empty")
            {
                nfsstat3::NFS3ERR_NOTEMPTY
            } else if error_string.contains("cross-device")
                || error_string.contains("Invalid cross-device")
            {
                nfsstat3::NFS3ERR_XDEV
            } else {
                // Try to get std::io::Error from anyhow::Error
                if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                    match io_err.kind() {
                        std::io::ErrorKind::NotFound => nfsstat3::NFS3ERR_NOENT,
                        std::io::ErrorKind::AlreadyExists => nfsstat3::NFS3ERR_EXIST,
                        std::io::ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
                        _ => nfsstat3::NFS3ERR_IO,
                    }
                } else {
                    nfsstat3::NFS3ERR_IO
                }
            };
            // A name too long for the filesystem is NAMETOOLONG, whatever
            // the message says.
            let status = super::error::not_synced_status(&e).unwrap_or(status);
            let status = super::error::too_long(&e).unwrap_or(status);

            // Try to get current directory attributes for wcc_data
            let fromdir_after = filesystem
                .getattr(&args.from_dir.0)
                .await
                .ok()
                .map(|attr| NfsMessage::fsal_to_fattr3(&attr));
            let todir_after = if args.from_dir.0 == args.to_dir.0 {
                fromdir_after // Copy type
            } else {
                filesystem
                    .getattr(&args.to_dir.0)
                    .await
                    .ok()
                    .map(|attr| NfsMessage::fsal_to_fattr3(&attr))
            };

            create_rename_response(xid, status, fromdir_after, todir_after)
        }
    }
}

/// Create RENAME response
fn create_rename_response(
    xid: u32,
    status: nfsstat3,
    fromdir_attr: Option<crate::protocol::v3::nfs::fattr3>,
    todir_attr: Option<crate::protocol::v3::nfs::fattr3>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    // 2. wcc_data for source directory (fromdir_wcc)
    // wcc_data = pre_op_attr + post_op_attr

    // 2.1 pre_op_attr (before the operation) - we don't track this, so send FALSE
    false.pack(&mut buf)?;

    // 2.2 post_op_attr (after the operation)
    match &fromdir_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    // 3. wcc_data for target directory (todir_wcc)
    // wcc_data = pre_op_attr + post_op_attr

    // 3.1 pre_op_attr (before the operation) - we don't track this, so send FALSE
    false.pack(&mut buf)?;

    // 3.2 post_op_attr (after the operation)
    match &todir_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    let res_data = BytesMut::from(&buf[..]);

    debug!(
        "RENAME response: status={:?}, response size: {} bytes",
        status,
        res_data.len()
    );

    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use std::fs;
    use std::io::Write;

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
        // rename(2) to answer, not this check. (Its status is the one the
        // handler gives rename(2)'s errors, NFS3ERR_IO today, upstream
        // issue #28.)
        let args = rename_between(&a, "theirs", &b, "plain");
        let refused = status(args, user.clone()).await;
        assert!(refused != ok && refused != acces, "{refused}");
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

    /// Where this server's order is not nfsd's, today's answers, each with
    /// nfsd's (`access_check::check_moved_directory` says why):
    ///
    /// - onto the source's own parent: the backend's answer, as before
    ///   the check, NFS3ERR_IO today (issue #28; nfsd: NFS3ERR_NOTEMPTY);
    /// - onto a deeper ancestor of the source: NFS3ERR_ACCES (nfsd:
    ///   NFS3ERR_NOTEMPTY);
    /// - into the source's own subtree: NFS3ERR_ACCES (nfsd:
    ///   NFS3ERR_INVAL);
    /// - an immutable source, or an append-only target directory:
    ///   NFS3ERR_ACCES for a source the caller may not write (nfsd:
    ///   NFS3ERR_PERM, from `may_delete`).
    #[tokio::test]
    async fn where_the_order_is_not_nfsds() {
        if !running_as_root() {
            eprintln!("skipping: needs root to chown to another uid");
            return;
        }
        let temp = tempfile::TempDir::new().unwrap();
        let top = temp.path();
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
        let acces = nfsstat3::NFS3ERR_ACCES as i32;

        // Onto its own parent, `mid`, from `up`: the backend's rename(2)
        // answers ENOTEMPTY, which the handler answers NFS3ERR_IO, as it
        // answers rename(2)'s errors by their words (issue #28): what it
        // answered before this check; not the check's ACCES. (Not
        // asserted as IO: that would mark the RFC's IO cell of RENAME
        // tested by an answer that is wrong.)
        let onto_parent = status(rename_between(&mid, "theirs", &up, "mid")).await;
        assert!(onto_parent != acces && onto_parent != nfsstat3::NFS3_OK as i32);
        assert!(top.join("up/mid/theirs").is_dir());
        // Onto `up`, a deeper ancestor: ACCES.
        let onto_ancestor = status(rename_between(&mid, "theirs", &root, "up")).await;
        assert_eq!(onto_ancestor, acces);
        // Into its own subtree: ACCES.
        let into_subtree = status(rename_between(&mid, "theirs", &sub, "moved")).await;
        assert_eq!(into_subtree, acces);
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
        assert_eq!(immutable, acces);
        made(&top.join("elsewhere/target"), Some(0o777), 1000);
        let target = top.join("elsewhere/target");
        assert!(set_flags(&target, FS_APPEND_FL));
        let elsewhere = at("elsewhere").await;
        let append_only = status(rename_between(&mid, "theirs", &elsewhere, "target")).await;
        assert!(set_flags(&target, 0));
        assert_eq!(append_only, acces);
        assert!(theirs.is_dir());
    }

    /// The check looks up only what it needs, counted by the objects the
    /// backend takes hold of for one RENAME: an unsquashed root's move of
    /// a directory to another parent looks nothing up for the check; the
    /// target is looked at only for a directory the caller may not write
    /// (a writable one moved onto an empty directory costs what one moved
    /// to a free name does); and in a sticky parent the entry moved is
    /// looked up once for the sticky rule and the check together (it costs
    /// what the same move from a parent that is not sticky does).
    #[tokio::test]
    async fn the_check_looks_up_only_what_it_needs() {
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
        assert!(by_root < by_user, "root {by_root}, user {by_user}");
        let free = cost(&plain, "free", "free-2", &user).await;
        let onto = cost(&plain, "onto", "empty", &user).await;
        assert_eq!(onto, free, "onto an empty directory, to a free name");
        let from_sticky = cost(&sticky, "from-sticky", "s", &user).await;
        let from_plain = cost(&plain, "from-plain", "p", &user).await;
        assert_eq!(
            from_sticky, from_plain,
            "from a sticky parent, from another"
        );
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
