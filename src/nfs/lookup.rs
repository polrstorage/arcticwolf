// NFS LOOKUP Procedure (Procedure 3)
//
// Looks up a filename in a directory and returns its file handle

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::{Boundary, NfsBackend, Requires, Want};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS LOOKUP procedure (procedure 3)
///
/// Looks up a filename in a directory and returns the file handle and attributes
/// for the named entry.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized LOOKUP3args (directory handle + filename)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with file handle and attributes
pub async fn handle_lookup(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS LOOKUP called (xid={})", xid);

    // Deserialize arguments (directory handle + filename)
    let args = NfsMessage::deserialize_lookup3args(args_data)?;

    let name = &args.name;

    debug!(
        "LOOKUP: dir_handle={} bytes, name={}",
        args.what_dir.0.len(),
        name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::lookup_name(name) {
        Ok(name) => name,
        Err(status) => {
            debug!("LOOKUP refused the name: {:?}", status);
            let res_data = NfsMessage::create_lookup_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // A directory, and search permission on it (POSIX: x bit): judged by
    // the backend on the directory it looks in, in the same call, which
    // answers the attributes of the object reached and of the directory.
    let gate = super::access_check::gate(
        filesystem,
        &args.what_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Serves,
        Want::Bits(super::perm::EXEC),
    );
    let checked = match filesystem
        .lookup_checked(&args.what_dir.0, gate, &name)
        .await
    {
        Ok(checked) => checked,
        Err(stopped) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("LOOKUP denied: {:?}", status);
            let res_data = NfsMessage::create_lookup_error_response(status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // `..` of the export root is the root itself: NFSv3's convention, as
    // nfsd's LOOKUP of `..` at an export root answers. The backend says
    // only that it is the root (`Boundary::ExportRoot`); the answer is
    // this protocol's, with the root's attributes as the gate read them,
    // for the object and for the directory.
    let (file_handle, obj_attrs, dir_attrs) = match checked.done {
        Ok(found) => found,
        Err(e) if crate::fsal::boundary(&e) == Some(Boundary::ExportRoot) => (
            args.what_dir.0.clone(),
            checked.attrs.clone(),
            Some(checked.attrs),
        ),
        Err(e) => {
            debug!("LOOKUP failed: {}", e);
            let res_data = NfsMessage::create_lookup_error_response(look_status(&e))?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    debug!(
        "LOOKUP success: {:?} -> handle, type={:?}, size={}",
        name, obj_attrs.ftype, obj_attrs.size
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_obj_attrs = NfsMessage::fsal_to_fattr3(&obj_attrs);
    let nfs_dir_attrs = dir_attrs.map(|attrs| NfsMessage::fsal_to_fattr3(&attrs));

    // Wrap file_handle in fhandle3 (newtype wrapper)
    use crate::protocol::v3::nfs::fhandle3;
    let nfs_handle = fhandle3(file_handle);

    // Create LOOKUP response manually with post_op_attr format
    use xdr_codec::Pack;
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. file handle (fhandle3)
    nfs_handle.pack(&mut buf)?;

    // 3. post_op_attr (obj_attributes)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    nfs_obj_attrs.pack(&mut buf)?;

    // 4. post_op_attr (dir_attributes)
    match nfs_dir_attrs {
        Some(attrs) => {
            true.pack(&mut buf)?; // attributes_follow = TRUE
            attrs.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?; // attributes_follow = FALSE
        }
    }

    let res_data = BytesMut::from(&buf[..]);

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

/// The status of a LOOKUP whose look at the name, in a directory held and
/// searched, failed with `e`: by the type of the error and the OS error
/// in it, never by its words.
///
/// - What the export does not let a client reach
///   ([`Boundary`]): NFS3ERR_ACCES, the RFC's status for a LOOKUP the
///   server refuses:
///   - a name across a mount point. RFC 1813 3.3.3 says a server "will
///     not allow a LOOKUP operation to cross a mountpoint" and answers
///     with the directory under the mount point, as nfsd does without
///     `crossmnt`; a process cannot open the directory a mount covers, so
///     this server refuses instead;
///   - `..` of a directory that is not under the export root (it was moved
///     out, or is deeper than the walk up goes). nfsd without
///     `subtree_check` gives the real parent, outside the export; this
///     server does not let a client climb out.
/// - A handle that reaches no object: [`handle_status`].
/// - Any other: the status of the OS error ([`os_error_status`]), as nfsd
///   answers `nfserrno` of what the lookup gave it (`nfsd_lookup_dentry`,
///   fs/nfsd/vfs.c): ENOENT NFS3ERR_NOENT, which a client keeps as the
///   name's absence and nothing else may be answered with; ENAMETOOLONG
///   NFS3ERR_NAMETOOLONG; EACCES NFS3ERR_ACCES (a security module: the
///   caller's permission is judged before the look); ENOMEM
///   NFS3ERR_JUKEBOX, which the client asks again; EIO NFS3ERR_IO.
///   NFS3ERR_IO for a failure with no OS error in it.
///
/// [`handle_status`]: super::error::handle_status
/// [`os_error_status`]: super::error::os_error_status
fn look_status(e: &anyhow::Error) -> nfsstat3 {
    if crate::fsal::boundary(e).is_some() {
        return nfsstat3::NFS3ERR_ACCES;
    }
    super::error::handle_status(e)
        .or_else(|| super::error::os_error_status(e))
        .unwrap_or(nfsstat3::NFS3ERR_IO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use std::fs;
    use tempfile::TempDir;

    /// A name of 255 bytes is looked up; one of 256 bytes, or of a
    /// mebibyte, is NFS3ERR_NAMETOOLONG with no directory attributes and
    /// nothing after them, refused from the length the request claims
    /// (`crate::protocol::v3::filename`).
    #[tokio::test]
    async fn a_name_of_256_bytes_is_nametoolong() {
        let temp_dir = TempDir::new().unwrap();
        fs::write(temp_dir.path().join("l".repeat(255)), b"x").unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        for (length, wanted) in [
            (255, nfsstat3::NFS3_OK),
            (256, nfsstat3::NFS3ERR_NAMETOOLONG),
            (1 << 20, nfsstat3::NFS3ERR_NAMETOOLONG),
        ] {
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&root, None, &mut args).unwrap();
            let name = "l".repeat(length);
            xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut args).unwrap();
            let reply = handle_lookup(1, &args, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
            assert_eq!(status, wanted as i32, "{length}");
            if wanted != nfsstat3::NFS3_OK {
                assert_eq!(&reply[28..], &[0, 0, 0, 0], "{length}");
            }
        }
    }

    /// A name of 256 bytes that is no UTF-8, or holds a `/` or a NUL, is
    /// NFS3ERR_NAMETOOLONG all the same: its length is told first, and
    /// its bytes are not looked at (`crate::protocol::v3::filename`).
    /// Within the bound a `/` or a NUL is ACCES, and a name that is no
    /// UTF-8 is a name: looked up, NFS3ERR_NOENT when there is none, its
    /// entry when there is (nfsd decodes it as it is,
    /// `svcxdr_decode_filename3`).
    #[tokio::test]
    async fn a_long_name_of_any_bytes_is_nametoolong() {
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let sent = |name: &[u8]| {
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&root, None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(name, None, &mut args).unwrap();
            args
        };
        let status_of = |reply: &[u8]| i32::from_be_bytes(reply[24..28].try_into().unwrap());
        for byte in [0xFF, b'/', 0] {
            let reply = handle_lookup(1, &sent(&[byte; 256]), fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(
                status_of(&reply),
                nfsstat3::NFS3ERR_NAMETOOLONG as i32,
                "{byte}"
            );
        }
        let missing = handle_lookup(1, &sent(&[0xFF; 4]), fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&missing), nfsstat3::NFS3ERR_NOENT as i32);
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::OsStr::from_bytes(&[0xFF; 4]);
            std::fs::write(temp_dir.path().join(name), b"x").unwrap();
        }
        let found = handle_lookup(1, &sent(&[0xFF; 4]), fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&found), nfsstat3::NFS3_OK as i32);
        for name in [&b"a/b"[..], &b"a\0b"[..]] {
            let reply = handle_lookup(1, &sent(name), fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(
                status_of(&reply),
                nfsstat3::NFS3ERR_ACCES as i32,
                "{name:?}"
            );
        }
    }

    /// A name within the bound that the filesystem finds too long (an
    /// export whose limit is under 255 bytes: `ENAMETOOLONG` from the
    /// backend) is NFS3ERR_NAMETOOLONG too, as the filesystem says it.
    #[tokio::test]
    async fn a_name_the_filesystem_finds_too_long_is_nametoolong() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        backend.fail_with(Op::Lookup, libc::ENAMETOOLONG);
        let mut args = Vec::new();
        xdr_codec::pack_opaque_flex(&backend.inner().root_file_handle(), None, &mut args).unwrap();
        xdr_codec::pack_opaque_flex(&[b'l'; 200], None, &mut args).unwrap();
        let reply = handle_lookup(1, &args, &backend, &Credentials::root())
            .await
            .unwrap();
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_NAMETOOLONG as i32);
    }

    #[tokio::test]
    async fn test_lookup_existing_file() {
        // Create temp filesystem with a test file
        let temp_dir = TempDir::new().unwrap();
        let test_file = temp_dir.path().join("testfile.txt");
        fs::write(&test_file, b"hello world").unwrap();

        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize LOOKUP3args
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::Pack;

        let args = LOOKUP3args {
            what_dir: fhandle3(root_handle.clone()),
            name: filename3::new("testfile.txt"),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call LOOKUP
        let result = handle_lookup(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "LOOKUP should succeed for existing file");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    #[tokio::test]
    async fn test_lookup_nonexistent_file() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize LOOKUP3args for non-existent file
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::Pack;

        let args = LOOKUP3args {
            what_dir: fhandle3(root_handle.clone()),
            name: filename3::new("nonexistent.txt"),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call LOOKUP
        let result = handle_lookup(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "LOOKUP should return error response (not panic)"
        );
    }

    /// A tmpfs mounted at a path, unmounted when this is dropped: on a
    /// panic too.
    struct Tmpfs(std::ffi::CString);

    impl Tmpfs {
        fn at(path: &std::path::Path) -> Self {
            let target = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: NUL-terminated strings, and no data.
            let mounted = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            assert_eq!(mounted, 0, "{}", std::io::Error::last_os_error());
            Self(target)
        }
    }

    impl Drop for Tmpfs {
        fn drop(&mut self) {
            // SAFETY: a NUL-terminated string.
            unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
        }
    }

    /// A caller without search permission on the directory is refused
    /// the LOOKUP of a name in it: ACCES (POSIX: x on the directory).
    #[tokio::test]
    async fn a_caller_who_may_not_search_the_directory_is_refused() {
        use crate::fsal::Filesystem;
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::new().unwrap();
        fs::create_dir(base.path().join("closed")).unwrap();
        fs::write(base.path().join("closed/entry"), b"").unwrap();
        fs::set_permissions(
            base.path().join("closed"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let config = BackendConfig::Local {
            path: base.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let closed = fs
            .lookup(&root, &crate::fsal::name::checked_lookup("closed"))
            .await
            .unwrap();
        let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(base.path()).unwrap());
        let stranger = Credentials::sys(owner + 1000, 4242);
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::{Pack, Unpack};
        let args = LOOKUP3args {
            what_dir: fhandle3(closed),
            name: filename3::new("entry"),
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();
        let reply = handle_lookup(1, &args_buf, fs.as_ref(), &stranger)
            .await
            .unwrap();
        let mut status = std::io::Cursor::new(&reply[24..28]);
        assert_eq!(
            nfsstat3::unpack(&mut status).unwrap().0,
            nfsstat3::NFS3ERR_ACCES
        );
    }

    /// The status of LOOKUP of `name` in `dir`.
    async fn lookup_status(fs: &crate::fsal::LocalFilesystem, dir: &[u8], name: &str) -> nfsstat3 {
        use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
        use xdr_codec::{Pack, Unpack};
        let args = LOOKUP3args {
            what_dir: fhandle3(dir.to_vec()),
            name: filename3::new(name),
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();
        let reply = handle_lookup(1, &args_buf, fs, &Credentials::root())
            .await
            .unwrap();
        let mut status = std::io::Cursor::new(&reply[24..28]);
        nfsstat3::unpack(&mut status).unwrap().0
    }

    /// What the export does not let a client reach is ACCES: a name across
    /// a mount point (RFC 1813 3.3.3), and `..` of a directory that was
    /// moved out of the export. What stays inside answers as it did.
    #[tokio::test]
    async fn what_the_export_does_not_reach_is_acces() {
        use crate::fsal::Filesystem;
        let base = TempDir::new().unwrap();
        let export = base.path().join("export");
        fs::create_dir_all(export.join("mnt")).unwrap();
        fs::create_dir_all(export.join("dir")).unwrap();
        let mounted = Tmpfs::at(&export.join("mnt"));
        let config = BackendConfig::Local {
            path: export.clone(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        let dir = fs
            .lookup(&root, &crate::fsal::name::checked_lookup("dir"))
            .await
            .unwrap();

        let across = lookup_status(&fs, &root, "mnt").await;
        drop(mounted);
        assert_eq!(across, nfsstat3::NFS3ERR_ACCES);
        assert_eq!(lookup_status(&fs, &root, "mnt").await, nfsstat3::NFS3_OK);

        assert_eq!(lookup_status(&fs, &dir, "..").await, nfsstat3::NFS3_OK);
        // `..` of the export root is the root itself: NFSv3's convention,
        // this handler's to keep (the backend says only that it is the
        // root).
        {
            use crate::protocol::v3::nfs::{LOOKUP3args, fhandle3, filename3};
            use xdr_codec::Pack;
            let args = LOOKUP3args {
                what_dir: fhandle3(root.clone()),
                name: filename3::new(".."),
            };
            let mut args_buf = Vec::new();
            args.pack(&mut args_buf).unwrap();
            let reply = handle_lookup(1, &args_buf, fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(&reply[24..28], &[0, 0, 0, 0]);
            let length = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
            assert_eq!(&reply[32..32 + length], root.as_slice());
        }
        fs::rename(export.join("dir"), base.path().join("dir")).unwrap();
        assert_eq!(lookup_status(&fs, &dir, ".").await, nfsstat3::NFS3_OK);
        assert_eq!(
            lookup_status(&fs, &dir, "..").await,
            nfsstat3::NFS3ERR_ACCES
        );
    }

    /// The reply's `dir_attributes` are the directory's own, never the
    /// object's in their place, and as the directory is after the look: a
    /// subdirectory made in it once it is held, before the look, is in
    /// the link count answered. They are none only where the `fstat` of
    /// the directory held fails after the look, which no test here can
    /// make happen.
    #[tokio::test]
    async fn the_directorys_attributes_are_its_own_after_the_look() {
        use crate::fsal::Filesystem;
        use crate::fsal::faulty::FaultyBackend;
        use crate::fsal::name::checked_lookup;
        use crate::protocol::v3::nfs::{LOOKUP3args, fattr3, fhandle3, filename3};
        use std::os::unix::fs::MetadataExt;
        use xdr_codec::{Pack, Unpack};

        let temp_dir = TempDir::new().unwrap();
        let path = |name: &str| temp_dir.path().join(name);
        fs::create_dir(path("dir")).unwrap();
        fs::write(path("dir/entry"), b"data").unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let local = config.create_filesystem(1).unwrap();
        let dir = local
            .lookup(&local.root_file_handle(), &checked_lookup("dir"))
            .await
            .unwrap();
        let backend = FaultyBackend::new(*local);
        let mut args = Vec::new();
        LOOKUP3args {
            what_dir: fhandle3(dir),
            name: filename3::new("entry"),
        }
        .pack(&mut args)
        .unwrap();
        // (obj_attributes, dir_attributes) of a reply that is NFS3_OK.
        let answered = |reply: &[u8]| {
            assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK");
            let mut body = std::io::Cursor::new(&reply[28..]);
            let _handle = fhandle3::unpack(&mut body).unwrap();
            let mut attributes = || {
                if u32::unpack(&mut body).unwrap().0 == 1 {
                    Some(fattr3::unpack(&mut body).unwrap().0)
                } else {
                    None
                }
            };
            let (object, dir) = (attributes(), attributes());
            assert_eq!(body.position() as usize, reply.len() - 28);
            (object, dir)
        };
        let ino = |name: &str| fs::symlink_metadata(path(name)).unwrap().ino();

        let reply = handle_lookup(1, &args, &backend, &Credentials::root())
            .await
            .unwrap();
        let (object, attributes) = answered(&reply);
        assert_eq!(object.map(|object| object.fileid), Some(ino("dir/entry")));
        assert_eq!(attributes.map(|dir| dir.fileid), Some(ino("dir")));

        assert_eq!(attributes.map(|dir| dir.nlink), Some(2));

        let made = path("dir/made");
        backend
            .inner()
            .once_held(move || fs::create_dir(&made).unwrap());
        let reply = handle_lookup(2, &args, &backend, &Credentials::root())
            .await
            .unwrap();
        let (object, attributes) = answered(&reply);
        assert_eq!(object.map(|object| object.fileid), Some(ino("dir/entry")));
        let dir = attributes.map(|dir| (dir.fileid, dir.nlink));
        assert_eq!(dir, Some((ino("dir"), 3)));
    }

    /// LOOKUP in what is no directory (a regular file, or a symbolic link,
    /// though it leads to one) is NFS3ERR_NOTDIR: "The caller specified a
    /// non-directory in a directory operation" (RFC 1813 2.6). nfsd
    /// answers the same: `nfsd_mode_check` (fs/nfsd/nfsfh.c), and
    /// `nfsd3_map_status` (nfs3proc.c) for the link. `.` is no exception,
    /// and the entry need not exist.
    #[tokio::test]
    async fn a_lookup_in_what_is_no_directory_is_notdir() {
        use crate::fsal::Filesystem;
        let base = TempDir::new().unwrap();
        fs::write(base.path().join("file"), b"data").unwrap();
        fs::create_dir(base.path().join("dir")).unwrap();
        fs::write(base.path().join("dir/entry"), b"data").unwrap();
        std::os::unix::fs::symlink("dir", base.path().join("link")).unwrap();
        let config = BackendConfig::Local {
            path: base.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root = fs.root_file_handle();
        for (object, wanted) in [
            ("file", nfsstat3::NFS3ERR_NOTDIR),
            ("link", nfsstat3::NFS3ERR_NOTDIR),
            ("dir", nfsstat3::NFS3_OK),
        ] {
            let handle = fs
                .lookup(&root, &crate::fsal::name::checked_lookup(object))
                .await
                .unwrap();
            for name in ["entry", "."] {
                let status = lookup_status(&fs, &handle, name).await;
                assert_eq!(status, wanted, "{name} in {object}");
            }
        }
    }

    /// A look at the name that failed is answered by its error, as nfsd's
    /// `nfserrno` answers it (`nfsd_lookup_dentry`, fs/nfsd/vfs.c),
    /// whatever the words around it; only the name's absence is
    /// NFS3ERR_NOENT. No directory attributes follow.
    #[tokio::test]
    async fn a_look_that_fails_is_answered_by_its_error() {
        use crate::fsal::Unusable;
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let mut args = Vec::new();
        xdr_codec::pack_opaque_flex(&backend.inner().root_file_handle(), None, &mut args).unwrap();
        xdr_codec::pack_opaque_flex(b"entry", None, &mut args).unwrap();
        let answered = async || {
            let reply = handle_lookup(1, &args, &backend, &Credentials::root()).await;
            let reply = reply.unwrap();
            assert_eq!(&reply[28..], &[0, 0, 0, 0]);
            i32::from_be_bytes(reply[24..28].try_into().unwrap())
        };
        for (errno, status) in [
            (libc::ENOENT, nfsstat3::NFS3ERR_NOENT),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::ENOTDIR, nfsstat3::NFS3ERR_NOTDIR),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            (libc::ENFILE, nfsstat3::NFS3ERR_SERVERFAULT),
            (libc::EMFILE, nfsstat3::NFS3ERR_IO),
        ] {
            backend.fail_with(Op::Lookup, errno);
            assert_eq!(answered().await, status as i32, "{errno}");
        }
        for (why, status) in [
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.refuse(Op::Lookup, why);
            assert_eq!(answered().await, status as i32, "{why:?}");
        }
        // Words alone say nothing: neither the name's absence nor more.
        let said = anyhow::anyhow!("File not found, Not a directory, Invalid filename");
        assert_eq!(look_status(&said), nfsstat3::NFS3ERR_IO);
    }

    /// A disk that fails is NFS3ERR_IO ("A hard error (for example, a disk
    /// error)", RFC 1813 2.6), as nfsd's `nfserrno` answers EIO, whether
    /// the directory could not be read or the entry could not be looked
    /// up in it: never NFS3ERR_NOENT, which a client keeps as the name's
    /// absence. No directory attributes follow.
    #[tokio::test]
    async fn a_failing_disk_is_io() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let temp_dir = TempDir::new().unwrap();
        fs::write(temp_dir.path().join("entry"), b"data").unwrap();
        for failing in [Op::LookupChecked, Op::Lookup] {
            let config = BackendConfig::Local {
                path: temp_dir.path().to_path_buf(),
            };
            let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
            let mut args = Vec::new();
            let root = backend.inner().root_file_handle();
            xdr_codec::pack_opaque_flex(&root, None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(b"entry", None, &mut args).unwrap();
            backend.fail_with(failing, libc::EIO);
            let reply = handle_lookup(1, &args, &backend, &Credentials::root())
                .await
                .unwrap();
            let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
            assert_eq!(status, nfsstat3::NFS3ERR_IO as i32, "{failing:?}");
            assert_eq!(&reply[28..], &[0, 0, 0, 0], "{failing:?}");
        }
    }
}
