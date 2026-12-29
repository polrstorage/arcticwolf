// NFS READLINK Procedure (5) Handler
//
// Reads the content of a symbolic link

use anyhow::{Result, anyhow};
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{LinkText, NfsBackend, Requires, Stopped, Want};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle READLINK procedure
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized READLINK3args
/// * `filesystem` - Filesystem implementation
///
/// # Returns
/// Serialized READLINK3res response
pub async fn handle_readlink(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS READLINK: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_readlink3args(args_data)?;

    debug!("  symlink: {} bytes", args.symlink.0.len());

    // A symbolic link (RFC 1813 §3.3.5), of any export, and no permission
    // on it: §4.4 names none for READLINK, and nfsd asks none
    // (`nfsd_readlink`, fs/nfsd/vfs.c: `fh_verify` with `S_IFLNK` and
    // `NFSD_MAY_NOP`). Judged by the backend on the link it reads, in the
    // same call.
    let gate = super::access_check::gate(
        filesystem,
        &args.symlink.0,
        cred,
        Requires::SymbolicLink,
        ReadOnly::Serves,
        Want::Nothing,
    );
    let read = match filesystem.readlink(&args.symlink.0, gate).await {
        Ok(read) => read,
        Err(stopped) => {
            // Of anything but a link the RFC makes READLINK its example
            // of NFS3ERR_INVAL (§2.6), and the reply has the object's
            // attributes; an object that could not be had is answered as
            // GETATTR of its handle, and there are none.
            let status = super::access_check::stopped_status(&stopped);
            debug!("READLINK denied: {:?}", status);
            let seen = match &stopped {
                Stopped::Refused { seen, .. } => seen.as_ref(),
                Stopped::Failed(_) => None,
            };
            let symlink_attr = seen.map(NfsMessage::fsal_to_fattr3);
            return create_readlink_response(xid, status, symlink_attr, None);
        }
    };

    match read.done {
        Ok((target, after)) => {
            debug!("READLINK OK: target = {}", target);
            if after.is_none() {
                warn!("Failed to get symlink attributes after readlink");
            }
            let symlink_attr = after.as_ref().map(NfsMessage::fsal_to_fattr3);
            create_readlink_response(xid, nfsstat3::NFS3_OK, symlink_attr, Some(target))
        }
        Err(e) => {
            warn!("READLINK failed: {}", e);
            // The link was had, and its attributes with it.
            let symlink_attr = Some(NfsMessage::fsal_to_fattr3(&read.attrs));
            create_readlink_response(xid, read_status(&e), symlink_attr, None)
        }
    }
}

/// The status of a READLINK whose link the backend held and could not
/// read, for `e`: by the type of the error and the OS error in it, never
/// by its words. (A link it could not hold is no failure of the reading:
/// [`stopped_status`](super::access_check::stopped_status).)
///
/// - A handle that reaches no object:
///   [`handle_status`](super::error::handle_status).
/// - Any other: the status of the OS error
///   ([`os_error_status`](super::error::os_error_status)), as nfsd answers
///   `nfserrno` of what `vfs_get_link` gave it (`nfsd_readlink`,
///   fs/nfsd/vfs.c): EACCES NFS3ERR_ACCES, EPERM NFS3ERR_PERM, EINVAL
///   NFS3ERR_INVAL (what is no link), EOPNOTSUPP NFS3ERR_NOTSUPP, ENOMEM
///   NFS3ERR_JUKEBOX, EIO NFS3ERR_IO.
///
/// What it answers otherwise than the one mapping: it takes no name, so
/// what is not found is what the handle names, NFS3ERR_STALE, which RFC
/// 1813 3.3.5 lists, and not NFS3ERR_NOENT, which it does not (nfsd would
/// answer that), as READ, WRITE and COMMIT do; and NFS3ERR_IO for a
/// failure with no OS error in it.
fn read_status(e: &anyhow::Error) -> nfsstat3 {
    match super::error::handle_status(e).or_else(|| super::error::os_error_status(e)) {
        Some(nfsstat3::NFS3ERR_NOENT) => nfsstat3::NFS3ERR_STALE,
        Some(status) => status,
        None => nfsstat3::NFS3ERR_IO,
    }
}

/// Create READLINK3res response
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `status` - NFS status code
/// * `symlink_attr` - Symlink attributes (post_op_attr)
/// * `target` - Symlink target path (only for success case)
fn create_readlink_response(
    xid: u32,
    status: nfsstat3,
    symlink_attr: Option<crate::protocol::v3::nfs::fattr3>,
    target: Option<LinkText>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    // 2. post_op_attr (symlink_attributes)
    match &symlink_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    // 3. For success case, add target path
    if status == nfsstat3::NFS3_OK {
        if let Some(target_path) = target {
            // Pack as nfspath3: the bytes as they are stored
            let target_bytes = target_path.as_bytes();
            (target_bytes.len() as u32).pack(&mut buf)?;
            buf.extend_from_slice(target_bytes);

            // Add padding to 4-byte boundary
            let padding = (4 - (target_bytes.len() % 4)) % 4;
            buf.extend_from_slice(&vec![0u8; padding]);
        } else {
            return Err(anyhow!("Success status but no target provided"));
        }
    }

    let res_data = BytesMut::from(&buf[..]);
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use crate::protocol::v3::nfs::fhandle3;
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// The reply to a READLINK of what `handle` names.
    async fn readlink(backend: &dyn NfsBackend, handle: Vec<u8>) -> BytesMut {
        let mut args = Vec::new();
        fhandle3(handle).pack(&mut args).unwrap();
        handle_readlink(1, &args, backend, &Credentials::root())
            .await
            .unwrap()
    }

    /// The status of the reply to a READLINK of what `handle` names.
    async fn readlink_status(backend: &dyn NfsBackend, handle: Vec<u8>) -> i32 {
        let reply = readlink(backend, handle).await;
        // The status follows the 24-byte accepted RPC header.
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// Only a link is read as one, and anything else is refused before the
    /// reading: the backend here fails to read every link, with an error
    /// that is no "invalid argument". The object's attributes follow the
    /// refusal: its type is there.
    #[tokio::test]
    async fn anything_but_a_link_is_inval_before_it_is_read() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let local =
            LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        let file = local.lookup(&top, &checked_lookup("file")).await.unwrap();
        let link = local.lookup(&top, &checked_lookup("link")).await.unwrap();
        let backend = FaultyBackend::new(local);
        backend.fail(Op::Readlink, std::io::ErrorKind::Other);

        let inval = nfsstat3::NFS3ERR_INVAL as i32;
        // NF3REG and NF3DIR (RFC 1813 2.5).
        for (handle, ftype) in [(file, 1u32), (top, 2)] {
            let reply = readlink(&backend, handle).await;
            assert_eq!(reply[24..28], inval.to_be_bytes());
            assert_eq!(reply[28..32], 1u32.to_be_bytes());
            assert_eq!(reply[32..36], ftype.to_be_bytes());
            // Header (24), status, post_op_attr's flag and fattr3 (84).
            assert_eq!(reply.len(), 116);
        }
        // The link is read, which fails as it was told to.
        let io = nfsstat3::NFS3ERR_IO as i32;
        assert_eq!(readlink_status(&backend, link).await, io);
    }

    /// A link put on the export's disk with a text that is not UTF-8 is
    /// read back byte for byte, as nfsd sends it
    /// (`nfs3svc_encode_readlinkres`): RFC 1813 section 3.3.5, the text
    /// "is not interpreted". Never altered and answered OK.
    #[tokio::test]
    async fn a_text_that_is_not_utf8_is_read_back_as_it_is_stored() {
        use std::os::unix::ffi::OsStrExt;
        let root = TempDir::new().unwrap();
        let texts: [&[u8]; 5] = [
            b"caf\xe9",
            b"\x83e\x83X\x83g",
            b"\xff",
            &[0xe9; 255],
            b"a\nb\x1b[7mc/\xc3",
        ];
        let local =
            LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        for (i, text) in texts.into_iter().enumerate() {
            let name = format!("link{i}");
            let text_os = std::ffi::OsStr::from_bytes(text);
            std::os::unix::fs::symlink(text_os, root.path().join(&name)).unwrap();
            let link = local.lookup(&top, &checked_lookup(&name)).await.unwrap();
            let mut args = Vec::new();
            fhandle3(link).pack(&mut args).unwrap();
            let reply = handle_readlink(1, &args, &local, &Credentials::root())
                .await
                .unwrap();
            // Header (24), status, post_op_attr's flag and fattr3 (84),
            // then the text's length and its bytes, padded.
            assert_eq!(i32::from_be_bytes(reply[24..28].try_into().unwrap()), 0);
            assert_eq!(&reply[28..32], &1u32.to_be_bytes());
            let length = u32::from_be_bytes(reply[116..120].try_into().unwrap()) as usize;
            assert_eq!(&reply[120..120 + length], text, "{name}");
            assert_eq!(reply.len(), 120 + length.div_ceil(4) * 4, "{name}");
        }
    }

    /// A link the kernel does not let the daemon read is NFS3ERR_ACCES
    /// (RFC 1813 3.3.5). No mode of a link refuses its reading, so it is a
    /// security module that does: `readlink(2)` asks it
    /// (`security_inode_readlink` in `do_readlinkat`, fs/stat.c) and gives
    /// its EACCES (SELinux). nfsd asks the same in `vfs_get_link` and
    /// answers `nfserrno` of it (`nfsd_readlink`, fs/nfsd/vfs.c). The
    /// link's attributes, which were had, follow; no text does.
    #[tokio::test]
    async fn a_link_the_kernel_refuses_to_read_is_acces() {
        let root = TempDir::new().unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let local =
            LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        let link = local.lookup(&top, &checked_lookup("link")).await.unwrap();
        let backend = FaultyBackend::new(local);
        backend.fail_with(Op::Readlink, libc::EACCES);

        let mut args = Vec::new();
        fhandle3(link).pack(&mut args).unwrap();
        let reply = handle_readlink(1, &args, &backend, &Credentials::root())
            .await
            .unwrap();

        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!(&reply[28..32], &1u32.to_be_bytes());
        // Header (24), status, post_op_attr's flag and fattr3 (84).
        assert_eq!(reply.len(), 116);
    }

    /// A link that could not be read is answered by the error, as nfsd's
    /// `nfserrno` answers it (`nfsd_readlink`, fs/nfsd/vfs.c), whatever
    /// the words around it; but what is not found is what the handle
    /// names, NFS3ERR_STALE.
    #[tokio::test]
    async fn a_link_that_cannot_be_read_is_answered_by_the_error() {
        use crate::fsal::Unusable;
        let root = TempDir::new().unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let local =
            LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        let link = local.lookup(&top, &checked_lookup("link")).await.unwrap();
        let backend = FaultyBackend::new(local);
        for (errno, status) in [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ENOENT, nfsstat3::NFS3ERR_STALE),
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            (libc::ENFILE, nfsstat3::NFS3ERR_SERVERFAULT),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ] {
            backend.fail_with(Op::Readlink, errno);
            let answered = readlink_status(&backend, link.clone()).await;
            assert_eq!(answered, status as i32, "{errno}");
        }
        for (why, status) in [
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
            (Unusable::Gone, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.refuse(Op::Readlink, why);
            let answered = readlink_status(&backend, link.clone()).await;
            assert_eq!(answered, status as i32, "{why:?}");
        }
        // Words alone say nothing.
        let said = anyhow::anyhow!("No such file, Permission denied, Invalid argument");
        assert_eq!(read_status(&said), nfsstat3::NFS3ERR_IO);
    }

    /// A link whose handle does not open is answered as GETATTR of the same
    /// handle, whatever the errno (`classify_handle_error`), and with no
    /// attributes: the errno of the open is not the link's, and is never
    /// answered as one of `readlink(2)`. The local backend, its
    /// `open_by_handle_at(2)` refused by the kernel.
    #[tokio::test]
    async fn a_link_that_does_not_open_is_answered_as_getattr_answers_it() {
        use crate::test_refused_calls::{Call, refused};
        let root = TempDir::new().unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let link = fs.lookup(&top, &checked_lookup("link")).await.unwrap();
        let mut args = Vec::new();
        fhandle3(link).pack(&mut args).unwrap();

        let (jukebox, stale, io) = (
            nfsstat3::NFS3ERR_JUKEBOX as i32,
            nfsstat3::NFS3ERR_STALE as i32,
            nfsstat3::NFS3ERR_IO as i32,
        );
        let wanted = [
            ("ENOMEM", libc::ENOMEM, jukebox),
            ("ETIMEDOUT", libc::ETIMEDOUT, jukebox),
            ("ESTALE", libc::ESTALE, stale),
            ("EACCES", libc::EACCES, io),
            ("EPERM", libc::EPERM, io),
            ("ENFILE", libc::ENFILE, io),
            ("EINVAL", libc::EINVAL, io),
            ("EMFILE", libc::EMFILE, io),
            ("EIO", libc::EIO, io),
            ("ENOKEY", libc::ENOKEY, io),
            ("ENOSYS", libc::ENOSYS, io),
            ("ENXIO", libc::ENXIO, io),
            ("ENODEV", libc::ENODEV, io),
        ];
        let mut answered = Vec::new();
        for (name, errno, _) in wanted {
            let (fs, args, cred) = (&fs, &args, &Credentials::root());
            let (attributes, text) = refused(Call::OpenByHandle, errno, || async move {
                (
                    crate::nfs::getattr::handle_getattr(1, args, fs, cred).await,
                    handle_readlink(1, args, fs, cred).await.unwrap(),
                )
            });
            let status = |reply: &[u8]| i32::from_be_bytes(reply[24..28].try_into().unwrap());
            answered.push((
                name,
                status(&attributes.unwrap()),
                status(&text),
                text[28..].to_vec(),
            ));
        }
        // (errno, GETATTR, READLINK, what follows READLINK's status)
        let wanted = wanted.map(|(name, _, status)| (name, status, status, vec![0; 4]));
        assert_eq!(answered, wanted);
    }

    /// The attributes of a reply are the link's once its text is read: the
    /// reading moves its atime (`touch_atime` in `do_readlinkat`,
    /// fs/stat.c), and the reply has it moved, as nfsd's, whose attributes
    /// are read as the reply is encoded (`svcxdr_encode_post_op_attr`,
    /// fs/nfsd/nfs3xdr.c). RFC 1813 3.3.5: "The post-operation attributes".
    #[tokio::test]
    async fn the_attributes_are_the_links_once_it_is_read() {
        use std::os::unix::fs::MetadataExt;
        let root = TempDir::new().unwrap();
        let path = root.path().join("link");
        std::os::unix::fs::symlink("file", &path).unwrap();
        // Long before the link's mtime: `relatime` moves it when it is read.
        let times = [libc::timespec {
            tv_sec: 1000,
            tv_nsec: 0,
        }; 2];
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated and, with the times, outlives
        // the call.
        let set = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                name.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        let local =
            LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = local.root_file_handle();
        let link = local.lookup(&top, &checked_lookup("link")).await.unwrap();
        let mut args = Vec::new();
        fhandle3(link).pack(&mut args).unwrap();

        let reply = handle_readlink(1, &args, &local, &Credentials::root())
            .await
            .unwrap();

        let moved = std::fs::symlink_metadata(&path).unwrap().atime();
        assert_ne!(moved, 1000, "the filesystem moves no atime (noatime?)");
        // Header (24), status, post_op_attr's flag; then of fattr3 the
        // type, mode, nlink, uid, gid (20), size, used, rdev, fsid and
        // fileid (40), and the atime.
        let atime = u32::from_be_bytes(reply[92..96].try_into().unwrap());
        assert_eq!(i64::from(atime), moved);
    }
}
