// NFS SYMLINK Procedure (10) Handler
//
// Creates a symbolic link

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::{LinkText, NfsBackend, Requires, Want};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::reply::{MadeReply, WccData, to_rpc_reply};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;
use super::making::{RestRefused, made_reply};

/// The reply of a SYMLINK refused before anything was looked at.
fn refused(xid: u32, status: nfsstat3) -> Result<BytesMut> {
    to_rpc_reply(xid, &MadeReply::failed(status, WccData::none()))
}

/// Handle SYMLINK procedure
///
/// Makes the link in one call of the backend
/// (`Filesystem::symlink_checked`): the directory held, the gate judged on
/// it and again in its section, the link made as the caller, the rest of
/// what was sent set on it, and the directory's attributes around the
/// change. Once the making was attempted the reply carries the directory
/// before and after, a failure included, as nfsd sends them
/// (`nfsd_symlink`, fs/nfsd/vfs.c).
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized SYMLINK3args
/// * `filesystem` - Filesystem implementation
///
/// # Returns
/// Serialized SYMLINK3res response
pub async fn handle_symlink(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS SYMLINK: xid={}", xid);

    // The target's length first, as the arguments claim it and before
    // anything is decoded or looked at, the handle included: one of no
    // length is NFS3ERR_INVAL and one longer than a link's text can be
    // NFS3ERR_NAMETOOLONG, as nfsd answers them before it copies the
    // target (`nfsd3_proc_symlink`, fs/nfsd/nfs3proc.c). So a target of a
    // whole record is never copied. Arguments the length cannot be read
    // from are the decoder's to answer.
    match NfsMessage::symlink3_target_length(args_data) {
        Some(0) => {
            debug!("SYMLINK refused a target of no length");
            return refused(xid, nfsstat3::NFS3ERR_INVAL);
        }
        Some(length) if length > crate::limits::MAX_PATH => {
            debug!("SYMLINK refused a target of {length} bytes");
            return refused(xid, nfsstat3::NFS3ERR_NAMETOOLONG);
        }
        _ => {}
    }

    // Parse arguments
    let args = NfsMessage::deserialize_symlink3args(args_data)?;

    // A value the server cannot store refuses the request before
    // anything else is looked at (`NfsMessage::sattr3_to_fsal`).
    let sent = match NfsMessage::sattr3_to_fsal(&args.symlink.symlink_attributes) {
        Ok(sent) => sent,
        Err(status) => {
            debug!("SYMLINK refused a value: {:?}", status);
            return refused(xid, status);
        }
    };

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Symlink) {
        Ok(name) => name,
        Err(status) => {
            debug!("SYMLINK refused the name: {:?}", status);
            return refused(xid, status);
        }
    };

    // Then the text, as bytes: one with a NUL byte in it is
    // NFS3ERR_INVAL, before the handle is looked at, as nfsd answers the
    // `-EINVAL` of `svc_fill_symlink_pathname` (net/sunrpc/svc.c) before
    // `nfsd_symlink` verifies the handle (`nfsd3_proc_symlink`). RFC 1813
    // section 3.3.10 is silent; INVAL is what an empty text gets above.
    let text = match LinkText::new(&args.symlink.symlink_data.0) {
        Ok(text) => text,
        Err(refused_text) => {
            debug!("SYMLINK refused the text: {refused_text}");
            return refused(xid, nfsstat3::NFS3ERR_INVAL);
        }
    };
    // Both written escaped (`crate::fsal::name::Escaped`): a newline in
    // the text starts no log line of the client's.
    debug!(
        "  dir: {} bytes, name: {}, target: {}",
        args.where_dir.0.len(),
        name,
        text
    );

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
    // The rest of what it was sent, as nfsd sets it: its times, and an
    // owner the superuser gives it; a link takes no mode. What cannot be
    // set, nothing of it set (by the rules, or by the backend: EPERM,
    // EINVAL), leaves the link made and the reply a success, its
    // attributes saying what the link has: nfsd's `nfsd_symlink` does not
    // look at what `nfsd_create_setattr` answers (fs/nfsd/vfs.c). Where we
    // are stricter: a change of the rest that set something and failed,
    // or whose sync failed, is answered its error, since a success would
    // tell the client that change is on stable storage, which it is not
    // known to be (nfsd answers success there, not looking).
    let answer = filesystem
        .symlink_checked(&args.where_dir.0, gate, &name, &text, sent)
        .await;
    // The OS error decides, not what the message says: the message holds
    // the name and the link text, which are the client's to choose. What
    // a creating call answers its caller first
    // (`error::creating_error_status`: a change made and not synced, a
    // name too long), then the one mapping (`error::os_error_status`), as
    // nfsd answers `nfserrno` of what `vfs_symlink` gave it
    // (`nfsd_symlink`, fs/nfsd/vfs.c): a name that is taken NFS3ERR_EXIST
    // whatever the link was to hold, EPERM NFS3ERR_PERM, EOPNOTSUPP (a
    // filesystem without links) NFS3ERR_NOTSUPP; a failure with no OS
    // error in it NFS3ERR_IO. What SYMLINK answers otherwise than the one
    // mapping: a gate's refusal, by its status (`super::making`); a
    // change of the rest that set something and failed, as SETATTR
    // answers it; and the rest refused with nothing set, not at all (the
    // link is made).
    let failed = |e: &anyhow::Error| {
        super::error::creating_error_status(e)
            .or_else(|| super::error::os_error_status(e))
            .unwrap_or(nfsstat3::NFS3ERR_IO)
    };
    let reply = made_reply(answer, failed, RestRefused::Succeeds, tracing::Level::WARN);
    debug!("SYMLINK of {}: {:?}", args.name, reply.status);
    to_rpc_reply(xid, &reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// SYMLINK3args for a link `name`, in the directory `dir` names, that
    /// is to hold `text`, with no attribute set. Written by hand: xdrgen
    /// cannot pack the "leave it alone" arms of `sattr3`.
    fn symlink_args(dir: &[u8], name: &str, text: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        // mode, uid, gid, size, atime, mtime: all left alone.
        for _ in 0..6 {
            0u32.pack(&mut buf).unwrap();
        }
        xdr_codec::pack_opaque_flex(text.as_bytes(), None, &mut buf).unwrap();
        buf
    }

    /// The NFS status of a reply: it follows the 24-byte accepted RPC
    /// header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// A name that is taken is NFS3ERR_EXIST. What the link was to hold,
    /// and what the directory is called, are the client's to choose and
    /// decide nothing: each text here is one a status was once read from.
    #[tokio::test]
    async fn a_taken_name_is_exist_whatever_the_link_was_to_hold() {
        let root = TempDir::new().unwrap();
        for dir in ["", "not found", "Permission denied"] {
            let dir = root.path().join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("taken"), b"x").unwrap();
            // A link to nothing has its name as much as a file has.
            std::os::unix::fs::symlink("nothing", dir.join("dangling")).unwrap();
        }
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let directories = [
            top.clone(),
            fs.lookup(&top, &checked_lookup("not found")).await.unwrap(),
            fs.lookup(&top, &checked_lookup("Permission denied"))
                .await
                .unwrap(),
        ];

        for dir in &directories {
            for text in [
                "anywhere",
                "docs/No such file.txt",
                "a/not found/b",
                "already exists",
                "Permission denied",
                "Access denied",
                "Not a directory",
                "Name too long",
                "Read-only",
                "No space",
            ] {
                for name in ["taken", "dangling"] {
                    let args = symlink_args(dir, name, text);
                    let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                        .await
                        .unwrap();
                    assert_eq!(
                        status_of(&reply),
                        nfsstat3::NFS3ERR_EXIST as i32,
                        "{name} -> {text:?}"
                    );
                }
            }
        }

        // What had the names has them still.
        assert_eq!(std::fs::read(root.path().join("taken")).unwrap(), b"x");
        let dangling = std::fs::read_link(root.path().join("dangling")).unwrap();
        assert_eq!(dangling.to_str(), Some("nothing"));
    }

    /// The target's length decides before anything else does: none is
    /// NFS3ERR_INVAL and more than a link's text can be (4096 bytes)
    /// NFS3ERR_NAMETOOLONG, as nfsd answers them, from the handler, which
    /// never asks the backend (a call that reached it would fail as told
    /// here, NFS3ERR_IO) and never looks at the handle (which may be none
    /// the server issued). A target of exactly 4096 bytes is the
    /// backend's to answer: the kernel refuses it, NFS3ERR_NAMETOOLONG
    /// too, one byte past what it stores; 4095 bytes are stored.
    #[tokio::test]
    async fn a_target_of_no_length_or_too_long_is_refused_before_anything_is_made_of_it() {
        use crate::fsal::faulty::{FaultyBackend, Op};

        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let fs = FaultyBackend::new(fs);
        let no_handle = [0u8; 8];

        fs.fail(Op::Symlink, std::io::ErrorKind::Other);
        fs.fail(Op::Getattr, std::io::ErrorKind::Other);
        for dir in [&top[..], &no_handle[..]] {
            for (length, status) in [
                (0, nfsstat3::NFS3ERR_INVAL),
                (4097, nfsstat3::NFS3ERR_NAMETOOLONG),
                (65536, nfsstat3::NFS3ERR_NAMETOOLONG),
                (
                    crate::limits::MAX_DATA as usize,
                    nfsstat3::NFS3ERR_NAMETOOLONG,
                ),
            ] {
                let args = symlink_args(dir, "link", &"t".repeat(length));
                let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
                assert_eq!(status_of(&reply.unwrap()), status as i32, "{length}");
            }
        }
        // 4096 bytes get past the handler: the backend is asked.
        let fs = FaultyBackend::new(fs.into_inner());
        fs.fail(Op::Symlink, std::io::ErrorKind::Other);
        let args = symlink_args(&top, "link", &"t".repeat(4096));
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_IO as i32);

        // And the kernel refuses them; 4095 it stores.
        let fs = fs.into_inner();
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        let status = status_of(&reply.unwrap());
        assert_eq!(status, nfsstat3::NFS3ERR_NAMETOOLONG as i32);
        assert!(std::fs::symlink_metadata(root.path().join("link")).is_err());
        let args = symlink_args(&top, "link", &"t".repeat(4095));
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3_OK as i32);
        let stored = std::fs::read_link(root.path().join("link")).unwrap();
        assert_eq!(stored.as_os_str().len(), 4095);
    }

    /// What the filesystem refuses the caller that makes the object with
    /// is answered by its error: each errno the creating call can answer,
    /// from a backend made to fail with it, gets the status nfsd gives it
    /// (`nfserrno`, fs/nfsd/vfs.c), whatever the error's words; and a
    /// handle that names no directory is NFS3ERR_NOTDIR before the
    /// backend is asked.
    #[tokio::test]
    async fn what_the_filesystem_refuses_a_symlink_with_is_answered_by_its_error() {
        use crate::fsal::faulty::{FaultyBackend, Op};

        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("file"), b"x").unwrap();
        let fs = LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();
        let fs = FaultyBackend::new(fs);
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
            // filesystem without links (it was NFS3ERR_IO); a call that
            // would wait, a key not loaded, no such call, as nfsd.
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::EAGAIN, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ENOKEY, nfsstat3::NFS3ERR_PERM),
            (libc::ENOSYS, nfsstat3::NFS3ERR_IO),
        ];
        for (errno, status) in refusals {
            fs.fail_with(Op::Symlink, errno);
            let args = symlink_args(&root, "new", "anywhere");
            let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
            assert_eq!(status_of(&reply.unwrap()), status as i32, "{errno}");
        }
        let args = symlink_args(&file, "new", "anywhere");
        let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
        assert_eq!(status_of(&reply.unwrap()), nfsstat3::NFS3ERR_NOTDIR as i32);
        assert!(std::fs::symlink_metadata(temp.path().join("new")).is_err());
    }

    /// A new link gets the times it was sent, its own and not its
    /// target's; what cannot be set on a link (a size) leaves it made, and
    /// the reply a success, as nfsd's SYMLINK does not look at it.
    #[tokio::test]
    async fn a_new_link_gets_the_times_it_was_sent() {
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime, set_mtime, set_size3};
        use std::os::unix::fs::MetadataExt;

        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("target"), b"x").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let target_mtime = std::fs::metadata(root.path().join("target"))
            .unwrap()
            .mtime();
        let with = |name: &str, sattr: sattr3| {
            let mut buf = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.root_file_handle(), None, &mut buf).unwrap();
            xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
            sattr.pack(&mut buf).unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut buf).unwrap();
            buf
        };
        let timed = sattr3 {
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 31,
                nseconds: 32,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 33,
                nseconds: 34,
            }),
            ..Default::default()
        };

        let reply = handle_symlink(1, &with("timed", timed), &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let link = std::fs::symlink_metadata(root.path().join("timed")).unwrap();
        assert_eq!((link.atime(), link.atime_nsec()), (31, 32));
        assert_eq!((link.mtime(), link.mtime_nsec()), (33, 34));
        let target = std::fs::metadata(root.path().join("target")).unwrap();
        assert_eq!(target.mtime(), target_mtime);

        let sized = sattr3 {
            size: set_size3::SET_SIZE(1),
            ..timed
        };
        let reply = handle_symlink(2, &with("sized", sized), &fs, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert!(
            std::fs::symlink_metadata(root.path().join("sized"))
                .unwrap()
                .is_symlink()
        );
    }

    /// The backend's SETATTR of the times sent refused with nothing set
    /// (EPERM, EINVAL: here a backend told to fail it): the link is as it
    /// was made and synced, and the reply a success, as nfsd's SYMLINK
    /// does not look at `nfsd_create_setattr`.
    #[tokio::test]
    async fn a_setattr_refused_with_nothing_set_leaves_the_link_and_a_success() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime};

        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidInput,
        ] {
            let root = TempDir::new().unwrap();
            let fs = FaultyBackend::new(
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap(),
            );
            fs.fail(Op::Setattr, kind);
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.inner().root_file_handle(), None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(b"link", None, &mut args).unwrap();
            sattr3 {
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 31,
                    nseconds: 32,
                }),
                ..Default::default()
            }
            .pack(&mut args)
            .unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut args).unwrap();
            let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{kind:?}");
            assert!(
                std::fs::symlink_metadata(root.path().join("link"))
                    .unwrap()
                    .is_symlink()
            );
        }
    }
    /// A backend SETATTR that failed having set the times: an error, since
    /// what it set is not known to be on stable storage (stricter than
    /// nfsd); having set nothing, the link's own success.
    #[tokio::test]
    async fn a_setattr_failed_having_set_something_is_answered_its_error() {
        use crate::fsal::SetAttributes;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{nfstime3, sattr3, set_atime};

        let times = SetAttributes {
            atime: crate::fsal::SetTime::ServerTime,
            ..Default::default()
        };
        for (set, expected) in [
            (times, nfsstat3::NFS3ERR_ACCES as i32),
            (SetAttributes::default(), nfsstat3::NFS3_OK as i32),
        ] {
            let root = TempDir::new().unwrap();
            let fs = FaultyBackend::new(
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap(),
            );
            fs.fail_having_set(Op::Setattr, std::io::ErrorKind::PermissionDenied, set);
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&fs.inner().root_file_handle(), None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(b"link", None, &mut args).unwrap();
            sattr3 {
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 31,
                    nseconds: 32,
                }),
                ..Default::default()
            }
            .pack(&mut args)
            .unwrap();
            xdr_codec::pack_opaque_flex(b"target", None, &mut args).unwrap();
            let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), expected, "{set:?}");
        }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A link's text is logged escaped wherever it is logged: by SYMLINK
    /// and READLINK, and by the backend under each. A newline in it, as a
    /// client may send, starts no log line of the client's choosing, and
    /// an escape reaches no terminal.
    fn a_link_text_starts_no_log_line(alone) {
        use std::io::Write;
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
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Capture(buf.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        alone.install(subscriber);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = TempDir::new().unwrap();
            let fs =
                LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
            let top = fs.root_file_handle();
            let text = "a\nINJECTED \u{1b}[7mline\r\nAGAIN";
            let reply = handle_symlink(1, &symlink_args(&top, "link", text), &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
            let link = fs.lookup(&top, &checked_lookup("link")).await.unwrap();
            let mut args = Vec::new();
            crate::protocol::v3::nfs::fhandle3(link).pack(&mut args).unwrap();
            let reply = super::super::readlink::handle_readlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        });
        let logged = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let escaped = r#""a\nINJECTED \u{1b}[7mline\r\nAGAIN""#;
        // The handler's line, the backend's, READLINK's and the backend's.
        let lines: Vec<&str> = logged.lines().filter(|line| line.contains(escaped)).collect();
        assert!(lines.len() >= 4, "{logged}");
        for line in logged.lines() {
            assert!(line.contains("DEBUG") || line.contains("INFO") || line.contains("WARN"), "{line:?}");
            assert!(!line.contains('\u{1b}') && !line.contains('\r'), "{line:?}");
        }
    }
    }

    /// A link's text that is not UTF-8 is stored as it is sent, and READLINK
    /// sends it back byte for byte, as nfsd does: RFC 1813 section 3.3.5,
    /// it "is not interpreted when created, but is simply stored". So is
    /// a link whose name is not UTF-8.
    #[tokio::test]
    async fn a_text_that_is_not_utf8_is_stored_and_read_back_as_sent() {
        use std::os::unix::ffi::OsStrExt;
        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let texts: [(&[u8], &[u8]); 4] = [
            (b"latin", b"caf\xe9"),
            (b"sjis", b"\x83e\x83X\x83g/\xff"),
            (b"caf\xe9-link", &[0xe9; 4095]),
            (b"\xff", b"a\nb\x1b[7mc\xc3"),
        ];
        for (name, text) in texts {
            let mut args = Vec::new();
            xdr_codec::pack_opaque_flex(&top, None, &mut args).unwrap();
            xdr_codec::pack_opaque_flex(name, None, &mut args).unwrap();
            for _ in 0..6 {
                0u32.pack(&mut args).unwrap();
            }
            xdr_codec::pack_opaque_flex(text, None, &mut args).unwrap();
            let reply = handle_symlink(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{name:?}");
            let on_disk = root.path().join(std::ffi::OsStr::from_bytes(name));
            let stored = std::fs::read_link(&on_disk).unwrap();
            assert_eq!(stored.as_os_str().as_bytes(), text);

            let link = fs.lookup(&top, &checked_lookup(name)).await.unwrap();
            let mut args = Vec::new();
            crate::protocol::v3::nfs::fhandle3(link)
                .pack(&mut args)
                .unwrap();
            let reply =
                super::super::readlink::handle_readlink(1, &args, &fs, &Credentials::root())
                    .await
                    .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
            // The text follows the header, the status and the link's
            // attributes (flag and fattr3): its length, its bytes.
            let length = u32::from_be_bytes(reply[116..120].try_into().unwrap()) as usize;
            assert_eq!(&reply[120..120 + length], text, "{name:?}");
        }
    }

    /// A text with a NUL byte in it is NFS3ERR_INVAL from the handler, as
    /// nfsd answers it before it looks at the handle: the backend, which
    /// would fail (NFS3ERR_IO), is not asked, a handle that is none is not
    /// looked at, and nothing is made.
    #[tokio::test]
    async fn a_text_with_a_nul_is_inval_before_the_handle_is_looked_at() {
        use crate::fsal::faulty::{FaultyBackend, Op};

        let root = TempDir::new().unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let fs = FaultyBackend::new(fs);
        fs.fail(Op::Symlink, std::io::ErrorKind::Other);
        fs.fail(Op::Getattr, std::io::ErrorKind::Other);
        let no_handle = [0u8; 8];
        for dir in [&top[..], &no_handle[..]] {
            for text in ["\0", "a\0", "\0b", "some/\0/where"] {
                let args = symlink_args(dir, "link", text);
                let reply = handle_symlink(1, &args, &fs, &Credentials::root()).await;
                assert_eq!(
                    status_of(&reply.unwrap()),
                    nfsstat3::NFS3ERR_INVAL as i32,
                    "{text:?}"
                );
            }
        }
        assert!(std::fs::symlink_metadata(root.path().join("link")).is_err());
    }
}
