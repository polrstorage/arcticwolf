// NFS SETATTR Procedure (Procedure 2)
//
// Sets file attributes (permissions, owner, size, times)

use tracing::debug;

use crate::fsal::{
    Changed, Durable, FileAttributes, FileTime, NfsBackend, Requires, Stopped, Want,
};
use crate::protocol::v3::nfs::{NfsMessage, SETATTR3args, nfsstat3, sattrguard3};
use crate::protocol::v3::reply::{SetattrReply, WccData};
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS SETATTR procedure (procedure 2)
///
/// Sets every attribute the request's `sattr3` sets (RFC 1813 3.3.2), or
/// none of them when the caller may not set one, the object is not as the
/// guard says, or the server cannot store a value, in one call of the
/// backend ([`crate::fsal::Filesystem::setattr_checked`]): the object held
/// by its handle and judged (the kind, the export, then who may set what
/// and the guard, in nfsd's order: `crate::fsal::access::may_set`), then,
/// in the object's section, judged again on what the section read, the
/// change made, and the object read before and after it there. The
/// backend says in what order it applies the parts and what is left when
/// one fails, and syncs the object before it answers.
///
/// Every check is asked before anything changes. nfsd does not: it asks
/// write permission and the kind first (`fh_verify`), truncates, and only
/// then has `notify_change` ask ownership of the mode, owner and times
/// (fs/nfsd/vfs.c, `nfsd_setattr` and `__nfsd_setattr`), so a size with a
/// mode the caller may not set is cut and then answered NFS3ERR_PERM.
/// Here the same request changes nothing. RFC 1813 3.3.2 lets either be
/// ("SETATTR is not guaranteed atomic. A failed SETATTR may partially
/// change a file's attributes"): it allows a partial change and asks for
/// none; refusing first leaves the file as the client last saw it.
pub async fn handle_setattr(
    args: &SETATTR3args,
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> SetattrReply {
    // A value the server cannot store refuses the request before the
    // handle is looked at (`NfsMessage::sattr3_to_fsal`).
    let wanted = match NfsMessage::sattr3_to_fsal(&args.new_attributes) {
        Ok(wanted) => wanted,
        Err(status) => {
            debug!("SETATTR refused a value: {:?}", status);
            return SetattrReply {
                status,
                obj_wcc: WccData::none(),
            };
        }
    };

    // A size is set on a regular file and on nothing else; without one
    // SETATTR takes any object. That is what nfsd asks for too
    // (`nfsd_setattr` in vfs.c), ahead of any permission; then a
    // read-only export refuses the request, whatever it would set. The
    // rest is the backend's to judge (`Want::Nothing` here).
    let kind = if wanted.size.is_some() {
        Requires::RegularFile
    } else {
        Requires::Any
    };
    let handle = &args.object.0;
    let gate = super::access_check::gate(
        filesystem,
        handle,
        cred,
        kind,
        ReadOnly::Refuses,
        Want::Nothing,
    );
    let guard = match &args.guard {
        sattrguard3::CHECK(ctime) => Some(FileTime {
            seconds: i64::from(ctime.seconds),
            nseconds: ctime.nseconds,
        }),
        sattrguard3::DONT_CHECK => None,
    };
    let answer = filesystem
        .setattr_checked(handle, gate, wanted, guard)
        .await;
    changed(answer)
}

/// The reply to what SETATTR's checked call came to:
///
/// - the object not to be had: its status, and no attributes;
/// - refused, before the backend's section or in it: the status of the
///   refusal, with the attributes the refusal judged. A refusal that nfsd
///   makes in `fh_verify`, before it has the attributes before (the kind,
///   NFS3ERR_ISDIR or NFS3ERR_INVAL; a read-only export, NFS3ERR_ROFS;
///   write permission, NFS3ERR_ACCES), carries them as the attributes
///   after alone; one nfsd makes under the inode's lock, once it has them
///   (the guard, NFS3ERR_NOT_SYNC; a size too large, NFS3ERR_FBIG;
///   ownership, NFS3ERR_PERM: `nfsd_setattr`, fs/nfsd/vfs.c v6.12, lines
///   554 to 602, v7.0 568 to 636), as both sides, both from the one read
///   judged. Nothing was changed, and one read has nothing between its
///   two sides, so a client keeps nothing more for them than it had
///   (`svcxdr_encode_wcc_data`, fs/nfsd/nfs3xdr.c; v6.8 sends no
///   attributes before for any SETATTR);
/// - anything once the change was attempted: both sides from the
///   backend's section ([`crate::fsal::Around`]), as nfsd v6.12 and v7.0
///   send them, with the status of what it came to
///   ([`super::error::setattr_error_status`]): a success, a change that
///   failed part of the way (what was set stays set, and the attributes
///   after say so), one that failed whole, a sync that failed. Some of
///   these nfsd refuses before its lock, with no attributes before, where
///   here the system call refuses them in the section, with both sides
///   (nfsd v6.8 cited; v6.12 and v7.0 have the same `nfsd_permission`
///   checks at lines 2529 to 2534 and 2856 to 2861):
///   - a filesystem mounted read-only: nfsd's `nfsd_permission`, in
///     `fh_verify`, NFS3ERR_ROFS (`__mnt_is_readonly`, fs/nfsd/vfs.c line
///     2485); here the call's EROFS, NFS3ERR_ROFS;
///   - an immutable file: `nfsd_permission` again, NFS3ERR_PERM for any
///     SETATTR (`IS_IMMUTABLE`, line 2487); here the call's EPERM
///     (`may_setattr`, fs/attr.c line 332, or the reopen for writing to
///     set a size), NFS3ERR_PERM;
///   - an append-only file cut shorter: `nfsd_permission` with
///     `NFSD_MAY_TRUNC`, from `nfsd_get_write_access`, NFS3ERR_PERM
///     (`IS_APPEND`, line 2490); here the reopen for writing, EPERM
///     (`may_open`, fs/namei.c line 3280), NFS3ERR_PERM;
///   - a file being run, given a size: `nfsd_get_write_access`'s
///     `get_write_access` (line 430), ETXTBSY, NFS3ERR_IO; here the
///     reopen for writing, the same.
///
///   A change of the mode, the owner or the times of an append-only file
///   nfsd refuses under its lock too (`notify_change`, EPERM), with both
///   sides. Nothing was changed in any of these, so the two sides are
///   equal.
fn changed(answer: Result<Changed<Durable<()>>, Stopped>) -> SetattrReply {
    let seen_as = |seen: Option<&FileAttributes>, both: bool| WccData {
        before: seen.filter(|_| both).map(NfsMessage::fsal_to_wcc_attr),
        after: seen.map(NfsMessage::fsal_to_fattr3),
    };
    match answer {
        Err(Stopped::Refused { refused, seen }) => {
            let status = super::error::refused_status(refused);
            debug!("SETATTR denied: {:?}", status);
            let both = matches!(
                status,
                nfsstat3::NFS3ERR_NOT_SYNC | nfsstat3::NFS3ERR_FBIG | nfsstat3::NFS3ERR_PERM
            );
            SetattrReply {
                status,
                obj_wcc: seen_as(seen.as_ref(), both),
            }
        }
        Err(stopped @ Stopped::Failed(_)) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("SETATTR stopped: {:?}", status);
            SetattrReply {
                status,
                obj_wcc: WccData::none(),
            }
        }
        Ok(Changed { around, done }) => {
            let status = match done {
                Ok(done) => super::durable_ok(&done),
                Err(e) => {
                    debug!("SETATTR failed: {:#}", e);
                    super::error::setattr_error_status(&e)
                }
            };
            SetattrReply {
                status,
                obj_wcc: NfsMessage::wcc_of(&around),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::name::{checked_entry, checked_lookup};

    /// SETATTR with the XDR `args`, through the handler, as the dispatcher
    /// sends it: the whole RPC reply.
    async fn handle_setattr(
        xid: u32,
        args: &[u8],
        filesystem: &dyn NfsBackend,
        cred: &Credentials,
    ) -> anyhow::Result<bytes::BytesMut> {
        let args = NfsMessage::deserialize_setattr3args(args)?;
        let reply = super::handle_setattr(&args, filesystem, cred).await;
        crate::protocol::v3::reply::to_rpc_reply(xid, &reply)
    }
    use crate::fsal::{BackendConfig, Filesystem};
    use std::fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_setattr_truncate() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Create a test file with content
        let test_file = temp_dir.path().join("truncate_test.txt");
        fs::write(&test_file, b"Hello, World! This is a long file.").unwrap();

        // Get file handle and current ctime for guard
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("truncate_test.txt"))
            .await
            .unwrap();
        let before_attrs = fs.getattr(&file_handle).await.unwrap();

        // Serialize SETATTR3args to truncate to 5 bytes
        use crate::protocol::v3::nfs::{
            SETATTR3args, fhandle3, nfstime3, sattr3, sattrguard3, set_atime, set_gid3, set_mode3,
            set_mtime, set_size3, set_uid3,
        };
        use xdr_codec::Pack;

        let args = SETATTR3args {
            object: fhandle3(file_handle),
            new_attributes: sattr3 {
                mode: set_mode3::SET_MODE(0o644),
                uid: set_uid3::SET_UID(0),
                gid: set_gid3::SET_GID(0),
                size: set_size3::SET_SIZE(5),
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                }),
                mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                }),
            },
            guard: sattrguard3::CHECK(nfstime3 {
                seconds: before_attrs.ctime.seconds as u32,
                nseconds: before_attrs.ctime.nseconds as u32,
            }),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call SETATTR
        let result = handle_setattr(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "SETATTR should succeed");

        // Verify file is truncated
        let content = fs::read_to_string(&test_file).unwrap();
        assert_eq!(content, "Hello");
    }

    #[tokio::test]
    async fn test_setattr_mode() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Create a test file
        let test_file = temp_dir.path().join("mode_test.txt");
        fs::write(&test_file, b"test").unwrap();

        // Get file handle and current ctime for guard
        let root_handle = fs.root_file_handle();
        let file_handle = fs
            .lookup(&root_handle, &checked_lookup("mode_test.txt"))
            .await
            .unwrap();
        let before_attrs = fs.getattr(&file_handle).await.unwrap();

        // Serialize SETATTR3args to set mode to 0644
        use crate::protocol::v3::nfs::{
            SETATTR3args, fhandle3, nfstime3, sattr3, sattrguard3, set_atime, set_gid3, set_mode3,
            set_mtime, set_size3, set_uid3,
        };
        use xdr_codec::Pack;

        let args = SETATTR3args {
            object: fhandle3(file_handle),
            new_attributes: sattr3 {
                mode: set_mode3::SET_MODE(0o644),
                uid: set_uid3::SET_UID(0),
                gid: set_gid3::SET_GID(0),
                size: set_size3::SET_SIZE(4),
                atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                }),
                mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 0,
                    nseconds: 0,
                }),
            },
            guard: sattrguard3::CHECK(nfstime3 {
                seconds: before_attrs.ctime.seconds as u32,
                nseconds: before_attrs.ctime.nseconds as u32,
            }),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call SETATTR
        let result = handle_setattr(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "SETATTR should succeed");
    }

    /// SETATTR3args that only change the uid, with no guard.
    fn chown_args(handle: &crate::fsal::FileHandle, uid: u32) -> Vec<u8> {
        let sattr = sattr3 {
            uid: set_uid3::SET_UID(uid),
            ..Default::default()
        };
        args(handle, sattr, None)
    }

    /// NFS status of a reply: it follows the 24-byte accepted RPC header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// SETATTR3args that set a mode, a size, both or neither, and nothing
    /// else, with no guard.
    fn mode_and_size_args(
        handle: &crate::fsal::FileHandle,
        mode: Option<u32>,
        size: Option<u64>,
    ) -> Vec<u8> {
        let sattr = sattr3 {
            mode: mode.map_or(set_mode3::DONT_SET_MODE, set_mode3::SET_MODE),
            size: size.map_or(set_size3::DONT_SET_SIZE, set_size3::SET_SIZE),
            ..Default::default()
        };
        args(handle, sattr, None)
    }

    /// A size is set on a regular file. A link to one is not one: the
    /// request is refused and the file the link points at keeps its size.
    #[tokio::test]
    async fn a_size_is_not_set_through_a_link() {
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root_handle = fs.root_file_handle();
        let target = temp_dir.path().join("target");
        fs::write(&target, b"all of it").unwrap();
        let link = fs
            .symlink(
                &root_handle,
                &checked_entry("link"),
                "target",
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        // Truncation is refused to no one for want of permission here:
        // root asks, and a stranger to whom the link's own 0777 grants
        // everything.
        let callers = [Credentials::root(), Credentials::sys(54321, 54321)];

        for caller in &callers {
            let args = mode_and_size_args(&link, None, Some(0));
            let reply = handle_setattr(1, &args, fs.as_ref(), caller).await.unwrap();

            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
            assert_eq!(fs::read(&target).unwrap(), b"all of it");
        }

        // The file itself is cut by the same request.
        let file = fs
            .lookup(&root_handle, &checked_lookup("target"))
            .await
            .unwrap();
        let args = mode_and_size_args(&file, None, Some(3));
        let reply = handle_setattr(2, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&target).unwrap(), b"all");
    }

    /// With a size, a directory is "is a directory" and anything else that
    /// is no regular file is "invalid argument", as for WRITE. A FIFO
    /// stands for anything else, and is not opened to find out.
    #[tokio::test]
    async fn a_size_is_set_on_nothing_but_a_regular_file() {
        use crate::fsal::FileType;
        use crate::fsal::local::answer_without_opening;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root_handle = fs.root_file_handle();
        let root = Credentials::root();

        let args = mode_and_size_args(&root_handle, None, Some(0));
        let reply = handle_setattr(1, &args, fs.as_ref(), &root).await.unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ISDIR as i32);

        let pipe = FileType::NamedPipe;
        let fifo = fs
            .mknod(
                &root_handle,
                &checked_entry("fifo"),
                pipe,
                0o666,
                (0, 0),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        let args = mode_and_size_args(&fifo, None, Some(0));
        let reply = answer_without_opening(
            &temp_dir.path().join("fifo"),
            handle_setattr(2, &args, fs.as_ref(), &root),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);

        // Without a size the same objects are taken: SETATTR is for any.
        for handle in [&root_handle, &fifo] {
            let args = mode_and_size_args(handle, Some(0o750), None);
            let reply = handle_setattr(3, &args, fs.as_ref(), &root).await.unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        }
    }

    /// A mode set on a link is dropped and the request succeeds: neither
    /// the link nor what it points at changes, whoever asks. On the file
    /// itself the same request sets the mode.
    #[tokio::test]
    async fn a_mode_set_on_a_link_is_dropped() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let root_handle = fs.root_file_handle();
        let target = temp_dir.path().join("target");
        fs::write(&target, b"data").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = fs
            .symlink(
                &root_handle,
                &checked_entry("link"),
                "target",
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        let modes = || {
            let link = fs::symlink_metadata(temp_dir.path().join("link")).unwrap();
            let target = fs::metadata(&target).unwrap();
            (link.mode() & 0o7777, target.mode() & 0o7777)
        };
        let before = modes();

        // The stranger owns neither: with the mode dropped there is
        // nothing left in the request that would need ownership.
        for caller in [Credentials::root(), Credentials::sys(54321, 54321)] {
            let args = mode_and_size_args(&link, Some(0o644), None);
            let reply = handle_setattr(1, &args, fs.as_ref(), &caller)
                .await
                .unwrap();

            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
            assert_eq!(modes(), before);
        }

        let file = fs
            .lookup(&root_handle, &checked_lookup("target"))
            .await
            .unwrap();
        let args = mode_and_size_args(&file, Some(0o644), None);
        let reply = handle_setattr(2, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(modes(), (before.0, 0o644));
    }

    #[tokio::test]
    async fn test_setattr_dangling_symlink_still_checks_ownership() {
        use std::os::unix::fs::MetadataExt;
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let link = temp_dir.path().join("dangle");
        std::os::unix::fs::symlink("/nowhere", &link).unwrap();
        let root_handle = fs.root_file_handle();
        let handle = fs
            .lookup(&root_handle, &checked_lookup("dangle"))
            .await
            .unwrap();
        let owner = fs::symlink_metadata(&link).unwrap().uid();
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);

        // The link has an owner of its own, and a stranger may not change it.
        let reply = handle_setattr(1, &chown_args(&handle, 0), fs.as_ref(), &stranger)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
        assert_eq!(fs::symlink_metadata(&link).unwrap().uid(), owner);

        // An object that cannot be stat'ed is not touched either.
        fs::remove_file(&link).unwrap();
        let reply = handle_setattr(
            2,
            &chown_args(&handle, 0),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_STALE as i32);
        assert!(!link.exists() && fs::symlink_metadata(&link).is_err());
    }

    // ===== Times, wcc_data, and what cannot be stored =====

    use crate::protocol::v3::nfs::{
        nfstime3, sattr3, set_atime, set_gid3, set_mode3, set_mtime, set_size3, set_uid3,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    /// SETATTR3args for `handle`: `sattr`, and the guard when there is one.
    fn args(handle: &crate::fsal::FileHandle, sattr: sattr3, guard: Option<(u32, u32)>) -> Vec<u8> {
        use crate::protocol::v3::nfs::{SETATTR3args, fhandle3, sattrguard3};
        use xdr_codec::Pack;
        let guard = match guard {
            Some((seconds, nseconds)) => sattrguard3::CHECK(nfstime3 { seconds, nseconds }),
            None => sattrguard3::DONT_CHECK,
        };
        let mut buf = Vec::new();
        SETATTR3args {
            object: fhandle3(handle.clone()),
            new_attributes: sattr,
            guard,
        }
        .pack(&mut buf)
        .unwrap();
        buf
    }

    /// An export with one regular file in it, `file`, holding `data`, of
    /// mode `mode` and owned by `uid`; and the file's handle.
    async fn export_with_file(
        data: &[u8],
        mode: u32,
        uid: u32,
    ) -> (
        TempDir,
        Box<crate::fsal::LocalFilesystem>,
        crate::fsal::FileHandle,
    ) {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("file");
        fs::write(&path, data).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        std::os::unix::fs::chown(&path, Some(uid), None).unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let handle = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        (temp_dir, fs, handle)
    }

    /// (atime, mtime) of what is at `path` itself, a link as a link.
    fn times_of(path: &Path) -> ((i64, i64), (i64, i64)) {
        let meta = fs::symlink_metadata(path).unwrap();
        (
            (meta.atime(), meta.atime_nsec()),
            (meta.mtime(), meta.mtime_nsec()),
        )
    }

    /// The mtime and ctime of the file at `path`: what a change of its
    /// attributes would move (reading it moves the atime).
    fn changed(path: &Path) -> (i64, i64, i64, i64) {
        let meta = fs::metadata(path).unwrap();
        (
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    }

    /// Set the times of the file at `path` to `seconds`, both.
    fn age(path: &Path, seconds: u64) {
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        let times = fs::FileTimes::new().set_accessed(time).set_modified(time);
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(times)
            .unwrap();
    }

    /// The time the kernel stamps a file with now, on the filesystem `dir`
    /// is on, as (seconds, nanoseconds): the mtime of a file made there.
    /// Its clock is the one a time set to "the server's time" comes from
    /// (`current_time`, the coarse realtime clock, cut to the filesystem's
    /// granularity), which lags the process's `SystemTime` by up to a
    /// tick: so a time the kernel stamped is compared with times the same
    /// kernel stamped, never with the process's clock.
    fn file_clock(dir: &Path) -> (i64, i64) {
        let clock = dir.join(".clock");
        let _ = fs::remove_file(&clock);
        fs::write(&clock, b"tick").unwrap();
        let meta = fs::metadata(&clock).unwrap();
        fs::remove_file(&clock).unwrap();
        (meta.mtime(), meta.mtime_nsec())
    }

    /// Assert that `time` is a time the kernel stamped between `before` and
    /// `after`, both read with [`file_clock`] around the request.
    fn stamped_between(time: (i64, i64), before: (i64, i64), after: (i64, i64)) {
        assert!(
            before <= time && time <= after,
            "{time:?} is not the time of the change, which was between {before:?} and {after:?}"
        );
    }

    /// The `wcc_attr` of a reply: size, mtime, ctime.
    type Before = Option<(u64, (u32, u32), (u32, u32))>;

    /// The `wcc_data` of a SETATTR reply: before and after, when present.
    fn wcc_of(reply: &[u8]) -> (Before, Option<crate::protocol::v3::nfs::fattr3>) {
        use crate::protocol::v3::nfs::fattr3;
        use xdr_codec::Unpack;
        let mut cursor = std::io::Cursor::new(&reply[28..]);
        let mut word = || u32::unpack(&mut cursor).unwrap().0;
        let before = if word() == 1 {
            let size = (u64::from(word()) << 32) | u64::from(word());
            let mtime = (word(), word());
            let ctime = (word(), word());
            Some((size, mtime, ctime))
        } else {
            None
        };
        let after = if u32::unpack(&mut cursor).unwrap().0 == 1 {
            Some(fattr3::unpack(&mut cursor).unwrap().0)
        } else {
            None
        };
        assert_eq!(
            cursor.position() as usize,
            reply.len() - 28,
            "trailing bytes"
        );
        (before, after)
    }

    /// A time of the client's is set as it is given, to the nanosecond,
    /// each on its own; the server's time is the time of the change.
    #[tokio::test]
    async fn the_times_are_set_as_asked() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let root = Credentials::root();
        age(&path, 1000);

        let both = sattr3 {
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 1_000_000_000,
                nseconds: 5,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 1_234_567_890,
                nseconds: 123_456_789,
            }),
            ..Default::default()
        };
        let reply = handle_setattr(1, &args(&file, both, None), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(
            times_of(&path),
            ((1_000_000_000, 5), (1_234_567_890, 123_456_789))
        );

        // The mtime alone, to the server's time: the atime stays.
        let before = file_clock(temp_dir.path());
        let mtime = sattr3 {
            mtime: set_mtime::SET_TO_SERVER_TIME,
            ..Default::default()
        };
        let reply = handle_setattr(2, &args(&file, mtime, None), fs.as_ref(), &root)
            .await
            .unwrap();
        let after = file_clock(temp_dir.path());
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let (atime, mtime) = times_of(&path);
        assert_eq!(atime, (1_000_000_000, 5));
        stamped_between(mtime, before, after);

        // The atime alone, to the server's time: the mtime stays.
        age(&path, 1000);
        let before = file_clock(temp_dir.path());
        let atime = sattr3 {
            atime: set_atime::SET_TO_SERVER_TIME,
            ..Default::default()
        };
        let reply = handle_setattr(3, &args(&file, atime, None), fs.as_ref(), &root)
            .await
            .unwrap();
        let after = file_clock(temp_dir.path());
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let (atime, mtime) = times_of(&path);
        stamped_between(atime, before, after);
        assert_eq!(mtime, (1000, 0));
    }

    /// `touch`: anyone who may write the file sets its times to the
    /// server's (NFS3ERR_ACCES for anyone else); a time of the client's
    /// is the owner's alone (NFS3ERR_PERM). A refused request sets none.
    #[tokio::test]
    async fn the_servers_time_takes_write_permission_and_the_clients_ownership() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o666, 1000).await;
        let path = temp_dir.path().join("file");
        let stranger = Credentials::sys(2000, 2000);
        let touch = sattr3 {
            atime: set_atime::SET_TO_SERVER_TIME,
            mtime: set_mtime::SET_TO_SERVER_TIME,
            ..Default::default()
        };
        let stamp = sattr3 {
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 5,
                nseconds: 0,
            }),
            ..Default::default()
        };

        age(&path, 1000);
        let before = file_clock(temp_dir.path());
        let reply = handle_setattr(1, &args(&file, touch, None), fs.as_ref(), &stranger)
            .await
            .unwrap();
        let after = file_clock(temp_dir.path());
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let (atime, mtime) = times_of(&path);
        stamped_between(atime, before, after);
        stamped_between(mtime, before, after);

        age(&path, 1000);
        let reply = handle_setattr(2, &args(&file, stamp, None), fs.as_ref(), &stranger)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
        assert_eq!(times_of(&path), ((1000, 0), (1000, 0)));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let reply = handle_setattr(3, &args(&file, touch, None), fs.as_ref(), &stranger)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ACCES as i32);
        assert_eq!(times_of(&path), ((1000, 0), (1000, 0)));

        // The owner sets either, whatever the mode.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let owner = Credentials::sys(1000, 1000);
        let reply = handle_setattr(4, &args(&file, stamp, None), fs.as_ref(), &owner)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(times_of(&path).1, (5, 0));
    }

    /// A size change marks the mtime changed, as truncate(2) does, unless
    /// the same request sets the mtime: then it ends with that.
    #[tokio::test]
    async fn a_size_moves_the_mtime_unless_one_is_set() {
        let (temp_dir, fs, file) = export_with_file(b"0123456789", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let root = Credentials::root();

        age(&path, 1000);
        let before = file_clock(temp_dir.path());
        let cut = sattr3 {
            size: set_size3::SET_SIZE(4),
            ..Default::default()
        };
        let reply = handle_setattr(1, &args(&file, cut, None), fs.as_ref(), &root)
            .await
            .unwrap();
        let after = file_clock(temp_dir.path());
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&path).unwrap(), b"0123");
        stamped_between(times_of(&path).1, before, after);

        let cut_and_stamp = sattr3 {
            size: set_size3::SET_SIZE(2),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 77,
                nseconds: 7,
            }),
            ..Default::default()
        };
        let reply = handle_setattr(2, &args(&file, cut_and_stamp, None), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&path).unwrap(), b"01");
        assert_eq!(times_of(&path).1, (77, 7));
    }

    /// The times of a symbolic link are its own: they are set on the link,
    /// and what it points at keeps its own.
    #[tokio::test]
    async fn a_links_times_are_set_on_the_link() {
        let (temp_dir, fs, _file) = export_with_file(b"data", 0o644, 0).await;
        let target = temp_dir.path().join("file");
        age(&target, 1000);
        let link = fs
            .symlink(
                &fs.root_file_handle(),
                &checked_entry("link"),
                "file",
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();
        let stamp = sattr3 {
            atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 3,
                nseconds: 4,
            }),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 5,
                nseconds: 6,
            }),
            ..Default::default()
        };

        let reply = handle_setattr(
            1,
            &args(&link, stamp, None),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(times_of(&temp_dir.path().join("link")), ((3, 4), (5, 6)));
        assert_eq!(times_of(&target), ((1000, 0), (1000, 0)));
    }

    /// The reply has the object before the change (size, mtime, ctime, as
    /// the permission check saw them) and after it.
    #[tokio::test]
    async fn the_reply_says_the_object_before_and_after() {
        let (temp_dir, fs, file) = export_with_file(b"0123456789", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        age(&path, 1000);
        let ctime = fs::metadata(&path).unwrap();
        let ctime = (ctime.ctime() as u32, ctime.ctime_nsec() as u32);
        let cut = sattr3 {
            size: set_size3::SET_SIZE(3),
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };

        let reply = handle_setattr(
            1,
            &args(&file, cut, None),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before, Some((10, (1000, 0), ctime)));
        let after = after.expect("the attributes after");
        assert_eq!((after.size, after.mode), (3, 0o600));
    }

    /// A guard that does not hold sets nothing, and the reply says what
    /// the object is now; one that holds lets the request through.
    #[tokio::test]
    async fn a_guard_that_does_not_hold_sets_nothing() {
        let (temp_dir, fs, file) = export_with_file(b"0123456789", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let meta = fs::metadata(&path).unwrap();
        let ctime = (meta.ctime() as u32, meta.ctime_nsec() as u32);
        let cut = sattr3 {
            size: set_size3::SET_SIZE(1),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 9,
                nseconds: 9,
            }),
            ..Default::default()
        };
        let root = Credentials::root();

        let stale = (ctime.0, ctime.1 ^ 1);
        let reply = handle_setattr(1, &args(&file, cut, Some(stale)), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_NOT_SYNC as i32);
        assert_eq!(fs::read(&path).unwrap(), b"0123456789");
        let (before, after) = wcc_of(&reply);
        assert_eq!(
            before.map(|(size, _, ctime)| (size, ctime)),
            Some((10, ctime))
        );
        assert_eq!(after.map(|after| after.size), Some(10));

        let reply = handle_setattr(2, &args(&file, cut, Some(ctime)), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::read(&path).unwrap(), b"0");
        assert_eq!(times_of(&path).1, (9, 9));
    }

    /// A refusal for want of permission carries the attributes the checks
    /// saw, as nfsd's does: before and after for ownership (NFS3ERR_PERM),
    /// after alone for write permission (NFS3ERR_ACCES).
    #[tokio::test]
    async fn a_refusal_carries_the_attributes_it_saw() {
        let (_temp_dir, fs, file) = export_with_file(b"data", 0o644, 1000).await;
        let mode = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };
        let reply = handle_setattr(
            1,
            &args(&file, mode, None),
            fs.as_ref(),
            &Credentials::sys(2000, 2000),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before.map(|(size, _, _)| size), Some(4));
        assert_eq!(
            after.map(|after| (after.mode, after.uid)),
            Some((0o644, 1000))
        );

        // Write permission is asked before the attributes before are
        // taken (nfsd's `fh_verify`): the reply has those after alone.
        let touch = sattr3 {
            mtime: set_mtime::SET_TO_SERVER_TIME,
            ..Default::default()
        };
        let reply = handle_setattr(
            2,
            &args(&file, touch, None),
            fs.as_ref(),
            &Credentials::sys(2000, 2000),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ACCES as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before, None);
        assert_eq!(after.map(|after| after.size), Some(4));
    }

    /// When the backend fails, the status is its error's, and the reply
    /// says what the object is now: what was set before the failure is.
    /// The change failing is answered by the trait's default body, which
    /// vouches for nothing before.
    #[tokio::test]
    async fn a_failed_change_says_what_the_object_is_now() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let (_temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let backend = FaultyBackend::new(*fs);
        backend.fail(Op::Setattr, std::io::ErrorKind::StorageFull);
        let mode = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };

        let reply = handle_setattr(1, &args(&file, mode, None), &backend, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_NOSPC as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before, None);
        assert_eq!(after.map(|after| after.mode), Some(0o644));
    }

    /// What the change fails with is answered as nfsd's `nfserrno`
    /// answers it (fs/nfsd/vfs.c v6.8, from line 60), for the errnos the
    /// four system calls of a change (`ftruncate`, `chmod`, `fchownat`,
    /// `utimensat`) can give, through the handler, the backend's change
    /// told to fail with each (the checked call then answered by the
    /// trait's default body, which vouches for nothing before); and the
    /// reply says what the object is then.
    /// EOPNOTSUPP and ENOSYS are NFS3ERR_NOTSUPP (they were NFS3ERR_IO).
    #[tokio::test]
    async fn what_a_change_fails_with_is_answered_as_nfsd_answers_it() {
        use crate::fsal::faulty::{FaultyBackend, Op};
        let table = [
            (libc::EPERM, nfsstat3::NFS3ERR_PERM),
            (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
            (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
            (libc::EFBIG, nfsstat3::NFS3ERR_FBIG),
            (libc::EINVAL, nfsstat3::NFS3ERR_INVAL),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::EOPNOTSUPP, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::ETXTBSY, nfsstat3::NFS3ERR_IO),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EISDIR, nfsstat3::NFS3ERR_ISDIR),
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            // nfsd has no row for EINTR: its "non-standard errno", IO.
            (libc::EINTR, nfsstat3::NFS3ERR_IO),
            // Not nfsd's, and left as they are: the one mapping
            // (`error::os_error_status`) answers every procedure that uses
            // it so, and changing it is not this change's. nfsd answers
            // ENOSYS NFS3ERR_IO, having no row for it; Rust gives it the
            // kind of EOPNOTSUPP, so it is NFS3ERR_NOTSUPP here, as RENAME,
            // LINK and MKNOD answer it: a filesystem without the call gives
            // it. nfsd answers EAGAIN NFS3ERR_JUKEBOX; here only the
            // `ftruncate` can give it (`notify_change` breaking a kernel
            // nfsd's delegation without waiting, `try_break_deleg` with no
            // inode to wait on, fs/open.c `do_truncate` v6.8), or a
            // filesystem that answers it itself.
            // nfsd answers ENOKEY NFS3ERR_PERM; here the reopen for writing
            // and the `ftruncate` of an encrypted file whose key is not
            // loaded give it (`fscrypt_file_open`,
            // `__fscrypt_prepare_setattr`, fs/crypto/hooks.c v6.8).
            (libc::ENOSYS, nfsstat3::NFS3ERR_NOTSUPP),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::ENOKEY, nfsstat3::NFS3ERR_IO),
        ];
        for (errno, wanted) in table {
            let (_temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
            let backend = FaultyBackend::new(*fs);
            backend.fail_with(Op::Setattr, errno);
            let mode = sattr3 {
                mode: set_mode3::SET_MODE(0o600),
                ..Default::default()
            };
            let reply = handle_setattr(1, &args(&file, mode, None), &backend, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), wanted as i32, "errno {errno}");
            let (before, after) = wcc_of(&reply);
            assert_eq!(before, None, "errno {errno}");
            assert_eq!(after.map(|after| after.mode), Some(0o644), "errno {errno}");
        }
    }

    /// A handle that reaches nothing by the time the change is made, the
    /// object's attributes judged before (the trait's default body: two
    /// trips), is answered by why (`error::handle_status`), as GETATTR of
    /// it would be: the object removed, NFS3ERR_STALE; a handle the
    /// backend says is not its own, NFS3ERR_STALE; one it says is
    /// malformed, NFS3ERR_BADHANDLE. A removed object's error carries
    /// ESTALE, whose kind says STALE by itself; the other two carry no OS
    /// error, and only `handle_status` tells them.
    #[tokio::test]
    async fn a_handle_gone_after_the_judgment_is_answered_by_why() {
        use crate::fsal::Unusable;
        use crate::fsal::faulty::{FaultyBackend, Op};
        let mode = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };

        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let backend = FaultyBackend::new(*fs);
        backend.answer_by_parts(Op::SetattrChecked);
        let path = temp_dir.path().join("file");
        backend.after_next(Op::Getattr, move || fs::remove_file(&path).unwrap());
        let reply = handle_setattr(1, &args(&file, mode, None), &backend, &Credentials::root())
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_STALE as i32);
        assert_eq!(wcc_of(&reply), (None, None));

        for (why, wanted) in [
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
        ] {
            let (_temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
            let backend = FaultyBackend::new(*fs);
            backend.refuse(Op::Setattr, why);
            let reply = handle_setattr(1, &args(&file, mode, None), &backend, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), wanted as i32, "{why:?}");
            let (before, after) = wcc_of(&reply);
            assert_eq!(before, None, "{why:?}");
            assert_eq!(after.map(|after| after.mode), Some(0o644), "{why:?}");
        }
    }

    /// A change made whose sync fails is answered by the sync's own error,
    /// ENOSPC NFS3ERR_NOSPC as EIO NFS3ERR_IO, and the reply has the object
    /// before and after, the change made in the attributes after.
    #[tokio::test]
    async fn a_change_whose_sync_fails_is_answered_by_the_syncs_error() {
        use crate::fsal::durable::record;
        for (errno, wanted) in [
            (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
        ] {
            let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
            let path = temp_dir.path().join("file");
            let _failing = record::fail_syncs_with(record::at(&path), errno);
            let mode = sattr3 {
                mode: set_mode3::SET_MODE(0o600),
                ..Default::default()
            };
            let reply = handle_setattr(
                1,
                &args(&file, mode, None),
                fs.as_ref(),
                &Credentials::root(),
            )
            .await
            .unwrap();
            assert_eq!(status_of(&reply), wanted as i32, "errno {errno}");
            let (before, after) = wcc_of(&reply);
            assert_eq!(before.map(|(size, _, _)| size), Some(4), "errno {errno}");
            assert_eq!(after.map(|after| after.mode), Some(0o600), "errno {errno}");
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        }
    }

    /// What the server cannot store is refused before anything is set: an
    /// id of -1 and nanoseconds of a second or more with NFS3ERR_INVAL, a
    /// size `off_t` cannot hold with NFS3ERR_FBIG, as nfsd answers it.
    #[tokio::test]
    async fn what_cannot_be_stored_is_inval_and_sets_nothing() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        age(&path, 1000);
        let before = (
            fs::read(&path).unwrap(),
            fs::metadata(&path).unwrap().mode(),
            changed(&path),
        );
        let (inval, fbig) = (nfsstat3::NFS3ERR_INVAL, nfsstat3::NFS3ERR_FBIG);
        let refused = [
            (
                inval,
                sattr3 {
                    uid: set_uid3::SET_UID(u32::MAX),
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
            (
                inval,
                sattr3 {
                    gid: set_gid3::SET_GID(u32::MAX),
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
            (
                fbig,
                sattr3 {
                    size: set_size3::SET_SIZE(1 << 63),
                    ..Default::default()
                },
            ),
            (
                inval,
                sattr3 {
                    atime: set_atime::SET_TO_CLIENT_TIME(nfstime3 {
                        seconds: 5,
                        nseconds: 1_000_000_000,
                    }),
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
            (
                inval,
                sattr3 {
                    mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                        seconds: 5,
                        nseconds: 1_000_000_000,
                    }),
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
        ];
        for (status, sattr) in refused {
            let reply = handle_setattr(
                1,
                &args(&file, sattr, None),
                fs.as_ref(),
                &Credentials::root(),
            )
            .await
            .unwrap();
            assert_eq!(status_of(&reply), status as i32, "{sattr:?}");
            let now = (
                fs::read(&path).unwrap(),
                fs::metadata(&path).unwrap().mode(),
                changed(&path),
            );
            assert_eq!(now, before, "{sattr:?}");
        }

        // The largest nanoseconds are stored.
        let largest = sattr3 {
            size: set_size3::SET_SIZE(0),
            mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                seconds: 5,
                nseconds: 999_999_999,
            }),
            uid: set_uid3::SET_UID(1234),
            ..Default::default()
        };
        let reply = handle_setattr(
            2,
            &args(&file, largest, None),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(times_of(&path).1, (5, 999_999_999));
        assert_eq!(fs::metadata(&path).unwrap().uid(), 1234);
    }

    /// A `time_how` that is none of the three cannot be decoded: the
    /// handler fails with `GarbageArgs`, which the server answers
    /// GARBAGE_ARGS (RFC 5531), and nothing is set.
    #[tokio::test]
    async fn a_time_how_that_is_none_of_the_three_is_not_decoded() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let sattr = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };
        for raw in [3u32, 0xFFFF_FFFF] {
            // The mtime's `time_how` is the word before the guard's.
            let mut wire = args(&file, sattr, None);
            let at = wire.len() - 8;
            wire[at..at + 4].copy_from_slice(&raw.to_be_bytes());
            let answer = handle_setattr(1, &wire, fs.as_ref(), &Credentials::root()).await;
            let garbage = answer.is_err_and(|e| e.is::<crate::protocol::v3::rpc::GarbageArgs>());
            assert!(garbage, "{raw}");
        }
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o644);
    }

    /// A new owner takes the set-uid bit away from the mode set with it,
    /// and the set-gid bit of a group-executable one, as nfsd does; a mode
    /// set alone keeps them.
    #[tokio::test]
    async fn a_new_owner_takes_the_set_id_bits_of_the_mode_set_with_it() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let root = Credentials::root();
        let mode_of = || fs::metadata(&path).unwrap().mode() & 0o7777;
        let set = |mode, uid: Option<u32>, gid: Option<u32>| sattr3 {
            mode: set_mode3::SET_MODE(mode),
            uid: uid.map_or(set_uid3::DONT_SET_UID, set_uid3::SET_UID),
            gid: gid.map_or(set_gid3::DONT_SET_GID, set_gid3::SET_GID),
            ..Default::default()
        };

        for (sattr, ends) in [
            (set(0o6755, None, None), 0o6755),
            (set(0o6755, Some(1234), None), 0o0755),
            (set(0o6755, None, Some(1234)), 0o0755),
            (set(0o6745, Some(4321), None), 0o2745),
        ] {
            let reply = handle_setattr(1, &args(&file, sattr, None), fs.as_ref(), &root)
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
            assert_eq!(mode_of(), ends, "{sattr:?}");
        }
        let meta = fs::metadata(&path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (4321, 1234));
    }

    /// A guard whose discriminant is neither DONT_CHECK nor CHECK is no
    /// request: XDR's bool is 0 or 1 (RFC 4506 4.4). The request is not
    /// decoded and nothing is set, where it was once read as "no guard"
    /// and the mode set past a stale ctime.
    #[tokio::test]
    async fn a_guard_that_is_neither_is_not_decoded() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        let path = temp_dir.path().join("file");
        let mode = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };
        // The guard is the last word; then a stale ctime after it.
        let mut wire = args(&file, mode, None);
        let at = wire.len() - 4;
        wire[at..].copy_from_slice(&2u32.to_be_bytes());
        wire.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 9]);
        let answer = handle_setattr(1, &wire, fs.as_ref(), &Credentials::root()).await;
        assert!(answer.is_err());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o644);
    }

    /// The owner of a file of a group it is not in sets a mode without its
    /// set-gid bit, the rest as asked (`setattr_prepare`): 2755 is 0755 and
    /// 6755 is 4755. In the group, by a supplementary gid, it keeps it.
    #[tokio::test]
    async fn a_setgid_bit_is_set_only_by_a_member_of_the_files_group() {
        let (temp_dir, fs, file) = export_with_file(b"data", 0o755, 1000).await;
        let path = temp_dir.path().join("file");
        std::os::unix::fs::chown(&path, None, Some(4321)).unwrap();
        let outsider = Credentials::sys(1000, 1000);
        let member = Credentials::Sys {
            uid: 1000,
            gid: 1000,
            gids: vec![4321],
        };
        for (caller, asked, set) in [
            (&outsider, 0o2755, 0o0755),
            (&outsider, 0o6755, 0o4755),
            (&member, 0o2755, 0o2755),
        ] {
            let mode = sattr3 {
                mode: set_mode3::SET_MODE(asked),
                ..Default::default()
            };
            let reply = handle_setattr(1, &args(&file, mode, None), fs.as_ref(), caller)
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32, "{asked:o}");
            let meta = fs::metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o7777, set, "{asked:o} by {caller:?}");
            assert_eq!((meta.uid(), meta.gid()), (1000, 4321));
        }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::WithoutChown,
    /// A change that fails part-way, in a daemon without CAP_CHOWN: the
    /// size and the mode are set, the owner is refused (EPERM, so
    /// NFS3ERR_PERM), and the times, which come after, are not set. The
    /// reply's attributes after say so, and the backend's error names what
    /// was set (`fsal::applied`).
    fn a_change_that_fails_part_way_says_what_was_set(_alone) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (temp_dir, fs, file) = export_with_file(b"0123456789", 0o644, 0).await;
            let path = temp_dir.path().join("file");
            age(&path, 1000);
            let sent = sattr3 {
                mode: set_mode3::SET_MODE(0o600),
                uid: set_uid3::SET_UID(1234),
                size: set_size3::SET_SIZE(3),
                mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                    seconds: 77,
                    nseconds: 0,
                }),
                ..Default::default()
            };

            let reply = handle_setattr(1, &args(&file, sent, None), fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
            let (before, after) = wcc_of(&reply);
            assert_eq!(before.map(|(size, _, _)| size), Some(10));
            let after = after.expect("the attributes after");
            assert_eq!((after.size, after.mode, after.uid), (3, 0o600, 0));
            let meta = fs::metadata(&path).unwrap();
            assert_eq!((meta.len(), meta.mode() & 0o7777, meta.uid()), (3, 0o600, 0));
            assert_ne!(meta.mtime(), 77);

            let wanted = NfsMessage::sattr3_to_fsal(&sent).unwrap();
            let error = fs.setattr(&file, &wanted).await.unwrap_err();
            let set = crate::fsal::SetAttributes {
                size: Some(3),
                mode: Some(0o600),
                ..Default::default()
            };
            assert_eq!(crate::fsal::applied(&error), Some(set));
            // The checked call says the same, with both sides from its
            // section.
            let gate = crate::fsal::Gate {
                kind: Requires::RegularFile,
                read_only: false,
                who: crate::fsal::Identity::new(0, 0, []),
                want: Want::Nothing,
            };
            let changed = fs.setattr_checked(&file, gate, wanted, None).await.unwrap();
            assert_eq!(crate::fsal::applied(&changed.done.unwrap_err()), Some(set));
            assert_eq!(changed.around.before.map(|before| before.size), Some(3));
            let after = changed.around.after.expect("the attributes after");
            assert_eq!((after.size, after.mode, after.uid), (3, 0o600, 0));
        });
    }
    }

    /// The owner, outside the group of a set-gid file that is not
    /// group-executable, changes its owner or its group with no mode: the
    /// file loses its set-gid bit, as nfsd's `setattr_should_drop_sgid`
    /// has it, and its set-uid bit, as any chown does. A member of the
    /// group keeps the set-gid bit; a directory keeps it whoever asks.
    #[tokio::test]
    async fn a_new_owner_or_group_from_outside_the_group_drops_the_setgid_bit() {
        let outsider = Credentials::sys(1000, 1000);
        let member = Credentials::Sys {
            uid: 1000,
            gid: 1000,
            gids: vec![4321],
        };
        let chown = sattr3 {
            uid: set_uid3::SET_UID(1000),
            ..Default::default()
        };
        let chgrp = sattr3 {
            gid: set_gid3::SET_GID(1000),
            ..Default::default()
        };
        for (caller, sattr, ends) in [
            (&outsider, chown, 0o0745),
            (&outsider, chgrp, 0o0745),
            (&member, chown, 0o2745),
        ] {
            let (temp_dir, fs, file) = export_with_file(b"data", 0o6745, 1000).await;
            let path = temp_dir.path().join("file");
            std::os::unix::fs::chown(&path, None, Some(4321)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o6745)).unwrap();
            let reply = handle_setattr(1, &args(&file, sattr, None), fs.as_ref(), caller)
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
            let mode = fs::metadata(&path).unwrap().mode() & 0o7777;
            assert_eq!(mode, ends, "{sattr:?} by {caller:?}");
        }

        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("dir");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::chown(&dir, Some(1000), Some(4321)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o2745)).unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let handle = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("dir"))
            .await
            .unwrap();
        let reply = handle_setattr(1, &args(&handle, chgrp, None), fs.as_ref(), &outsider)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2745);
    }

    /// A refusal by the kind of object, or by a read-only export, carries
    /// the object's attributes after, as nfsd's does; a handle that reaches
    /// nothing, none.
    #[tokio::test]
    async fn a_refusal_by_kind_or_export_carries_the_attributes_after() {
        use crate::config::{BackendConfig as ConfigBackend, ExportConfig, Handles};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};
        use crate::protocol::v3::nfs::ftype3;

        let size = sattr3 {
            size: set_size3::SET_SIZE(0),
            ..Default::default()
        };
        let root = Credentials::root();
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let dir = fs.root_file_handle();
        let reply = handle_setattr(1, &args(&dir, size, None), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ISDIR as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before, None);
        assert_eq!(after.map(|after| after.type_), Some(ftype3::NF3DIR));

        let read_only = TempDir::new().unwrap();
        fs::write(read_only.path().join("file"), b"data").unwrap();
        let export = ExportConfig {
            name: "/ro".to_string(),
            uid: 2,
            read_only: true,
            squash: crate::config::Squash::None,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: ConfigBackend::Local {
                path: read_only.path().to_path_buf(),
                handles: Handles::Kernel,
            },
        };
        let router =
            MultiExportFilesystem::build_from_config(&[export], crate::fsal::HandleKey::for_test())
                .unwrap();
        let ro_root = router.root_handle_for("/ro").unwrap();
        let file = router
            .lookup(&ro_root, &checked_lookup("file"))
            .await
            .unwrap();
        let reply = handle_setattr(2, &args(&file, size, None), &router, &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ROFS as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before, None);
        assert_eq!(after.map(|after| after.size), Some(4));

        // A handle whose object is gone: STALE, with a size too large for
        // a file too (FBIG is asked once the handle is settled), and no
        // attributes.
        let (temp_dir, fs, file) = export_with_file(b"data", 0o644, 0).await;
        fs::remove_file(temp_dir.path().join("file")).unwrap();
        let huge = sattr3 {
            size: set_size3::SET_SIZE(1 << 63),
            ..Default::default()
        };
        let reply = handle_setattr(3, &args(&file, huge, None), fs.as_ref(), &root)
            .await
            .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_STALE as i32);
        assert_eq!(wcc_of(&reply), (None, None));
    }

    /// A size too large for a file is refused once the permissions and the
    /// guard are settled, as nfsd refuses it, and carries the attributes
    /// before and after; a caller who may not write is refused that first.
    #[tokio::test]
    async fn a_size_too_large_comes_after_the_permissions() {
        let (_temp_dir, fs, file) = export_with_file(b"data", 0o644, 1000).await;
        let huge = sattr3 {
            size: set_size3::SET_SIZE(1 << 63),
            ..Default::default()
        };
        let reply = handle_setattr(
            1,
            &args(&file, huge, None),
            fs.as_ref(),
            &Credentials::sys(2000, 2000),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_ACCES as i32);
        let reply = handle_setattr(
            2,
            &args(&file, huge, Some((9, 9))),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_NOT_SYNC as i32);
        let reply = handle_setattr(
            3,
            &args(&file, huge, None),
            fs.as_ref(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_FBIG as i32);
        let (before, after) = wcc_of(&reply);
        assert_eq!(before.map(|(size, _, _)| size), Some(4));
        assert_eq!(after.map(|after| after.size), Some(4));
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::WithoutFowner,
    /// A change whose mode step fails after its size took effect, in a
    /// daemon without CAP_FOWNER on a file it does not own: the size is
    /// set, the mode is not (EPERM, NFS3ERR_PERM), and the backend's error
    /// names the size alone as set.
    fn a_change_whose_mode_fails_after_the_size_says_so(_alone) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (temp_dir, fs, file) = export_with_file(b"0123456789", 0o666, 1234).await;
            let path = temp_dir.path().join("file");
            let sent = sattr3 {
                size: set_size3::SET_SIZE(3),
                mode: set_mode3::SET_MODE(0o600),
                ..Default::default()
            };

            let reply = handle_setattr(1, &args(&file, sent, None), fs.as_ref(), &Credentials::root())
                .await
                .unwrap();
            assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_PERM as i32);
            let after = wcc_of(&reply).1.expect("the attributes after");
            assert_eq!((after.size, after.mode), (3, 0o666));
            let meta = fs::metadata(&path).unwrap();
            assert_eq!((meta.len(), meta.mode() & 0o7777), (3, 0o666));

            let wanted = NfsMessage::sattr3_to_fsal(&sent).unwrap();
            let error = fs.setattr(&file, &wanted).await.unwrap_err();
            let set = crate::fsal::SetAttributes {
                size: Some(3),
                ..Default::default()
            };
            assert_eq!(crate::fsal::applied(&error), Some(set));
        });
    }
    }
}
