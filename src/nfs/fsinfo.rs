// NFS FSINFO Procedure (Procedure 19)
//
// Returns static filesystem information

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::protocol::v3::nfs::NfsMessage;
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

// FSINFO property constants
const FSF3_LINK: u32 = 0x0001; // Server supports hard links
const FSF3_SYMLINK: u32 = 0x0002; // Server supports symbolic links
const FSF3_HOMOGENEOUS: u32 = 0x0008; // PATHCONF is valid for all files
const FSF3_CANSETTIME: u32 = 0x0010; // Server can set time on server

/// Handle NFS FSINFO procedure (procedure 19)
///
/// Returns static filesystem information such as maximum sizes and capabilities.
///
/// # Arguments
/// * `xid` - Transaction ID from the request
/// * `args_data` - Serialized FSINFO3args (fsroot handle)
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply message with filesystem information
pub async fn handle_fsinfo(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    // No permission check: attribute and link-target reads only need a
    // valid handle (RFC 1813 §4.4), so the credential is unused here.
    _cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS FSINFO called (xid={})", xid);

    // Deserialize arguments (fsroot handle)
    debug!(
        "FSINFO: args_data = {} bytes, hex: {:02x?}",
        args_data.len(),
        args_data.get(..100).unwrap_or(args_data)
    );

    let args = NfsMessage::deserialize_fsinfo3args(args_data)?;

    debug!(
        "FSINFO: fsroot_handle={} bytes, hex: {:02x?}",
        args.fsroot.0.len(),
        &args.fsroot.0
    );

    // Get filesystem attributes
    let obj_attrs = match filesystem.getattr(&args.fsroot.0).await {
        Ok(attrs) => attrs,
        Err(e) => {
            debug!("FSINFO failed: {}", e);
            // By the type of the error, as GETATTR, whose fetch this is,
            // answers it. NFS3ERR_IO, for a failure that says nothing of
            // the handle, is not in RFC 1813's list for FSINFO (3.3.19),
            // which has no status for a disk that failed; it is what
            // FSSTAT and PATHCONF answer here too. nfsd answers most such
            // failures NFS3ERR_STALE (`nfsd_set_fh_dentry`,
            // fs/nfsd/nfsfh.c), which has the client give up a handle that
            // is good.
            let error_status = super::error::classify_handle_error(&e);

            let res_data = NfsMessage::create_fsinfo_error_response(error_status)?;
            return RpcMessage::create_success_reply_with_data(xid, res_data);
        }
    };

    // Define filesystem capabilities and limits. The maxima are what the
    // server enforces, from `crate::limits`, where their basis is: READ
    // and WRITE are cut to rtmax / wtmax (a short read or write), and a
    // WRITE past maxfilesize is NFS3ERR_FBIG.
    //
    // The preferred sizes are the maxima: RFC 1813 3.3.19 says rtpref and
    // wtpref "should be the same as rtmax [wtmax] unless there is a clear
    // benefit in performance or efficiency", and nfsd answers
    // `svc_max_payload` for all four (fs/nfsd/nfs3proc.c,
    // `nfsd3_proc_fsinfo`). They matter: a Linux client mounted without
    // rsize/wsize takes them as its transfer sizes (fs/nfs/client.c,
    // `nfs_server_set_fsinfo`), so a smaller rtpref is more READs for the
    // same bytes. What a request may hold is budgeted for requests of
    // the maxima already (`rpc::connections::REQUEST_MEMORY`).
    let rtmax = crate::limits::MAX_DATA;
    let rtpref = crate::limits::MAX_DATA;
    let rtmult = 4096; // 4 KB - suggested read multiple
    let wtmax = crate::limits::MAX_DATA;
    let wtpref = crate::limits::MAX_DATA;
    let wtmult = 4096; // 4 KB - suggested write multiple
    // dtpref, "the preferred size of a READDIR request" (RFC 1813
    // 3.3.19), is the most a listing's reply may be. nfsd answers its
    // largest payload here too (`nfsd3_proc_fsinfo`). A Linux client asks
    // for min(dtpref, rsize) bytes of a directory at a time at most
    // (fs/nfs/client.c, `nfs_server_set_fsinfo`), growing to that as a
    // listing goes on (fs/nfs/dir.c, `nfs_grow_dtsize`) from where it
    // starts, `NFS_INIT_DTSIZE`: a page in v6.8, 64 KiB in v7.0. With
    // 8192, which this was, `ls -l` of a directory of 100,000 entries
    // took a default mount 2,084 READDIRPLUS calls; it takes 21 (the
    // client's own counters, Linux 7.0 client and server in one VM, the
    // same in two runs made apart). The calls are the fact. The time was
    // 1.15 s with 2,084 and, with 21, 0.53 s in one run and 0.98 s in
    // another: about a second either way. A reply is one buffer of what
    // the request allows (`crate::nfs::dir_reply`), which a request's
    // memory is budgeted for (`rpc::connections::REQUEST_MEMORY`).
    let dtpref = crate::limits::MAX_DIR_REPLY;
    let maxfilesize = crate::limits::MAX_FILE_SIZE;

    // The times SETATTR sets are kept to a second: `time_delta` is what
    // "the server guarantees only to preserve times to" (RFC 1813 3.3.19).
    // SETATTR hands the nanoseconds a client sends to the filesystem
    // (`utimensat(2)`), which keeps what its own granularity allows: all
    // of them on ext4, XFS, Btrfs or tmpfs, less elsewhere (FAT keeps two
    // seconds of an mtime). The backend does not know which, so this says
    // what nfsd says for every export ("{1, 0} means the server is
    // accurate only to the nearest second", `nfs3svc_time_delta` in
    // fs/nfsd/nfs3xdr.c); the Linux client only stores it
    // (fs/nfs/client.c). It was {0, 1} while SETATTR set no time at all.
    // It belongs to the filesystem, not the server: NFSv4's time_delta is
    // an attribute of each filesystem (RFC 8881 5.8.2.39), which the FSAL
    // would then have to give per export.
    let time_delta_seconds = 1u32;
    let time_delta_nseconds = 0u32;

    // Filesystem properties. FSF3_CANSETTIME: SETATTR sets atime and mtime,
    // to the server's time or to the client's (`Filesystem::setattr`).
    let properties = FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME;

    debug!(
        "FSINFO success: rtmax={}, wtmax={}, dtpref={}",
        rtmax, wtmax, dtpref
    );

    // Convert FSAL attributes to NFS fattr3
    let nfs_attrs = NfsMessage::fsal_to_fattr3(&obj_attrs);

    // Create successful response (manually serialized with proper post_op_attr)
    let res_data = NfsMessage::create_fsinfo_ok(
        nfs_attrs,
        rtmax,
        rtpref,
        rtmult,
        wtmax,
        wtpref,
        wtmult,
        dtpref,
        maxfilesize,
        time_delta_seconds,
        time_delta_nseconds,
        properties,
    )?;

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use crate::protocol::v3::nfs::nfsstat3;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_fsinfo_root() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Get root handle
        let root_handle = fs.root_file_handle();

        // Serialize FSINFO3args
        use crate::protocol::v3::nfs::FSINFO3args;
        use xdr_codec::Pack;

        let args = FSINFO3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(root_handle),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call FSINFO
        let result = handle_fsinfo(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(result.is_ok(), "FSINFO should succeed");

        let reply = result.unwrap();
        assert!(!reply.is_empty(), "Reply should contain data");
    }

    /// rtmax, wtmax and maxfilesize are the limits READ and WRITE enforce,
    /// and the preferred sizes are those maxima; dtpref is the most a
    /// READDIR's reply may be.
    #[tokio::test]
    async fn it_advertises_the_limits_the_server_enforces() {
        use crate::protocol::v3::nfs::FSINFO3args;
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let mut args = Vec::new();
        FSINFO3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(fs.root_file_handle()),
        }
        .pack(&mut args)
        .unwrap();

        let reply = handle_fsinfo(1, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();

        // RPC header (24), status, attributes_follow, fattr3 (84), then
        // rtmax, rtpref, rtmult, wtmax, wtpref, wtmult, dtpref, maxfilesize.
        let word = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        assert_eq!(word(24), nfsstat3::NFS3_OK as u32);
        assert_eq!(word(116), crate::limits::MAX_DATA, "rtmax");
        assert_eq!(word(120), crate::limits::MAX_DATA, "rtpref");
        assert_eq!(word(128), crate::limits::MAX_DATA, "wtmax");
        assert_eq!(word(132), crate::limits::MAX_DATA, "wtpref");
        assert_eq!(word(140), crate::limits::MAX_DIR_REPLY, "dtpref");
        let maxfilesize = u64::from_be_bytes(reply[144..152].try_into().unwrap());
        assert_eq!(maxfilesize, crate::limits::MAX_FILE_SIZE);
    }

    #[tokio::test]
    async fn test_fsinfo_invalid_handle() {
        // Create temp filesystem
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();

        // Use invalid file handle
        use crate::protocol::v3::nfs::FSINFO3args;
        use xdr_codec::Pack;

        let args = FSINFO3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        };

        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();

        // Call FSINFO
        let result = handle_fsinfo(12345, &args_buf, fs.as_ref(), &Credentials::root()).await;

        assert!(
            result.is_ok(),
            "FSINFO should return error response (not panic)"
        );
    }

    /// FSINFO of a handle that reaches no object is answered by why, and
    /// of an object whose attributes could not be had by the error,
    /// whatever the words around either: malformed NFS3ERR_BADHANDLE, not
    /// the server's or its object gone NFS3ERR_STALE (RFC 1813 2.6), a
    /// server short of memory NFS3ERR_JUKEBOX, any other failure
    /// NFS3ERR_IO.
    #[tokio::test]
    async fn attributes_that_cannot_be_had_are_answered_by_the_error() {
        use crate::fsal::Unusable;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use xdr_codec::Pack;

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
        let mut args = Vec::new();
        crate::protocol::v3::nfs::FSINFO3args {
            fsroot: crate::protocol::v3::nfs::fhandle3(backend.inner().root_file_handle()),
        }
        .pack(&mut args)
        .unwrap();
        let answered = async || {
            let reply = handle_fsinfo(1, &args, &backend, &Credentials::root()).await;
            i32::from_be_bytes(reply.unwrap()[24..28].try_into().unwrap())
        };
        for (why, status) in [
            (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
            (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
            (Unusable::Gone, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.refuse(Op::Getattr, why);
            assert_eq!(answered().await, status as i32, "{why:?}");
        }
        for (errno, status) in [
            (libc::ESTALE, nfsstat3::NFS3ERR_STALE),
            (libc::ENOENT, nfsstat3::NFS3ERR_STALE),
            (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
            (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
            (libc::EIO, nfsstat3::NFS3ERR_IO),
            (libc::EACCES, nfsstat3::NFS3ERR_IO),
        ] {
            backend.fail_with(Op::Getattr, errno);
            assert_eq!(answered().await, status as i32, "{errno}");
        }
    }

    /// What FSINFO says of times is what SETATTR does: it sets them
    /// (FSF3_CANSETTIME), and keeps them to the second (`time_delta`).
    #[tokio::test]
    async fn fsinfo_says_times_are_set_and_kept_to_the_second() {
        use crate::protocol::v3::nfs::{FSINFO3args, fattr3, fhandle3};
        use xdr_codec::{Pack, Unpack};

        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let mut args = Vec::new();
        FSINFO3args {
            fsroot: fhandle3(fs.root_file_handle()),
        }
        .pack(&mut args)
        .unwrap();

        let reply = handle_fsinfo(1, &args, fs.as_ref(), &Credentials::root())
            .await
            .unwrap();
        assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK");
        let mut body = std::io::Cursor::new(&reply[28..]);
        assert_eq!(u32::unpack(&mut body).unwrap().0, 1, "attributes follow");
        fattr3::unpack(&mut body).unwrap();
        for _ in 0..7 {
            u32::unpack(&mut body).unwrap(); // rtmax .. dtpref
        }
        u64::unpack(&mut body).unwrap(); // maxfilesize
        let time_delta = (
            u32::unpack(&mut body).unwrap().0,
            u32::unpack(&mut body).unwrap().0,
        );
        let properties = u32::unpack(&mut body).unwrap().0;
        assert_eq!(body.position() as usize, reply.len() - 28);

        assert_eq!(time_delta, (1, 0));
        assert_eq!(properties & FSF3_CANSETTIME, FSF3_CANSETTIME);
    }
}
