// NFS Procedure Dispatcher
//
// Routes incoming NFS RPC calls to the appropriate procedure handler.
//
// The dispatcher takes `&dyn NfsBackend` so each handler can borrow the
// trait view it actually needs: most handlers only touch `Filesystem`,
// while the handlers additionally consult `ExportRegistry` via
// `access_check` to enforce per-export `read_only` and squash
// configuration against the caller's credentials.

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::metrics::Metrics;
use crate::protocol::v3::nfs::NfsMessage;
use crate::protocol::v3::reply::to_rpc_reply;
use crate::protocol::v3::rpc::rpc_call_msg;
use crate::rpc::auth::Credentials;
use crate::rpc::peer::Peer;

use super::{
    access, commit, create, fsinfo, fsstat, getattr, link, lookup, mkdir, mknod, null, pathconf,
    read, readdir, readdirplus, readlink, remove, rename, rmdir, setattr, symlink, write,
};

/// Dispatch NFS procedure call to appropriate handler
///
/// # Arguments
/// * `call` - Parsed RPC call message
/// * `args_data` - Procedure arguments data
/// * `backend` - Combined filesystem + export registry view
/// * `metrics` - Operational counters; the matching per-op counter is
///   bumped on entry (Phase 7). The server-wide `rpc_errors_total` is bumped
///   centrally in `crate::rpc::server` when this function returns `Err`, so
///   it is not touched here.
/// * `cred` - Caller identity from the RPC credential; each handler maps it
///   through the export's squash policy and checks POSIX permissions
///   (`access_check` / `perm`) before touching the backend.
///
/// # Returns
/// Serialized RPC reply message
pub async fn dispatch(
    call: &rpc_call_msg,
    args_data: &[u8],
    backend: &dyn NfsBackend,
    metrics: &Metrics,
    cred: &Credentials,
) -> Result<BytesMut> {
    let shared = Bytes::copy_from_slice(args_data);
    dispatch_record(call, &shared, backend, metrics, cred).await
}

/// The NFS program number (RFC 1813 section 1.4).
pub const NFS_PROGRAM: u32 = 100003;

/// NFS version 3, the one served (`crate::rpc::programs`).
pub const NFS_V3: u32 = 3;

crate::rpc::programs::procedure_enum! {
/// The procedures of NFS version 3 (RFC 1813 section 3), under their
/// numbers: every one is served. Any other number is answered PROC_UNAVAIL
/// before the dispatcher is called (`crate::rpc::programs`), as nfsd
/// answers a procedure past its table (net/sunrpc/svc.c,
/// `svc_generic_init_request`: `vs_nproc`, 22 for NFSv3).
pub enum Procedure {
    Null = 0,
    Getattr = 1,
    Setattr = 2,
    Lookup = 3,
    Access = 4,
    Readlink = 5,
    Read = 6,
    Write = 7,
    Create = 8,
    Mkdir = 9,
    Symlink = 10,
    Mknod = 11,
    Remove = 12,
    Rmdir = 13,
    Rename = 14,
    Link = 15,
    Readdir = 16,
    Readdirplus = 17,
    Fsstat = 18,
    Fsinfo = 19,
    Pathconf = 20,
    Commit = 21,
}
}

/// [`dispatch`], for arguments that are a share of the record the request
/// came in. A WRITE's data is then taken from the record to the call that
/// writes it without a copy, where `dispatch`, for a caller that holds
/// the arguments by itself, copies them once.
///
/// The call's version and procedure are checked here as the server checks
/// them (`crate::rpc::programs`); one it would not execute is an error.
/// The server itself calls [`dispatch_procedure`] with the procedure it
/// has checked, and the peer the call came from; a call made here came
/// over no connection, and is given [`Peer::IN_PROCESS`].
pub async fn dispatch_record(
    call: &rpc_call_msg,
    args: &Bytes,
    backend: &dyn NfsBackend,
    metrics: &Metrics,
    cred: &Credentials,
) -> Result<BytesMut> {
    match crate::rpc::programs::resolve(&[NFS_PROGRAM], call.prog, call.vers, call.proc_)? {
        crate::rpc::programs::Procedure::Nfs3(procedure) => {
            let peer = Peer::IN_PROCESS;
            dispatch_procedure(procedure, call, args, backend, metrics, cred, peer).await
        }
        // Not reached: on a port that serves NFS alone, the table maps
        // every call it does not refuse to an NFSv3 procedure. A client
        // never gets here either way: the server calls
        // `dispatch_procedure`; this function is for tests and
        // `crate::measure`.
        other => Err(anyhow!("not an NFSv3 procedure: {other:?}")),
    }
}

/// Executes `procedure`, of NFS version 3, the call `call`, whose
/// arguments are `args`, from `peer`: what the server calls once the RPC
/// layer has found the call to be one (`crate::rpc::programs`).
pub async fn dispatch_procedure(
    procedure: Procedure,
    call: &rpc_call_msg,
    args: &Bytes,
    backend: &dyn NfsBackend,
    metrics: &Metrics,
    cred: &Credentials,
    peer: Peer,
) -> Result<BytesMut> {
    let args_data: &[u8] = args;
    let xid = call.xid;

    debug!("NFS dispatcher: procedure={procedure:?}, xid={xid}, from {peer}");

    // Count the op on entry, before the handler runs — an op that the
    // handler later rejects (bad args, stale handle) still counts as a
    // dispatched invocation of that procedure.
    metrics.nfs_ops.record(procedure);

    // Every backend call of the request is watched for an object that is
    // gone, and an error answer to such a request is NFS3ERR_STALE
    // (`super::stale`).
    let watched = super::stale::Watched::new(backend, args_data);
    let backend: &dyn NfsBackend = &watched;

    let reply = match procedure {
        Procedure::Null => null::handle_null(xid).await,
        Procedure::Getattr => getattr::handle_getattr(xid, args_data, backend, cred).await,
        Procedure::Setattr => {
            let args = NfsMessage::deserialize_setattr3args(args_data)?;
            let reply = setattr::handle_setattr(&args, backend, cred).await;
            to_rpc_reply(xid, &reply)
        }
        Procedure::Lookup => lookup::handle_lookup(xid, args_data, backend, cred).await,
        Procedure::Access => access::handle_access(xid, args_data, backend, cred).await,
        Procedure::Readlink => readlink::handle_readlink(xid, args_data, backend, cred).await,
        Procedure::Read => read::handle_read(xid, args_data, backend, cred).await,
        Procedure::Write => write::handle_write(xid, args, backend, cred).await,
        Procedure::Create => create::handle_create(xid, args_data, backend, cred).await,
        Procedure::Mkdir => mkdir::handle_mkdir(xid, args_data, backend, cred).await,
        Procedure::Symlink => symlink::handle_symlink(xid, args_data, backend, cred).await,
        Procedure::Mknod => mknod::handle_mknod(xid, args_data, backend, cred).await,
        Procedure::Remove => {
            let args = NfsMessage::deserialize_remove3args(args_data)?;
            let reply = remove::handle_remove(&args, backend, cred).await;
            to_rpc_reply(xid, &reply)
        }
        Procedure::Rmdir => {
            let args = NfsMessage::deserialize_rmdir3args(args_data)?;
            let reply = rmdir::handle_rmdir(&args, backend, cred).await;
            to_rpc_reply(xid, &reply)
        }
        Procedure::Rename => {
            let args = NfsMessage::deserialize_rename3args(args_data)?;
            let reply = rename::handle_rename(&args, backend, cred).await;
            to_rpc_reply(xid, &reply)
        }
        Procedure::Link => {
            let args = NfsMessage::deserialize_link3args(args_data)?;
            let reply = link::handle_link(&args, backend, cred).await;
            to_rpc_reply(xid, &reply)
        }
        Procedure::Readdir => readdir::handle_readdir(xid, args_data, backend, cred).await,
        Procedure::Readdirplus => {
            readdirplus::handle_readdirplus(xid, args_data, backend, cred).await
        }
        Procedure::Fsstat => fsstat::handle_fsstat(xid, args_data, backend, cred).await,
        Procedure::Fsinfo => fsinfo::handle_fsinfo(xid, args_data, backend, cred).await,
        Procedure::Pathconf => pathconf::handle_pathconf(xid, args_data, backend, cred).await,
        // Intentionally not refused on a read-only export (its gate is
        // told `ReadOnly::Serves`): Linux nfs-utils serves COMMIT on
        // read-only exports too, so writes that race with an export flip
        // don't surface as ROFS at sync time.
        Procedure::Commit => commit::handle_commit(xid, args_data, backend, cred).await,
    };
    reply.map(|reply| watched.answer(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BackendConfig, ExportConfig};
    use crate::fsal::MultiExportFilesystem;
    use crate::protocol::v3::rpc::RpcMessage;
    use std::sync::atomic::Ordering::Relaxed;
    use tempfile::TempDir;

    /// Hand-roll an NFSv3 RPC call header for `proc_` and round-trip it
    /// through `deserialize_call` so the test stays independent of the
    /// xdrgen field naming (mirrors `mount::mnt`'s `make_mnt_call`).
    fn make_nfs_call(proc_: u32) -> rpc_call_msg {
        make_nfs_call_with_xid(0, proc_)
    }

    /// [`make_nfs_call`] numbered `xid`, for the tests that look for the
    /// call's xid in the reply.
    fn make_nfs_call_with_xid(xid: u32, proc_: u32) -> rpc_call_msg {
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&xid.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtype = CALL
        buf.extend_from_slice(&2u32.to_be_bytes()); // rpcvers
        buf.extend_from_slice(&100003u32.to_be_bytes()); // NFS program
        buf.extend_from_slice(&3u32.to_be_bytes()); // NFS v3
        buf.extend_from_slice(&proc_.to_be_bytes());
        // cred + verf: both AUTH_NONE with empty body.
        for _ in 0..4 {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        RpcMessage::deserialize_call(&buf).expect("synthetic call must deserialize")
    }

    /// An xid no reply carries by accident: not zero, and no two bytes alike.
    const XID: u32 = 0x0a0b_0c0d;

    /// A real single-export `MultiExportFilesystem` rooted at a tempdir. The
    /// per-op counter is bumped before the handler runs, so the handlers can
    /// fail on the empty arg buffer without affecting what we assert.
    fn test_backend() -> (MultiExportFilesystem, TempDir) {
        let dir = TempDir::new().expect("tempdir");
        let exports = vec![ExportConfig {
            name: "/data".to_string(),
            uid: 1,
            read_only: false,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: dir.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }];
        let fs =
            MultiExportFilesystem::build_from_config(&exports, crate::fsal::HandleKey::for_test())
                .expect("build backend");
        (fs, dir)
    }

    /// Each procedure is found under its RFC 1813 number, all 22 of them
    /// in order, and no number past them finds one.
    #[test]
    fn each_procedure_is_found_under_its_number() {
        assert_eq!(Procedure::ALL.len(), 22);
        for (number, &procedure) in Procedure::ALL.iter().enumerate() {
            assert_eq!(procedure as usize, number);
            assert_eq!(Procedure::from_number(number as u32), Some(procedure));
        }
        assert_eq!(Procedure::from_number(22), None);
    }

    #[tokio::test]
    async fn dispatch_bumps_per_op_counters() {
        let (backend, _dir) = test_backend();
        let metrics = Metrics::new();

        // 3 GETATTR (proc 1), 2 READ (proc 6). Empty args make the handlers
        // themselves error, but the op counter is bumped on entry — which is
        // exactly the contract under test.
        for _ in 0..3 {
            let call = make_nfs_call(1);
            let _ = dispatch(&call, &[], &backend, &metrics, &Credentials::root()).await;
        }
        for _ in 0..2 {
            let call = make_nfs_call(6);
            let _ = dispatch(&call, &[], &backend, &metrics, &Credentials::root()).await;
        }

        assert_eq!(metrics.nfs_ops.getattr.load(Relaxed), 3);
        assert_eq!(metrics.nfs_ops.read.load(Relaxed), 2);
        assert_eq!(metrics.nfs_ops.write.load(Relaxed), 0);

        // NULL (proc 0) is the one path that succeeds with empty args.
        let call = make_nfs_call(0);
        dispatch(&call, &[], &backend, &metrics, &Credentials::root())
            .await
            .expect("NULL must succeed");
        assert_eq!(metrics.nfs_ops.null.load(Relaxed), 1);
    }

    /// CREATE, MKDIR and MKNOD sent with no mode make their object with
    /// mode 0, as nfsd does (`nfsd3_create_file`, `nfsd_create_locked`:
    /// the backend's checked calls make it with `sent.mode.unwrap_or(0)`).
    #[tokio::test]
    async fn an_object_made_with_no_mode_sent_has_mode_0() {
        use crate::fsal::ExportRegistry;
        use crate::protocol::v3::nfs::{fhandle3, filename3};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use xdr_codec::Pack;

        let (backend, dir) = test_backend();
        // The export squashes root to nobody: let anyone change the directory.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        // A sattr3 that sets nothing: mode, uid, gid, size unset; atime and
        // mtime DONT_CHANGE.
        let nothing = [0u32; 6];
        // (procedure, name, what comes between the name and the sattr3)
        let calls: [(u32, &str, &[u32]); 3] = [
            (8, "file", &[0]),  // CREATE UNCHECKED
            (9, "dir", &[]),    // MKDIR
            (11, "fifo", &[7]), // MKNOD NF3FIFO
        ];
        for (procedure, name, between) in calls {
            let mut args = Vec::new();
            fhandle3(backend.root_handle_for("/data").unwrap())
                .pack(&mut args)
                .unwrap();
            filename3::new(name).pack(&mut args).unwrap();
            for word in between.iter().chain(nothing.iter()) {
                word.pack(&mut args).unwrap();
            }
            let reply = dispatch(
                &make_nfs_call_with_xid(XID, procedure),
                &args,
                &backend,
                &Metrics::new(),
                &Credentials::root(),
            )
            .await
            .unwrap();
            assert_eq!(reply[24..28], [0, 0, 0, 0], "{name}: NFS3_OK");
            let meta = std::fs::symlink_metadata(dir.path().join(name)).unwrap();
            assert_eq!(meta.mode() & 0o7777, 0, "{name}");
        }
    }

    /// The size, mtime and ctime of `path`, as a `wcc_attr` carries them
    /// on the wire: a size of eight bytes, then two `nfstime3`.
    fn wcc_attr_of(path: &std::path::Path) -> Vec<u8> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).unwrap();
        let mut wire = meta.size().to_be_bytes().to_vec();
        for (seconds, nanoseconds) in [
            (meta.mtime(), meta.mtime_nsec()),
            (meta.ctime(), meta.ctime_nsec()),
        ] {
            wire.extend_from_slice(&(seconds as u32).to_be_bytes());
            wire.extend_from_slice(&(nanoseconds as u32).to_be_bytes());
        }
        wire
    }

    /// The size, mtime and ctime in the `fattr3` that starts at `at` of
    /// `reply`, as a `wcc_attr` would carry them: after its type, mode,
    /// nlink, uid and gid (20 bytes) the size, then `used`, `rdev`, `fsid`,
    /// `fileid` and `atime` (40 bytes), then `mtime` and `ctime`.
    fn wcc_attr_in_fattr3(reply: &[u8], at: usize) -> Vec<u8> {
        let mut wire = reply[at + 20..at + 28].to_vec();
        wire.extend_from_slice(&reply[at + 68..at + 84]);
        wire
    }

    /// REMOVE through the dispatcher: the arguments come off the wire, the
    /// handler runs, and its typed reply goes back as bytes: the
    /// directory before (as it was read before the request) and after (as
    /// it is read after it).
    #[tokio::test]
    async fn remove_is_decoded_run_and_encoded() {
        use crate::fsal::ExportRegistry;
        use crate::protocol::v3::nfs::{REMOVE3args, fhandle3, filename3};
        use std::os::unix::fs::PermissionsExt;
        use xdr_codec::Pack;

        let (backend, dir) = test_backend();
        std::fs::write(dir.path().join("file"), "data").unwrap();
        // The export squashes root to nobody: let anyone change the directory.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();

        let mut args = Vec::new();
        REMOVE3args {
            dir: fhandle3(backend.root_handle_for("/data").unwrap()),
            name: filename3::new("file"),
        }
        .pack(&mut args)
        .unwrap();
        let before = wcc_attr_of(dir.path());

        let reply = dispatch(
            &make_nfs_call_with_xid(XID, 12),
            &args,
            &backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap();

        assert_eq!(reply[..4], XID.to_be_bytes(), "the xid of the call");
        assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK after the RPC header");
        assert_eq!(reply[28..32], [0, 0, 0, 1], "dir_wcc.before: present");
        assert_eq!(reply[32..56], before, "dir_wcc.before: as before the call");
        assert_eq!(reply[56..60], [0, 0, 0, 1], "dir_wcc.after: present");
        assert_eq!(
            reply.len(),
            60 + 84,
            "the directory's fattr3 ends the reply"
        );
        let after = wcc_attr_of(dir.path());
        assert_eq!(
            wcc_attr_in_fattr3(&reply, 60),
            after,
            "dir_wcc.after: as now"
        );
        assert_ne!(after, before, "the directory changed");
        assert!(!dir.path().join("file").exists());
    }

    /// RMDIR through the dispatcher: the arguments come off the wire, the
    /// handler runs, and its typed reply goes back as bytes, the parent
    /// before and after.
    #[tokio::test]
    async fn rmdir_is_decoded_run_and_encoded() {
        use crate::fsal::ExportRegistry;
        use crate::protocol::v3::nfs::{RMDIR3args, fhandle3, filename3};
        use std::os::unix::fs::PermissionsExt;
        use xdr_codec::Pack;

        let (backend, dir) = test_backend();
        std::fs::create_dir(dir.path().join("empty")).unwrap();
        // The export squashes root to nobody: let anyone change the directory.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();

        let mut args = Vec::new();
        RMDIR3args {
            dir: fhandle3(backend.root_handle_for("/data").unwrap()),
            name: filename3::new("empty"),
        }
        .pack(&mut args)
        .unwrap();
        let before = wcc_attr_of(dir.path());

        let reply = dispatch(
            &make_nfs_call_with_xid(XID, 13),
            &args,
            &backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap();

        assert_eq!(reply[..4], XID.to_be_bytes(), "the xid of the call");
        assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK after the RPC header");
        assert_eq!(reply[28..32], [0, 0, 0, 1], "dir_wcc.before: present");
        assert_eq!(reply[32..56], before, "dir_wcc.before: as before the call");
        assert_eq!(reply[56..60], [0, 0, 0, 1], "dir_wcc.after: present");
        let after = wcc_attr_of(dir.path());
        assert_eq!(
            wcc_attr_in_fattr3(&reply, 60),
            after,
            "dir_wcc.after: as now"
        );
        assert!(!dir.path().join("empty").exists());
    }

    #[tokio::test]
    async fn dispatch_rejects_non_v3_without_counting() {
        let (backend, _dir) = test_backend();
        let metrics = Metrics::new();
        // proc 1 (GETATTR) but version is forced to 2 by editing the call —
        // simpler to just build a v2 header.
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&0u32.to_be_bytes()); // xid
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtype
        buf.extend_from_slice(&2u32.to_be_bytes()); // rpcvers
        buf.extend_from_slice(&100003u32.to_be_bytes());
        buf.extend_from_slice(&2u32.to_be_bytes()); // NFS vers = 2 (unsupported)
        buf.extend_from_slice(&1u32.to_be_bytes()); // GETATTR
        for _ in 0..4 {
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
        let call = RpcMessage::deserialize_call(&buf).expect("deserialize");
        let result = dispatch(&call, &[], &backend, &metrics, &Credentials::root()).await;
        assert!(result.is_err(), "NFS v2 must be rejected");
        // Version check precedes the counter bump, so nothing is recorded.
        assert_eq!(metrics.nfs_ops.getattr.load(Relaxed), 0);
    }

    /// The length of a handle on the wire. Up to 64 bytes (FHSIZE3, RFC
    /// 1813 2.4) a handle is decoded and answered as a handle: one of 0 or
    /// 64 bytes that is no handle of the server's is NFS3ERR_BADHANDLE.
    /// Longer than that is not an `nfs_fh3` at all: the arguments do not
    /// decode: dispatch fails with `GarbageArgs`, which the server answers
    /// GARBAGE_ARGS (RFC 5531), as nfsd does (`nfsd_dispatch`,
    /// nfssvc.c:1047 and 1084, for a handle of length 0 or over 64 refused
    /// by `svcxdr_decode_nfs_fh3`, nfs3xdr.c:88; here 0 decodes, and is a
    /// handle too short to carry an export uid).
    #[tokio::test]
    async fn a_handle_of_0_or_64_bytes_is_answered_and_one_of_65_is_not_decoded() {
        let (backend, _dir) = test_backend();
        // The export's uid, then bytes of no version a handle has.
        let getattr = |length: usize| {
            let mut handle = 1u32.to_be_bytes().to_vec();
            handle.resize(length.max(4), 0xAB);
            handle.truncate(length);
            let mut wire = (length as u32).to_be_bytes().to_vec();
            wire.extend(handle);
            wire.resize(wire.len().next_multiple_of(4), 0);
            wire
        };
        for length in [0, 64] {
            let reply = dispatch(
                &make_nfs_call(1),
                &getattr(length),
                &backend,
                &Metrics::new(),
                &Credentials::root(),
            )
            .await
            .unwrap();
            let status = u32::from_be_bytes(reply[24..28].try_into().unwrap());
            let badhandle = crate::protocol::v3::nfs::nfsstat3::NFS3ERR_BADHANDLE as u32;
            assert_eq!(status, badhandle, "{length}");
        }
        let result = dispatch(
            &make_nfs_call(1),
            &getattr(65),
            &backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await;
        let garbage = result.is_err_and(|e| e.is::<crate::protocol::v3::rpc::GarbageArgs>());
        assert!(garbage, "a handle of 65 bytes");
    }
}
