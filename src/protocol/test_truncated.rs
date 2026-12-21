//! Arguments cut short are refused, promptly, by every decoder a request
//! goes through.
//!
//! For the RPC call header, the `AUTH_SYS` credential, and the arguments
//! of every procedure the NFS, MOUNT and PORTMAP dispatchers decode,
//! valid arguments are encoded (by the generated encoder) and each
//! prefix shorter than the whole is decoded: every one must fail, as
//! nfsd fails arguments that end early (fs/nfsd/nfs3xdr.c, the
//! `svcxdr_decode_*` helpers), and a procedure's arguments must fail as
//! [`GarbageArgs`], which the server answers GARBAGE_ARGS (RFC 5531). A
//! decoder that does not answer within [`DEADLINE`] fails the test
//! instead of hanging it: xdr-codec's `unpack_opaque_array` waited for
//! ever for a fixed-length opaque the input did not hold, and its
//! `unpack_opaque_flex` read a variable-length one short
//! (`src/protocol/xdr.rs`).
//!
//! Each `pub fn deserialize_*` of `src/protocol/v3/` must have a case
//! here, so a decoder added there is held to this too.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use xdr_codec::Pack;

use super::v3::mount::{MountMessage, dirpath};
use super::v3::nfs::*;
use super::v3::nlm::{
    NlmMessage, fsh4_access, fsh4_mode, lm_name, netobj, nlm4_cancargs, nlm4_holder, nlm4_lock,
    nlm4_lockargs, nlm4_notify, nlm4_res, nlm4_share, nlm4_shareargs, nlm4_stat, nlm4_stats,
    nlm4_testargs, nlm4_testres, nlm4_testrply, nlm4_unlockargs,
};
use super::v3::nsm::{NsmMessage, mon, mon_id, my_id, sm_name, stat_chge};
use super::v3::portmap::{PortmapMessage, mapping};
use super::v3::rpc::{
    GarbageArgs, RpcMessage, auth_flavor, auth_sys_params, deserialize_reply, msg_type,
    opaque_auth, rpc_call_msg,
};

/// How long one decode may take before it is taken to hang: far longer
/// than any takes.
const DEADLINE: Duration = Duration::from_secs(5);

/// What a decoder makes of these bytes: `Ok` when it takes them.
type Decodes = fn(&[u8]) -> anyhow::Result<()>;

/// Encoded arguments, and the decoder a request's go through.
struct Case {
    /// The function that decodes them, by name.
    decoder: &'static str,
    /// What the arguments are, for a failure to say.
    what: &'static str,
    wire: Vec<u8>,
    /// The arguments as `Debug` shows them: which arm of each union.
    shown: String,
    decodes: Decodes,
    /// Whether what it refuses must be refused as [`GarbageArgs`]: a
    /// procedure's arguments, not the call header or its credential.
    garbage: bool,
}

fn xdr<T: Pack<Vec<u8>>>(value: &T) -> Vec<u8> {
    let mut wire = Vec::new();
    value.pack(&mut wire).unwrap();
    wire
}

fn case<T: Pack<Vec<u8>> + std::fmt::Debug>(
    decoder: &'static str,
    what: &'static str,
    value: &T,
    decodes: Decodes,
) -> Case {
    Case {
        decoder,
        what,
        wire: xdr(value),
        shown: format!("{value:?}"),
        decodes,
        garbage: decoder.starts_with("deserialize_") && decoder != "deserialize_call",
    }
}

/// A handle of a whole number of words, and one that is padded.
fn handle() -> fhandle3 {
    fhandle3((1..=28).collect())
}
fn padded_handle() -> fhandle3 {
    fhandle3((1..=30).collect())
}

/// A name of a whole number of words, and one that is padded.
fn name() -> filename3 {
    filename3::new("file")
}
fn padded_name() -> filename3 {
    filename3::new("a.txt")
}

/// Arguments with a name longer than any name is, which only the decoder
/// makes (`super::v3::filename`), so they are written by hand: the
/// encoded fields `before` it, the name of `length` bytes, the encoded
/// fields `after` it.
fn with_long_name(before: &[u8], length: usize, after: &[u8]) -> Vec<u8> {
    let mut wire = before.to_vec();
    xdr_codec::pack_opaque_flex(&vec![b'n'; length], None, &mut wire).unwrap();
    wire.extend_from_slice(after);
    wire
}

/// A case of arguments with a name longer than any name is: it decodes
/// whole (the procedure answers it NFS3ERR_NAMETOOLONG), and cut short
/// anywhere, the long name included, is refused like any other.
fn long_name_case(
    decoder: &'static str,
    what: &'static str,
    wire: Vec<u8>,
    shown: String,
    decodes: Decodes,
) -> Case {
    Case {
        decoder,
        what,
        wire,
        shown,
        decodes,
        garbage: true,
    }
}

/// MON's arguments.
pub(crate) fn monitored() -> mon {
    mon {
        monitored: mon_id {
            mon_name: b"client-a".to_vec(),
            caller: my_id {
                my_name: b"host".to_vec(),
                my_prog: 100021,
                my_vers: 3,
                my_proc: 16,
            },
        },
        private_data: [7; 16],
    }
}

fn time() -> nfstime3 {
    nfstime3 {
        seconds: 7,
        nseconds: 9,
    }
}

/// A `sattr3` that sets everything, each arm with its value.
fn every_attribute() -> sattr3 {
    sattr3 {
        mode: set_mode3::SET_MODE(0o644),
        uid: set_uid3::SET_UID(1000),
        gid: set_gid3::SET_GID(100),
        size: set_size3::SET_SIZE(4096),
        atime: set_atime::SET_TO_CLIENT_TIME(time()),
        mtime: set_mtime::SET_TO_CLIENT_TIME(time()),
    }
}

/// A `sattr3` that sets nothing.
fn no_attribute() -> sattr3 {
    sattr3 {
        mode: set_mode3::DONT_SET_MODE,
        uid: set_uid3::DONT_SET_UID,
        gid: set_gid3::DONT_SET_GID,
        size: set_size3::DONT_SET_SIZE,
        atime: set_atime::SET_TO_SERVER_TIME,
        mtime: set_mtime::DONT_CHANGE,
    }
}

/// A `sattr3` that sets some things, with the time arms
/// [`no_attribute`] does not take.
fn some_attributes() -> sattr3 {
    sattr3 {
        mode: set_mode3::SET_MODE(0o600),
        uid: set_uid3::DONT_SET_UID,
        gid: set_gid3::SET_GID(100),
        size: set_size3::DONT_SET_SIZE,
        atime: set_atime::DONT_CHANGE,
        mtime: set_mtime::SET_TO_SERVER_TIME,
    }
}

fn auth_sys() -> auth_sys_params {
    auth_sys_params {
        stamp: 1,
        machinename: "client".to_string(),
        uid: 1000,
        gid: 100,
        gids: vec![100, 27],
    }
}

fn credential(body: &[u8]) -> opaque_auth {
    opaque_auth {
        flavor: auth_flavor::AUTH_SYS as u32,
        body: body.to_vec(),
    }
}

fn no_verifier() -> opaque_auth {
    opaque_auth {
        flavor: auth_flavor::AUTH_NONE as u32,
        body: Vec::new(),
    }
}

fn nfs_cases() -> Vec<Case> {
    vec![
        case(
            "deserialize_getattr3args",
            "GETATTR",
            &GETATTR3args { object: handle() },
            |d| NfsMessage::deserialize_getattr3args(d).map(drop),
        ),
        case(
            "deserialize_getattr3args",
            "GETATTR, a padded handle",
            &GETATTR3args {
                object: padded_handle(),
            },
            |d| NfsMessage::deserialize_getattr3args(d).map(drop),
        ),
        case(
            "deserialize_setattr3args",
            "SETATTR, every attribute, guarded",
            &SETATTR3args {
                object: handle(),
                new_attributes: every_attribute(),
                guard: sattrguard3::CHECK(time()),
            },
            |d| NfsMessage::deserialize_setattr3args(d).map(drop),
        ),
        case(
            "deserialize_setattr3args",
            "SETATTR, no attribute, unguarded",
            &SETATTR3args {
                object: handle(),
                new_attributes: no_attribute(),
                guard: sattrguard3::DONT_CHECK,
            },
            |d| NfsMessage::deserialize_setattr3args(d).map(drop),
        ),
        case(
            "deserialize_lookup3args",
            "LOOKUP",
            &LOOKUP3args {
                what_dir: handle(),
                name: name(),
            },
            |d| NfsMessage::deserialize_lookup3args(d).map(drop),
        ),
        case(
            "deserialize_lookup3args",
            "LOOKUP, a padded name",
            &LOOKUP3args {
                what_dir: handle(),
                name: padded_name(),
            },
            |d| NfsMessage::deserialize_lookup3args(d).map(drop),
        ),
        long_name_case(
            "deserialize_lookup3args",
            "LOOKUP, a name of 256 bytes",
            with_long_name(&xdr(&handle()), 256, &[]),
            String::new(),
            |d| NfsMessage::deserialize_lookup3args(d).map(drop),
        ),
        long_name_case(
            "deserialize_create3args",
            "CREATE, a padded name of 257 bytes, then attributes",
            with_long_name(
                &xdr(&padded_handle()),
                257,
                &xdr(&createhow3::GUARDED(every_attribute())),
            ),
            format!("{:?}", createhow3::GUARDED(every_attribute())),
            |d| NfsMessage::deserialize_create3args(d).map(drop),
        ),
        case(
            "deserialize_access3args",
            "ACCESS",
            &ACCESS3args {
                object: handle(),
                access: 0x3f,
            },
            |d| NfsMessage::deserialize_access3args(d).map(drop),
        ),
        case(
            "deserialize_readlink3args",
            "READLINK",
            &READLINK3args { symlink: handle() },
            |d| NfsMessage::deserialize_readlink3args(d).map(drop),
        ),
        case(
            "deserialize_read3args",
            "READ",
            &READ3args {
                file: handle(),
                offset: 1 << 40,
                count: 4096,
            },
            |d| NfsMessage::deserialize_read3args(d).map(drop),
        ),
        // Of a whole number of words: as nfsd, the decoder does not ask
        // for the padding of WRITE's data (`deserialize_write3args`).
        case(
            "deserialize_write3args",
            "WRITE",
            &WRITE3args {
                file: handle(),
                offset: 8,
                count: 8,
                stable: stable_how::FILE_SYNC,
                data: b"abcdefgh".to_vec(),
            },
            |d| NfsMessage::deserialize_write3args(&bytes::Bytes::copy_from_slice(d)).map(drop),
        ),
        case(
            "deserialize_write3args",
            "WRITE UNSTABLE",
            &WRITE3args {
                file: padded_handle(),
                offset: 0,
                count: 4,
                stable: stable_how::UNSTABLE,
                data: b"abcd".to_vec(),
            },
            |d| NfsMessage::deserialize_write3args(&bytes::Bytes::copy_from_slice(d)).map(drop),
        ),
        case(
            "deserialize_write3args",
            "WRITE DATA_SYNC",
            &WRITE3args {
                file: handle(),
                offset: 4096,
                count: 12,
                stable: stable_how::DATA_SYNC,
                data: b"abcdefghijkl".to_vec(),
            },
            |d| NfsMessage::deserialize_write3args(&bytes::Bytes::copy_from_slice(d)).map(drop),
        ),
        case(
            "deserialize_create3args",
            "CREATE UNCHECKED, every attribute",
            &CREATE3args {
                where_dir: handle(),
                name: padded_name(),
                how: createhow3::UNCHECKED(every_attribute()),
            },
            |d| NfsMessage::deserialize_create3args(d).map(drop),
        ),
        case(
            "deserialize_create3args",
            "CREATE GUARDED, no attribute",
            &CREATE3args {
                where_dir: handle(),
                name: name(),
                how: createhow3::GUARDED(no_attribute()),
            },
            |d| NfsMessage::deserialize_create3args(d).map(drop),
        ),
        case(
            "deserialize_create3args",
            "CREATE EXCLUSIVE",
            &CREATE3args {
                where_dir: handle(),
                name: name(),
                how: createhow3::EXCLUSIVE(createverf3([1, 2, 3, 4, 5, 6, 7, 8])),
            },
            |d| NfsMessage::deserialize_create3args(d).map(drop),
        ),
        case(
            "deserialize_mkdir3args",
            "MKDIR",
            &MKDIR3args {
                where_dir: handle(),
                name: padded_name(),
                attributes: every_attribute(),
            },
            |d| NfsMessage::deserialize_mkdir3args(d).map(drop),
        ),
        case(
            "deserialize_symlink3args",
            "SYMLINK, a target of whole words",
            &SYMLINK3args {
                where_dir: handle(),
                name: name(),
                symlink: symlinkdata3 {
                    symlink_attributes: every_attribute(),
                    symlink_data: nfspath3(b"../dir/target/xy".to_vec()),
                },
            },
            |d| NfsMessage::deserialize_symlink3args(d).map(drop),
        ),
        case(
            "deserialize_symlink3args",
            "SYMLINK, a padded target",
            &SYMLINK3args {
                where_dir: handle(),
                name: padded_name(),
                symlink: symlinkdata3 {
                    symlink_attributes: no_attribute(),
                    symlink_data: nfspath3(b"target".to_vec()),
                },
            },
            |d| NfsMessage::deserialize_symlink3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3CHR",
            &MKNOD3args {
                where_dir: handle(),
                name: name(),
                what: mknoddata3::NF3CHR(devicedata3 {
                    dev_attributes: every_attribute(),
                    major: 1,
                    minor: 3,
                }),
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3SOCK",
            &MKNOD3args {
                where_dir: handle(),
                name: padded_name(),
                what: mknoddata3::NF3SOCK(no_attribute()),
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3REG",
            &MKNOD3args {
                where_dir: handle(),
                name: name(),
                what: mknoddata3::NF3REG,
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3BLK, some attributes",
            &MKNOD3args {
                where_dir: padded_handle(),
                name: name(),
                what: mknoddata3::NF3BLK(devicedata3 {
                    dev_attributes: some_attributes(),
                    major: 8,
                    minor: 1,
                }),
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3FIFO, some attributes",
            &MKNOD3args {
                where_dir: handle(),
                name: padded_name(),
                what: mknoddata3::NF3FIFO(some_attributes()),
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3DIR",
            &MKNOD3args {
                where_dir: handle(),
                name: name(),
                what: mknoddata3::NF3DIR,
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_mknod3args",
            "MKNOD NF3LNK",
            &MKNOD3args {
                where_dir: handle(),
                name: padded_name(),
                what: mknoddata3::NF3LNK,
            },
            |d| NfsMessage::deserialize_mknod3args(d).map(drop),
        ),
        case(
            "deserialize_remove3args",
            "REMOVE",
            &REMOVE3args {
                dir: handle(),
                name: padded_name(),
            },
            |d| NfsMessage::deserialize_remove3args(d).map(drop),
        ),
        case(
            "deserialize_rmdir3args",
            "RMDIR",
            &RMDIR3args {
                dir: handle(),
                name: name(),
            },
            |d| NfsMessage::deserialize_rmdir3args(d).map(drop),
        ),
        case(
            "deserialize_rename3args",
            "RENAME",
            &RENAME3args {
                from_dir: handle(),
                from_name: padded_name(),
                to_dir: padded_handle(),
                to_name: name(),
            },
            |d| NfsMessage::deserialize_rename3args(d).map(drop),
        ),
        case(
            "deserialize_link3args",
            "LINK",
            &LINK3args {
                file: handle(),
                link_dir: padded_handle(),
                name: name(),
            },
            |d| NfsMessage::deserialize_link3args(d).map(drop),
        ),
        case(
            "deserialize_readdir3args",
            "READDIR",
            &READDIR3args {
                dir: handle(),
                cookie: 3,
                cookieverf: cookieverf3([1, 2, 3, 4, 5, 6, 7, 8]),
                count: 4096,
            },
            |d| NfsMessage::deserialize_readdir3args(d).map(drop),
        ),
        case(
            "deserialize_readdirplus3args",
            "READDIRPLUS",
            &READDIRPLUS3args {
                dir: handle(),
                cookie: 3,
                cookieverf: cookieverf3([1, 2, 3, 4, 5, 6, 7, 8]),
                dircount: 1024,
                maxcount: 4096,
            },
            |d| NfsMessage::deserialize_readdirplus3args(d).map(drop),
        ),
        case(
            "deserialize_fsstat3args",
            "FSSTAT",
            &FSSTAT3args { fsroot: handle() },
            |d| NfsMessage::deserialize_fsstat3args(d).map(drop),
        ),
        case(
            "deserialize_fsinfo3args",
            "FSINFO",
            &FSINFO3args { fsroot: handle() },
            |d| NfsMessage::deserialize_fsinfo3args(d).map(drop),
        ),
        case(
            "deserialize_pathconf3args",
            "PATHCONF",
            &PATHCONF3args { object: handle() },
            |d| NfsMessage::deserialize_pathconf3args(d).map(drop),
        ),
        case(
            "deserialize_commit3args",
            "COMMIT",
            &COMMIT3args {
                file: handle(),
                offset: 1 << 33,
                count: 0,
            },
            |d| NfsMessage::deserialize_commit3args(d).map(drop),
        ),
    ]
}

fn other_cases() -> Vec<Case> {
    vec![
        case(
            "deserialize_dirpath",
            "MOUNT MNT and UMNT",
            &dirpath(b"/data".to_vec()),
            |d| MountMessage::deserialize_dirpath(d).map(drop),
        ),
        case(
            "deserialize_dirpath",
            "MOUNT MNT and UMNT, a path of whole words",
            &dirpath(b"/exp".to_vec()),
            |d| MountMessage::deserialize_dirpath(d).map(drop),
        ),
        case(
            "deserialize_mapping",
            "PORTMAP SET, UNSET and GETPORT",
            &mapping {
                prog: 100003,
                vers: 3,
                prot: 6,
                port: 2049,
            },
            |d| PortmapMessage::deserialize_mapping(d).map(drop),
        ),
        case(
            "deserialize_port",
            "PORTMAP GETPORT's result, in a reply to the server's own call",
            &111u32,
            |d| PortmapMessage::deserialize_port(d).map(drop),
        ),
        case(
            "deserialize_reply",
            "the header of a reply to the server's own call",
            &RpcMessage::create_null_reply(0x1234_5678),
            |d| deserialize_reply(d).map(drop),
        ),
        case(
            "deserialize_call",
            "the RPC call header, an AUTH_SYS credential",
            &rpc_call_msg {
                xid: 0x1234_5678,
                mtype: msg_type::CALL,
                rpcvers: 2,
                prog: 100003,
                vers: 3,
                proc_: 1,
                cred: credential(&xdr(&auth_sys())),
                verf: no_verifier(),
            },
            |d| RpcMessage::deserialize_call(d).map(drop),
        ),
        // The body of a whole credential, cut: what `parse_credentials`
        // decodes once the header has.
        case(
            "parse_credentials",
            "the body of an AUTH_SYS credential",
            &auth_sys(),
            |d| {
                crate::rpc::auth::parse_credentials(&credential(d), &no_verifier())
                    .map(drop)
                    .map_err(|stat| anyhow::anyhow!("{stat:?}"))
            },
        ),
    ]
}

/// An `nlm4_lock` as the Linux client sends one (`caller_name` its
/// hostname, `oh` "<svid>@<hostname>"), with a padded handle; and one
/// whose fields are each of a whole number of words.
fn nlm_lock() -> nlm4_lock {
    nlm4_lock {
        caller_name: lm_name(b"client-a".to_vec()),
        fh: netobj((1..=30).collect()),
        oh: netobj(b"3@client-a".to_vec()),
        svid: 3,
        l_offset: 0,
        l_len: 0,
    }
}
fn nlm_lock_of_words() -> nlm4_lock {
    nlm4_lock {
        caller_name: lm_name(b"host".to_vec()),
        fh: netobj((1..=28).collect()),
        oh: netobj(b"1@hostx_".to_vec()),
        svid: -1,
        l_offset: u64::MAX,
        l_len: 100,
    }
}

fn cookie() -> netobj {
    netobj(vec![0x34, 0x12, 0, 0])
}

fn nlm_cases() -> Vec<Case> {
    vec![
        case(
            "deserialize_testargs",
            "NLM TEST, TEST_MSG, GRANTED, GRANTED_MSG",
            &nlm4_testargs {
                cookie: cookie(),
                exclusive: true,
                alock: nlm_lock(),
            },
            |d| {
                NlmMessage::deserialize_testargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_lockargs",
            "NLM LOCK, LOCK_MSG, NM_LOCK",
            &nlm4_lockargs {
                cookie: cookie(),
                block: true,
                exclusive: true,
                alock: nlm_lock(),
                reclaim: false,
                state: 3,
            },
            |d| {
                NlmMessage::deserialize_lockargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_lockargs",
            "NLM LOCK, a reclaim of fields of whole words",
            &nlm4_lockargs {
                cookie: netobj(Vec::new()),
                block: false,
                exclusive: false,
                alock: nlm_lock_of_words(),
                reclaim: true,
                state: 0,
            },
            |d| {
                NlmMessage::deserialize_lockargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_cancargs",
            "NLM CANCEL, CANCEL_MSG",
            &nlm4_cancargs {
                cookie: cookie(),
                block: true,
                exclusive: false,
                alock: nlm_lock(),
            },
            |d| {
                NlmMessage::deserialize_cancargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_unlockargs",
            "NLM UNLOCK, UNLOCK_MSG",
            &nlm4_unlockargs {
                cookie: cookie(),
                alock: nlm_lock(),
            },
            |d| {
                NlmMessage::deserialize_unlockargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_shareargs",
            "NLM SHARE, UNSHARE",
            &nlm4_shareargs {
                cookie: cookie(),
                share: nlm4_share {
                    caller_name: lm_name(b"pc".to_vec()),
                    fh: netobj((1..=30).collect()),
                    oh: netobj(b"owner".to_vec()),
                    mode: fsh4_mode::fsm_DW,
                    access: fsh4_access::fsa_RW,
                },
                reclaim: false,
            },
            |d| {
                NlmMessage::deserialize_shareargs(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_notify",
            "NLM FREE_ALL",
            &nlm4_notify {
                name: b"client-a".to_vec(),
                state: 5,
            },
            |d| {
                NlmMessage::deserialize_notify(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_stat_chge",
            "NSM NOTIFY",
            &stat_chge {
                mon_name: b"client-a".to_vec(),
                state: 5,
            },
            |d| Ok(NsmMessage::deserialize_stat_chge(d).map(drop)?),
        ),
        case(
            "deserialize_sm_name",
            "NSM STAT",
            &sm_name {
                mon_name: b"client-a".to_vec(),
            },
            |d| Ok(NsmMessage::deserialize_sm_name(d).map(drop)?),
        ),
        case("deserialize_mon", "NSM MON", &monitored(), |d| {
            Ok(NsmMessage::deserialize_mon(d).map(drop)?)
        }),
        case(
            "deserialize_mon_id",
            "NSM UNMON",
            &monitored().monitored,
            |d| Ok(NsmMessage::deserialize_mon_id(d).map(drop)?),
        ),
        case(
            "deserialize_my_id",
            "NSM UNMON_ALL",
            &monitored().monitored.caller,
            |d| Ok(NsmMessage::deserialize_my_id(d).map(drop)?),
        ),
        case(
            "deserialize_testres",
            "NLM TEST_RES, a holder",
            &nlm4_testres {
                cookie: cookie(),
                test_stat: nlm4_testrply::NLM4_DENIED(nlm4_holder {
                    exclusive: true,
                    svid: 2,
                    oh: netobj(b"2@client-b".to_vec()),
                    l_offset: 10,
                    l_len: 100,
                }),
            },
            |d| {
                NlmMessage::deserialize_testres(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_testres",
            "NLM TEST_RES, granted",
            &nlm4_testres {
                cookie: cookie(),
                test_stat: nlm4_testrply::NLM4_GRANTED,
            },
            |d| {
                NlmMessage::deserialize_testres(d)
                    .map(drop)
                    .map_err(Into::into)
            },
        ),
        case(
            "deserialize_res",
            "NLM LOCK_RES, CANCEL_RES, UNLOCK_RES, GRANTED_RES",
            &nlm4_res {
                cookie: cookie(),
                stat: nlm4_stat {
                    stat: nlm4_stats::NLM4_DENIED_NOLOCKS,
                },
            },
            |d| NlmMessage::deserialize_res(d).map(drop).map_err(Into::into),
        ),
    ]
}

/// What is wrong with `case`: its whole arguments not decoded, any
/// shorter prefix decoded, or refused other than as [`GarbageArgs`]
/// when it must be, or a decode that did not answer within
/// [`DEADLINE`] (after which the rest of the case is not tried: its
/// thread is still in that decode).
fn check(case: &Case) -> Vec<String> {
    let label = format!("{} ({})", case.what, case.decoder);
    let whole = case.wire.len();
    let (sender, answers) = mpsc::channel();
    let wire = case.wire.clone();
    let decodes = case.decodes;
    std::thread::spawn(move || {
        for cut in (0..=wire.len()).rev() {
            if sender.send((cut, decodes(&wire[..cut]))).is_err() {
                return;
            }
        }
    });
    let mut wrong = Vec::new();
    let mut decoded_short = Vec::new();
    let mut not_garbage = Vec::new();
    for cut in (0..=whole).rev() {
        match answers.recv_timeout(DEADLINE) {
            Ok((_, Ok(()))) if cut < whole => decoded_short.push(cut),
            Ok((_, Err(e))) if cut == whole => {
                wrong.push(format!("{label}: the whole {whole} bytes are refused: {e}"))
            }
            Ok((_, Err(e))) if case.garbage && !e.is::<GarbageArgs>() => not_garbage.push(cut),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {
                wrong.push(format!(
                    "{label}: cut to {cut} of {whole} bytes, no answer in {DEADLINE:?}"
                ));
                break;
            }
            Err(RecvTimeoutError::Disconnected) => {
                wrong.push(format!(
                    "{label}: cut to {cut} of {whole} bytes, it panicked"
                ));
                break;
            }
        }
    }
    if !decoded_short.is_empty() {
        decoded_short.reverse();
        wrong.push(format!(
            "{label}: decoded when cut to {decoded_short:?} of {whole} bytes"
        ));
    }
    if !not_garbage.is_empty() {
        not_garbage.reverse();
        wrong.push(format!(
            "{label}: refused when cut to {not_garbage:?} of {whole} bytes, not as GarbageArgs"
        ));
    }
    wrong
}

#[test]
fn arguments_cut_short_are_refused_promptly() {
    let mut wrong = Vec::new();
    for case in nfs_cases().iter().chain(&other_cases()).chain(&nlm_cases()) {
        wrong.extend(check(case));
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The unions and enums of the arguments, each as `Debug` names the field
/// it is in, and the enum of xdr/v3/nfs.x whose values name its arms.
const ARMS: [(&str, &str); 10] = [
    ("how", "createmode3"),
    ("what", "ftype3"),
    ("mode", "set_mode3_how"),
    ("uid", "set_uid3_how"),
    ("gid", "set_gid3_how"),
    ("size", "set_size3_how"),
    ("atime", "time_how"),
    ("mtime", "time_how"),
    ("guard", "sattrguard3_how"),
    ("stable", "stable_how"),
];

/// The names of the values of `enum name` in the XDR `spec`.
fn enum_values(spec: &str, name: &str) -> Vec<String> {
    let start = format!("enum {name} {{");
    let body = spec
        .split(&start)
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    body.split(',')
        .map(|value| {
            let named = value.split('=').next().unwrap();
            named.split_whitespace().last().unwrap().to_string()
        })
        .collect()
}

/// Whether `shown` has `arm` as a whole name: `atime: DONT_CHANGE`, not
/// a longer name that starts so.
fn shows_arm(shown: &str, arm: &str) -> bool {
    shown.match_indices(arm).any(|(at, _)| {
        let after = shown[at + arm.len()..].chars().next();
        !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// Every arm of every union and enum in the arguments, each in the field
/// it is in (a time's arms in atime and in mtime), is in some case: a
/// case whose removal leaves an arm with none, such as CREATE EXCLUSIVE,
/// fails this.
#[test]
fn every_arm_has_a_case() {
    let shown: Vec<String> = nfs_cases().into_iter().map(|case| case.shown).collect();
    let spec = include_str!("../../xdr/v3/nfs.x");
    let mut missing = Vec::new();
    for (field, name) in ARMS {
        let values = enum_values(spec, name);
        assert!(values.len() >= 2, "{name}: {values:?}");
        for value in values {
            let arm = format!("{field}: {value}");
            if !shown.iter().any(|case| shows_arm(case, &arm)) {
                missing.push(arm);
            }
        }
    }
    assert!(missing.is_empty(), "no case for: {missing:?}");
    assert!(shows_arm("how: EXCLUSIVE(", "how: EXCLUSIVE"));
    assert!(!shows_arm("what: NF3REGX", "what: NF3REG"));
    let ftype = enum_values(spec, "ftype3");
    assert_eq!(
        ftype.first().map(String::as_str),
        Some("NF3REG"),
        "{ftype:?}"
    );
    assert_eq!(
        ftype.last().map(String::as_str),
        Some("NF3FIFO"),
        "{ftype:?}"
    );
}

/// The modules of `src/protocol/v3/`, by name, and their source. A
/// module `v3/mod.rs` declares that is not here fails
/// [`every_decoder_has_a_case`].
const V3: [(&str, &str); 8] = [
    ("filename", include_str!("v3/filename.rs")),
    ("mount", include_str!("v3/mount.rs")),
    ("nfs", include_str!("v3/nfs.rs")),
    ("nlm", include_str!("v3/nlm.rs")),
    ("nsm", include_str!("v3/nsm.rs")),
    ("portmap", include_str!("v3/portmap.rs")),
    ("reply", include_str!("v3/reply.rs")),
    ("rpc", include_str!("v3/rpc.rs")),
];

/// Every `pub fn deserialize_*` of `src/protocol/v3/` has a case.
#[test]
fn every_decoder_has_a_case() {
    let cases: Vec<&str> = nfs_cases()
        .iter()
        .chain(&other_cases())
        .chain(&nlm_cases())
        .map(|case| case.decoder)
        .collect();
    for declared in include_str!("v3/mod.rs").split("pub mod ").skip(1) {
        let module = declared.split(';').next().unwrap();
        assert!(
            V3.iter().any(|(name, _)| *name == module),
            "v3::{module} is not in V3"
        );
    }
    let mut missing = Vec::new();
    let mut found = 0;
    for (module, source) in V3 {
        for after in source.split("pub fn deserialize_").skip(1) {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let decoder = format!("deserialize_{name}");
            found += 1;
            if !cases.contains(&decoder.as_str()) {
                missing.push(format!("v3::{module}: {decoder}"));
            }
        }
    }
    assert!(found >= 24, "{found} decoders found in src/protocol/v3");
    assert!(missing.is_empty(), "no case for:\n{}", missing.join("\n"));
}

/// `Ok` when `decoded`, else [`GarbageArgs`].
fn ok_if(decoded: bool) -> anyhow::Result<()> {
    if decoded {
        Ok(())
    } else {
        Err(GarbageArgs::new("as asked").into())
    }
}

/// The check finds what it is for: a decoder that takes a prefix, one
/// that refuses the whole, one that refuses other than as `GarbageArgs`,
/// one that panics, and one that does not answer (it waits, without
/// spinning, until the test binary exits).
#[test]
fn the_check_finds_what_it_is_for() {
    let with = |decodes: Decodes| Case {
        decoder: "test",
        what: "test",
        wire: vec![0; 8],
        shown: String::new(),
        decodes,
        garbage: true,
    };
    assert!(check(&with(|d| ok_if(d.len() == 8))).is_empty());
    let short = check(&with(|d| ok_if(d.len() >= 4)));
    assert!(
        short.len() == 1 && short[0].contains("[4, 5, 6, 7]"),
        "{short:?}"
    );
    let refused = check(&with(|_| ok_if(false)));
    assert!(
        refused.len() == 1 && refused[0].contains("whole"),
        "{refused:?}"
    );
    let other = |d: &[u8]| match d.len() {
        8 => Ok(()),
        _ => Err(anyhow::anyhow!("not GarbageArgs")),
    };
    let not_garbage = check(&with(other));
    assert!(
        not_garbage.len() == 1 && not_garbage[0].contains("[0, 1, 2, 3, 4, 5, 6, 7]"),
        "{not_garbage:?}"
    );
    let header = Case {
        garbage: false,
        ..with(other)
    };
    assert!(
        check(&header).is_empty(),
        "the call header is not arguments"
    );
    let panics = check(&with(|d| ok_if(d.len() == 8 || panic!("as asked"))));
    assert!(
        panics.len() == 1 && panics[0].contains("panicked"),
        "{panics:?}"
    );
    let hangs = check(&with(|d| {
        while d.len() < 6 {
            std::thread::park();
        }
        ok_if(true)
    }));
    assert!(
        hangs.len() == 2 && hangs[0].contains("cut to 5 of 8 bytes, no answer"),
        "{hangs:?}"
    );
}
