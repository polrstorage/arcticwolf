// RPC Protocol Middleware
//
// Wraps xdrgen-generated RPC types and provides serialization helpers

use anyhow::Result;
use bytes::BytesMut;
use std::io::Cursor;
use xdr_codec::{Pack, Unpack};

// Include xdrgen-generated RPC types
#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    clippy::all,
    clippy::restriction,
    reason = "xdrgen output"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/rpc_generated.rs"));
}

// Re-export generated types
pub use generated::*;

/// `RPC_VERSION` as a word of the wire: the only RPC version served.
pub const RPC_VERSION_SERVED: u32 = RPC_VERSION as u32;
const _: () = assert!(RPC_VERSION_SERVED as i64 == RPC_VERSION);

/// What the first three words of a record say it is, read before the
/// rest of its call header is decoded: nfsd reads the same words first,
/// and in this order (the direction in net/sunrpc/svcsock.c,
/// `svc_tcp_recvfrom`, over TCP, and in svc.c, `svc_process`, over UDP;
/// then the RPC version in `svc_process_common`, before the credential).
#[derive(Debug, PartialEq, Eq)]
pub enum Header {
    /// A CALL of RPC version 2: the rest is decoded as one.
    Call,
    /// Not a CALL: a REPLY, or a word that is no `msg_type`. Nothing is
    /// executed and nothing is answered, as nfsd drops it and keeps the
    /// connection (over TCP in `svc_tcp_recvfrom`: `receive_cb_reply`
    /// finds no backchannel, -EAGAIN; over UDP "bad direction" in
    /// `svc_process`). Told before the RPC version: a reply's third word
    /// is its `reply_stat`.
    NotACall,
    /// A CALL of another RPC version: answered RPC_MISMATCH.
    OtherRpcVersion { xid: u32 },
    /// Too short to say: decoded as a call, which fails.
    Short,
}

impl Header {
    pub fn of(record: &[u8]) -> Self {
        let word = |at: usize| {
            record
                .get(at..at + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_be_bytes)
        };
        match (word(0), word(4), word(8)) {
            (Some(_), Some(mtype), _) if mtype != msg_type::CALL as u32 => Self::NotACall,
            (Some(xid), Some(_), Some(rpcvers)) if rpcvers != RPC_VERSION_SERVED => {
                Self::OtherRpcVersion { xid }
            }
            (Some(_), Some(_), Some(_)) => Self::Call,
            _ => Self::Short,
        }
    }
}

/// Wrapper for RPC messages providing serialization helpers
pub struct RpcMessage;

impl RpcMessage {
    /// Deserialize RPC call from bytes
    pub fn deserialize_call(data: &[u8]) -> Result<rpc_call_msg> {
        let mut cursor = Cursor::new(data);
        let (msg, _bytes_read) = rpc_call_msg::unpack(&mut cursor)?;
        Ok(msg)
    }

    /// Serialize RPC reply to bytes
    pub fn serialize_reply(reply: &rpc_reply_msg) -> Result<BytesMut> {
        let mut buf = Vec::new();
        reply.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// The header of an accepted reply to `xid` saying `data`, with the
    /// empty AUTH_NONE verifier the server sends.
    fn accepted(xid: u32, data: reply_data) -> rpc_reply_msg {
        rpc_reply_msg {
            xid,
            mtype: msg_type::REPLY,
            body: reply_body::MSG_ACCEPTED(accepted_reply {
                verf: opaque_auth {
                    flavor: auth_flavor::AUTH_NONE as u32,
                    body: vec![],
                },
                reply_data: data,
            }),
        }
    }

    /// Create a successful NULL reply: the header of every reply whose
    /// procedure ran, its results to follow.
    pub fn create_null_reply(xid: u32) -> rpc_reply_msg {
        Self::accepted(xid, reply_data::SUCCESS)
    }

    /// Create a successful reply with procedure result data
    ///
    /// Combines RPC reply header with procedure-specific result data
    pub fn create_success_reply_with_data(xid: u32, proc_data: BytesMut) -> Result<BytesMut> {
        // Create RPC reply header
        let rpc_reply = Self::create_null_reply(xid);
        let rpc_header = Self::serialize_reply(&rpc_reply)?;

        // Combine RPC header + procedure result data
        let mut response = BytesMut::with_capacity(rpc_header.len() + proc_data.len());
        response.extend_from_slice(&rpc_header);
        response.extend_from_slice(&proc_data);

        Ok(response)
    }

    /// An accepted reply that is only its header: `data` is any arm but
    /// SUCCESS, whose results would follow.
    pub fn create_accepted_reply(xid: u32, data: reply_data) -> Result<BytesMut> {
        Self::serialize_reply(&Self::accepted(xid, data))
    }

    /// A `MSG_DENIED` reply (RFC 5531 §9): `xid, REPLY, MSG_DENIED`, then
    /// `rejected`.
    pub fn create_rejected_reply(xid: u32, rejected: rejected_reply) -> Result<BytesMut> {
        Self::serialize_reply(&rpc_reply_msg {
            xid,
            mtype: msg_type::REPLY,
            body: reply_body::MSG_DENIED(rejected),
        })
    }

    /// Create a `MSG_DENIED` / `AUTH_ERROR` reply (RFC 5531 §9):
    /// `xid, REPLY, MSG_DENIED, AUTH_ERROR, auth_stat`.
    pub fn create_auth_error_reply(xid: u32, stat: auth_stat) -> Result<BytesMut> {
        Self::create_rejected_reply(xid, rejected_reply::AUTH_ERROR(stat))
    }

    /// The reply to a call of an RPC version other than 2: `MSG_DENIED` /
    /// `RPC_MISMATCH` with the versions served, 2 to 2 (RFC 5531 §9:
    /// "RPC_MISMATCH = 0, /* RPC version number != 2 */"), as nfsd sends
    /// it (net/sunrpc/svc.c, `svc_process_common`: `err_bad_rpc`). A
    /// Linux client fails the call with EPROTONOSUPPORT
    /// (net/sunrpc/clnt.c, `rpc_decode_header`).
    pub fn create_rpc_mismatch_reply(xid: u32) -> Result<BytesMut> {
        Self::create_rejected_reply(
            xid,
            rejected_reply::RPC_MISMATCH(mismatch_info {
                low: RPC_VERSION_SERVED,
                high: RPC_VERSION_SERVED,
            }),
        )
    }

    /// Create an RPC error reply for unsupported programs
    pub fn create_prog_unavail_reply(xid: u32) -> Result<BytesMut> {
        Self::create_accepted_reply(xid, reply_data::PROG_UNAVAIL)
    }

    /// The reply to a call whose arguments do not decode ([`GarbageArgs`]).
    pub fn create_garbage_args_reply(xid: u32) -> Result<BytesMut> {
        Self::create_accepted_reply(xid, reply_data::GARBAGE_ARGS)
    }
}

/// A procedure's arguments that do not decode: cut short, a length over
/// a field's maximum, a discriminant no arm has, a name that is no UTF-8.
/// The server answers the call GARBAGE_ARGS (RFC 5531 section 9), as nfsd
/// does when a procedure's `pc_decode` fails (`nfsd_dispatch`,
/// fs/nfsd/nfssvc.c), and as mountd does for every procedure, UMNT
/// included, when `svc_getargs` fails (`rpc_dispatch`, nfs-utils
/// support/nfs/rpcdispatch.c: `svcerr_decode`). A Linux client sends the
/// call twice more, then fails it with EIO (`rpc_decode_header`,
/// net/sunrpc/clnt.c; `tk_garb_retry`). The call header and credential
/// are not arguments: they are not answered so.
#[derive(Debug)]
pub struct GarbageArgs(String);

impl GarbageArgs {
    pub fn new(why: impl std::fmt::Display) -> Self {
        Self(why.to_string())
    }
}

impl std::fmt::Display for GarbageArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "arguments that do not decode: {}", self.0)
    }
}

impl std::error::Error for GarbageArgs {}

/// A procedure's arguments, decoded from `data` by the generated decoder;
/// a failure is [`GarbageArgs`]. Every `deserialize_*` of the protocol
/// middleware but `RpcMessage::deserialize_call` decodes through this.
pub fn decode_args<T>(data: &[u8]) -> Result<T>
where
    T: for<'a> Unpack<Cursor<&'a [u8]>>,
{
    Ok(decode(data)?)
}

/// [`decode_args`], whose failure can be nothing but [`GarbageArgs`]: for
/// a caller whose type must say so (`crate::nlm`).
pub fn decode<T>(data: &[u8]) -> std::result::Result<T, GarbageArgs>
where
    T: for<'a> Unpack<Cursor<&'a [u8]>>,
{
    let (args, _bytes_read) = T::unpack(&mut Cursor::new(data)).map_err(GarbageArgs::new)?;
    Ok(args)
}

/// The header of an accepted reply to `xid` whose procedure ran, its
/// results to follow: xid, REPLY, MSG_ACCEPTED, the empty AUTH_NONE
/// verifier, SUCCESS. The words [`RpcMessage::create_null_reply`] encodes
/// to, written without an encoder that could fail: for a reply that must
/// be made whatever happens (`crate::nlm`).
pub fn success_header(xid: u32) -> BytesMut {
    let words = [
        xid,
        msg_type::REPLY as u32,
        reply_stat::MSG_ACCEPTED as u32,
        auth_flavor::AUTH_NONE as u32,
        0,
        accept_stat::SUCCESS as u32,
    ];
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// The header of a call this server makes (`crate::rpc::outbound`):
/// `xid`, CALL, RPC version 2, `prog`, `vers`, `proc`, and AUTH_NONE for
/// credential and verifier, which is what `sm-notify` sends (nfs-utils
/// support/nsm/rpc.c, `nsm_xmit_notify`: `authnone_create`).
pub fn serialize_call(xid: u32, prog: u32, vers: u32, proc: u32) -> Result<Vec<u8>> {
    let none = || opaque_auth {
        flavor: auth_flavor::AUTH_NONE as u32,
        body: Vec::new(),
    };
    let call = rpc_call_msg {
        xid,
        mtype: msg_type::CALL,
        rpcvers: RPC_VERSION_SERVED,
        prog,
        vers,
        proc_: proc,
        cred: none(),
        verf: none(),
    };
    let mut wire = Vec::new();
    call.pack(&mut wire)?;
    Ok(wire)
}

/// A reply to a call this server made: its header, and the bytes after
/// it (a procedure's results when the header says SUCCESS).
#[derive(Debug)]
pub struct Reply {
    pub header: rpc_reply_msg,
    pub results: Vec<u8>,
}

/// The reply in `data`; [`GarbageArgs`] when its header does not decode.
pub fn deserialize_reply(data: &[u8]) -> Result<Reply> {
    let mut cursor = Cursor::new(data);
    let (header, used) = rpc_reply_msg::unpack(&mut cursor).map_err(GarbageArgs::new)?;
    let results = data.get(used..).unwrap_or_default().to_vec();
    Ok(Reply { header, results })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call's header decodes as the call it is; a reply's results are
    /// what follows its header.
    #[test]
    fn a_call_and_a_reply_round_trip() {
        let call = RpcMessage::deserialize_call(&serialize_call(5, 100024, 1, 6).unwrap()).unwrap();
        assert_eq!(
            (call.xid, call.rpcvers, call.prog, call.vers, call.proc_),
            (5, 2, 100024, 1, 6)
        );
        assert_eq!((call.cred.flavor, call.verf.flavor), (0, 0));
        let mut wire = success_header(5).to_vec();
        wire.extend_from_slice(&[0, 0, 3, 0x2b]);
        let reply = deserialize_reply(&wire).unwrap();
        assert_eq!(reply.header.xid, 5);
        assert_eq!(reply.results, [0, 0, 3, 0x2b]);
    }

    /// The words of `bytes`.
    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .chunks_exact(4)
            .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
            .collect()
    }

    /// An accepted reply that carries only its `accept_stat`: xid, REPLY,
    /// MSG_ACCEPTED, an empty AUTH_NONE verifier, the stat, nothing after.
    #[test]
    fn error_replies_carry_their_accept_stat_and_nothing_else() {
        let unavail = RpcMessage::create_prog_unavail_reply(7).unwrap();
        assert_eq!(words(&unavail), [7, 1, 0, 0, 0, 1]);
        let garbage = RpcMessage::create_garbage_args_reply(8).unwrap();
        assert_eq!(words(&garbage), [8, 1, 0, 0, 0, 4]);
    }

    /// The rejected replies: xid, REPLY, MSG_DENIED, then RPC_MISMATCH
    /// with the RPC versions served, 2 to 2, or AUTH_ERROR and its stat.
    #[test]
    fn rejected_replies_carry_their_reject_stat_and_what_it_takes() {
        let mismatch = RpcMessage::create_rpc_mismatch_reply(9).unwrap();
        assert_eq!(words(&mismatch), [9, 1, 1, 0, 2, 2]);
        let denied = RpcMessage::create_auth_error_reply(10, auth_stat::AUTH_TOOWEAK).unwrap();
        assert_eq!(words(&denied), [10, 1, 1, 1, 5]);
    }

    /// PROG_MISMATCH carries the range after its stat.
    #[test]
    fn prog_mismatch_carries_the_range() {
        let range = mismatch_info { low: 3, high: 4 };
        let reply = RpcMessage::create_accepted_reply(11, reply_data::PROG_MISMATCH(range));
        assert_eq!(words(&reply.unwrap()), [11, 1, 0, 0, 0, 2, 3, 4]);
        let header = RpcMessage::serialize_reply(&RpcMessage::create_null_reply(12)).unwrap();
        assert_eq!(words(&header), [12, 1, 0, 0, 0, 0]);
    }

    /// The header written by hand is the one the encoder writes, for any
    /// xid.
    #[test]
    fn the_success_header_is_the_encoded_one() {
        for xid in [0, 12, 0x8000_0001, u32::MAX] {
            let encoded = RpcMessage::serialize_reply(&RpcMessage::create_null_reply(xid));
            assert_eq!(success_header(xid), encoded.unwrap(), "xid {xid}");
        }
    }

    /// What the first words of a record say it is.
    #[test]
    fn a_header_is_told_by_its_first_three_words() {
        let record = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|w| w.to_be_bytes()).collect() };
        assert_eq!(Header::of(&record(&[1, 0, 2, 100003])), Header::Call);
        assert_eq!(Header::of(&record(&[1, 1, 2, 100003])), Header::NotACall);
        assert_eq!(Header::of(&record(&[1, 7])), Header::NotACall);
        // Real replies: the third word is MSG_ACCEPTED or MSG_DENIED.
        assert_eq!(Header::of(&record(&[1, 1, 0, 0, 0, 0])), Header::NotACall);
        assert_eq!(Header::of(&record(&[1, 1, 1, 1, 5])), Header::NotACall);
        assert_eq!(
            Header::of(&record(&[5, 0, 3, 100003])),
            Header::OtherRpcVersion { xid: 5 }
        );
        assert_eq!(Header::of(&record(&[1, 0])), Header::Short);
        assert_eq!(Header::of(&[0, 0, 0, 1, 0, 0]), Header::Short);
    }

    /// Arguments that do not decode say so, and why.
    #[test]
    fn garbage_args_say_why() {
        let error = decode_args::<mismatch_info>(&[0, 0, 0, 1]).unwrap_err();
        assert!(error.is::<GarbageArgs>());
        let said = error.to_string();
        let prefix = "arguments that do not decode: ";
        assert!(
            said.starts_with(prefix) && said.len() > prefix.len(),
            "{said}"
        );
    }
}
