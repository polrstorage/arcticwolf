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

    /// Create a successful NULL reply
    pub fn create_null_reply(xid: u32) -> rpc_reply_msg {
        rpc_reply_msg {
            xid,
            mtype: msg_type::REPLY,
            stat: reply_stat::MSG_ACCEPTED,
            verf: opaque_auth {
                flavor: auth_flavor::AUTH_NONE,
                body: vec![],
            },
            accept_stat: accept_stat::SUCCESS,
        }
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

    /// Create a `MSG_DENIED` / `AUTH_ERROR` reply (RFC 5531 §9).
    ///
    /// The generated `rpc_reply_msg` is flattened around the accepted-reply
    /// shape and has no room for `reject_stat` / `auth_stat`, so the
    /// rejected form is packed by hand:
    /// `xid, REPLY, MSG_DENIED, AUTH_ERROR, auth_stat`.
    pub fn create_auth_error_reply(xid: u32, stat: auth_stat) -> Result<BytesMut> {
        let mut buf = Vec::with_capacity(20);
        xid.pack(&mut buf)?;
        msg_type::REPLY.pack(&mut buf)?;
        reply_stat::MSG_DENIED.pack(&mut buf)?;
        reject_stat::AUTH_ERROR.pack(&mut buf)?;
        stat.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create an RPC error reply for unsupported programs
    pub fn create_prog_unavail_reply(xid: u32) -> Result<BytesMut> {
        Self::create_accepted_error_reply(xid, accept_stat::PROG_UNAVAIL)
    }

    /// The reply to a call whose arguments do not decode ([`GarbageArgs`]).
    pub fn create_garbage_args_reply(xid: u32) -> Result<BytesMut> {
        Self::create_accepted_error_reply(xid, accept_stat::GARBAGE_ARGS)
    }

    /// An accepted reply that carries no result, only `stat`.
    fn create_accepted_error_reply(xid: u32, stat: accept_stat) -> Result<BytesMut> {
        let rpc_reply = rpc_reply_msg {
            xid,
            mtype: msg_type::REPLY,
            stat: reply_stat::MSG_ACCEPTED,
            verf: opaque_auth {
                flavor: auth_flavor::AUTH_NONE,
                body: vec![],
            },
            accept_stat: stat,
        };
        Self::serialize_reply(&rpc_reply)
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
    let (args, _bytes_read) = T::unpack(&mut Cursor::new(data)).map_err(GarbageArgs::new)?;
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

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
