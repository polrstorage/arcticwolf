// Network Status Monitor Protocol Middleware
//
// Wraps xdrgen-generated NSM types: what the server sends a client's
// status monitor (src/nlm/reach.rs), and what it answers one (src/nsm/).

use anyhow::Result;
use bytes::BytesMut;
use xdr_codec::Pack;

use super::rpc::{GarbageArgs, decode, success_header};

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
    include!(concat!(env!("OUT_DIR"), "/nsm_generated.rs"));
}

pub use generated::*;

/// NSM's program, version and procedures, as words of the wire.
pub const SM_PROGRAM: u32 = 100_024;
pub const SM_VERSION: u32 = 1;
pub const SM_NULL: u32 = 0;
pub const SM_NOTIFY: u32 = 6;
const _: () = assert!(SM_PROGRAM as i64 == SM_PROG && SM_VERSION as i64 == SM_VERS);

pub struct NsmMessage;

impl NsmMessage {
    /// SM_NOTIFY's arguments: `mon_name` and the state number `state`,
    /// which the wire carries as an `int`. A name longer than
    /// `SM_MAXSTRLEN` is refused by the generated encoder.
    pub fn serialize_notify(mon_name: &[u8], state: u32) -> Result<Vec<u8>> {
        let args = stat_chge {
            mon_name: mon_name.to_vec(),
            state: i32::from_ne_bytes(state.to_ne_bytes()),
        };
        let mut wire = Vec::new();
        args.pack(&mut wire)?;
        Ok(wire)
    }

    /// STAT.
    pub fn deserialize_sm_name(data: &[u8]) -> Result<sm_name, GarbageArgs> {
        decode(data)
    }

    /// MON.
    pub fn deserialize_mon(data: &[u8]) -> Result<mon, GarbageArgs> {
        decode(data)
    }

    /// UNMON.
    pub fn deserialize_mon_id(data: &[u8]) -> Result<mon_id, GarbageArgs> {
        decode(data)
    }

    /// UNMON_ALL.
    pub fn deserialize_my_id(data: &[u8]) -> Result<my_id, GarbageArgs> {
        decode(data)
    }

    /// NOTIFY.
    pub fn deserialize_stat_chge(data: &[u8]) -> Result<stat_chge, GarbageArgs> {
        decode(data)
    }

    /// The accepted reply to `xid` of a procedure whose result is `void`.
    pub fn reply_void(xid: u32) -> BytesMut {
        success_header(xid)
    }

    /// The accepted reply to `xid` carrying `sm_stat`: a state number.
    pub fn reply_state(xid: u32, state: i32) -> BytesMut {
        let mut reply = success_header(xid);
        reply.extend_from_slice(&state.to_be_bytes());
        reply
    }

    /// The accepted reply to `xid` carrying `sm_stat_res`.
    pub fn reply_stat_res(xid: u32, res: sm_res, state: i32) -> BytesMut {
        let mut reply = success_header(xid);
        reply.extend_from_slice(&(res as u32).to_be_bytes());
        reply.extend_from_slice(&state.to_be_bytes());
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name, padded to a word, then the state's four bytes.
    #[test]
    fn a_notice_is_its_name_and_state() {
        let wire = NsmMessage::serialize_notify(b"192.0.2.1", 0x8000_0003).unwrap();
        let mut expected = vec![0, 0, 0, 9];
        expected.extend_from_slice(b"192.0.2.1\0\0\0");
        expected.extend_from_slice(&[0x80, 0, 0, 3]);
        assert_eq!(wire, expected);
        let longest = vec![b'x'; 1024];
        assert!(NsmMessage::serialize_notify(&longest, 1).is_ok());
        let long = vec![b'x'; 1025];
        assert!(NsmMessage::serialize_notify(&long, 1).is_err());
    }
}
