//! UNMON (procedure 3): a host no longer to be monitored. None was
//! (`super`).

use bytes::BytesMut;

use crate::protocol::v3::nsm::{NsmMessage, mon_id};
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg, _args: &mon_id, state: i32) -> BytesMut {
    NsmMessage::reply_state(call.xid, state)
}
