//! UNMON_ALL (procedure 4): none of a caller's hosts to be monitored any
//! more. None was (`super`).

use bytes::BytesMut;

use crate::protocol::v3::nsm::{NsmMessage, my_id};
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg, _args: &my_id, state: i32) -> BytesMut {
    NsmMessage::reply_state(call.xid, state)
}
