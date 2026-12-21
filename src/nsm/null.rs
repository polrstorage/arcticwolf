//! NULL (procedure 0): nothing, answered.

use bytes::BytesMut;

use crate::protocol::v3::nsm::NsmMessage;
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg) -> BytesMut {
    NsmMessage::reply_void(call.xid)
}
