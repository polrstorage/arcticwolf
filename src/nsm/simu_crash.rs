//! SIMU_CRASH (procedure 5): a crash to be feigned, which rpc.statd does
//! for its own host alone: nothing is done (`super`).

use bytes::BytesMut;

use crate::protocol::v3::nsm::NsmMessage;
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg) -> BytesMut {
    NsmMessage::reply_void(call.xid)
}
