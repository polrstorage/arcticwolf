//! NULL (procedure 0): answered, so that a client can tell the lock
//! manager is there (XNFS chapter 14: "used to test for server
//! responsiveness").

use bytes::BytesMut;

use crate::protocol::v3::nlm::NlmMessage;
use crate::protocol::v3::rpc::rpc_call_msg;

/// The void reply.
pub fn handle(call: &rpc_call_msg) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
