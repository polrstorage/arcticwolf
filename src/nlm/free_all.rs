//! FREE_ALL (procedure 23): a client that restarted asks for every lock
//! and share it held to be released (XNFS chapter 9, for clients without
//! a status monitor).

use bytes::BytesMut;

use crate::protocol::v3::nlm::{NlmMessage, nlm4_notify};
use crate::protocol::v3::rpc::rpc_call_msg;

/// Answered void: the result is void (RFC 1813 6.2), and no lock is held
/// here to release. Once locks are kept, this releases the caller's (the
/// design, phase 2).
pub fn handle(call: &rpc_call_msg, _args: &nlm4_notify) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
