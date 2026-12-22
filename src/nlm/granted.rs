//! GRANTED (procedure 5) and GRANTED_MSG (10): a server telling a client
//! that a lock it waited for is now its own. This server is a server: it
//! has asked nobody for a lock, so nothing it waits for can match. Its own
//! calls of GRANTED, to its clients, are `super::grant`.

use bytes::BytesMut;

use crate::protocol::v3::nlm::{NlmMessage, nlm4_stats, nlm4_testargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// GRANTED: answered NLM4_DENIED, what a Linux lockd answers a GRANTED
/// that matches no request of its own (fs/lockd/clntlock.c,
/// `nlmclnt_grant`). Not a question for the arbiter: it is about the
/// caller's locks, not this server's.
pub fn handle(call: &rpc_call_msg, args: &nlm4_testargs) -> BytesMut {
    NlmMessage::reply_res(call.xid, &args.cookie, nlm4_stats::NLM4_DENIED)
}

/// GRANTED_MSG: answered void; its GRANTED_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_testargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
