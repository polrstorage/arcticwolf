//! CANCEL (procedure 3) and CANCEL_MSG (8): a blocked LOCK the client no
//! longer waits for. A Linux client sends CANCEL when a blocking LOCK is
//! interrupted before it is answered or after NLM4_BLOCKED
//! (fs/lockd/clntproc.c, `nlmclnt_lock`: `resp->status` is
//! `nlm_lck_blocked` until a reply says otherwise, then
//! `nlmclnt_cancel`): measured, with the server stopped for 6 s and the
//! process killed meanwhile.

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_cancargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// CANCEL: decided by `arbiter`, answered `nlm4_res` with the call's
/// cookie.
pub fn handle(call: &rpc_call_msg, args: &nlm4_cancargs, arbiter: &dyn Arbiter) -> BytesMut {
    let answer = arbiter.decide(LockCall::Cancel(args));
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// CANCEL_MSG: answered void; its CANCEL_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_cancargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
