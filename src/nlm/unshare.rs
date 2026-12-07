//! UNSHARE (procedure 21): a share reservation given up (XNFS chapter 9).

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_shareargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// Decided by `arbiter`, answered `nlm4_shareres` with the call's cookie
/// and `sequence` 0, as SHARE (`super::share`).
pub fn handle(call: &rpc_call_msg, args: &nlm4_shareargs, arbiter: &dyn Arbiter) -> BytesMut {
    let answer = arbiter.decide(LockCall::Unshare(args));
    NlmMessage::reply_shareres(call.xid, &args.cookie, answer.status(), 0)
}
