//! UNSHARE (procedure 21): a share reservation given up (XNFS chapter 9).

use bytes::BytesMut;

use super::arbiter::{LockCall, NoLocks};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_shareargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// Answered as with locks off ([`NoLocks`]: no share is held), with
/// locks on too (no share is kept: `super`), answered `nlm4_shareres` with the call's cookie
/// and `sequence` 0, as SHARE (`super::share`).
pub fn handle(call: &rpc_call_msg, args: &nlm4_shareargs) -> BytesMut {
    let answer = NoLocks.decide(LockCall::Unshare(args));
    NlmMessage::reply_shareres(call.xid, &args.cookie, answer.status(), 0)
}
