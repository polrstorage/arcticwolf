//! UNLOCK (procedure 4) and UNLOCK_MSG (9). A Linux client sends UNLOCK
//! of the whole file at a close, and after a lock call that ended in an
//! RPC error or a signal (fs/lockd/clntproc.c, `nlmclnt_unlock`,
//! `nlmclnt_lock`: `out_unlock`).

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_unlockargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// UNLOCK: decided by `arbiter`, answered `nlm4_res` with the call's
/// cookie.
pub fn handle(call: &rpc_call_msg, args: &nlm4_unlockargs, arbiter: &dyn Arbiter) -> BytesMut {
    let answer = arbiter.decide(LockCall::Unlock(args));
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// UNLOCK_MSG: answered void; its UNLOCK_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_unlockargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
