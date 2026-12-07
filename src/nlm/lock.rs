//! LOCK (procedure 2), LOCK_MSG (7) and NM_LOCK (22): a lock. A Linux
//! client sends LOCK for `flock`, `F_SETLK` and `F_SETLKW`, `block` set
//! for the waiting ones (fs/lockd/clntproc.c, `nlmclnt_lock`); NM_LOCK is
//! for a client without a status monitor (XNFS chapter 9).

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_lockargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// LOCK (`monitored`) or NM_LOCK: decided by `arbiter`, answered
/// `nlm4_res` with the call's cookie.
pub fn handle(
    call: &rpc_call_msg,
    args: &nlm4_lockargs,
    arbiter: &dyn Arbiter,
    monitored: bool,
) -> BytesMut {
    let answer = arbiter.decide(LockCall::Lock { args, monitored });
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// LOCK_MSG: answered void; its LOCK_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_lockargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
