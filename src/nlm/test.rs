//! TEST (procedure 1) and TEST_MSG (6): whether a lock would be granted,
//! and if not, whose lock is in the way. A Linux client sends TEST for
//! `F_GETLK` (fs/lockd/clntproc.c, `nlmclnt_test`).

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_testargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// TEST: decided by `arbiter`, answered `nlm4_testres` with the call's
/// cookie.
pub fn handle(call: &rpc_call_msg, args: &nlm4_testargs, arbiter: &dyn Arbiter) -> BytesMut {
    let answer = arbiter.decide(LockCall::Test(args));
    NlmMessage::reply_testres(call.xid, &args.cookie, &answer.test_reply())
}

/// TEST_MSG: answered void; its TEST_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_testargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
