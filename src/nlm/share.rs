//! SHARE (procedure 20): a DOS share reservation, which says how the
//! caller opens a file and what it denies others (XNFS chapter 9). Sent
//! by PC clients, not by Linux.

use bytes::BytesMut;

use super::arbiter::{Arbiter, LockCall};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_shareargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// Decided by `arbiter`, answered `nlm4_shareres` with the call's cookie.
/// `sequence` is 0: the RFC gives it no meaning, and nfsd sends 0
/// (fs/lockd/xdr4.c, `nlm4svc_encode_shareres`).
pub fn handle(call: &rpc_call_msg, args: &nlm4_shareargs, arbiter: &dyn Arbiter) -> BytesMut {
    let answer = arbiter.decide(LockCall::Share(args));
    NlmMessage::reply_shareres(call.xid, &args.cookie, answer.status(), 0)
}
