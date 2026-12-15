//! SHARE (procedure 20): a DOS share reservation, which says how the
//! caller opens a file and what it denies others (XNFS chapter 9). Sent
//! by PC clients, not by Linux.

use bytes::BytesMut;

use super::arbiter::{LockCall, NoLocks};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_shareargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// Refused as with locks off ([`NoLocks`]), with locks on too (no share
/// is kept: `super`), answered `nlm4_shareres` with the call's cookie.
/// `sequence` is 0: the RFC gives it no meaning, and nfsd sends 0
/// (fs/lockd/xdr4.c, `nlm4svc_encode_shareres`).
pub fn handle(call: &rpc_call_msg, args: &nlm4_shareargs) -> BytesMut {
    let answer = NoLocks.decide(LockCall::Share(args));
    NlmMessage::reply_shareres(call.xid, &args.cookie, answer.status(), 0)
}
