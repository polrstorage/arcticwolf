//! TEST_RES, LOCK_RES, CANCEL_RES, UNLOCK_RES and GRANTED_RES
//! (procedures 11 to 15): the answers of the asynchronous calls, each a
//! call of its own. This server makes no `_MSG` call, so there is nothing
//! to match one to: answered void, as nfsd answers them
//! (fs/lockd/svc4proc.c, `nlm4svc_proc_null`, `nlm4svc_proc_granted_res`).
//! The XNFS (chapter 10) says the caller should not expect the reply.

use bytes::BytesMut;

use crate::protocol::v3::nlm::{NlmMessage, nlm4_res, nlm4_testres};
use crate::protocol::v3::rpc::rpc_call_msg;

/// TEST_RES (`nlm4_testres`).
pub fn handle_testres(call: &rpc_call_msg, _args: &nlm4_testres) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}

/// LOCK_RES, CANCEL_RES, UNLOCK_RES and GRANTED_RES (`nlm4_res`).
pub fn handle_res(call: &rpc_call_msg, _args: &nlm4_res) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}
