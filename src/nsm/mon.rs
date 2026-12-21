//! MON (procedure 2): a host asked to be monitored. rpc.statd takes it
//! from its own host alone, and so from nobody here (`super`).

use bytes::BytesMut;

use crate::protocol::v3::nsm::{NsmMessage, mon, sm_res};
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg, _args: &mon) -> BytesMut {
    NsmMessage::reply_stat_res(call.xid, sm_res::STAT_FAIL, -1)
}
