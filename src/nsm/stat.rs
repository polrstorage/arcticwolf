//! STAT (procedure 1): whether a host would be monitored. None is
//! (`super`).

use bytes::BytesMut;

use crate::protocol::v3::nsm::{NsmMessage, sm_name, sm_res};
use crate::protocol::v3::rpc::rpc_call_msg;

pub fn handle(call: &rpc_call_msg, _args: &sm_name, state: i32) -> BytesMut {
    NsmMessage::reply_stat_res(call.xid, sm_res::STAT_FAIL, state)
}
