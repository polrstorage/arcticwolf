// MOUNT UMNTALL Procedure Handler
//
// Procedure: 4 (UMNTALL)
// Purpose: Remove every mount of the caller from the mount list (RFC 1813
// §5.2.4).

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};

/// Handle MOUNT UMNTALL: void, acknowledged. The server keeps no mount
/// list (`super::dump`), so there is nothing to remove; mountd removes
/// the caller's entries from rmtab and answers void
/// (nfs-utils utils/mountd/mountd.c, `mount_umntall_1_svc`).
pub fn handle(call: &rpc_call_msg) -> Result<BytesMut> {
    debug!("MOUNT UMNTALL: xid={}: no mount table to change", call.xid);
    RpcMessage::serialize_reply(&RpcMessage::create_null_reply(call.xid))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The accepted header, SUCCESS, and nothing after it.
    #[test]
    fn umntall_is_void() {
        let mut bytes = Vec::new();
        for word in [7u32, 0, 2, 100005, 3, 4, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        let call = RpcMessage::deserialize_call(&bytes).unwrap();
        let reply = handle(&call).unwrap();
        assert_eq!(reply.len(), 24);
        assert_eq!(&reply[..4], &7u32.to_be_bytes());
        assert_eq!(&reply[20..], &[0, 0, 0, 0]);
    }
}
