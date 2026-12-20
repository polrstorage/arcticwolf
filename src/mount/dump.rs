// MOUNT DUMP Procedure Handler
//
// Procedure: 2 (DUMP)
// Purpose: List the mounts the server knows of (RFC 1813 §5.2.2), what
// `showmount -a` and `showmount -d` print.

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::protocol::v3::mount::MountMessage;
use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};

/// Handle MOUNT DUMP: an empty `mountlist`, always.
///
/// RFC 1813 §5.2.2 has DUMP return "the list of remotely mounted file
/// systems", derived from "a list maintained on the server of clients
/// that have requested file handles with the MNT procedure", whose
/// entries "may become stale if a client crashes" without UMNT or
/// UMNTALL; mountd keeps that list in rmtab and answers from it
/// (nfs-utils utils/mountd/mountd.c, `mount_dump_1_svc`). This server
/// keeps no such list: MNT does not record who mounted what, and UMNT
/// and UMNTALL have nothing to take away. So DUMP is the empty list, and
/// `showmount -a` and `showmount -d` succeed and list no mount, whoever
/// has the server mounted (docs/clients.md, "Looking at the server").
pub fn handle(call: &rpc_call_msg) -> Result<BytesMut> {
    debug!(
        "MOUNT DUMP: xid={}: no mount table, an empty list",
        call.xid
    );
    let body = MountMessage::serialize_empty_mountlist();
    RpcMessage::create_success_reply_with_data(call.xid, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The accepted header, then `mountlist`'s "no entry" marker, and
    /// nothing after it.
    #[test]
    fn dump_is_an_empty_mountlist() {
        let mut bytes = Vec::new();
        for word in [6u32, 0, 2, 100005, 3, 2, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        let call = RpcMessage::deserialize_call(&bytes).unwrap();
        let reply = handle(&call).unwrap();
        let words: Vec<u32> = reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(words, [6, 1, 0, 0, 0, 0, 0]);
    }
}
