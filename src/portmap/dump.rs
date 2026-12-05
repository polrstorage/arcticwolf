// Portmapper DUMP Procedure Handler
//
// Procedure: 4 (PMAPPROC_DUMP)
// Purpose: List every mapping registered (RFC 1833 section 3.2), what
// `rpcinfo -p` prints.

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::portmap::registry::Registry;
use crate::protocol::v3::portmap::PortmapMessage;
use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};

/// Handle PMAPPROC_DUMP: the registry's mappings, as a `pmaplist`, in
/// the order of program, version and protocol.
pub fn handle(call: &rpc_call_msg, registry: &Registry) -> Result<BytesMut> {
    let mut mappings = registry.dump();
    mappings.sort_by_key(|m| (m.prog, m.vers, m.prot, m.port));
    debug!(
        "PORTMAP DUMP: xid={}: {} mapping(s)",
        call.xid,
        mappings.len()
    );
    let body = PortmapMessage::serialize_pmaplist(&mappings)?;
    RpcMessage::create_success_reply_with_data(call.xid, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::portmap::mapping;

    /// Each mapping is a "more follows" marker and its four words, in
    /// order of program; the list ends with a "no more" marker.
    #[test]
    fn dump_lists_every_mapping_in_order() {
        let registry = Registry::new();
        for (prog, vers, port) in [(100003, 3, 2049), (100000, 2, 111), (100005, 3, 20048)] {
            registry.set(&mapping {
                prog,
                vers,
                prot: 6,
                port,
            });
        }
        let mut bytes = Vec::new();
        for word in [8u32, 0, 2, 100000, 2, 4, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        let call = RpcMessage::deserialize_call(&bytes).unwrap();
        let reply = handle(&call, &registry).unwrap();
        let words: Vec<u32> = reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect();
        #[rustfmt::skip]
        assert_eq!(words, [
            8, 1, 0, 0, 0, 0,
            1, 100000, 2, 6, 111,
            1, 100003, 3, 6, 2049,
            1, 100005, 3, 6, 20048,
            0,
        ]);
        let empty = handle(&call, &Registry::new()).unwrap();
        assert_eq!(&empty[24..], &[0, 0, 0, 0]);
    }
}
