// Portmapper UNSET Procedure Handler
//
// Procedure: 2 (PMAPPROC_UNSET)
// Purpose: Unregister a service

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::protocol::v3::portmap::PortmapMessage;
use crate::protocol::v3::rpc::{RpcMessage, auth_stat, rpc_call_msg};

/// Handle Portmapper UNSET procedure: refused, to every caller, after its
/// arguments are decoded, as rpcbind refuses a caller that is not local
/// (MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK). The basis is at
/// [`super::set::handle`].
///
/// Arguments: mapping
pub fn handle(call: &rpc_call_msg, args_data: &[u8]) -> Result<BytesMut> {
    let map = PortmapMessage::deserialize_mapping(args_data)?;
    debug!(
        "PORTMAP UNSET of prog={} vers={} refused: not a local caller",
        map.prog, map.vers
    );
    RpcMessage::create_auth_error_reply(call.xid, auth_stat::AUTH_TOOWEAK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portmap::Registry;
    use crate::portmap::procedures;
    use crate::portmap::set::tests::{call, mapping_args, words};
    use crate::protocol::v3::portmap::mapping;

    /// An UNSET over the network is refused, and the server's own mapping
    /// stays.
    #[test]
    fn an_unset_is_refused_and_changes_nothing() {
        let registry = Registry::new();
        let nfs = mapping {
            prog: 100003,
            vers: 3,
            prot: 6,
            port: 2049,
        };
        registry.set(&nfs);

        let reply = crate::portmap::handle_portmap_call(
            crate::portmap::Procedure::Unset,
            &call(procedures::UNSET),
            &mapping_args(100003, 0),
            &registry,
        )
        .unwrap();

        assert_eq!(words(&reply), [3, 1, 1, 1, 5]);
        assert_eq!(registry.getport(&nfs), 2049);
        assert!(handle(&call(procedures::UNSET), &[0, 0]).is_err());
    }
}
