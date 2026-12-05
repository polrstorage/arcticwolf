// Portmapper SET Procedure Handler
//
// Procedure: 1 (PMAPPROC_SET)
// Purpose: Register a service

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::protocol::v3::portmap::PortmapMessage;
use crate::protocol::v3::rpc::{RpcMessage, auth_stat, rpc_call_msg};

/// Handle Portmapper SET procedure: refused, to every caller.
///
/// RFC 1833 (section 2.2.1, the note closing it) has SET and UNSET
/// taken only from callers on the same machine. rpcbind (src/pmap_svc.c,
/// `pmapproc_change`, and src/security.c, `check_access`, at master
/// 80eecab, after release 1.3.1) decodes the arguments, then refuses a
/// caller that is not local with `svcerr_weakauth`: MSG_DENIED,
/// AUTH_ERROR, AUTH_TOOWEAK. Local there means the AF_LOCAL socket; a
/// loopback IP address counts only when rpcbind runs with `-L`
/// (`oldstyle_local`). This server listens on TCP alone and registers its
/// own programs in-process at startup (`main.rs`, `register_services`),
/// so no caller is local: every SET is refused, after its arguments are
/// decoded, as rpcbind refuses a remote one.
///
/// Arguments: mapping
pub fn handle(call: &rpc_call_msg, args_data: &[u8]) -> Result<BytesMut> {
    let map = PortmapMessage::deserialize_mapping(args_data)?;
    debug!(
        "PORTMAP SET of prog={} vers={} refused: not a local caller",
        map.prog, map.vers
    );
    RpcMessage::create_auth_error_reply(call.xid, auth_stat::AUTH_TOOWEAK)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::portmap::Registry;
    use crate::portmap::procedures;
    use crate::protocol::v3::portmap::mapping;
    use xdr_codec::Pack;

    pub(crate) fn call(proc_: u32) -> rpc_call_msg {
        let mut bytes = Vec::new();
        for word in [3u32, 0, 2, 100000, 2, proc_, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        RpcMessage::deserialize_call(&bytes).unwrap()
    }

    pub(crate) fn mapping_args(prog: u32, port: u32) -> Vec<u8> {
        let mut args = Vec::new();
        mapping {
            prog,
            vers: 3,
            prot: 6,
            port,
        }
        .pack(&mut args)
        .unwrap();
        args
    }

    /// xid, REPLY, MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK.
    pub(crate) fn words(reply: &[u8]) -> Vec<u32> {
        reply
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect()
    }

    /// A SET over the network is refused as rpcbind refuses a remote one,
    /// and the registry, with the server's own NFS mapping, is unchanged:
    /// it cannot be overwritten, nor grown.
    #[test]
    fn a_set_is_refused_and_changes_nothing() {
        let registry = Registry::new();
        registry.set(&mapping {
            prog: 100003,
            vers: 3,
            prot: 6,
            port: 2049,
        });

        for (prog, port) in [(100003, 9999), (400000, 1)] {
            let reply = crate::portmap::handle_portmap_call(
                crate::portmap::Procedure::Set,
                &call(procedures::SET),
                &mapping_args(prog, port),
                &registry,
            )
            .unwrap();
            assert_eq!(words(&reply), [3, 1, 1, 1, 5], "prog {prog}");
        }
        let port_of = |prog| {
            registry.getport(&mapping {
                prog,
                vers: 3,
                prot: 6,
                port: 0,
            })
        };
        assert_eq!(port_of(100003), 2049);
        assert_eq!(port_of(400000), 0);

        // Arguments that do not decode are a decode failure, as before.
        let short = handle(&call(procedures::SET), &[0, 0, 0, 1]);
        assert!(short.is_err());
    }
}
