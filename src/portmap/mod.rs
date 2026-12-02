// Portmapper Protocol Handlers
//
// Program: 100000 (PORTMAP)
// Version: 2
//
// The portmapper is a service discovery mechanism for RPC services.
// Services register themselves (SET) and clients query for service ports (GETPORT).

pub mod getport;
pub mod null;
pub mod registry;
pub mod set;
pub mod unset;

use anyhow::{Result, anyhow};
use bytes::BytesMut;
use tracing::debug;

use crate::protocol::v3::rpc::rpc_call_msg;
pub use registry::Registry;

/// Portmapper program number (RFC 1833)
pub const PORTMAP_PROGRAM: u32 = 100000;

/// Portmapper version 2
pub const PORTMAP_V2: u32 = 2;

/// Portmapper procedure numbers
pub mod procedures {
    pub const NULL: u32 = 0;
    pub const SET: u32 = 1;
    pub const UNSET: u32 = 2;
    pub const GETPORT: u32 = 3;
    pub const DUMP: u32 = 4;
    pub const CALLIT: u32 = 5;
}

/// Dispatch Portmapper procedure call to appropriate handler
pub fn handle_portmap_call(
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &Registry,
) -> Result<BytesMut> {
    debug!(
        "Dispatching PORTMAP call: proc={}, prog={}, vers={}",
        call.proc_, call.prog, call.vers
    );

    // Verify this is actually a PORTMAP call
    if call.prog != PORTMAP_PROGRAM {
        debug!(
            "Expected PORTMAP program {}, got {}",
            PORTMAP_PROGRAM, call.prog
        );
        return Err(anyhow!(
            "Wrong program number: expected {}, got {}",
            PORTMAP_PROGRAM,
            call.prog
        ));
    }

    // Verify version 2
    if call.vers != PORTMAP_V2 {
        debug!("Expected PORTMAP version {}, got {}", PORTMAP_V2, call.vers);
        return Err(anyhow!(
            "Unsupported PORTMAP version: expected {}, got {}",
            PORTMAP_V2,
            call.vers
        ));
    }

    // Dispatch to handler based on procedure number
    match call.proc_ {
        procedures::NULL => {
            debug!("Routing to PORTMAP NULL handler");
            null::handle(call)
        }
        procedures::SET => {
            debug!("Routing to PORTMAP SET handler");
            set::handle(call, args_data)
        }
        procedures::UNSET => {
            debug!("Routing to PORTMAP UNSET handler");
            unset::handle(call, args_data)
        }
        procedures::GETPORT => {
            debug!("Routing to PORTMAP GETPORT handler");
            getport::handle(call, args_data, registry)
        }
        procedures::DUMP => {
            debug!("PORTMAP DUMP not yet implemented");
            Err(anyhow!("PORTMAP DUMP procedure not implemented"))
        }
        procedures::CALLIT => {
            debug!("PORTMAP CALLIT not supported");
            Err(anyhow!("PORTMAP CALLIT procedure not supported"))
        }
        _ => {
            debug!("Unknown PORTMAP procedure: {}", call.proc_);
            Err(anyhow!("Unknown PORTMAP procedure: {}", call.proc_))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::rpc::RpcMessage;

    fn call(vers: u32, proc_: u32) -> rpc_call_msg {
        let mut bytes = Vec::new();
        for word in [5u32, 0, 2, PORTMAP_PROGRAM, vers, proc_, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        RpcMessage::deserialize_call(&bytes).unwrap()
    }

    /// Calls it does not serve are errors, each saying which; logged at
    /// debug only, so a flood of them is no flood of log lines.
    #[test]
    fn calls_it_does_not_serve_are_errors() {
        let registry = Registry::new();
        let error = |vers, proc_| {
            handle_portmap_call(&call(vers, proc_), &[], &registry)
                .unwrap_err()
                .to_string()
        };
        assert!(error(3, 0).contains("Unsupported PORTMAP version"));
        assert!(error(2, procedures::DUMP).contains("DUMP procedure not implemented"));
        assert!(error(2, procedures::CALLIT).contains("CALLIT procedure not supported"));
        assert!(error(2, 9).contains("Unknown PORTMAP procedure"));
    }
}
