// Portmapper Protocol Handlers
//
// Program: 100000 (PORTMAP)
// Version: 2
//
// The portmapper is a service discovery mechanism for RPC services.
// Services register themselves (SET) and clients query for service ports (GETPORT).

pub mod dump;
pub mod getport;
pub mod null;
pub mod registry;
pub mod set;
pub mod unset;

use anyhow::Result;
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

crate::rpc::programs::procedure_enum! {
/// The procedures of PORTMAP version 2 the server serves (RFC 1833
/// section 3.2), under their numbers. Any other number is answered
/// PROC_UNAVAIL before this module is called (`crate::rpc::programs`).
///
/// CALLIT is not served: rpcbind answers it PROC_UNAVAIL too, unless
/// built with `--enable-rmtcalls`, which is off by default (rpcbind
/// configure.ac; src/pmap_svc.c, `pmap_service`: `svcerr_noproc`).
pub enum Procedure {
    Null = procedures::NULL,
    Set = procedures::SET,
    Unset = procedures::UNSET,
    Getport = procedures::GETPORT,
    Dump = procedures::DUMP,
}
}

crate::rpc::programs::procedure_enum! {
/// The procedures of PORTMAP version 2 served over UDP
/// (`crate::rpc::datagram`): a client's `sm-notify` asks GETPORT there.
/// Any other is answered PROC_UNAVAIL.
pub enum DatagramProcedure {
    Null = procedures::NULL,
    Getport = procedures::GETPORT,
}
}

/// Dispatch a call over UDP, as [`handle_portmap_call`] one over TCP.
pub fn handle_datagram(
    procedure: DatagramProcedure,
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &Registry,
) -> Result<BytesMut> {
    match procedure {
        DatagramProcedure::Null => null::handle(call),
        DatagramProcedure::Getport => getport::handle(call, args_data, registry),
    }
}

/// Dispatch a Portmapper procedure call to its handler. The program,
/// version and procedure were checked by the RPC layer
/// (`crate::rpc::programs`), which answers any other.
pub fn handle_portmap_call(
    procedure: Procedure,
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &Registry,
) -> Result<BytesMut> {
    debug!(
        "Dispatching PORTMAP call: proc={:?}, xid={}",
        procedure, call.xid
    );
    match procedure {
        Procedure::Null => null::handle(call),
        Procedure::Set => set::handle(call, args_data),
        Procedure::Unset => unset::handle(call, args_data),
        Procedure::Getport => getport::handle(call, args_data, registry),
        Procedure::Dump => dump::handle(call, registry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each procedure is found under its RFC 1833 number, and no other
    /// number finds one.
    #[test]
    fn each_procedure_is_found_under_its_number() {
        for &procedure in Procedure::ALL {
            assert_eq!(Procedure::from_number(procedure as u32), Some(procedure));
        }
        assert_eq!(
            Procedure::from_number(procedures::NULL),
            Some(Procedure::Null)
        );
        assert_eq!(
            Procedure::from_number(procedures::GETPORT),
            Some(Procedure::Getport)
        );
        assert_eq!(
            Procedure::from_number(procedures::DUMP),
            Some(Procedure::Dump)
        );
        assert_eq!(Procedure::from_number(procedures::CALLIT), None);
    }
}
