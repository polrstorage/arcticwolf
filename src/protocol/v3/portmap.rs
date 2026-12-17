// Portmapper Protocol Middleware
//
// Wraps xdrgen-generated Portmapper types and provides serialization helpers

use anyhow::Result;
use bytes::BytesMut;
use xdr_codec::Pack;

use super::rpc::decode_args;

// Include xdrgen-generated Portmapper types
#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    clippy::all,
    clippy::restriction,
    reason = "xdrgen output"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/portmap_generated.rs"));
}

// Re-export generated types
pub use generated::*;

/// Wrapper for Portmapper messages providing serialization helpers
pub struct PortmapMessage;

impl PortmapMessage {
    /// Deserialize mapping argument
    pub fn deserialize_mapping(data: &[u8]) -> Result<mapping> {
        decode_args(data)
    }

    /// GETPORT's arguments, for a call this server makes
    /// (`crate::rpc::outbound`).
    pub fn serialize_mapping(asked: &mapping) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        asked.pack(&mut wire)?;
        Ok(wire)
    }

    /// GETPORT's result: the port, 0 when nothing is registered.
    pub fn deserialize_port(data: &[u8]) -> Result<u32> {
        decode_args(data)
    }

    /// Serialize boolean result
    pub fn serialize_bool(result: bool) -> Result<BytesMut> {
        let mut buf = Vec::new();
        let bool_val = if result { 1u32 } else { 0u32 };
        bool_val.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Serialize port result
    pub fn serialize_port(port: u32) -> Result<BytesMut> {
        let mut buf = Vec::new();
        port.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// `pmaplist` (RFC 1833 section 3.2, PMAPPROC_DUMP): for each
    /// mapping a TRUE "more follows" and the mapping, then FALSE.
    pub fn serialize_pmaplist(mappings: &[mapping]) -> Result<BytesMut> {
        let mut buf = Vec::new();
        for map in mappings {
            true.pack(&mut buf)?;
            map.pack(&mut buf)?;
        }
        false.pack(&mut buf)?;
        Ok(BytesMut::from(&buf[..]))
    }

    /// Create a mapping entry
    pub fn create_mapping(prog: u32, vers: u32, prot: u32, port: u32) -> mapping {
        mapping {
            prog,
            vers,
            prot,
            port,
        }
    }
}
