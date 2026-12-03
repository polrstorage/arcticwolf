// Protocol middleware layer
//
// This module provides a clean abstraction over XDR-generated types,
// handling serialization/deserialization and version differences.

pub mod v3;
pub mod xdr;

#[cfg(test)]
mod test_truncated;

// Re-export commonly used types
pub use v3::{MountMessage, NfsMessage, PortmapMessage, RpcMessage};
