// Portmapper Service Registry
//
// Maintains the mapping of (program, version, protocol) -> port

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use crate::protocol::v3::portmap::mapping;

/// Key for service lookups: (program, version, protocol)
type ServiceKey = (u32, u32, u32);

/// Portmapper service registry
///
/// This maintains the mapping between RPC services and their ports.
/// Services register themselves with SET and clients query with GETPORT.
#[derive(Clone)]
pub struct Registry {
    /// Map from (prog, vers, prot) to port
    mappings: Arc<RwLock<HashMap<ServiceKey, u32>>>,
}

impl Registry {
    /// Create a new registry
    pub fn new() -> Self {
        Self {
            mappings: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register a service: the server's own, at startup (a SET over the
    /// network is refused, `super::set`).
    ///
    /// An existing mapping of the same program, version and protocol is
    /// not replaced: RFC 1833 section 3.2, PMAPPROC_SET "refuses to
    /// establish a mapping if one already exists"; rpcbind's `map_set`
    /// (src/rpcb_svc_com.c) answers TRUE when it is the same mapping and
    /// FALSE when another port holds it. Returns which.
    pub fn set(&self, map: &mapping) -> bool {
        let key = (map.prog, map.vers, map.prot);

        let mut mappings = self
            .mappings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(&port) = mappings.get(&key) {
            return port == map.port;
        }
        mappings.insert(key, map.port);

        tracing::info!(
            "Registered service: prog={}, vers={}, prot={}, port={}",
            map.prog,
            map.vers,
            map.prot,
            map.port
        );

        true
    }

    /// Unregister a service (PMAPPROC_UNSET)
    ///
    /// Returns true if the service was found and removed
    pub fn unset(&self, map: &mapping) -> bool {
        let key = (map.prog, map.vers, map.prot);

        let mut mappings = self
            .mappings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let existed = mappings.remove(&key).is_some();

        if existed {
            tracing::info!(
                "Unregistered service: prog={}, vers={}, prot={}",
                map.prog,
                map.vers,
                map.prot
            );
        }

        existed
    }

    /// Query the port for a service (PMAPPROC_GETPORT)
    ///
    /// Returns port number (0 if not found)
    pub fn getport(&self, map: &mapping) -> u32 {
        let key = (map.prog, map.vers, map.prot);

        let mappings = self.mappings.read().unwrap_or_else(PoisonError::into_inner);
        let port = mappings.get(&key).copied().unwrap_or(0);

        tracing::debug!(
            "Query service: prog={}, vers={}, prot={} -> port={}",
            map.prog,
            map.vers,
            map.prot,
            port
        );

        port
    }

    /// Get all registered mappings (PMAPPROC_DUMP)
    pub fn dump(&self) -> Vec<mapping> {
        let mappings = self.mappings.read().unwrap_or_else(PoisonError::into_inner);

        mappings
            .iter()
            .map(|((prog, vers, prot), port)| mapping {
                prog: *prog,
                vers: *vers,
                prot: *prot,
                port: *port,
            })
            .collect()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(port: u32) -> mapping {
        mapping {
            prog: 100003,
            vers: 3,
            prot: 6,
            port,
        }
    }

    /// An existing mapping is not replaced: the same one again is TRUE,
    /// another port is FALSE (RFC 1833 section 3.2; rpcbind `map_set`).
    #[test]
    fn an_existing_mapping_is_not_replaced() {
        let registry = Registry::new();
        assert!(registry.set(&map(2049)));
        assert!(registry.set(&map(2049)));
        assert!(!registry.set(&map(9999)));
        assert_eq!(registry.getport(&map(0)), 2049);
    }
}
