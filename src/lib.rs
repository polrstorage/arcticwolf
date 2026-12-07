#[cfg(not(target_os = "linux"))]
compile_error!("Arctic Wolf NFS server only supports Linux");

// Arctic Wolf NFS Server - Library
//
// This library provides the core components for building an NFSv3 server

pub mod admin;
pub mod config;
pub mod fsal;
pub mod limits;
#[cfg(test)]
mod measure;
pub mod metrics;
pub mod mount;
pub mod nfs;
pub mod nlm;
pub mod portmap;
pub mod protocol;
pub mod rpc;
pub mod shutdown;
pub mod startup;
#[cfg(test)]
pub(crate) mod test_allocations;
#[cfg(test)]
pub(crate) mod test_children;
#[cfg(test)]
pub(crate) mod test_tracing;
#[cfg(test)]
pub(crate) mod test_volumes;

// Re-export commonly used types
pub use fsal::{FileHandle, Filesystem, LocalFilesystem, MultiExportFilesystem, NfsBackend};
