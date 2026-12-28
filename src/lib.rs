#[cfg(not(target_os = "linux"))]
compile_error!("Arctic Wolf NFS server only supports Linux");

// The daemon's runtime hands the watch of the sockets over before a worker
// runs a backend call (`Builder::enable_eager_driver_handoff`), an API
// tokio has only under `--cfg tokio_unstable`. Said here, where a build
// without it stops first, rather than as a missing method.
#[cfg(not(tokio_unstable))]
compile_error!(
    "arcticwolf is built with `--cfg tokio_unstable`, which .cargo/config.toml sets \
     ([build] rustflags). A RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS in the environment, or \
     a [target] rustflags table, replaces that list: give the flag there too."
);

// Arctic Wolf NFS Server - Library
//
// This library provides the core components for building an NFSv3 server

pub mod admin;
pub mod build_info;
pub mod clients;
pub mod config;
pub mod fsal;
pub mod limits;
pub mod locks;
pub mod logging;
#[cfg(test)]
mod measure;
pub mod metrics;
pub mod mount;
pub mod nfs;
pub mod nlm;
pub mod nsm;
pub mod portmap;
pub mod protocol;
pub mod rpc;
pub mod shutdown;
pub mod squash;
pub mod startup;
#[cfg(test)]
pub(crate) mod test_allocations;
#[cfg(test)]
pub(crate) mod test_children;
#[cfg(test)]
pub(crate) mod test_refused_calls;
#[cfg(test)]
pub(crate) mod test_tracing;
#[cfg(test)]
pub(crate) mod test_volumes;
#[cfg(test)]
pub(crate) mod test_waits;

// Re-export commonly used types
pub use fsal::{FileHandle, Filesystem, LocalFilesystem, MultiExportFilesystem, NfsBackend};
