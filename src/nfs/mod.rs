// NFS Protocol Implementation (NFSv3)
//
// This module implements the NFSv3 protocol procedures.
// See RFC 1813 for the complete specification.

mod access;
mod access_check;
mod commit;
mod create;
pub mod dispatcher;
mod error;
mod fsinfo;
mod fsstat;
mod getattr;
mod link;
mod lookup;
mod mkdir;
mod mknod;
mod null;
mod pathconf;
mod perm;
mod read;
mod readdir;
mod readdirplus;
mod readlink;
mod remove;
mod rename;
mod rmdir;
mod setattr;
mod stale;
mod symlink;
mod write;

pub use dispatcher::dispatch;

// Last, so that nothing after it is taken for test code by
// tests/test_architecture.rs.
#[cfg(test)]
mod entry_names;
#[cfg(test)]
mod handle_object_types;
#[cfg(test)]
mod handle_promises;
