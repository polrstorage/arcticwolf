// NFS Protocol Implementation (NFSv3)
//
// This module implements the NFSv3 protocol procedures.
// See RFC 1813 for the complete specification.

mod access;
mod access_check;
mod commit;
mod create;
mod dir_reply;
pub mod dispatcher;
mod error;
mod fsinfo;
mod fsstat;
mod getattr;
mod link;
mod lookup;
mod making;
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

pub use dispatcher::{
    NFS_PROGRAM, NFS_V3, Procedure, dispatch, dispatch_procedure, dispatch_record,
};

/// The status a modifying procedure answers its success with, NFS3_OK,
/// had from the [`Durable`](crate::fsal::Durable) the backend answered the
/// change with: RFC 1813 has the change on stable storage before the reply
/// (1.6, 4.7), and a `Durable` is made only once it is
/// (`crate::fsal::durable`). A modifying procedure names NFS3_OK nowhere
/// else (`tests/test_architecture.rs` holds it to that).
fn durable_ok<T>(_done: &crate::fsal::Durable<T>) -> crate::protocol::v3::nfs::nfsstat3 {
    crate::protocol::v3::nfs::nfsstat3::NFS3_OK
}

/// The status a WRITE answers its success with, NFS3_OK, had from the
/// [`Written`](crate::fsal::Written) the backend answered the write with,
/// which says how far the data got and carries the write verifier. WRITE
/// names NFS3_OK nowhere else (`tests/test_architecture.rs`).
///
/// `asked` is how far the client asked the data to get. A server may
/// answer that it got further, never less far ("If stable was FILE_SYNC,
/// then committed must also be FILE_SYNC: anything else constitutes a
/// protocol violation", RFC 1813 3.3.7). The backend's types leave it no
/// way to say more than it did; that it did as much as was asked is its
/// tests' to hold, and this is the edge it cannot get past: less than
/// asked is answered NFS3ERR_SERVERFAULT, the data written as it is, and
/// said at the error level.
fn written_ok(
    done: &crate::fsal::Written,
    asked: crate::fsal::Stability,
) -> Result<crate::protocol::v3::nfs::nfsstat3, crate::protocol::v3::nfs::nfsstat3> {
    use crate::protocol::v3::nfs::nfsstat3;
    if done.committed() < asked {
        tracing::error!(
            "A WRITE asked to be {asked:?} was answered {:?} by the backend",
            done.committed()
        );
        return Err(nfsstat3::NFS3ERR_SERVERFAULT);
    }
    Ok(nfsstat3::NFS3_OK)
}

// Last, so that nothing after it is taken for test code by
// tests/test_architecture.rs.
#[cfg(test)]
mod acl_wire;
#[cfg(test)]
mod answer_order;
#[cfg(test)]
mod durability;
#[cfg(test)]
mod entry_names;
#[cfg(test)]
mod errno_kept;
#[cfg(test)]
mod handle_object_types;
#[cfg(test)]
mod handle_promises;
#[cfg(test)]
mod made_as;
#[cfg(test)]
mod making_wire;
#[cfg(test)]
mod permission_requests;
#[cfg(test)]
mod permission_table;
#[cfg(test)]
mod rename_wire;
#[cfg(test)]
mod set_id_wire;
#[cfg(test)]
mod setattr_wire;
#[cfg(test)]
mod trips;
