// MOUNT Protocol Handlers
//
// Program: 100005 (MOUNT)
// Version: 3 (MOUNTv3)
//
// This module implements the MOUNT protocol, which is a prerequisite for NFS.
// Clients must first mount a directory path to obtain a file handle before
// they can perform NFS operations.

pub mod dump;
pub mod export;
pub mod mnt;
pub mod null;
pub mod umnt;
pub mod umntall;

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::ExportRegistry;
use crate::protocol::v3::rpc::rpc_call_msg;
use crate::rpc::peer::Peer;

/// MOUNT program number (RFC 1813)
pub const MOUNT_PROGRAM: u32 = 100005;

/// MOUNT version 3
pub const MOUNT_V3: u32 = 3;

/// MOUNT procedure numbers
pub mod procedures {
    pub const NULL: u32 = 0;
    pub const MNT: u32 = 1;
    pub const DUMP: u32 = 2;
    pub const UMNT: u32 = 3;
    pub const UMNTALL: u32 = 4;
    pub const EXPORT: u32 = 5;
}

crate::rpc::programs::procedure_enum! {
/// The procedures of MOUNT version 3 the server serves (RFC 1813
/// section 5.2), under their numbers: all of them. Any other number is
/// answered PROC_UNAVAIL before this module is called
/// (`crate::rpc::programs`).
pub enum Procedure {
    Null = procedures::NULL,
    Mnt = procedures::MNT,
    Dump = procedures::DUMP,
    Umnt = procedures::UMNT,
    Umntall = procedures::UMNTALL,
    Export = procedures::EXPORT,
}
}

/// Dispatch a MOUNT procedure call, from `peer`, to its handler. The
/// program, version and procedure were checked by the RPC layer
/// (`crate::rpc::programs`), which answers any other.
///
/// MOUNT only needs the `ExportRegistry` slice of the backend: MNT resolves
/// a dirpath to a root handle, EXPORT enumerates configured exports, and
/// NULL/DUMP/UMNT/UMNTALL don't touch the backend at all. The NFS dispatcher
/// uses the wider `NfsBackend` (Filesystem + ExportRegistry) so write-class
/// handlers can consult export metadata; keeping MOUNT on `ExportRegistry`
/// stops new `Filesystem` methods from accidentally widening MOUNT's surface.
pub async fn handle_mount_call(
    procedure: Procedure,
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &dyn ExportRegistry,
    peer: Peer,
) -> Result<BytesMut> {
    debug!(
        "Dispatching MOUNT call: proc={:?}, xid={}, from {peer}",
        procedure, call.xid
    );
    match procedure {
        Procedure::Null => null::handle(call),
        Procedure::Mnt => mnt::handle(call, args_data, registry, peer).await,
        Procedure::Dump => dump::handle(call),
        Procedure::Umnt => umnt::handle(call, args_data),
        Procedure::Umntall => umntall::handle(call),
        Procedure::Export => export::handle(call, registry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use crate::protocol::v3::rpc::RpcMessage;

    fn call(proc_: u32) -> rpc_call_msg {
        let mut bytes = Vec::new();
        for word in [5u32, 0, 2, MOUNT_PROGRAM, MOUNT_V3, proc_, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        RpcMessage::deserialize_call(&bytes).unwrap()
    }

    /// Each procedure is found under its RFC 1813 number, and no other
    /// number finds one.
    #[test]
    fn each_procedure_is_found_under_its_number() {
        for &procedure in Procedure::ALL {
            assert_eq!(Procedure::from_number(procedure as u32), Some(procedure));
        }
        assert_eq!(
            Procedure::from_number(procedures::MNT),
            Some(Procedure::Mnt)
        );
        assert_eq!(
            Procedure::from_number(procedures::EXPORT),
            Some(Procedure::Export)
        );
        assert_eq!(
            Procedure::from_number(procedures::DUMP),
            Some(Procedure::Dump)
        );
        assert_eq!(
            Procedure::from_number(procedures::UMNTALL),
            Some(Procedure::Umntall)
        );
        assert_eq!(Procedure::from_number(6), None);
    }

    /// NULL is answered, and UMNT acknowledges a path that decodes.
    #[tokio::test]
    async fn null_is_answered_and_umnt_acknowledges_a_path() {
        let tmp = tempfile::tempdir().unwrap();
        let fs = BackendConfig::Local {
            path: tmp.path().to_path_buf(),
        }
        .create_filesystem(1)
        .unwrap();
        let null = handle_mount_call(
            Procedure::Null,
            &call(0),
            &[],
            fs.as_ref(),
            Peer::IN_PROCESS,
        )
        .await;
        assert_eq!(&null.unwrap()[..8], &[0, 0, 0, 5, 0, 0, 0, 1]);
        // UMNT acknowledges a path that decodes. One that does not is
        // `GarbageArgs`, answered GARBAGE_ARGS, as mountd answers it
        // (`rpc_dispatch`, nfs-utils support/nfs/rpcdispatch.c). This
        // test used to assert that UMNT acknowledged it too, as success:
        // that told a client its request was taken when the server could
        // not read which path it named.
        let umnt = call(procedures::UMNT);
        let path = [0, 0, 0, 1, b'/', 0, 0, 0];
        let reply = handle_mount_call(Procedure::Umnt, &umnt, &path, fs.as_ref(), Peer::IN_PROCESS)
            .await
            .unwrap();
        assert_eq!(&reply[..8], &[0, 0, 0, 5, 0, 0, 0, 1]);
        let cut = handle_mount_call(
            Procedure::Umnt,
            &umnt,
            &path[..4],
            fs.as_ref(),
            Peer::IN_PROCESS,
        )
        .await;
        let garbage = cut.is_err_and(|e| e.is::<crate::protocol::v3::rpc::GarbageArgs>());
        assert!(garbage, "a path of 1 byte with none sent");
    }
}
