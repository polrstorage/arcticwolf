// MOUNT Protocol Handlers
//
// Program: 100005 (MOUNT)
// Version: 3 (MOUNTv3)
//
// This module implements the MOUNT protocol, which is a prerequisite for NFS.
// Clients must first mount a directory path to obtain a file handle before
// they can perform NFS operations.

pub mod export;
pub mod mnt;
pub mod null;
pub mod umnt;

use anyhow::{Result, anyhow};
use bytes::BytesMut;
use tracing::debug;

use crate::fsal::ExportRegistry;
use crate::protocol::v3::rpc::rpc_call_msg;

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

/// Dispatch a MOUNT procedure call to the appropriate handler.
///
/// MOUNT only needs the `ExportRegistry` slice of the backend: MNT resolves
/// a dirpath to a root handle, EXPORT enumerates configured exports, and
/// NULL/UMNT/UMNTALL don't touch the backend at all. The NFS dispatcher
/// uses the wider `NfsBackend` (Filesystem + ExportRegistry) so write-class
/// handlers can consult export metadata; keeping MOUNT on `ExportRegistry`
/// stops new `Filesystem` methods from accidentally widening MOUNT's surface.
pub async fn handle_mount_call(
    call: &rpc_call_msg,
    args_data: &[u8],
    registry: &dyn ExportRegistry,
) -> Result<BytesMut> {
    debug!(
        "Dispatching MOUNT call: proc={}, prog={}, vers={}",
        call.proc_, call.prog, call.vers
    );

    if call.prog != MOUNT_PROGRAM {
        debug!(
            "Expected MOUNT program {}, got {}",
            MOUNT_PROGRAM, call.prog
        );
        return Err(anyhow!(
            "Wrong program number: expected {}, got {}",
            MOUNT_PROGRAM,
            call.prog
        ));
    }

    if call.vers != MOUNT_V3 {
        debug!("Expected MOUNT version {}, got {}", MOUNT_V3, call.vers);
        return Err(anyhow!(
            "Unsupported MOUNT version: expected {}, got {}",
            MOUNT_V3,
            call.vers
        ));
    }

    match call.proc_ {
        procedures::NULL => {
            debug!("Routing to MOUNT NULL handler");
            null::handle(call)
        }
        procedures::MNT => {
            debug!("Routing to MOUNT MNT handler");
            mnt::handle(call, args_data, registry).await
        }
        procedures::UMNT => {
            debug!("Routing to MOUNT UMNT handler");
            umnt::handle(call, args_data)
        }
        procedures::EXPORT => {
            debug!("Routing to MOUNT EXPORT handler");
            export::handle(call, registry)
        }
        procedures::DUMP => {
            debug!("MOUNT DUMP not yet implemented");
            Err(anyhow!("MOUNT DUMP procedure not implemented"))
        }
        procedures::UMNTALL => {
            debug!("MOUNT UMNTALL not yet implemented");
            Err(anyhow!("MOUNT UMNTALL procedure not implemented"))
        }
        _ => {
            debug!("Unknown MOUNT procedure: {}", call.proc_);
            Err(anyhow!("Unknown MOUNT procedure: {}", call.proc_))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::BackendConfig;
    use crate::protocol::v3::rpc::RpcMessage;

    fn call(prog: u32, vers: u32, proc_: u32) -> rpc_call_msg {
        let mut bytes = Vec::new();
        for word in [5u32, 0, 2, prog, vers, proc_, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        RpcMessage::deserialize_call(&bytes).unwrap()
    }

    /// What the dispatcher answers a call it does not serve: an error,
    /// which the server answers as a call it cannot decode; logged at
    /// debug only, so a flood of them is no flood of log lines.
    #[tokio::test]
    async fn calls_it_does_not_serve_are_errors_and_null_is_answered() {
        let tmp = tempfile::tempdir().unwrap();
        let fs = BackendConfig::Local {
            path: tmp.path().to_path_buf(),
        }
        .create_filesystem(1)
        .unwrap();
        let error = |prog, vers, proc_| {
            let fs = &fs;
            async move {
                let result = handle_mount_call(&call(prog, vers, proc_), &[], fs.as_ref()).await;
                result.unwrap_err().to_string()
            }
        };
        assert!(error(100003, 3, 0).await.contains("Wrong program"));
        assert!(
            error(MOUNT_PROGRAM, 1, 0)
                .await
                .contains("Unsupported MOUNT version")
        );
        let dump = error(MOUNT_PROGRAM, 3, procedures::DUMP).await;
        assert!(dump.contains("DUMP procedure not implemented"), "{dump}");
        let umntall = error(MOUNT_PROGRAM, 3, procedures::UMNTALL).await;
        assert!(
            umntall.contains("UMNTALL procedure not implemented"),
            "{umntall}"
        );
        assert!(
            error(MOUNT_PROGRAM, 3, 9)
                .await
                .contains("Unknown MOUNT procedure")
        );

        let null = handle_mount_call(&call(MOUNT_PROGRAM, 3, 0), &[], fs.as_ref()).await;
        assert_eq!(&null.unwrap()[..8], &[0, 0, 0, 5, 0, 0, 0, 1]);
        // UMNT acknowledges a path that decodes. One that does not is
        // `GarbageArgs`, answered GARBAGE_ARGS, as mountd answers it
        // (`rpc_dispatch`, nfs-utils support/nfs/rpcdispatch.c). This
        // test used to assert that UMNT acknowledged it too, as success:
        // that told a client its request was taken when the server could
        // not read which path it named.
        let umnt = call(MOUNT_PROGRAM, 3, procedures::UMNT);
        let path = [0, 0, 0, 1, b'/', 0, 0, 0];
        let reply = handle_mount_call(&umnt, &path, fs.as_ref()).await.unwrap();
        assert_eq!(&reply[..8], &[0, 0, 0, 5, 0, 0, 0, 1]);
        let cut = handle_mount_call(&umnt, &path[..4], fs.as_ref()).await;
        let garbage = cut.is_err_and(|e| e.is::<crate::protocol::v3::rpc::GarbageArgs>());
        assert!(garbage, "a path of 1 byte with none sent");
    }
}
