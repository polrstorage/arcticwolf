// NFS COMMIT Procedure (21)
//
// Commits cached write data to stable storage
//
// RFC 1813 Section 3.3.21:
// - Forces any data written with WRITE (stable=UNSTABLE) to be committed to stable storage
// - Client can use this after a series of UNSTABLE writes to ensure data persistence
// - Returns a write verifier that can be used to detect server reboots

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires, Verifier, Want};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS COMMIT procedure (21)
///
/// Commits data written with UNSTABLE writes to stable storage.
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized COMMIT3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized COMMIT3res wrapped in RPC reply
pub async fn handle_commit(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS COMMIT: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_commit3args(args_data)?;

    debug!(
        "  file: {} bytes, offset: {}, count: {}",
        args.file.0.len(),
        args.offset,
        args.count
    );

    // A regular file, as for READ and WRITE (RFC 1813 §3.3.21), and the
    // same permission as WRITE: the data being committed got here through
    // WRITE calls the caller was allowed to make. A read-only export
    // serves COMMIT all the same (see the dispatcher). Judged by the
    // backend on the file it commits, in the same call.
    let gate = super::access_check::gate(
        filesystem,
        &args.file.0,
        cred,
        Requires::RegularFile,
        ReadOnly::Serves,
        Want::Io(super::perm::WRITE),
    );
    let checked = match filesystem
        .commit_checked(&args.file.0, gate, args.offset, args.count)
        .await
    {
        Ok(checked) => checked,
        Err(stopped) => {
            let status = super::access_check::stopped_status(&stopped);
            debug!("COMMIT denied: {:?}", status);
            return create_commit_response(xid, status, None, None);
        }
    };

    match checked.done {
        Ok((done, after)) => {
            debug!("COMMIT OK");
            // The file's attributes once committed, from the descriptor it
            // was synced through.
            if after.is_none() {
                warn!("Failed to get file attributes after commit");
            }
            let file_after = after.map(|attr| NfsMessage::fsal_to_fattr3(&attr));

            // The write verifier of the file's filesystem, read once the
            // sync had worked (`crate::fsal::durable`): what the client
            // compares with the verifier of each WRITE it is committing.
            create_commit_response(xid, super::durable_ok(&done), file_after, Some(*done))
        }
        Err(e) => {
            warn!("COMMIT failed: {}", e);
            // By the kind of the error the sync, or what came before it,
            // failed with; with the file's attributes as the gate read them,
            // before the commit.
            let status = super::error::io_error_status(&e);
            let file_attr = Some(NfsMessage::fsal_to_fattr3(&checked.attrs));
            create_commit_response(xid, status, file_attr, None)
        }
    }
}

/// Create COMMIT3res response
///
/// COMMIT3res structure (RFC 1813):
/// ```text
/// union COMMIT3res switch (nfsstat3 status) {
///     case NFS3_OK:
///         struct {
///             wcc_data file_wcc;
///             writeverf3 verf;
///         } resok;
///     default:
///         struct {
///             wcc_data file_wcc;
///         } resfail;
/// };
/// ```
fn create_commit_response(
    xid: u32,
    status: nfsstat3,
    file_attr: Option<crate::protocol::v3::nfs::fattr3>,
    writeverf: Option<Verifier>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    // 2. wcc_data (file weak cache consistency)
    // pre_op_attr (we don't track this, so set to false)
    false.pack(&mut buf)?;

    // post_op_attr (file attributes)
    match &file_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    // 3. For success case, add write verifier
    if status == nfsstat3::NFS3_OK {
        if let Some(verf) = writeverf {
            // Write verifier is opaque[8] - 8 bytes, no length prefix needed
            buf.extend_from_slice(&verf.bytes());
        } else {
            return Err(anyhow::anyhow!(
                "Success status but no write verifier provided"
            ));
        }
    }

    let res_data = BytesMut::from(&buf[..]);
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::answer_without_opening;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use crate::fsal::{BackendConfig, FileType, Filesystem};
    use crate::protocol::v3::nfs::{COMMIT3args, fhandle3};
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// COMMIT of the whole of what `handle` names, sent as root.
    async fn commit(fs: &dyn NfsBackend, handle: Vec<u8>) -> BytesMut {
        let args = COMMIT3args {
            file: fhandle3(handle),
            offset: 0,
            count: 0,
        };
        let mut args_buf = Vec::new();
        args.pack(&mut args_buf).unwrap();
        handle_commit(12345, &args_buf, fs, &Credentials::root())
            .await
            .unwrap()
    }

    /// The NFS status of a reply: it follows the 24-byte accepted RPC
    /// header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    #[tokio::test]
    async fn a_regular_file_is_committed() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("file"), b"data").unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();

        let reply = commit(fs.as_ref(), file).await;

        assert_eq!(status_of(&reply), nfsstat3::NFS3_OK as i32);
    }

    /// A COMMIT the backend fails is answered by the kind of the OS error
    /// it failed with: a device that fails, before the sync or at it; a
    /// file that is gone.
    #[tokio::test]
    async fn a_commit_the_backend_fails_is_answered_by_the_kind_of_its_error() {
        use crate::fsal::LocalFilesystem;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use std::io::ErrorKind;
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(temp_dir.path(), 1, crate::fsal::HandleKey::for_test());
        let fs = fs.unwrap();
        let file = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("file"))
            .await
            .unwrap();
        let backend = FaultyBackend::new(fs);
        for (kind, status) in [
            (ErrorKind::Other, nfsstat3::NFS3ERR_IO),
            (ErrorKind::NotFound, nfsstat3::NFS3ERR_STALE),
        ] {
            backend.fail(Op::Commit, kind);
            let reply = commit(&backend, file.clone()).await;
            assert_eq!(status_of(&reply), status as i32, "{kind:?}");
        }
    }

    /// COMMIT takes a regular file, as READ and WRITE do. What is neither
    /// that, nor a directory, nor a link is the "invalid argument" nfsd
    /// answers too: a FIFO stands for it, and it is not opened, which
    /// would wait for a reader.
    #[tokio::test]
    async fn a_fifo_is_inval_and_is_not_opened() {
        let temp_dir = TempDir::new().unwrap();
        let config = BackendConfig::Local {
            path: temp_dir.path().to_path_buf(),
        };
        let fs = config.create_filesystem(1).unwrap();
        let pipe = FileType::NamedPipe;
        let fifo = fs
            .mknod(
                &fs.root_file_handle(),
                &checked_entry("fifo"),
                pipe,
                0o666,
                (0, 0),
                &crate::fsal::Caller::DAEMON,
            )
            .await
            .unwrap();

        let reply = answer_without_opening(
            &temp_dir.path().join("fifo"),
            commit(fs.as_ref(), fifo.into_inner()),
        )
        .await;

        assert_eq!(status_of(&reply), nfsstat3::NFS3ERR_INVAL as i32);
    }
}
