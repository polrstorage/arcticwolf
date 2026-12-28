// NFS PATHCONF Procedure (20)
//
// Get filesystem path configuration information

use anyhow::Result;
use bytes::BytesMut;
use tracing::debug;
use xdr_codec::Pack;

use crate::fsal::NfsBackend;
use crate::nfs::error::classify_handle_error;
use crate::protocol::v3::nfs::{NfsMessage, fattr3, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

/// Handle NFS PATHCONF request
///
/// # Arguments
/// * `xid` - Transaction ID from RPC call
/// * `args_data` - Serialized PATHCONF3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized RPC reply with PATHCONF3res
pub async fn handle_pathconf(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    // No permission check: attribute and link-target reads only need a
    // valid handle (RFC 1813 §4.4), so the credential is unused here.
    _cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS PATHCONF: xid={}", xid);

    let object = NfsMessage::deserialize_pathconf3args(args_data)?.object;

    debug!("  object handle: {} bytes", object.0.len());

    // Get file attributes
    let obj_attrs = match filesystem.getattr(&object.0).await {
        Ok(attr) => NfsMessage::fsal_to_fattr3(&attr),
        Err(e) => {
            debug!("PATHCONF failed: {}", e);
            let error_status = classify_handle_error(&e);
            return create_pathconf_error(xid, error_status);
        }
    };

    // Query the export's underlying filesystem so the pathconf reply is
    // per-export (linkmax / name_max vary between e.g. ext4 and xfs).
    let stats = match filesystem.fs_stats(&object.0).await {
        Ok(s) => s,
        Err(e) => {
            debug!("PATHCONF failed (fs_stats): {}", e);
            let error_status = classify_handle_error(&e);
            return create_pathconf_error(xid, error_status);
        }
    };

    // chown_restricted=true matches Linux default — only privileged users
    // can transfer file ownership. We don't expose a pathconf query for
    // this (it's a process-capability question, not a filesystem one), so
    // hardcode the conservative answer.
    let response = create_pathconf_ok(
        obj_attrs,
        stats.link_max,
        name_max(stats.max_name_len),
        stats.no_truncate,
        true,
        stats.case_insensitive,
        stats.case_preserving,
    )?;

    debug!("PATHCONF OK: response size: {} bytes", response.len());

    // Wrap in RPC reply
    RpcMessage::create_success_reply_with_data(xid, response)
}

/// The `name_max` PATHCONF answers, from what the filesystem says
/// (`_PC_NAME_MAX`): that, and never more than the longest name a request
/// may give (`crate::limits::MAX_NAME`, 255). A client told more would
/// send names that are answered NFS3ERR_NAMETOOLONG before the filesystem
/// sees them (`crate::protocol::v3::filename`). ext4, XFS and btrfs say
/// 255; a filesystem that says less is told as it says.
fn name_max(filesystem_says: u32) -> u32 {
    filesystem_says.min(crate::limits::MAX_NAME as u32)
}

/// Create PATHCONF OK response
fn create_pathconf_ok(
    obj_attributes: fattr3,
    linkmax: u32,
    name_max: u32,
    no_trunc: bool,
    chown_restricted: bool,
    case_insensitive: bool,
    case_preserving: bool,
) -> Result<BytesMut> {
    let mut buf = Vec::new();

    // 1. nfsstat3 status = NFS3_OK (0)
    (nfsstat3::NFS3_OK as i32).pack(&mut buf)?;

    // 2. post_op_attr (obj_attributes)
    // post_op_attr = bool (1 = present) + fattr3 (if present)
    true.pack(&mut buf)?; // attributes_follow = TRUE
    obj_attributes.pack(&mut buf)?;

    // 3. PATHCONF fields
    linkmax.pack(&mut buf)?;
    name_max.pack(&mut buf)?;
    no_trunc.pack(&mut buf)?;
    chown_restricted.pack(&mut buf)?;
    case_insensitive.pack(&mut buf)?;
    case_preserving.pack(&mut buf)?;

    Ok(BytesMut::from(&buf[..]))
}

/// Create PATHCONF error response
fn create_pathconf_error(xid: u32, status: nfsstat3) -> Result<BytesMut> {
    let mut buf = Vec::new();

    // Status code
    (status as i32).pack(&mut buf)?;

    // post_op_attr with no attributes (bool = false)
    false.pack(&mut buf)?; // attributes_follow = FALSE

    let res_data = BytesMut::from(&buf[..]);
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the filesystem says, up to the longest name a request may
    /// give, and no more.
    #[test]
    fn name_max_is_the_filesystems_up_to_the_bound() {
        assert_eq!(name_max(143), 143);
        assert_eq!(name_max(255), 255);
        assert_eq!(name_max(256), 255);
        assert_eq!(name_max(1024), 255);
    }

    /// The `name_max` of a PATHCONF reply, from a filesystem that says
    /// `says`: what it says up to 255, and 255 beyond.
    #[tokio::test]
    async fn a_reply_says_the_filesystems_name_max_up_to_the_bound() {
        use crate::fsal::faulty::FaultyBackend;
        use crate::fsal::local::LocalFilesystem;
        use xdr_codec::Unpack;
        let temp = tempfile::TempDir::new().unwrap();
        let local =
            LocalFilesystem::new(temp.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let mut args = Vec::new();
        crate::protocol::v3::nfs::fhandle3(local.root_file_handle())
            .pack(&mut args)
            .unwrap();
        let backend = FaultyBackend::new(local);
        for (says, told) in [(143, 143), (255, 255), (256, 255), (1024, 255)] {
            backend.stats_as(move |stats| stats.max_name_len = says);
            let reply = handle_pathconf(1, &args, &backend, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(reply[24..28], [0, 0, 0, 0], "NFS3_OK");
            // As RFC 1813 has it: a post_op_attr (xdr/v3/nfs.x has an
            // fattr3 there, which is not what is sent), linkmax,
            // name_max and four booleans.
            let mut body = std::io::Cursor::new(&reply[28..]);
            assert_eq!(u32::unpack(&mut body).unwrap().0, 1, "attributes follow");
            fattr3::unpack(&mut body).unwrap();
            let _linkmax = u32::unpack(&mut body).unwrap().0;
            let name_max = u32::unpack(&mut body).unwrap().0;
            for _ in 0..4 {
                bool::unpack(&mut body).unwrap();
            }
            assert_eq!(body.position() as usize, reply.len() - 28);
            assert_eq!(name_max, told, "{says}");
        }
    }

    /// The object, or the handle opened again for the filesystem's own
    /// figures, not had for want of memory: NFS3ERR_JUKEBOX, which a client
    /// asks again, as nfsd answers it, with no attributes after it; a
    /// server out of descriptors stays NFS3ERR_IO.
    #[tokio::test]
    async fn a_server_short_of_memory_is_asked_again() {
        use crate::fsal::BackendConfig;
        use crate::fsal::faulty::{FaultyBackend, Op};
        use crate::protocol::v3::nfs::{PATHCONF3args, fhandle3};
        use xdr_codec::Pack;

        let temp_dir = tempfile::TempDir::new().unwrap();
        for failing in [Op::Getattr, Op::FsStats] {
            let config = BackendConfig::Local {
                path: temp_dir.path().to_path_buf(),
            };
            let backend = FaultyBackend::new(*config.create_filesystem(1).unwrap());
            let mut args = Vec::new();
            PATHCONF3args {
                object: fhandle3(backend.inner().root_file_handle()),
            }
            .pack(&mut args)
            .unwrap();
            for (errno, status) in [
                (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
                (libc::ETIMEDOUT, nfsstat3::NFS3ERR_JUKEBOX),
                (libc::EAGAIN, nfsstat3::NFS3ERR_IO),
                (libc::EMFILE, nfsstat3::NFS3ERR_IO),
            ] {
                backend.fail_with(failing, errno);
                let reply = handle_pathconf(1, &args, &backend, &Credentials::root())
                    .await
                    .unwrap();
                // The status follows the 24-byte accepted RPC header.
                let answered = i32::from_be_bytes(reply[24..28].try_into().unwrap());
                assert_eq!(answered, status as i32, "{failing:?} {errno}");
                assert_eq!(&reply[28..], &[0, 0, 0, 0], "{failing:?} {errno}");
            }
        }
    }
}
