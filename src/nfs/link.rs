// NFS LINK Procedure (15)
//
// Creates a hard link to an existing file.
//
// RFC 1813 Section 3.3.15:
// - Creates a new directory entry (link) pointing to the same inode
// - Returns updated file attributes (link count increases)
// - Returns wcc_data for the target directory

use anyhow::Result;
use bytes::BytesMut;
use tracing::{debug, warn};

use crate::fsal::{NfsBackend, Requires};
use crate::protocol::v3::nfs::{NfsMessage, nfsstat3};
use crate::protocol::v3::rpc::RpcMessage;
use crate::rpc::auth::Credentials;

use super::access_check::ReadOnly;

/// Handle NFS LINK procedure (15)
///
/// Creates a hard link from `link_dir/name` pointing to `file`.
///
/// # Arguments
/// * `xid` - RPC transaction ID
/// * `args_data` - Serialized LINK3args
/// * `filesystem` - Filesystem instance
///
/// # Returns
/// Serialized LINK3res wrapped in RPC reply
pub async fn handle_link(
    xid: u32,
    args_data: &[u8],
    filesystem: &dyn NfsBackend,
    cred: &Credentials,
) -> Result<BytesMut> {
    debug!("NFS LINK: xid={}", xid);

    // Parse arguments
    let args = NfsMessage::deserialize_link3args(args_data)?;

    debug!(
        "  file: {} bytes, link_dir: {} bytes, name: {}",
        args.file.0.len(),
        args.link_dir.0.len(),
        args.name
    );

    // The name first, before the handle is looked at.
    let name = match super::error::entry_name(&args.name, super::error::NameIn::Link) {
        Ok(name) => name,
        Err(status) => {
            debug!("LINK refused the name: {:?}", status);
            return create_link_response(xid, status, None, None);
        }
    };

    // LINK writes a new directory entry into `link_dir` and bumps `file`'s
    // nlink, so a read-only export refuses it for either handle.
    //
    // Creating an entry needs a directory, in an export that is not
    // read-only, and write + search permission on it: asked in that
    // order.
    if let Err(status) = super::access_check::require(
        filesystem,
        &args.link_dir.0,
        cred,
        Requires::Directory,
        ReadOnly::Refuses,
        super::perm::WRITE | super::perm::EXEC,
    )
    .await
    {
        debug!("LINK denied: {:?}", status);
        return create_link_response(xid, status, None, None);
    }

    // What gets the second name is the object `file` names, whatever it
    // is except a directory: a symbolic link itself, not what it points
    // at. nfsd asks nothing more of it (`nfsd_link` in vfs.c), and checks
    // it after the directory, as here. The attributes are the source's
    // from before the operation (for post_op_attr).
    let file_before = match super::access_check::attributes(
        filesystem,
        &args.file.0,
        Requires::NotDirectory,
        ReadOnly::Refuses,
    )
    .await
    {
        Ok(attrs) => attrs,
        Err(status) => {
            debug!("LINK denied: {:?}", status);
            return create_link_response(xid, status, None, None);
        }
    };

    // Get target directory attributes before operation (for wcc_data)
    let dir_before = filesystem.getattr(&args.link_dir.0).await.ok();

    // Perform link operation
    match filesystem.link(&args.file.0, &args.link_dir.0, &name).await {
        Ok(done) => {
            debug!("LINK OK: created hard link {}", args.name);

            // Get source file attributes after operation (link count should increase)
            let file_after = match filesystem.getattr(&args.file.0).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get file attributes after link: {}", e);
                    None
                }
            };

            // Get target directory attributes after operation
            let dir_after = match filesystem.getattr(&args.link_dir.0).await {
                Ok(attr) => Some(NfsMessage::fsal_to_fattr3(&attr)),
                Err(e) => {
                    warn!("Failed to get directory attributes after link: {}", e);
                    None
                }
            };

            create_link_response(xid, super::durable_ok(&done), file_after, dir_after)
        }
        Err(e) => {
            warn!("LINK failed: {}", e);
            // The kind of OS error decides, not what the message says:
            // the message holds names the client chose. The backend gives
            // every refusal of its own a kind: a name that is taken
            // (NFS3ERR_EXIST), a name that is none (NFS3ERR_INVAL), and
            // the router a pair of handles from two exports
            // (NFS3ERR_XDEV).
            let status = super::error::too_long(&e)
                .unwrap_or_else(|| super::error::backend_error_status(&e));
            let file_attr = Some(NfsMessage::fsal_to_fattr3(&file_before));
            let dir_attr = dir_before.map(|attr| NfsMessage::fsal_to_fattr3(&attr));
            create_link_response(xid, status, file_attr, dir_attr)
        }
    }
}

/// Create LINK3res response
///
/// LINK3res structure (RFC 1813):
/// ```text
/// union LINK3res switch (nfsstat3 status) {
///     case NFS3_OK:
///         struct {
///             post_op_attr file_attributes;
///             wcc_data linkdir_wcc;
///         } resok;
///     default:
///         struct {
///             post_op_attr file_attributes;
///             wcc_data linkdir_wcc;
///         } resfail;
/// };
/// ```
fn create_link_response(
    xid: u32,
    status: nfsstat3,
    file_attr: Option<crate::protocol::v3::nfs::fattr3>,
    dir_attr: Option<crate::protocol::v3::nfs::fattr3>,
) -> Result<BytesMut> {
    use xdr_codec::Pack;

    let mut buf = Vec::new();

    // 1. nfsstat3 status
    (status as i32).pack(&mut buf)?;

    // 2. post_op_attr (source file attributes)
    match &file_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    // 3. wcc_data (target directory)
    // pre_op_attr (we don't track this, so set to false)
    false.pack(&mut buf)?;

    // post_op_attr (target directory)
    match &dir_attr {
        Some(attr) => {
            true.pack(&mut buf)?;
            attr.pack(&mut buf)?;
        }
        None => {
            false.pack(&mut buf)?;
        }
    }

    let res_data = BytesMut::from(&buf[..]);
    RpcMessage::create_success_reply_with_data(xid, res_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::Filesystem;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::checked_lookup;
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    /// LINK3args: a second name `name`, in the directory `dir` names, for
    /// what `file` names.
    fn link_args(file: &[u8], dir: &[u8], name: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        xdr_codec::pack_opaque_flex(file, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(dir, None, &mut buf).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut buf).unwrap();
        buf
    }

    /// The status of the reply to LINK with `args`, sent as root.
    async fn link_status(backend: &dyn NfsBackend, args: &[u8]) -> i32 {
        let reply = handle_link(1, args, backend, &Credentials::root())
            .await
            .unwrap();
        // The status follows the 24-byte accepted RPC header.
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// A name that is taken is NFS3ERR_EXIST, whatever the directory it
    /// is in is called: each name here is one a status was once read from.
    #[tokio::test]
    async fn a_taken_name_is_exist_whatever_the_directory_is_called() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        for name in [
            "plain",
            "not found",
            "no such file",
            "permission denied",
            "not a directory",
            "is a directory",
            "cross-device",
            "invalid",
        ] {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("taken"), b"x").unwrap();
            // A link to nothing has its name as much as a file has.
            std::os::unix::fs::symlink("nothing", dir.join("dangling")).unwrap();
            let dir = fs.lookup(&top, &checked_lookup(name)).await.unwrap();

            for taken in ["taken", "dangling"] {
                let status = link_status(&fs, &link_args(&file, &dir, taken)).await;
                assert_eq!(status, nfsstat3::NFS3ERR_EXIST as i32, "{name}/{taken}");
            }
        }
        // The file has the one name it had.
        let names = std::fs::metadata(root.path().join("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// A caller who may not write in the directory gets no new name there:
    /// NFS3ERR_ACCES ("Permission denied. The caller does not have the
    /// correct permission to perform the requested operation", RFC 1813
    /// section 2.6), and the file keeps the one name it had.
    #[tokio::test]
    async fn a_caller_who_may_not_write_in_the_directory_is_acces() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        std::fs::create_dir(root.path().join("closed")).unwrap();
        let closed = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(root.path().join("closed"), closed).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();
        let dir = fs.lookup(&top, &checked_lookup("closed")).await.unwrap();
        // Someone who owns neither, and is no superuser.
        let owner = std::fs::metadata(root.path().join("closed")).unwrap();
        let stranger = Credentials::sys(owner.uid() + 1, owner.gid() + 1);

        let reply = handle_link(1, &link_args(&file, &dir, "second"), &fs, &stranger)
            .await
            .unwrap();
        let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());

        assert_eq!(status, nfsstat3::NFS3ERR_ACCES as i32);
        assert!(!root.path().join("closed/second").exists());
        let names = std::fs::metadata(root.path().join("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// A name that is none is answered as `crate::nfs::error::entry_name`
    /// says: a path is ACCES (RFC 1813 section 3.2, item 5), `..` INVAL
    /// (section 3.3.15, by RENAME's target name).
    #[tokio::test]
    async fn a_name_that_is_no_name_is_refused() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        for (name, status) in [
            ("a/b", nfsstat3::NFS3ERR_ACCES),
            ("..", nfsstat3::NFS3ERR_INVAL),
        ] {
            let said = link_status(&fs, &link_args(&file, &top, name)).await;
            assert_eq!(said, status as i32, "{name:?}");
        }
    }

    /// A second name of 255 bytes is made; one of 256 bytes, or of a
    /// mebibyte, is NFS3ERR_NAMETOOLONG with no file attributes, an empty
    /// `linkdir_wcc` and nothing after them, and nothing is made: refused
    /// from the length the request claims
    /// (`crate::protocol::v3::filename`).
    #[tokio::test]
    async fn a_name_of_256_bytes_is_nametoolong() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let file = fs.lookup(&top, &checked_lookup("file")).await.unwrap();

        let longest = "l".repeat(255);
        let said = link_status(&fs, &link_args(&file, &top, &longest)).await;
        assert_eq!(said, nfsstat3::NFS3_OK as i32);
        for length in [256, 1 << 20] {
            let args = link_args(&file, &top, &"m".repeat(length));
            let reply = handle_link(1, &args, &fs, &Credentials::root())
                .await
                .unwrap();
            let status = i32::from_be_bytes(reply[24..28].try_into().unwrap());
            assert_eq!(status, nfsstat3::NFS3ERR_NAMETOOLONG as i32, "{length}");
            assert_eq!(&reply[28..], &[0; 12], "{length}");
        }
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
    }

    /// A file of one export and a directory of another: the router's
    /// refusal has the kind of link(2)'s own EXDEV.
    #[tokio::test]
    async fn handles_of_two_exports_are_xdev() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Squash};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};

        let (data, backup) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        std::fs::write(data.path().join("file"), b"data").unwrap();
        let export = |name: &str, uid: u32, dir: &TempDir| ExportConfig {
            name: name.to_string(),
            uid,
            read_only: false,
            squash: Squash::None,
            anonuid: DEFAULT_ANON_ID,
            anongid: DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: dir.path().to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        };
        let router = MultiExportFilesystem::build_from_config(
            &[export("/data", 1, &data), export("/backup", 2, &backup)],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let file = router
            .lookup(
                &router.root_handle_for("/data").unwrap(),
                &checked_lookup("file"),
            )
            .await
            .unwrap();
        let other = router.root_handle_for("/backup").unwrap();

        let status = link_status(&router, &link_args(&file, &other, "again")).await;

        assert_eq!(status, nfsstat3::NFS3ERR_XDEV as i32);
        assert!(!backup.path().join("again").exists());
    }
}
