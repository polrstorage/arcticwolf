//! An OS error the local backend was given reaches the client as its own
//! status, on the paths where the backend answers from a copy of it or
//! with its own words around it.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use tempfile::TempDir;
    use xdr_codec::Pack;

    use crate::fsal::name::checked_lookup;
    use crate::fsal::{Filesystem, HandleKey, LocalFilesystem};
    use crate::protocol::v3::nfs::{
        REMOVE3args, RENAME3args, RMDIR3args, fhandle3, filename3, nfsstat3,
    };
    use crate::rpc::auth::Credentials;
    use crate::test_refused_calls::{Call, refused};

    /// The errors told by their number (`crate::fsal::Unkinded`), then some
    /// their kind says, each with its status: `nfserrno`'s row
    /// (fs/nfsd/vfs.c), or its default, NFS3ERR_IO, for ENOSYS and EMFILE.
    const ANSWERED: [(i32, nfsstat3); 9] = [
        (libc::EPERM, nfsstat3::NFS3ERR_PERM),
        (libc::ENOKEY, nfsstat3::NFS3ERR_PERM),
        (libc::ENOSYS, nfsstat3::NFS3ERR_IO),
        (libc::ENXIO, nfsstat3::NFS3ERR_NXIO),
        (libc::ENODEV, nfsstat3::NFS3ERR_NODEV),
        (libc::ENFILE, nfsstat3::NFS3ERR_SERVERFAULT),
        (libc::EACCES, nfsstat3::NFS3ERR_ACCES),
        (libc::ENOMEM, nfsstat3::NFS3ERR_JUKEBOX),
        (libc::EMFILE, nfsstat3::NFS3ERR_IO),
    ];

    /// The status of a reply: it follows the 24-byte accepted RPC header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// The local backend, its own calls refused by the kernel: RENAME that
    /// cannot hold the entry it moves, REMOVE and RMDIR that cannot hold
    /// the entry the sticky rule judges, and READLINK that cannot read the
    /// link it holds are answered by the errno, and nothing is changed.
    #[tokio::test]
    async fn an_error_the_local_backend_copies_or_wraps_keeps_its_number() {
        let tree = TempDir::new().unwrap();
        let top = tree.path();
        std::fs::set_permissions(top, PermissionsExt::from_mode(0o1777)).unwrap();
        std::fs::write(top.join("file"), b"x").unwrap();
        std::fs::create_dir(top.join("dir")).unwrap();
        std::os::unix::fs::symlink("file", top.join("link")).unwrap();
        let fs = LocalFilesystem::new(top, 1, HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        let link = fs.lookup(&root, &checked_lookup("link")).await.unwrap();
        // Neither the owner of the directory nor the superuser, so that the
        // sticky rule asks whose the entry is.
        let owner = std::fs::metadata(top).unwrap().uid();
        let superuser = Credentials::root();
        let stranger = Credentials::sys(owner.wrapping_add(1000), 1000);

        let rename = RENAME3args {
            from_dir: fhandle3(root.clone()),
            from_name: filename3::new("file"),
            to_dir: fhandle3(root.clone()),
            to_name: filename3::new("moved"),
        };
        let mut readlink = Vec::new();
        fhandle3(link).pack(&mut readlink).unwrap();
        let remove = REMOVE3args {
            dir: fhandle3(root.clone()),
            name: filename3::new("file"),
        };
        let rmdir = RMDIR3args {
            dir: fhandle3(root),
            name: filename3::new("dir"),
        };

        let mut answered = Vec::new();
        let mut wanted = Vec::new();
        for (errno, status) in ANSWERED {
            let (fs, superuser, stranger) = (&fs, &superuser, &stranger);
            let renamed = refused(Call::Hold, errno, || {
                crate::nfs::rename::handle_rename(&rename, fs, superuser)
            });
            let removed = refused(Call::Hold, errno, || {
                crate::nfs::remove::handle_remove(&remove, fs, stranger)
            });
            let gone = refused(Call::Hold, errno, || {
                crate::nfs::rmdir::handle_rmdir(&rmdir, fs, stranger)
            });
            let read = refused(Call::ReadLink, errno, || {
                crate::nfs::readlink::handle_readlink(1, &readlink, fs, superuser)
            });
            answered.push((
                errno,
                renamed.status as i32,
                removed.status as i32,
                gone.status as i32,
                status_of(&read.unwrap()),
            ));
            let status = status as i32;
            wanted.push((errno, status, status, status, status));
        }
        // (errno, RENAME, REMOVE, RMDIR, READLINK)
        assert_eq!(answered, wanted);
        let mut left: Vec<_> = std::fs::read_dir(top)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["dir", "file", "link"]);
    }
}
