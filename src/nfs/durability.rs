//! A change whose sync fails is answered by the sync's error, and stays
//! made.
//!
//! Every modifying procedure, through `crate::nfs::dispatch`, on a real
//! export, with the syncs of the object the backend syncs made to fail
//! (`crate::fsal::durable::record::fail_syncs_with`) with each error a sync
//! answers (EIO, ENOSPC, EROFS, EDQUOT): the reply is the status of that
//! error, as nfsd answers `nfserrno` of its commit's error (fs/nfsd/vfs.c),
//! and the change is left made, as nfsd leaves it. Which status each
//! handler would choose by the words of the error is not the question:
//! the sync's own error is what it is answered by (`stale::Watched`).
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use crate::fsal::durable::record;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{FileHandle, Filesystem, HandleKey, LocalFilesystem};
    use crate::metrics::Metrics;
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::protocol::v3::rpc::RpcMessage;
    use crate::rpc::auth::Credentials;

    /// An export with a directory `sub`, an empty directory `empty`, files
    /// `file` and `gone`, and a link `link`.
    struct Stage {
        _dir: TempDir,
        root: PathBuf,
        fs: LocalFilesystem,
    }

    impl Stage {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let root = dir.path().to_path_buf();
            for name in ["sub", "empty"] {
                std::fs::create_dir(root.join(name)).unwrap();
            }
            for name in ["file", "gone"] {
                std::fs::write(root.join(name), b"content").unwrap();
            }
            std::os::unix::fs::symlink("file", root.join("link")).unwrap();
            let fs = LocalFilesystem::new(&root, 1, HandleKey::for_test()).unwrap();
            Self {
                _dir: dir,
                root,
                fs,
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        async fn handle(&self, name: &str) -> FileHandle {
            let root = self.fs.root_file_handle();
            if name.is_empty() {
                return root;
            }
            self.fs.lookup(&root, &checked_lookup(name)).await.unwrap()
        }

        /// One request of `procedure` with `arguments`: its status.
        async fn status(&self, procedure: u32, arguments: &[u8]) -> i32 {
            let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = RpcMessage::deserialize_call(&header).unwrap();
            let reply = crate::nfs::dispatch(
                &call,
                arguments,
                &self.fs,
                &Metrics::new(),
                &Credentials::root(),
            )
            .await
            .unwrap();
            i32::from_be_bytes(reply[24..28].try_into().unwrap())
        }
    }

    fn opaque(bytes: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(bytes, None, &mut wire).unwrap();
        wire
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    /// An sattr3 that sets nothing.
    fn nothing() -> Vec<u8> {
        words(&[0, 0, 0, 0, 0, 0])
    }

    /// The errors a sync answers, and the status each is answered by.
    const ERRORS: [(i32, nfsstat3); 4] = [
        (libc::EIO, nfsstat3::NFS3ERR_IO),
        (libc::ENOSPC, nfsstat3::NFS3ERR_NOSPC),
        (libc::EROFS, nfsstat3::NFS3ERR_ROFS),
        (libc::EDQUOT, nfsstat3::NFS3ERR_DQUOT),
    ];

    /// Every modifying procedure: what it is sent, the object whose syncs
    /// fail, and how its change shows on the export once made. And the
    /// two that make a second change after the first is synced: a SYMLINK
    /// sent times, which sets them on the link made, and a CREATE
    /// UNCHECKED of a name that is taken, which syncs what it finds.
    #[tokio::test]
    async fn a_change_whose_sync_fails_is_answered_by_its_error_and_stays_made() {
        type Made = fn(&Path) -> bool;
        let cases: Vec<(&str, u32, &str, Made)> = vec![
            ("SETATTR", 2, "file", |r| {
                std::fs::metadata(r.join("file")).unwrap().mode() & 0o7777 == 0o600
            }),
            ("WRITE", 7, "file", |r| {
                std::fs::read(r.join("file")).unwrap() == b"Wontent"
            }),
            ("CREATE", 8, "", |r| r.join("new").is_file()),
            ("CREATE of a name taken", 8, "", |r| {
                r.join("file").is_file()
            }),
            ("MKDIR", 9, "", |r| r.join("new").is_dir()),
            ("SYMLINK", 10, "", |r| r.join("new").is_symlink()),
            // The link is made in `sub`, which is synced; its times are
            // set after, and its filesystem synced for them through the
            // export root.
            ("SYMLINK sent times", 10, "", |r| {
                r.join("sub/new").is_symlink()
            }),
            ("MKNOD", 11, "", |r| {
                r.join("new").symlink_metadata().is_ok()
            }),
            ("REMOVE", 12, "", |r| !r.join("gone").exists()),
            ("RMDIR", 13, "", |r| !r.join("empty").exists()),
            ("RENAME", 14, "sub", |r| {
                r.join("sub/moved").exists() && !r.join("file").exists()
            }),
            ("LINK", 15, "", |r| {
                std::fs::metadata(r.join("file")).unwrap().nlink() == 2
            }),
            ("COMMIT", 21, "file", |_| true),
        ];
        for ((name, procedure, failing, made), (errno, status)) in cases
            .iter()
            .flat_map(|case| ERRORS.iter().map(move |error| (*case, *error)))
        {
            let stage = Stage::new();
            let (root, sub, file) = (
                opaque(&stage.handle("").await),
                opaque(&stage.handle("sub").await),
                opaque(&stage.handle("file").await),
            );
            let entry = |name: &str| opaque(name.as_bytes());
            let arguments = match name {
                // mode 0600, nothing else; no guard.
                "SETATTR" => [&file[..], &words(&[1, 0o600, 0, 0, 0, 0, 0, 0])].concat(),
                // offset 0, count 1, FILE_SYNC, "W".
                "WRITE" => [&file[..], &words(&[0, 0, 1, 2]), &opaque(b"W")].concat(),
                // UNCHECKED, nothing set.
                "CREATE" => [&root[..], &entry("new"), &words(&[0]), &nothing()].concat(),
                "CREATE of a name taken" => {
                    [&root[..], &entry("file"), &words(&[0]), &nothing()].concat()
                }
                "MKDIR" => [&root[..], &entry("new"), &nothing()].concat(),
                "SYMLINK" => [&root[..], &entry("new"), &nothing(), &entry("file")].concat(),
                // Both times the server's.
                "SYMLINK sent times" => {
                    let times = words(&[0, 0, 0, 0, 1, 1]);
                    [&sub[..], &entry("new"), &times, &entry("file")].concat()
                }
                // NF3FIFO, nothing set.
                "MKNOD" => [&root[..], &entry("new"), &words(&[7]), &nothing()].concat(),
                "REMOVE" => [&root[..], &entry("gone")].concat(),
                "RMDIR" => [&root[..], &entry("empty")].concat(),
                "RENAME" => [&root[..], &entry("file"), &sub, &entry("moved")].concat(),
                "LINK" => [&file[..], &root, &entry("second")].concat(),
                // offset 0, count 0.
                _ => [&file[..], &words(&[0, 0, 0])].concat(),
            };
            let _failing = record::fail_syncs_with(record::at(&stage.path(failing)), errno);
            let answered = stage.status(procedure, &arguments).await;
            assert_eq!(answered, status as i32, "{name}, errno {errno}");
            assert!(made(&stage.root), "{name}: the change is not made");
        }
    }
}
