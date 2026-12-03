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

    use crate::fsal::durable::{Event, record};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{FileHandle, Filesystem, HandleKey, LocalFilesystem, NfsBackend};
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
            status_of(&reply(&self.fs, procedure, arguments).await)
        }
    }

    /// One request of `procedure` with `arguments`, sent as root to
    /// `backend`: the reply.
    async fn reply(backend: &dyn NfsBackend, procedure: u32, arguments: &[u8]) -> Vec<u8> {
        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        let metrics = Metrics::new();
        crate::nfs::dispatch(&call, arguments, backend, &metrics, &Credentials::root())
            .await
            .unwrap()
            .to_vec()
    }

    /// The status of a reply: what follows the 24 bytes of its RPC header.
    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    /// The write verifier of a WRITE answered NFS3_OK: after the status,
    /// no attributes before, the attributes after (4 + 84), the count and
    /// `committed`.
    fn write_verifier(reply: &[u8]) -> [u8; 8] {
        assert_eq!(status_of(reply), nfsstat3::NFS3_OK as i32, "WRITE");
        assert_eq!(reply.len(), 136);
        reply[128..136].try_into().unwrap()
    }

    /// The write verifier of a COMMIT answered NFS3_OK: after the status,
    /// no attributes before and the attributes after (4 + 84).
    fn commit_verifier(reply: &[u8]) -> [u8; 8] {
        assert_eq!(status_of(reply), nfsstat3::NFS3_OK as i32, "COMMIT");
        assert_eq!(reply.len(), 128);
        reply[120..128].try_into().unwrap()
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

    /// A WRITE and the COMMIT after it answer one write verifier, which
    /// stays as it is while syncs work. A sync that fails, of whatever
    /// object and for whatever request (here a SETATTR of a directory),
    /// changes it: the next COMMIT answers another than the WRITE did, so
    /// that a client which wrote before the failure writes again, and a
    /// WRITE from then on answers the new one.
    #[tokio::test]
    async fn a_write_and_its_commit_answer_one_verifier_until_a_sync_fails() {
        let stage = Stage::new();
        let file = opaque(&stage.handle("file").await);
        let sub = opaque(&stage.handle("sub").await);
        // offset 0, count 1, FILE_SYNC, "W"; offset 0, count 0.
        let write = [&file[..], &words(&[0, 0, 1, 2]), &opaque(b"W")].concat();
        let commit = [&file[..], &words(&[0, 0, 0])].concat();

        let written = write_verifier(&reply(&stage.fs, 7, &write).await);
        let committed = commit_verifier(&reply(&stage.fs, 21, &commit).await);
        assert_eq!(written, committed);
        assert_eq!(write_verifier(&reply(&stage.fs, 7, &write).await), written);

        {
            let _failing = record::fail_syncs_of(record::at(&stage.path("sub")));
            // mode 0700, nothing else; no guard.
            let setattr = [&sub[..], &words(&[1, 0o700, 0, 0, 0, 0, 0, 0])].concat();
            assert_eq!(stage.status(2, &setattr).await, nfsstat3::NFS3ERR_IO as i32);
        }
        let after = commit_verifier(&reply(&stage.fs, 21, &commit).await);
        assert_ne!(after, written, "the verifier is as it was");
        assert_eq!(write_verifier(&reply(&stage.fs, 7, &write).await), after);

        // An export built anew, as after a restart, answers another.
        let again = LocalFilesystem::new(&stage.root, 1, HandleKey::for_test()).unwrap();
        let restarted = commit_verifier(&reply(&again, 21, &commit).await);
        assert!(restarted != written && restarted != after);
    }

    /// A WRITE sent UNSTABLE is answered without a sync of its file: with
    /// every sync left to work, the one thing on record is the change.
    #[tokio::test]
    async fn an_unstable_write_is_answered_without_a_sync() {
        let stage = Stage::new();
        let file = opaque(&stage.handle("file").await);
        // offset 0, count 1, UNSTABLE, "W".
        let write = [&file[..], &words(&[0, 0, 1, 0]), &opaque(b"W")].concat();
        let id = record::at(&stage.path("file"));
        let mark = record::mark();

        let answered = reply(&stage.fs, 7, &write).await;

        let committed = u32::from_be_bytes(answered[124..128].try_into().unwrap());
        assert_eq!(committed, 0, "UNSTABLE");
        let done: Vec<Event> = record::since(mark, &[id])
            .into_iter()
            .map(|(_, event)| event)
            .collect();
        assert_eq!(done, [Event::Changed], "the change, and no sync");
        assert_eq!(std::fs::read(stage.path("file")).unwrap(), b"Wontent");
    }

    /// The COMMIT after a WRITE sent UNSTABLE makes the sync: one that
    /// fails is answered by its error, and from then on a COMMIT answers
    /// another verifier than the WRITE did, though its own sync works.
    /// The client, which kept its data, writes it again.
    #[tokio::test]
    async fn a_failed_commit_changes_the_verifier_an_unstable_write_answered() {
        let stage = Stage::new();
        let file = opaque(&stage.handle("file").await);
        // offset 0, count 1, UNSTABLE, "W"; offset 0, count 0.
        let write = [&file[..], &words(&[0, 0, 1, 0]), &opaque(b"W")].concat();
        let commit = [&file[..], &words(&[0, 0, 0])].concat();
        let committed = |reply: &[u8]| u32::from_be_bytes(reply[124..128].try_into().unwrap());

        let id = record::at(&stage.path("file"));
        let written = write_verifier(&reply(&stage.fs, 7, &write).await);
        {
            let _failing = record::fail_syncs_of(id);
            let failed = reply(&stage.fs, 21, &commit).await;
            assert_eq!(status_of(&failed), nfsstat3::NFS3ERR_IO as i32);
        }
        let after = commit_verifier(&reply(&stage.fs, 21, &commit).await);
        assert_ne!(
            after, written,
            "the COMMIT answers the verifier of the WRITE"
        );

        // Written again, and committed: one verifier.
        let again = reply(&stage.fs, 7, &write).await;
        assert_eq!((committed(&again), write_verifier(&again)), (0, after));
        assert_eq!(commit_verifier(&reply(&stage.fs, 21, &commit).await), after);
    }

    crate::test_volumes::volume_test! {
    /// The exports of one filesystem share its write verifier, by the
    /// filesystem and not by `st_dev`: two exports on two subvolumes of
    /// one btrfs filesystem, which have two device numbers and one
    /// superblock (a syncfs through one writes out the other), answer one
    /// verifier, and a sync that fails in one changes what the other
    /// answers. An export on another filesystem has another verifier,
    /// which that failure leaves as it is.
    fn the_exports_of_one_filesystem_share_its_verifier() {
        use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Handles};
        use crate::fsal::{ExportRegistry, MultiExportFilesystem};
        use crate::test_volumes::Volume;

        let base = TempDir::with_prefix("loop-volume-").unwrap();
        let volume = Volume::make("btrfs", base.path(), "shared");
        let elsewhere = TempDir::new().unwrap();
        let (one, two) = (volume.at.join("one"), volume.at.join("two"));
        for subvolume in [&one, &two] {
            let made = std::process::Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(subvolume)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        }
        let roots = [one.as_path(), two.as_path(), elsewhere.path()];
        for root in roots {
            std::fs::write(root.join("file"), b"content").unwrap();
        }
        let device = |path: &Path| std::fs::metadata(path).unwrap().dev();
        assert_ne!(device(&one), device(&two), "two subvolumes, two st_dev");

        let exports: Vec<ExportConfig> = roots
            .iter()
            .zip(1..)
            .map(|(root, uid)| ExportConfig {
                name: format!("/export{uid}"),
                uid,
                read_only: false,
                squash: crate::config::Squash::None,
                anonuid: DEFAULT_ANON_ID,
                anongid: DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: root.to_path_buf(),
                    handles: Handles::Kernel,
                },
            })
            .collect();
        let served =
            MultiExportFilesystem::build_from_config(&exports, HandleKey::for_test()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut commits = Vec::new();
            for uid in 1..=3 {
                let root = served.root_handle_for(&format!("/export{uid}")).unwrap();
                let file = served.lookup(&root, &checked_lookup("file")).await.unwrap();
                commits.push([&opaque(&file)[..], &words(&[0, 0, 0])].concat());
            }
            let mut before = Vec::new();
            for commit in &commits {
                before.push(commit_verifier(&reply(&served, 21, commit).await));
            }
            assert_eq!(before[0], before[1], "one filesystem, one verifier");
            assert_ne!(before[0], before[2], "another filesystem, another");

            {
                let _failing = record::fail_syncs_of(record::at(&one.join("file")));
                let failed = reply(&served, 21, &commits[0]).await;
                assert_eq!(status_of(&failed), nfsstat3::NFS3ERR_IO as i32);
            }
            let mut after = Vec::new();
            for commit in &commits {
                after.push(commit_verifier(&reply(&served, 21, commit).await));
            }
            assert_ne!(after[1], before[1], "the other subvolume's export is told");
            assert_eq!(after[0], after[1]);
            assert_eq!(after[2], before[2], "the other filesystem's is not");
        });
        drop(served);
    }
    }
}
