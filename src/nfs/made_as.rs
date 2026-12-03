//! Whose a new object is.
//!
//! Every creating procedure (CREATE in its three modes, MKDIR, SYMLINK,
//! MKNOD), through `crate::nfs::dispatch`, on real exports of each squash
//! policy: the object is made as the caller the export's policy leaves
//! (`access_check::caller_for_new`), so its owner is that caller's uid
//! and its group that caller's gid, or the directory's where the
//! directory is set-gid; only the superuser's own choice of owner is set
//! after. And a caller the directory does not let in is refused,
//! NFS3ERR_ACCES, with nothing made: by the handler's gate, and, where
//! the gate saw a directory that let it in, by the filesystem.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use crate::config::{BackendConfig, ExportConfig, Handles, Squash};
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{
        ExportRegistry, FileHandle, Filesystem, HandleKey, LocalFilesystem, MultiExportFilesystem,
        NfsBackend,
    };
    use crate::metrics::Metrics;
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::protocol::v3::rpc::RpcMessage;
    use crate::rpc::auth::Credentials;

    /// The anonymous ids of the exports.
    const ANON: (u32, u32) = (4000, 4001);

    /// One request of `procedure` with `arguments` from `cred`: its status.
    async fn status(
        backend: &dyn NfsBackend,
        procedure: u32,
        arguments: &[u8],
        cred: &Credentials,
    ) -> i32 {
        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        let reply = crate::nfs::dispatch(&call, arguments, backend, &Metrics::new(), cred)
            .await
            .unwrap();
        i32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    fn opaque(bytes: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(bytes, None, &mut wire).unwrap();
        wire
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    /// An sattr3 of `mode`, and of the owner `(uid, gid)` when one is
    /// sent; nothing else.
    fn sattr(mode: u32, owner: Option<(u32, u32)>) -> Vec<u8> {
        match owner {
            Some((uid, gid)) => words(&[1, mode, 1, uid, 1, gid, 0, 0, 0]),
            None => words(&[1, mode, 0, 0, 0, 0, 0]),
        }
    }

    /// The creating procedures, CREATE once for each of its modes.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Making {
        Unchecked,
        Guarded,
        Exclusive,
        Mkdir,
        Symlink,
        Fifo,
    }

    const MAKINGS: [Making; 6] = [
        Making::Unchecked,
        Making::Guarded,
        Making::Exclusive,
        Making::Mkdir,
        Making::Symlink,
        Making::Fifo,
    ];

    impl Making {
        /// The procedure's number, and its arguments to make `name` in
        /// `dir` with mode 0640, sent the owner `owner` if any (which
        /// EXCLUSIVE has no place for).
        fn request(self, dir: &[u8], name: &str, owner: Option<(u32, u32)>) -> (u32, Vec<u8>) {
            let (dir, name) = (opaque(dir), opaque(name.as_bytes()));
            let attributes = sattr(0o640, owner);
            let rest: Vec<u8> = match self {
                Making::Unchecked => [words(&[0]), attributes].concat(),
                Making::Guarded => [words(&[1]), attributes].concat(),
                Making::Exclusive => [words(&[2]), vec![7; 8]].concat(),
                Making::Mkdir => attributes,
                Making::Symlink => [attributes, opaque(b"to/somewhere")].concat(),
                // NF3FIFO.
                Making::Fifo => [words(&[7]), attributes].concat(),
            };
            let procedure = match self {
                Making::Unchecked | Making::Guarded | Making::Exclusive => 8,
                Making::Mkdir => 9,
                Making::Symlink => 10,
                Making::Fifo => 11,
            };
            (procedure, [dir, name, rest].concat())
        }

        /// The mode an object it makes with 0640 has: EXCLUSIVE makes
        /// mode 0, a link is 0777.
        fn mode(self) -> u32 {
            match self {
                Making::Exclusive => 0,
                Making::Symlink => 0o777,
                _ => 0o640,
            }
        }
    }

    /// An export at `path` with the squash `squash`, its anonymous ids
    /// [`ANON`].
    fn export(name: &str, uid: u32, path: &Path, squash: Squash) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only: false,
            squash,
            anonuid: crate::config::AnonId::new(ANON.0).unwrap(),
            anongid: crate::config::AnonId::new(ANON.1).unwrap(),
            backend: BackendConfig::Local {
                path: path.to_path_buf(),
                handles: Handles::Kernel,
            },
        }
    }

    /// A directory `name` under `base`, with `mode`, of the group `gid`.
    fn directory(base: &Path, name: &str, mode: u32, gid: u32) -> PathBuf {
        let path = base.join(name);
        std::fs::create_dir(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(0), Some(gid)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// The owner, the group and the mode of what is at `path`.
    fn made(path: &Path) -> (u32, u32, u32) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode() & 0o7777)
    }

    /// Each creating procedure makes its object the caller's: a plain
    /// caller's own; the anonymous user's for a squashed root, for a
    /// caller with no credential and for anyone on an export that
    /// squashes all; with the group of a set-gid directory, which also
    /// gives a new directory its set-gid bit; and the superuser's on an
    /// export that squashes nothing, or whose it says, by the one change
    /// of owner a creating procedure makes.
    #[tokio::test]
    async fn every_creating_procedure_makes_its_object_the_callers() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let trees = [(); 3].map(|()| TempDir::new().unwrap());
        for tree in &trees {
            directory(tree.path(), "open", 0o777, 0);
            directory(tree.path(), "sgid", 0o2777, 4242);
        }
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/root", 1, trees[0].path(), Squash::Root),
                export("/all", 2, trees[1].path(), Squash::All),
                export("/none", 3, trees[2].path(), Squash::None),
            ],
            HandleKey::for_test(),
        )
        .unwrap();
        let plain = Credentials::Sys {
            uid: 1000,
            gid: 100,
            gids: vec![24],
        };
        let root = Credentials::root();
        let nobody = Credentials::Anonymous;
        // (the export, its tree, the directory, who asks, the owner it
        // sends, whose the object is)
        type Case<'a> = (
            &'a str,
            usize,
            &'a str,
            &'a Credentials,
            Option<(u32, u32)>,
            (u32, u32),
        );
        let cases: [Case; 9] = [
            ("/root", 0, "open", &plain, None, (1000, 100)),
            ("/root", 0, "open", &root, None, ANON),
            ("/root", 0, "open", &nobody, None, ANON),
            ("/all", 1, "open", &plain, None, ANON),
            ("/root", 0, "sgid", &plain, None, (1000, 4242)),
            ("/root", 0, "sgid", &root, None, (ANON.0, 4242)),
            // A caller that is not the superuser sends an owner in vain.
            ("/root", 0, "open", &plain, Some((3000, 3001)), (1000, 100)),
            ("/none", 2, "open", &root, None, (0, 0)),
            ("/none", 2, "open", &root, Some((3000, 3001)), (3000, 3001)),
        ];
        for (case, (export, tree, dir, cred, sent, whose)) in cases.into_iter().enumerate() {
            let top = router.root_handle_for(export).unwrap();
            let handle: FileHandle = router.lookup(&top, &checked_lookup(dir)).await.unwrap();
            for making in MAKINGS {
                let name = format!("{making:?}-{case}");
                let said = format!("{making:?} in {export}/{dir} by {cred:?} sending {sent:?}");
                let (procedure, arguments) = making.request(&handle, &name, sent);
                let answered = status(&router, procedure, &arguments, cred).await;
                assert_eq!(answered, nfsstat3::NFS3_OK as i32, "{said}");
                // EXCLUSIVE is sent no attributes: the superuser's stays
                // the superuser's.
                let whose = match (making, sent) {
                    (Making::Exclusive, Some(_)) if cred == &root && export == "/none" => (0, 0),
                    _ => whose,
                };
                // A directory made in a set-gid one is set-gid.
                let mode = match (making, dir) {
                    (Making::Mkdir, "sgid") => 0o2640,
                    _ => making.mode(),
                };
                let at = trees[tree].path().join(dir).join(&name);
                assert_eq!(made(&at), (whose.0, whose.1, mode), "{said}");
            }
        }
    }

    /// A caller the directory does not let in is refused by every
    /// creating procedure, NFS3ERR_ACCES, and nothing is made: by the
    /// gate, which reads the directory's mode; and by the filesystem,
    /// when the directory was closed after the gate had looked (here
    /// right after the gate's GETATTR), which the gate cannot see and the
    /// creating call, made as the caller, is refused for.
    #[tokio::test]
    async fn a_caller_the_directory_does_not_let_in_is_refused_and_nothing_is_made() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let tree = TempDir::new().unwrap();
        let closed = directory(tree.path(), "closed", 0o755, 0);
        let closing = directory(tree.path(), "closing", 0o777, 0);
        let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let closed_h = fs.lookup(&top, &checked_lookup("closed")).await.unwrap();
        let closing_h = fs.lookup(&top, &checked_lookup("closing")).await.unwrap();
        let fs = FaultyBackend::new(fs);
        let plain = Credentials::sys(1000, 100);
        let acces = nfsstat3::NFS3ERR_ACCES as i32;

        for making in MAKINGS {
            let (procedure, arguments) = making.request(&closed_h, "new", None);
            let answered = status(&fs, procedure, &arguments, &plain).await;
            assert_eq!(answered, acces, "{making:?}, by the gate");

            let (procedure, arguments) = making.request(&closing_h, "new", None);
            let shut = closing.clone();
            fs.after_next(Op::Getattr, move || {
                std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
            });
            let answered = status(&fs, procedure, &arguments, &plain).await;
            assert_eq!(answered, acces, "{making:?}, by the filesystem");
            assert_eq!(
                made(&closing).2,
                0o755,
                "{making:?}: the directory was shut"
            );
            std::fs::set_permissions(&closing, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        for dir in [&closed, &closing] {
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0, "{dir:?}");
        }
        // Where the directory stays open, the same requests make their
        // objects: the refusals above were the directory's.
        for making in MAKINGS {
            let name = format!("{making:?}");
            let (procedure, arguments) = making.request(&closing_h, &name, None);
            let answered = status(&fs, procedure, &arguments, &plain).await;
            assert_eq!(answered, nfsstat3::NFS3_OK as i32, "{making:?}");
            assert_eq!(made(&closing.join(&name)), (1000, 100, making.mode()));
        }
    }
}
