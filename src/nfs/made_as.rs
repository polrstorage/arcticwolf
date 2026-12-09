//! Whose a new object is.
//!
//! Every creating procedure (CREATE in its three modes, MKDIR, SYMLINK,
//! MKNOD), through `crate::nfs::dispatch`, on real exports of each squash
//! policy: the object is made as the caller the export's policy leaves
//! (`Caller::of` the gate's `who`), so its owner is that caller's uid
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
    use crate::fsal::faulty::FaultyBackend;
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
    /// gate, which the backend judges on the directory it holds, as its
    /// mode is when the request comes (a directory shut just before it
    /// too). Shut between the backend's open and its section, the gate
    /// judged again in the section refuses it
    /// (`fsal::local::section_tests`,
    /// `a_making_is_judged_again_in_the_directorys_section`); after
    /// that, the creating call made as the caller would be refused by the
    /// filesystem itself.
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
            std::fs::set_permissions(&closing, std::fs::Permissions::from_mode(0o755)).unwrap();
            let answered = status(&fs, procedure, &arguments, &plain).await;
            assert_eq!(answered, acces, "{making:?}, shut just before");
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

    // What the filesystem now decides for the caller
    //
    // The handler's gate reads a directory's owner, group and mode. The
    // filesystem knows more, and since each object is made as its caller
    // it is the filesystem that has the last word: on real volumes, what
    // a client sees of each.

    /// `system.posix_acl_access`, version 2: the owner, the named user
    /// `uid` with `user` (bits rwx), the group, the mask and the others,
    /// each of the rest with every permission.
    fn acl_denying(uid: u32, user: u16) -> Vec<u8> {
        const UNDEFINED: u32 = u32::MAX;
        // ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER.
        let entries: [(u16, u16, u32); 5] = [
            (0x01, 7, UNDEFINED),
            (0x02, user, uid),
            (0x04, 7, UNDEFINED),
            (0x10, 7, UNDEFINED),
            (0x20, 7, UNDEFINED),
        ];
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        acl
    }

    /// Every creating procedure's request to make `name` in `dir`, each
    /// with a name of its own: what each is answered.
    async fn each_making(
        fs: &dyn NfsBackend,
        dir: &[u8],
        name: &str,
        cred: &Credentials,
    ) -> Vec<(Making, i32)> {
        let mut answered = Vec::new();
        for making in MAKINGS {
            let name = format!("{name}-{making:?}");
            let (procedure, arguments) = making.request(dir, &name, None);
            answered.push((making, status(fs, procedure, &arguments, cred).await));
        }
        answered
    }

    crate::test_volumes::volume_test! {
    /// On ext4: an ACL on the directory that denies the caller is
    /// obeyed, though the directory's mode lets everyone in, which is all
    /// the gate reads (NFS3ERR_ACCES, nothing made; a caller the ACL does
    /// not name is let in). On a mount with `grpid`, a new object takes
    /// its directory's group, as it does for a process, not the caller's.
    /// And the blocks ext4 keeps for the superuser are kept from a
    /// client: with nothing else left, a client's MKDIR is NFS3ERR_NOSPC
    /// and the superuser's is made.
    fn the_filesystem_decides_for_the_caller_on_ext4() {
        let base = tempfile::TempDir::with_prefix("made-as-").unwrap();
        let mut volume = crate::test_volumes::Volume::make("ext4", base.path(), "ext4");
        let export = volume.at.clone();
        std::fs::set_permissions(&export, std::fs::Permissions::from_mode(0o777)).unwrap();
        let guarded = directory(&export, "guarded", 0o777, 0);
        let grouped = directory(&export, "grouped", 0o777, 4242);
        rustix::fs::setxattr(
            &guarded,
            "system.posix_acl_access",
            &acl_denying(1000, 5),
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert_eq!(made(&guarded).2, 0o777, "the mode the gate reads");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let serve = || LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let named = Credentials::sys(1000, 100);
        let other = Credentials::sys(1001, 100);
        let ok = nfsstat3::NFS3_OK as i32;

        runtime.block_on(async {
            let fs = serve();
            let top = fs.root_file_handle();
            let dir = fs.lookup(&top, &checked_lookup("guarded")).await.unwrap();
            for (making, answered) in each_making(&fs, &dir, "named", &named).await {
                assert_eq!(answered, nfsstat3::NFS3ERR_ACCES as i32, "{making:?}, ACL");
            }
            assert_eq!(std::fs::read_dir(&guarded).unwrap().count(), 0);
            for (making, answered) in each_making(&fs, &dir, "other", &other).await {
                assert_eq!(answered, ok, "{making:?}, not named by the ACL");
            }

            // Without `grpid`, the caller's group.
            let dir = fs.lookup(&top, &checked_lookup("grouped")).await.unwrap();
            for (making, answered) in each_making(&fs, &dir, "plain", &named).await {
                assert_eq!(answered, ok, "{making:?}");
                let at = grouped.join(format!("plain-{making:?}"));
                assert_eq!((made(&at).0, made(&at).1), (1000, 100), "{making:?}");
            }
        });

        volume.unmount();
        volume.mount_with("grpid");
        runtime.block_on(async {
            let fs = serve();
            let top = fs.root_file_handle();
            let dir = fs.lookup(&top, &checked_lookup("grouped")).await.unwrap();
            for (making, answered) in each_making(&fs, &dir, "grpid", &named).await {
                assert_eq!(answered, ok, "{making:?}, grpid");
                let at = grouped.join(format!("grpid-{making:?}"));
                assert_eq!((made(&at).0, made(&at).1), (1000, 4242), "{making:?}, grpid");
            }

            // Everything taken but 4 MiB, which is less than ext4 keeps
            // for the superuser (5% of 320 MiB).
            let spare = std::fs::File::create(export.join("spare")).unwrap();
            let fill = std::fs::File::create(export.join("fill")).unwrap();
            let none = rustix::fs::FallocateFlags::empty();
            rustix::fs::fallocate(&spare, none, 0, 4 << 20).unwrap();
            let (mut at, mut chunk) = (0u64, 64u64 << 20);
            while chunk >= 4096 {
                match rustix::fs::fallocate(&fill, none, at, chunk) {
                    Ok(()) => at += chunk,
                    Err(_) => chunk /= 2,
                }
            }
            drop(spare);
            std::fs::remove_file(export.join("spare")).unwrap();
            rustix::fs::syncfs(&fill).unwrap();
            let room = rustix::fs::statvfs(&export).unwrap();
            let (free, available) = (room.f_bfree, room.f_bavail);
            assert!(free > 0 && available == 0, "{free} free, {available} available");

            let (procedure, arguments) = Making::Mkdir.request(&top, "clients", None);
            let answered = status(&fs, procedure, &arguments, &named).await;
            assert_eq!(answered, nfsstat3::NFS3ERR_NOSPC as i32, "a client, in the reserve");
            assert!(!export.join("clients").exists());
            let (procedure, arguments) = Making::Mkdir.request(&top, "roots", None);
            let answered = status(&fs, procedure, &arguments, &Credentials::root()).await;
            assert_eq!(answered, ok, "the superuser, in the reserve");
        });
    }
    }

    /// `if_dqblk`, as `quotactl(2)` takes it.
    fn inode_quota(volume: &crate::test_volumes::Volume, uid: u32, set: Option<u64>) -> u64 {
        use std::os::unix::ffi::OsStrExt;
        let device = std::ffi::CString::new(volume.device.node.as_os_str().as_bytes()).unwrap();
        // SAFETY: an all-zero `dqblk` is a valid one: it is integers.
        let mut quota: libc::dqblk = unsafe { std::mem::zeroed() };
        let command = match set {
            Some(limit) => {
                quota.dqb_ihardlimit = limit;
                quota.dqb_valid = libc::QIF_ILIMITS;
                libc::Q_SETQUOTA
            }
            None => libc::Q_GETQUOTA,
        };
        // SAFETY: quotactl(2) reads the device's path, a C string alive
        // for the call, and reads or writes one `dqblk` through the
        // pointer, which is to one.
        let rc = unsafe {
            libc::quotactl(
                libc::QCMD(command, libc::USRQUOTA),
                device.as_ptr(),
                uid as libc::c_int,
                std::ptr::from_mut(&mut quota).cast(),
            )
        };
        assert_eq!(rc, 0, "quotactl: {}", std::io::Error::last_os_error());
        quota.dqb_curinodes
    }

    crate::test_volumes::volume_test! {
    /// On XFS with user quotas enforced: what a client makes is charged
    /// to the client, not to the server, and the client's hard limit
    /// holds: once it is reached each creating procedure is answered
    /// NFS3ERR_DQUOT and makes nothing, while another client goes on.
    fn a_new_object_is_charged_to_its_callers_quota() {
        let base = tempfile::TempDir::with_prefix("made-as-").unwrap();
        let mut volume = crate::test_volumes::Volume::make("xfs", base.path(), "xfs");
        volume.unmount();
        volume.mount_with("uquota");
        let export = volume.at.clone();
        std::fs::set_permissions(&export, std::fs::Permissions::from_mode(0o777)).unwrap();
        let limited = Credentials::sys(4321, 100);
        let other = Credentials::sys(4322, 100);
        let servers = inode_quota(&volume, 0, None);
        inode_quota(&volume, 4321, Some(4));

        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
            let top = fs.root_file_handle();
            let ok = nfsstat3::NFS3_OK as i32;
            let first: Vec<_> = each_making(&fs, &top, "first", &limited).await;
            let made_ok = first.iter().filter(|(_, answered)| *answered == ok).count();
            assert_eq!(made_ok, 4, "up to the limit: {first:?}");
            assert_eq!(inode_quota(&volume, 4321, None), 4);
            for (making, answered) in each_making(&fs, &top, "more", &limited).await {
                assert_eq!(answered, nfsstat3::NFS3ERR_DQUOT as i32, "{making:?}");
            }
            let names: Vec<_> = std::fs::read_dir(&export)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(names.len(), 4, "{names:?}");
            assert!(names.iter().all(|name| name.starts_with("first-")), "{names:?}");
            for (making, answered) in each_making(&fs, &top, "other", &other).await {
                assert_eq!(answered, ok, "{making:?}, another client");
            }
            assert_eq!(inode_quota(&volume, 4322, None), 6);
        });
        // The server's own count is what it was but for its canary.
        assert!(inode_quota(&volume, 0, None) <= servers + 1);
    }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::WithoutDacOverride,
    /// A server whose capabilities were trimmed (here without
    /// `CAP_DAC_OVERRIDE`): the superuser of an export that squashes
    /// nothing passes the gate, which takes uid 0 for allowed, and is
    /// then judged by the filesystem as the caller it is. Where the
    /// directory's mode refuses it, NFS3ERR_ACCES. Where the mode lets a
    /// group in, it gets in by the group the request carries, which only
    /// the caller has (the server's own root is in no such group and
    /// would be refused), and what it makes has the caller's gid: the
    /// call was made as the caller.
    fn a_server_without_dac_override_judges_root_as_the_caller_it_is(_alone) {
        let tree = TempDir::new().unwrap();
        let theirs = directory(tree.path(), "theirs", 0o755, 0);
        std::os::unix::fs::chown(&theirs, Some(5000), Some(5000)).unwrap();
        let groups = directory(tree.path(), "groups", 0o770, 0);
        std::os::unix::fs::chown(&groups, Some(5000), Some(4243)).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
            let top = fs.root_file_handle();
            let root = Credentials::root();
            let in_the_group = Credentials::Sys {
                uid: 0,
                gid: 4242,
                gids: vec![4243],
            };
            let acces = nfsstat3::NFS3ERR_ACCES as i32;
            let ok = nfsstat3::NFS3_OK as i32;

            let dir = fs.lookup(&top, &checked_lookup("theirs")).await.unwrap();
            for cred in [&root, &in_the_group] {
                for (making, answered) in each_making(&fs, &dir, "roots", cred).await {
                    assert_eq!(answered, acces, "{making:?}, where the mode refuses");
                }
            }
            assert_eq!(std::fs::read_dir(&theirs).unwrap().count(), 0);

            let dir = fs.lookup(&top, &checked_lookup("groups")).await.unwrap();
            for (making, answered) in each_making(&fs, &dir, "roots", &root).await {
                assert_eq!(answered, acces, "{making:?}, root in no group of the directory's");
            }
            assert_eq!(std::fs::read_dir(&groups).unwrap().count(), 0);
            for (making, answered) in each_making(&fs, &dir, "grouped", &in_the_group).await {
                assert_eq!(answered, ok, "{making:?}, by the caller's group");
                let at = groups.join(format!("grouped-{making:?}"));
                assert_eq!(made(&at), (0, 4242, making.mode()), "{making:?}");
            }

            for (making, answered) in each_making(&fs, &top, "roots", &root).await {
                assert_eq!(answered, ok, "{making:?}, in its own");
            }
        });
    }
    }
}
