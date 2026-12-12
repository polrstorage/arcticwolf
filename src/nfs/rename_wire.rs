//! What RENAME and LINK put on the wire, through the server's own entry
//! (`crate::nfs::dispatch`): each directory's `wcc_data` against its
//! attributes read just before and just after the request, and LINK's
//! file attributes against what the export holds, for success and for
//! each failure and refusal whose attributes the design settles:
//!
//! - RENAME, once both gates let it through (made, a source that is not
//!   there, a target that is a directory not empty, a directory moved
//!   under itself, the kernel's refusal by the sticky rule or of a
//!   directory moved to another parent): both sides of both directories,
//!   as nfsd sends them from under `lock_rename` (`nfsd_rename`,
//!   fs/nfsd/vfs.c v6.8, lines 1838, 1841, 1901, 1902). Within one
//!   directory the two are one pair;
//! - LINK, once both gates let it through (made, a name that is taken, a
//!   link that failed): the directory's both sides, as `nfsd_link` sends
//!   them (lines 1740 and 1744), and the file as it is after the attempt;
//! - a refusal by a gate, or a handle that reaches nothing: the object
//!   that stopped the request with the attributes its gate judged, the
//!   one judged before it with its own, one never reached with nothing,
//!   and none before (nfsd's "neither" branch, `svcxdr_encode_wcc_data`,
//!   fs/nfsd/nfs3xdr.c);
//! - two exports: NFS3ERR_XDEV, each object after as judged, none before.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use tempfile::TempDir;
    use xdr_codec::Unpack;

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::{NfsMessage, fattr3, nfsstat3, nfstime3};
    use crate::protocol::v3::reply::WccAttr;
    use crate::rpc::auth::Credentials;

    /// Arguments in wire order.
    #[derive(Default, Clone)]
    struct Wire(Vec<u8>);

    impl Wire {
        /// A handle or a name: a length, the bytes, the padding.
        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }
    }

    /// One `wcc_data`, read back.
    #[derive(Debug, Clone, PartialEq)]
    struct Wcc {
        before: Option<WccAttr>,
        after: Option<fattr3>,
    }

    fn flag(body: &mut std::io::Cursor<&[u8]>) -> bool {
        u32::unpack(body).unwrap().0 == 1
    }

    fn wcc_of(body: &mut std::io::Cursor<&[u8]>) -> Wcc {
        let before = flag(body).then(|| WccAttr {
            size: u64::unpack(body).unwrap().0,
            mtime: nfstime3::unpack(body).unwrap().0,
            ctime: nfstime3::unpack(body).unwrap().0,
        });
        let after = flag(body).then(|| fattr3::unpack(body).unwrap().0);
        Wcc { before, after }
    }

    /// RENAME's reply read back: the status (after the 24-byte accepted
    /// header), then the two directories' `wcc_data`.
    fn renamed(reply: &[u8]) -> (nfsstat3, Wcc, Wcc) {
        let mut body = std::io::Cursor::new(&reply[24..]);
        let status = nfsstat3::unpack(&mut body).unwrap().0;
        let from = wcc_of(&mut body);
        let to = wcc_of(&mut body);
        assert_eq!(body.position() as usize, reply.len() - 24, "nothing after");
        (status, from, to)
    }

    /// LINK's reply read back: the status, the file's attributes, the
    /// directory's `wcc_data`.
    fn linked(reply: &[u8]) -> (nfsstat3, Option<fattr3>, Wcc) {
        let mut body = std::io::Cursor::new(&reply[24..]);
        let status = nfsstat3::unpack(&mut body).unwrap().0;
        let file = flag(&mut body).then(|| fattr3::unpack(&mut body).unwrap().0);
        let dir = wcc_of(&mut body);
        assert_eq!(body.position() as usize, reply.len() - 24, "nothing after");
        (status, file, dir)
    }

    /// The `wcc_attr` of what `attrs` describe.
    fn wcc(attrs: &fattr3) -> WccAttr {
        WccAttr {
            size: attrs.size,
            mtime: attrs.mtime,
            ctime: attrs.ctime,
        }
    }

    /// Both sides: `before` from the attributes read before the request,
    /// `after` those read after it.
    fn both(before: &fattr3, after: &fattr3) -> Wcc {
        Wcc {
            before: Some(wcc(before)),
            after: Some(after.clone()),
        }
    }

    /// The attributes after alone.
    fn after_only(after: &fattr3) -> Wcc {
        Wcc {
            before: None,
            after: Some(after.clone()),
        }
    }

    fn neither() -> Wcc {
        Wcc {
            before: None,
            after: None,
        }
    }

    fn running_as_root() -> bool {
        if nix::unistd::geteuid().is_root() {
            return true;
        }
        eprintln!("skipping: needs root");
        false
    }

    /// Two exports, `/data` and `/other`, each of a fresh directory of mode
    /// 0o777. `/data` holds the directories `a` and `b` (0o777), `shut`
    /// (0o755), `s` (sticky, 0o1777) and `full` (with an entry); the files
    /// `a/f`, `a/g`, `b/taken`, `s/theirs` and `file`; the directory
    /// `a/sub`. Every directory's times are set long ago, so that a change
    /// shows in them.
    struct Stage {
        data: TempDir,
        _other: TempDir,
        backend: MultiExportFilesystem,
        root: FileHandle,
        other: FileHandle,
    }

    fn export(name: &str, uid: u32, path: &Path) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only: false,
            squash: Squash::None,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: path.to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    impl Stage {
        async fn new() -> Self {
            let (data, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
            let at = |name: &str| data.path().join(name);
            for (dir, mode) in [
                ("a", 0o777),
                ("b", 0o777),
                ("shut", 0o755),
                ("s", 0o1777),
                ("full", 0o777),
                ("a/sub", 0o755),
            ] {
                std::fs::create_dir(at(dir)).unwrap();
                std::fs::set_permissions(at(dir), PermissionsExt::from_mode(mode)).unwrap();
            }
            for file in ["a/f", "a/g", "b/taken", "s/theirs", "full/entry", "file"] {
                std::fs::write(at(file), file).unwrap();
            }
            for dir in [data.path(), other.path()] {
                std::fs::set_permissions(dir, PermissionsExt::from_mode(0o777)).unwrap();
            }
            let key = crate::fsal::HandleKey::for_test();
            let configs = [
                export("/data", 1, data.path()),
                export("/other", 2, other.path()),
            ];
            let backend = MultiExportFilesystem::build_from_config(&configs, key).unwrap();
            let root = backend.root_handle_for("/data").unwrap();
            let other_root = backend.root_handle_for("/other").unwrap();
            let stage = Stage {
                data,
                _other: other,
                backend,
                root,
                other: other_root,
            };
            for dir in ["", "a", "b", "shut", "s", "full", "a/sub"] {
                stage.age(&stage.path(dir));
            }
            stage
        }

        fn path(&self, at: &str) -> PathBuf {
            if at.is_empty() {
                self.data.path().to_path_buf()
            } else {
                self.data.path().join(at)
            }
        }

        /// The times of the directory at `path` set long ago.
        fn age(&self, path: &Path) {
            let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
            std::fs::File::open(path)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }

        /// The handle of what `at` names in `/data` ("" is the root).
        async fn handle(&self, at: &str) -> FileHandle {
            let mut handle = self.root.clone();
            for part in at.split('/').filter(|part| !part.is_empty()) {
                handle = self
                    .backend
                    .lookup(&handle, &checked_lookup(part))
                    .await
                    .unwrap();
            }
            handle
        }

        /// The attributes of what `handle` names, as a client is shown them.
        async fn attributes(&self, handle: &FileHandle) -> fattr3 {
            NfsMessage::fsal_to_fattr3(&self.backend.getattr(handle).await.unwrap())
        }

        /// Procedure `number` with `arguments`, by `cred`, through the
        /// dispatcher: the reply.
        async fn send(&self, number: u32, arguments: &Wire, cred: &Credentials) -> Vec<u8> {
            let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let reply = crate::nfs::dispatch(&call, &arguments.0, &self.backend, &metrics, cred);
            reply.await.unwrap().to_vec()
        }

        /// RENAME of `from`'s `f` to `to`'s `t` by `cred`: the directories'
        /// attributes before, the answer, their attributes after.
        async fn rename(
            &self,
            (from, f): (&FileHandle, &str),
            (to, t): (&FileHandle, &str),
            cred: &Credentials,
        ) -> ((fattr3, fattr3), (nfsstat3, Wcc, Wcc), (fattr3, fattr3)) {
            let before = (self.attributes(from).await, self.attributes(to).await);
            let wire = Wire::default().bytes(from).text(f).bytes(to).text(t);
            let answer = renamed(&self.send(14, &wire, cred).await);
            let after = (self.attributes(from).await, self.attributes(to).await);
            (before, answer, after)
        }

        /// LINK of what `file` names to `dir`'s `name` by `cred`: the
        /// directory's attributes before, the answer, its attributes and
        /// the file's after.
        async fn link(
            &self,
            file: &FileHandle,
            (dir, name): (&FileHandle, &str),
            cred: &Credentials,
        ) -> (fattr3, (nfsstat3, Option<fattr3>, Wcc), fattr3, fattr3) {
            let before = self.attributes(dir).await;
            let wire = Wire::default().bytes(file).bytes(dir).text(name);
            let answer = linked(&self.send(15, &wire, cred).await);
            let after = self.attributes(dir).await;
            let file_after = self.attributes(file).await;
            (before, answer, after, file_after)
        }

        /// A caller who owns none of the stage.
        fn stranger(&self) -> Credentials {
            let owner = std::fs::metadata(self.path("")).unwrap().uid();
            Credentials::sys(owner + 1, owner + 1)
        }
    }

    /// RENAME made within one directory, across two, and onto an entry it
    /// replaces: NFS3_OK, and each directory's `wcc_data` its attributes
    /// read before and after the request; within one directory the two
    /// `wcc_data` are one pair.
    #[tokio::test]
    async fn a_rename_answers_both_directories_on_both_sides() {
        let stage = Stage::new().await;
        let (a, b) = (stage.handle("a").await, stage.handle("b").await);
        let root = Credentials::root();
        for (what, from, to) in [
            ("within one directory", (&a, "f"), (&a, "f2")),
            ("across two", (&a, "f2"), (&b, "moved")),
            ("onto an entry it replaces", (&a, "g"), (&b, "taken")),
        ] {
            stage.age(&stage.path("a"));
            stage.age(&stage.path("b"));
            let (before, (status, from_wcc, to_wcc), after) = stage.rename(from, to, &root).await;
            assert_eq!(status, nfsstat3::NFS3_OK, "{what}");
            assert_ne!(before.0.mtime, after.0.mtime, "{what}: the source changed");
            assert_eq!(from_wcc, both(&before.0, &after.0), "{what}: from");
            assert_eq!(to_wcc, both(&before.1, &after.1), "{what}: to");
        }
        assert_eq!(std::fs::read(stage.path("b/taken")).unwrap(), b"a/g");
    }

    /// RENAME that `renameat(2)` refuses, both gates having let it through:
    /// both sides of both directories, the directories unchanged. A source
    /// that is not there (NFS3ERR_NOENT) among them, as nfsd answers it
    /// (it fills the attributes before ahead of its lookup of the source:
    /// `nfsd_rename`, fs/nfsd/vfs.c v6.8, lines 1838, 1841 and 1850),
    /// before equal to after; a target that is a directory not empty
    /// (NFS3ERR_NOTEMPTY); a directory moved under itself (NFS3ERR_INVAL).
    #[tokio::test]
    async fn a_rename_refused_by_the_filesystem_answers_both_sides() {
        let stage = Stage::new().await;
        let (root_dir, a, sub) = (
            stage.handle("").await,
            stage.handle("a").await,
            stage.handle("a/sub").await,
        );
        let root = Credentials::root();
        for (what, from, to, wanted) in [
            (
                "no source",
                (&a, "none"),
                (&a, "x"),
                nfsstat3::NFS3ERR_NOENT,
            ),
            (
                "no source, two directories",
                (&a, "none"),
                (&root_dir, "x"),
                nfsstat3::NFS3ERR_NOENT,
            ),
            (
                "onto a directory not empty",
                (&a, "sub"),
                (&root_dir, "full"),
                nfsstat3::NFS3ERR_NOTEMPTY,
            ),
            (
                "under itself",
                (&a, "sub"),
                (&sub, "inside"),
                nfsstat3::NFS3ERR_INVAL,
            ),
        ] {
            let (before, (status, from_wcc, to_wcc), after) = stage.rename(from, to, &root).await;
            assert_eq!(status, wanted, "{what}");
            assert_eq!(from_wcc, both(&before.0, &after.0), "{what}: from");
            assert_eq!(to_wcc, both(&before.1, &after.1), "{what}: to");
            assert_eq!(
                from_wcc.before,
                Some(wcc(&after.0)),
                "{what}: nothing changed"
            );
        }
        assert!(stage.path("a/sub").is_dir());
    }

    /// RENAME refused by the kernel on the entries, the rename being made
    /// as the caller (the sticky rule: NFS3ERR_PERM; write permission on a
    /// directory moved to another parent: NFS3ERR_ACCES): both sides of
    /// both directories, nothing moved.
    #[tokio::test]
    async fn a_rename_refused_by_a_rule_answers_both_sides() {
        let stage = Stage::new().await;
        let (s, a, b) = (
            stage.handle("s").await,
            stage.handle("a").await,
            stage.handle("b").await,
        );
        let stranger = stage.stranger();
        for (what, from, to, wanted) in [
            (
                "the sticky rule",
                (&s, "theirs"),
                (&s, "mine"),
                nfsstat3::NFS3ERR_PERM,
            ),
            (
                "a directory moved",
                (&a, "sub"),
                (&b, "sub"),
                nfsstat3::NFS3ERR_ACCES,
            ),
        ] {
            let (before, (status, from_wcc, to_wcc), after) =
                stage.rename(from, to, &stranger).await;
            assert_eq!(status, wanted, "{what}");
            assert_eq!(from_wcc, both(&before.0, &after.0), "{what}: from");
            assert_eq!(to_wcc, both(&before.1, &after.1), "{what}: to");
        }
        assert!(stage.path("s/theirs").exists() && stage.path("a/sub").is_dir());
    }

    /// RENAME stopped before it is attempted: by the source's gate (the
    /// source with its attributes as judged, nothing of the target), by
    /// the target's gate (both with their attributes as judged), by a
    /// target that reaches nothing (the source as judged, nothing of the
    /// target), by two exports (NFS3ERR_XDEV, both as judged); none
    /// before anywhere.
    #[tokio::test]
    async fn a_rename_stopped_answers_what_was_judged_and_nothing_before() {
        let stage = Stage::new().await;
        let (a, shut) = (stage.handle("a").await, stage.handle("shut").await);
        std::fs::create_dir(stage.path("gone")).unwrap();
        let gone = stage.handle("gone").await;
        std::fs::remove_dir(stage.path("gone")).unwrap();
        let (stranger, root) = (stage.stranger(), Credentials::root());
        let (a_now, shut_now) = (stage.attributes(&a).await, stage.attributes(&shut).await);
        let other_now = stage.attributes(&stage.other).await;
        let other = stage.other.clone();
        type Case<'a> = (
            &'a str,
            (&'a FileHandle, &'a str),
            (&'a FileHandle, &'a str),
            Credentials,
            nfsstat3,
            Wcc,
            Wcc,
        );
        let cases: [Case<'_>; 4] = [
            (
                "the source's gate",
                (&shut, "x"),
                (&a, "f"),
                stranger.clone(),
                nfsstat3::NFS3ERR_ACCES,
                after_only(&shut_now),
                neither(),
            ),
            (
                "the target's gate",
                (&a, "f"),
                (&shut, "f"),
                stranger,
                nfsstat3::NFS3ERR_ACCES,
                after_only(&a_now),
                after_only(&shut_now),
            ),
            (
                "a target gone",
                (&a, "f"),
                (&gone, "f"),
                root.clone(),
                nfsstat3::NFS3ERR_STALE,
                after_only(&a_now),
                neither(),
            ),
            (
                "two exports",
                (&a, "f"),
                (&other, "f"),
                root,
                nfsstat3::NFS3ERR_XDEV,
                after_only(&a_now),
                after_only(&other_now),
            ),
        ];
        for (what, from, to, cred, wanted, from_wanted, to_wanted) in cases {
            let wire = Wire::default()
                .bytes(from.0)
                .text(from.1)
                .bytes(to.0)
                .text(to.1);
            let (status, from_wcc, to_wcc) = renamed(&stage.send(14, &wire, &cred).await);
            assert_eq!(status, wanted, "{what}");
            assert_eq!(from_wcc, from_wanted, "{what}: from");
            assert_eq!(to_wcc, to_wanted, "{what}: to");
        }
        assert!(stage.path("a/f").exists());
    }

    /// LINK made, and LINK of a name that is taken (NFS3ERR_EXIST): the
    /// file's attributes as they are after (one link more when made), and
    /// the directory's both sides, as read around the request.
    #[tokio::test]
    async fn a_link_answers_the_file_after_and_the_directory_on_both_sides() {
        let stage = Stage::new().await;
        let (file, b) = (stage.handle("file").await, stage.handle("b").await);
        let root = Credentials::root();
        let (before, (status, file_attrs, dir_wcc), after, file_after) =
            stage.link(&file, (&b, "second"), &root).await;
        assert_eq!(status, nfsstat3::NFS3_OK);
        assert_eq!(file_attrs.as_ref().map(|attrs| attrs.nlink), Some(2));
        assert_eq!(file_attrs, Some(file_after));
        assert_ne!(before.mtime, after.mtime, "the directory changed");
        assert_eq!(dir_wcc, both(&before, &after));

        let (before, (status, file_attrs, dir_wcc), after, file_after) =
            stage.link(&file, (&b, "taken"), &root).await;
        assert_eq!(status, nfsstat3::NFS3ERR_EXIST);
        assert_eq!(file_attrs, Some(file_after), "the file as it is after");
        assert_eq!(dir_wcc, both(&before, &after));
    }

    /// LINK that link(2) itself refuses (a file made immutable, EPERM):
    /// both sides of the directory, the file as it is, and NFS3ERR_PERM,
    /// as nfsd's `nfserrno` answers EPERM (main answered NFS3ERR_ACCES,
    /// from the kind EPERM shares with EACCES). The test binary's TMPDIR
    /// is a tmpfs, which keeps inode flags.
    #[tokio::test]
    async fn a_link_refused_by_the_filesystem_answers_both_sides() {
        if !running_as_root() {
            return;
        }
        let stage = Stage::new().await;
        let (file, b) = (stage.handle("file").await, stage.handle("b").await);
        if !set_flags(&stage.path("file"), FS_IMMUTABLE_FL) {
            eprintln!("skipping: no inode flags here");
            return;
        }
        let (before, (status, file_attrs, dir_wcc), after, file_after) = stage
            .link(&file, (&b, "second"), &Credentials::root())
            .await;
        assert!(set_flags(&stage.path("file"), 0));
        assert_eq!(status, nfsstat3::NFS3ERR_PERM);
        assert_eq!(file_attrs, Some(file_after));
        assert_eq!(dir_wcc, both(&before, &after));
        assert!(!stage.path("b/second").exists());
    }

    const FS_IMMUTABLE_FL: libc::c_int = 0x10;

    /// Set the inode flags of `path` (`FS_IOC_SETFLAGS`) to `flags`;
    /// whether the filesystem took them.
    fn set_flags(path: &Path, flags: libc::c_int) -> bool {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).unwrap();
        // SAFETY: the descriptor is open for the call, and the argument
        // points at an int, as FS_IOC_SETFLAGS reads.
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
    }

    /// LINK stopped before it is attempted: by the directory's gate (the
    /// directory as judged, nothing of the file), by a file that is a
    /// directory (NFS3ERR_ISDIR: the file and the directory as judged), by
    /// two exports (NFS3ERR_XDEV: both as judged); none before anywhere.
    #[tokio::test]
    async fn a_link_stopped_answers_what_was_judged_and_nothing_before() {
        let stage = Stage::new().await;
        let (file, shut, a, sub) = (
            stage.handle("file").await,
            stage.handle("shut").await,
            stage.handle("a").await,
            stage.handle("a/sub").await,
        );
        let (shut_now, a_now, sub_now) = (
            stage.attributes(&shut).await,
            stage.attributes(&a).await,
            stage.attributes(&sub).await,
        );
        let (file_now, other_now) = (
            stage.attributes(&file).await,
            stage.attributes(&stage.other).await,
        );
        let other = stage.other.clone();
        let cases = [
            (
                "the directory's gate",
                &file,
                &shut,
                stage.stranger(),
                nfsstat3::NFS3ERR_ACCES,
                None,
                after_only(&shut_now),
            ),
            (
                "a directory linked",
                &sub,
                &a,
                Credentials::root(),
                nfsstat3::NFS3ERR_ISDIR,
                Some(sub_now),
                after_only(&a_now),
            ),
            (
                "two exports",
                &file,
                &other,
                Credentials::root(),
                nfsstat3::NFS3ERR_XDEV,
                Some(file_now),
                after_only(&other_now),
            ),
        ];
        for (what, file, dir, cred, wanted, file_wanted, dir_wanted) in cases {
            let wire = Wire::default().bytes(file).bytes(dir).text("second");
            let (status, file_attrs, dir_wcc) = linked(&stage.send(15, &wire, &cred).await);
            assert_eq!(status, wanted, "{what}");
            assert_eq!(file_attrs, file_wanted, "{what}: the file");
            assert_eq!(dir_wcc, dir_wanted, "{what}: the directory");
        }
        let names = std::fs::metadata(stage.path("file")).unwrap().nlink();
        assert_eq!(names, 1);
    }

    /// A handle that reaches nothing, or a directory handle that names a
    /// file, stops the request at that object: NFS3ERR_STALE or
    /// NFS3ERR_NOTDIR, the object with its attributes as judged when it
    /// has any (a file named as a directory, as nfsd sends a verified
    /// handle's: `svcxdr_encode_wcc_data`), the object judged before it
    /// with its own, one never reached with nothing; none before. For
    /// RENAME's two handles in turn, and LINK's directory and file.
    #[tokio::test]
    async fn a_handle_gone_or_of_a_file_stops_at_that_object() {
        let stage = Stage::new().await;
        let (a, file) = (stage.handle("a").await, stage.handle("file").await);
        std::fs::create_dir(stage.path("gone")).unwrap();
        std::fs::write(stage.path("gone-file"), b"g").unwrap();
        let (gone, gone_file) = (stage.handle("gone").await, stage.handle("gone-file").await);
        std::fs::remove_dir(stage.path("gone")).unwrap();
        std::fs::remove_file(stage.path("gone-file")).unwrap();
        let (a_now, file_now) = (stage.attributes(&a).await, stage.attributes(&file).await);
        let root = Credentials::root();
        let (stale, notdir) = (nfsstat3::NFS3ERR_STALE, nfsstat3::NFS3ERR_NOTDIR);
        for (what, from, to, wanted, from_wanted, to_wanted) in [
            (
                "RENAME, source a file",
                &file,
                &a,
                notdir,
                after_only(&file_now),
                neither(),
            ),
            (
                "RENAME, target a file",
                &a,
                &file,
                notdir,
                after_only(&a_now),
                after_only(&file_now),
            ),
            (
                "RENAME, source gone",
                &gone,
                &a,
                stale,
                neither(),
                neither(),
            ),
        ] {
            let wire = Wire::default()
                .bytes(from)
                .text("f")
                .bytes(to)
                .text("moved");
            let (status, from_wcc, to_wcc) = renamed(&stage.send(14, &wire, &root).await);
            assert_eq!(status, wanted, "{what}");
            assert_eq!(from_wcc, from_wanted, "{what}: from");
            assert_eq!(to_wcc, to_wanted, "{what}: to");
        }
        for (what, linked_file, dir, wanted, file_wanted, dir_wanted) in [
            (
                "LINK, directory a file",
                &file,
                &file,
                notdir,
                None,
                after_only(&file_now),
            ),
            ("LINK, directory gone", &file, &gone, stale, None, neither()),
            (
                "LINK, file gone",
                &gone_file,
                &a,
                stale,
                None,
                after_only(&a_now),
            ),
        ] {
            let wire = Wire::default().bytes(linked_file).bytes(dir).text("second");
            let (status, file_attrs, dir_wcc) = linked(&stage.send(15, &wire, &root).await);
            assert_eq!(status, wanted, "{what}");
            assert_eq!(file_attrs, file_wanted, "{what}: the file");
            assert_eq!(dir_wcc, dir_wanted, "{what}: the directory");
        }
        assert!(stage.path("a/f").exists() && !stage.path("a/second").exists());
    }

    /// RENAME of a name onto itself, and onto another name of the same
    /// file: NFS3_OK and nothing done, as rename(2) answers both
    /// (`vfs_rename`, fs/namei.c v6.8: `source == target` returns 0 at
    /// once); both names still there, and each directory's attributes
    /// before equal to those after.
    #[tokio::test]
    async fn a_rename_onto_the_same_file_does_nothing() {
        let stage = Stage::new().await;
        let a = stage.handle("a").await;
        std::fs::hard_link(stage.path("a/f"), stage.path("a/again")).unwrap();
        let root = Credentials::root();
        for (what, to) in [("one name twice", "f"), ("two names of one file", "again")] {
            let (before, (status, from_wcc, to_wcc), after) =
                stage.rename((&a, "f"), (&a, to), &root).await;
            assert_eq!(status, nfsstat3::NFS3_OK, "{what}");
            assert_eq!(from_wcc, both(&before.0, &after.0), "{what}");
            assert_eq!(to_wcc, from_wcc, "{what}");
            assert_eq!(from_wcc.before, Some(wcc(&after.0)), "{what}: nothing done");
            assert!(stage.path("a/f").exists() && stage.path("a/again").exists());
        }
    }
}
