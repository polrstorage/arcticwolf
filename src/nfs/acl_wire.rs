//! What the permission gate answers a caller an object's access ACL
//! names, through the server's own entry (`crate::nfs::dispatch`): a
//! caller the ACL denies where the mode bits let it in is refused by
//! every procedure that judges a permission, and nothing is done; one the
//! ACL alone lets in (neither the owner nor in the group, the mode's
//! other bits nothing) is served by every one of them; and the ACL is
//! read only where the kernel would read it.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::local::acl_reads_of;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::rpc::auth::Credentials;

    /// Arguments in wire order.
    #[derive(Default)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn put(mut self, value: impl Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }

        /// A `sattr3` that sets no mode nor owner, the size `size` if
        /// any, and both times as `times` says (0 as they are, 1 the
        /// server's time).
        fn sattr(self, size: Option<u64>, times: u32) -> Self {
            let set = self.put(0u32).put(0u32).put(0u32);
            let set = match size {
                Some(size) => set.put(1u32).put(size),
                None => set.put(0u32),
            };
            set.put(times).put(times)
        }
    }

    /// The caller: neither the owner (1000) nor in the group (1000).
    fn stranger() -> Credentials {
        Credentials::sys(4321, 4321)
    }

    /// An export (squash none) of a fresh directory, mode 0o755.
    struct Stage {
        export: TempDir,
        backend: MultiExportFilesystem,
    }

    impl Stage {
        fn new() -> Self {
            let export = TempDir::new().unwrap();
            let config = ExportConfig {
                name: "/data".to_string(),
                uid: 1,
                read_only: false,
                squash: Squash::None,
                anonuid: crate::config::DEFAULT_ANON_ID,
                anongid: crate::config::DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: export.path().to_path_buf(),
                    handles: crate::config::Handles::Kernel,
                },
            };
            let key = crate::fsal::HandleKey::for_test();
            let backend = MultiExportFilesystem::build_from_config(&[config], key).unwrap();
            Stage { export, backend }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.export.path().join(name)
        }

        /// A file (`dir` false) or a directory at `name`, owned by
        /// 1000:1000, with the ACL that gives 4321 `user`, the owner and
        /// the mask everything, and the group and others `rest`.
        fn make(&self, name: &str, dir: bool, user: u16, rest: u16) -> PathBuf {
            let path = self.path(name);
            if dir {
                std::fs::create_dir(&path).unwrap();
            } else {
                std::fs::write(&path, b"data").unwrap();
            }
            std::os::unix::fs::chown(&path, Some(1000), Some(1000)).unwrap();
            let mut acl = 2u32.to_le_bytes().to_vec();
            let n = u32::MAX;
            for (tag, perm, id) in [
                (1u16, 7, n),
                (2, user, 4321),
                (4, rest, n),
                (0x10, 7, n),
                (0x20, rest, n),
            ] {
                acl.extend_from_slice(&tag.to_le_bytes());
                acl.extend_from_slice(&perm.to_le_bytes());
                acl.extend_from_slice(&id.to_le_bytes());
            }
            let flags = rustix::fs::XattrFlags::empty();
            rustix::fs::setxattr(&path, "system.posix_acl_access", &acl, flags).unwrap();
            path
        }

        /// The handle of `name`, a path below the export's root.
        async fn handle(&self, name: &str) -> FileHandle {
            let mut handle = self.backend.root_handle_for("/data").unwrap();
            for part in name.split('/') {
                handle = self
                    .backend
                    .lookup(&handle, &checked_lookup(part))
                    .await
                    .unwrap();
            }
            handle
        }

        /// Procedure `number` with `arguments`, by `cred`: the reply.
        async fn call(&self, number: u32, arguments: Wire, cred: &Credentials) -> Vec<u8> {
            let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let reply = crate::nfs::dispatch(&call, &arguments.0, &self.backend, &metrics, cred);
            reply.await.unwrap().to_vec()
        }
    }

    /// The status of `reply`, after its 24-byte accepted header.
    fn status(reply: &[u8]) -> nfsstat3 {
        nfsstat3::unpack(&mut std::io::Cursor::new(&reply[24..]))
            .unwrap()
            .0
    }

    /// What ACCESS granted, in a reply with the object's attributes.
    fn granted(reply: &[u8]) -> u32 {
        assert_eq!(status(reply), nfsstat3::NFS3_OK);
        let at = reply.len() - 4;
        u32::from_be_bytes(reply[at..].try_into().unwrap())
    }

    /// With an ACL that denies the stranger everything where the mode bits
    /// (0o777, 0o776) let anyone in: each procedure that judges the
    /// directory or the file is NFS3ERR_ACCES, and nothing is done; ACCESS
    /// grants nothing, as the kernel grants nothing.
    #[tokio::test]
    async fn a_caller_the_acl_denies_is_refused_and_nothing_is_done() {
        let stage = Stage::new();
        let dir = stage.make("d", true, 0, 7);
        for name in ["taken", "other"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::create_dir(dir.join("sub")).unwrap();
        let file = stage.make("f", false, 0, 6);
        let (d, f) = (stage.handle("d").await, stage.handle("f").await);
        let on_dir = |w: Wire| w.bytes(&d);
        let calls: [(&str, u32, Wire); 10] = [
            ("LOOKUP", 3, on_dir(Wire::default()).text("taken")),
            (
                "READDIR",
                16,
                on_dir(Wire::default()).put(0u64).put(0u64).put(4096u32),
            ),
            (
                "LINK",
                15,
                Wire::default().bytes(&f).bytes(&d).text("linked"),
            ),
            ("REMOVE", 12, on_dir(Wire::default()).text("taken")),
            ("RMDIR", 13, on_dir(Wire::default()).text("sub")),
            (
                "MKDIR",
                9,
                on_dir(Wire::default()).text("made").sattr(None, 0),
            ),
            (
                "RENAME",
                14,
                on_dir(Wire::default())
                    .text("other")
                    .bytes(&d)
                    .text("renamed"),
            ),
            ("READ", 6, Wire::default().bytes(&f).put(0u64).put(4u32)),
            (
                "WRITE",
                7,
                Wire::default()
                    .bytes(&f)
                    .put(0u64)
                    .put(1u32)
                    .put(2u32)
                    .bytes(b"X"),
            ),
            (
                "SETATTR",
                2,
                Wire::default().bytes(&f).sattr(Some(0), 0).put(0u32),
            ),
        ];
        for (what, number, arguments) in calls {
            let reply = stage.call(number, arguments, &stranger()).await;
            assert_eq!(status(&reply), nfsstat3::NFS3ERR_ACCES, "{what}");
        }
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["other", "sub", "taken"],
            "nothing taken away or made"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"data", "nothing written");
        for handle in [&d, &f] {
            let reply = stage
                .call(4, Wire::default().bytes(handle).put(0x3fu32), &stranger())
                .await;
            assert_eq!(granted(&reply), 0);
        }
    }

    /// Every procedure that judges a permission serves a caller only the
    /// ACL lets in (the mode's other bits are nothing; the ACL gives the
    /// caller what the object's owner has): a gate that read the mode
    /// alone, or a subject made for another want than its gate's, would
    /// refuse it somewhere here.
    #[tokio::test]
    async fn a_caller_only_the_acl_lets_in_is_served_by_every_procedure() {
        let stage = Stage::new();
        let dir = stage.make("g", true, 7, 0);
        stage.make("g2", true, 7, 0);
        for name in ["f", "gone", "r", "l"] {
            let path = stage.make(&format!("g/{name}"), false, 6, 0);
            assert!(path.exists());
        }
        stage.make("g/e", true, 0, 0);
        stage.make("g/sub", true, 7, 0);
        let (g, g2) = (stage.handle("g").await, stage.handle("g2").await);
        let (f, l) = (stage.handle("g/f").await, stage.handle("g/l").await);
        let on = |handle: &FileHandle| Wire::default().bytes(handle);
        let calls: Vec<(&str, u32, Wire)> = vec![
            ("LOOKUP", 3, on(&g).text("f")),
            ("ACCESS", 4, on(&f).put(0x3fu32)),
            ("READ", 6, on(&f).put(0u64).put(4u32)),
            ("WRITE", 7, on(&f).put(0u64).put(1u32).put(2u32).bytes(b"D")),
            ("COMMIT", 21, on(&f).put(0u64).put(0u32)),
            ("READDIR", 16, on(&g).put(0u64).put(0u64).put(4096u32)),
            (
                "READDIRPLUS",
                17,
                on(&g).put(0u64).put(0u64).put(4096u32).put(8192u32),
            ),
            ("SETATTR size", 2, on(&f).sattr(Some(2), 0).put(0u32)),
            ("SETATTR times", 2, on(&f).sattr(None, 1).put(0u32)),
            ("CREATE", 8, on(&g).text("c").put(0u32).sattr(None, 0)),
            ("MKDIR", 9, on(&g).text("m").sattr(None, 0)),
            (
                "SYMLINK",
                10,
                on(&g).text("s").sattr(None, 0).text("target"),
            ),
            ("MKNOD", 11, on(&g).text("n").put(7u32).sattr(None, 0)),
            ("REMOVE", 12, on(&g).text("gone")),
            ("RMDIR", 13, on(&g).text("e")),
            ("LINK", 15, on(&l).bytes(&g).text("l2")),
            ("RENAME", 14, on(&g).text("r").bytes(&g).text("r2")),
            ("RENAME away", 14, on(&g).text("sub").bytes(&g2).text("sub")),
        ];
        for (what, number, arguments) in calls {
            let reply = stage.call(number, arguments, &stranger()).await;
            assert_eq!(status(&reply), nfsstat3::NFS3_OK, "{what}");
        }
        let there = |name: &str| std::fs::symlink_metadata(dir.join(name)).is_ok();
        assert!(
            ["c", "m", "s", "n", "l2", "r2"]
                .iter()
                .all(|name| there(name))
        );
        assert!(!there("gone") && !there("e") && !there("sub"));
        assert!(stage.path("g2/sub").is_dir());
        let reply = stage.call(4, on(&g).put(0x3fu32), &stranger()).await;
        assert_eq!(granted(&reply), 0x1f, "the directory: all but EXECUTE");
        let reply = stage.call(4, on(&f).put(0x3fu32), &stranger()).await;
        assert_eq!(
            granted(&reply),
            0x1d,
            "the file: all but LOOKUP and EXECUTE"
        );
    }

    /// The ACL is read only where the kernel would read it, by a count the
    /// backend keeps of each object's reads: not for GETATTR, nor for the
    /// owner's calls, nor for the superuser's (unsquashed), nor for a
    /// symbolic link; once for each of a stranger's LOOKUP (the
    /// directory), READ and ACCESS (the file).
    #[tokio::test]
    async fn the_acl_is_read_only_where_the_kernel_would_read_it() {
        let stage = Stage::new();
        let (dir, file) = (stage.make("g", true, 7, 0), stage.make("g/f", false, 6, 0));
        let link = dir.join("s");
        std::os::unix::fs::symlink("f", &link).unwrap();
        let (g, f, s) = (
            stage.handle("g").await,
            stage.handle("g/f").await,
            stage.handle("g/s").await,
        );
        let lookup = || Wire::default().bytes(&g).text("f");
        let read = || Wire::default().bytes(&f).put(0u64).put(4u32);
        let (owner, root) = (Credentials::sys(1000, 1000), Credentials::root());
        let reads = |path: &Path| acl_reads_of(path);
        let before = (reads(&dir), reads(&file), reads(&link));
        stage.call(1, Wire::default().bytes(&f), &stranger()).await;
        for cred in [&owner, &root] {
            assert_eq!(
                status(&stage.call(3, lookup(), cred).await),
                nfsstat3::NFS3_OK
            );
            assert_eq!(
                status(&stage.call(6, read(), cred).await),
                nfsstat3::NFS3_OK
            );
        }
        stage
            .call(4, Wire::default().bytes(&s).put(0x3fu32), &stranger())
            .await;
        assert_eq!(
            (reads(&dir), reads(&file), reads(&link)),
            before,
            "none read"
        );
        assert_eq!(
            status(&stage.call(3, lookup(), &stranger()).await),
            nfsstat3::NFS3_OK
        );
        assert_eq!(
            status(&stage.call(6, read(), &stranger()).await),
            nfsstat3::NFS3_OK
        );
        stage
            .call(4, Wire::default().bytes(&f).put(0x3fu32), &stranger())
            .await;
        let after = (reads(&dir), reads(&file), reads(&link));
        assert_eq!(after, (before.0 + 1, before.1 + 2, before.2));
    }
}
