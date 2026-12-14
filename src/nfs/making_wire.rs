//! What CREATE, MKDIR, SYMLINK and MKNOD put on the wire, through the
//! server's own entry (`crate::nfs::dispatch`): the directory's
//! `wcc_data` against its attributes read just before and just after the
//! request, and the new object's handle and attributes against what the
//! export holds, for each procedure and mode and for each failure and
//! refusal whose `wcc_data` the design settles (where nfsd sends
//! attributes before, and never where nothing was changed unless nfsd
//! does):
//!
//! - made (CREATE, MKDIR, SYMLINK, MKNOD): both sides;
//! - CREATE of a name that is taken (UNCHECKED's file kept, GUARDED's
//!   EXIST, EXCLUSIVE's retransmission or another file's EXIST): the
//!   directory after, none before (nfsd fills none there:
//!   `nfsd3_create_file`, fs/nfsd/nfs3proc.c v6.8, lines 285 to 306);
//! - MKDIR, SYMLINK, MKNOD whose making failed (a name that is taken):
//!   both sides, as nfsd sends them (`nfsd_create`, `nfsd_symlink`,
//!   fs/nfsd/vfs.c: `fh_fill_post_attrs` whatever the making came to);
//! - refused by the gate: the directory after, as the gate judged it,
//!   none before.

#[cfg(test)]
mod tests {

    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, SystemTime};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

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
        fn put(mut self, value: impl Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        /// A handle, a name or a text: a length, the bytes, the padding.
        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        /// A `sattr3` that sets the mode given, and nothing else.
        fn sattr(self, mode: u32) -> Self {
            self.put(1u32)
                .put(mode)
                .put(0u32)
                .put(0u32)
                .put(0u32)
                .put(0u32)
                .put(0u32)
        }
    }

    /// What a creating procedure answered, read back from the wire.
    #[derive(Debug)]
    struct Answer {
        status: nfsstat3,
        obj: Option<Vec<u8>>,
        obj_attributes: Option<fattr3>,
        before: Option<WccAttr>,
        after: Option<fattr3>,
    }

    /// The reply `reply` read back: the status after the 24-byte accepted
    /// header, then on success `post_op_fh3` and `post_op_attr`, then
    /// `wcc_data`.
    fn read(reply: &[u8]) -> Answer {
        let mut body = std::io::Cursor::new(&reply[24..]);
        let flag = |body: &mut std::io::Cursor<&[u8]>| u32::unpack(body).unwrap().0 == 1;
        let status = nfsstat3::unpack(&mut body).unwrap().0;
        let (mut obj, mut obj_attributes) = (None, None);
        if status == nfsstat3::NFS3_OK {
            if flag(&mut body) {
                obj = Some(xdr_codec::unpack_opaque_flex(&mut body, None).unwrap().0);
            }
            if flag(&mut body) {
                obj_attributes = Some(fattr3::unpack(&mut body).unwrap().0);
            }
        }
        let before = flag(&mut body).then(|| WccAttr {
            size: u64::unpack(&mut body).unwrap().0,
            mtime: nfstime3::unpack(&mut body).unwrap().0,
            ctime: nfstime3::unpack(&mut body).unwrap().0,
        });
        let after = flag(&mut body).then(|| fattr3::unpack(&mut body).unwrap().0);
        Answer {
            status,
            obj,
            obj_attributes,
            before,
            after,
        }
    }

    /// An export of a fresh directory, its root of mode 0o777, last changed
    /// long ago so that a change shows in its times.
    struct Stage {
        export: TempDir,
        backend: MultiExportFilesystem,
        root: FileHandle,
    }

    impl Stage {
        fn new() -> Self {
            let export = TempDir::new().unwrap();
            std::fs::write(export.path().join("taken"), b"there").unwrap();
            std::fs::set_permissions(export.path(), std::fs::Permissions::from_mode(0o777))
                .unwrap();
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
            let root = backend.root_handle_for("/data").unwrap();
            let stage = Stage {
                export,
                backend,
                root,
            };
            stage.age();
            stage
        }

        /// The root's times set long ago.
        fn age(&self) {
            let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
            std::fs::File::open(self.export.path())
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }

        /// The root's attributes as a client would be shown them now.
        async fn root_attributes(&self) -> fattr3 {
            NfsMessage::fsal_to_fattr3(&self.backend.getattr(&self.root).await.unwrap())
        }

        /// Procedure `number` with `arguments`, by `cred`, through the
        /// dispatcher; with the root's attributes read just before and just
        /// after it.
        async fn send(
            &self,
            number: u32,
            arguments: &Wire,
            cred: &Credentials,
        ) -> (fattr3, Answer, fattr3) {
            let before = self.root_attributes().await;
            let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let reply = crate::nfs::dispatch(&call, &arguments.0, &self.backend, &metrics, cred)
                .await
                .unwrap();
            let after = self.root_attributes().await;
            (before, read(&reply), after)
        }

        /// The new object `name` of the root: its handle and its attributes.
        async fn object(&self, name: &str) -> (FileHandle, fattr3) {
            let handle = self
                .backend
                .lookup(&self.root, &checked_lookup(name))
                .await
                .unwrap();
            let attrs = NfsMessage::fsal_to_fattr3(&self.backend.getattr(&handle).await.unwrap());
            (handle, attrs)
        }
    }

    /// The `wcc_attr` of what `attrs` describe.
    fn wcc(attrs: &fattr3) -> WccAttr {
        WccAttr {
            size: attrs.size,
            mtime: attrs.mtime,
            ctime: attrs.ctime,
        }
    }

    /// A creating request: (what, procedure number, its arguments in the root
    /// for the name given).
    type Request = (&'static str, u32, fn(&FileHandle, &str) -> Wire);

    /// The creating procedures, each in each of its modes.
    const MAKINGS: [Request; 6] = [
        ("CREATE UNCHECKED", 8, |dir, name| {
            Wire::default().bytes(dir).text(name).put(0u32).sattr(0o640)
        }),
        ("CREATE GUARDED", 8, |dir, name| {
            Wire::default().bytes(dir).text(name).put(1u32).sattr(0o640)
        }),
        ("CREATE EXCLUSIVE", 8, |dir, name| {
            Wire::default()
                .bytes(dir)
                .text(name)
                .put(2u32)
                .raw(&[1, 2, 3, 4, 5, 6, 7, 8])
        }),
        ("MKDIR", 9, |dir, name| {
            Wire::default().bytes(dir).text(name).sattr(0o750)
        }),
        ("SYMLINK", 10, |dir, name| {
            Wire::default()
                .bytes(dir)
                .text(name)
                .sattr(0o777)
                .text("target")
        }),
        ("MKNOD", 11, |dir, name| {
            Wire::default().bytes(dir).text(name).put(7u32).sattr(0o640)
        }),
    ];

    impl Wire {
        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }

        /// Bytes of a fixed-size opaque: a verifier.
        fn raw(mut self, bytes: &[u8]) -> Self {
            self.0.extend_from_slice(bytes);
            self
        }
    }

    /// Each procedure and mode, making a new object: NFS3_OK, the new
    /// object's handle and attributes as the export holds them, and the
    /// directory before and after, as read around the request.
    #[tokio::test]
    async fn a_making_answers_the_object_and_the_directory_on_both_sides() {
        for (what, number, request) in MAKINGS {
            let stage = Stage::new();
            let (before, answer, after) = stage
                .send(number, &request(&stage.root, "new"), &Credentials::root())
                .await;
            assert_eq!(answer.status, nfsstat3::NFS3_OK, "{what}");
            assert_ne!(before.mtime, after.mtime, "{what}: the directory changed");
            assert_eq!(answer.before, Some(wcc(&before)), "{what}: before");
            assert_eq!(answer.after, Some(after), "{what}: after");
            let (handle, attrs) = stage.object("new").await;
            assert_eq!(answer.obj, Some(handle), "{what}: the handle");
            assert_eq!(answer.obj_attributes, Some(attrs), "{what}: the attributes");
        }
    }

    /// CREATE of a name that is taken: UNCHECKED answers the file there,
    /// GUARDED NFS3ERR_EXIST, EXCLUSIVE its own file again (a retransmission)
    /// or NFS3ERR_EXIST for another; each with the directory after and none
    /// before, nothing of the directory having changed.
    #[tokio::test]
    async fn create_of_a_taken_name_answers_the_directory_after_alone() {
        let root = Credentials::root();
        for (what, number, request) in MAKINGS.iter().take(3) {
            let stage = Stage::new();
            let (_, answer, after) = stage
                .send(*number, &request(&stage.root, "taken"), &root)
                .await;
            let wanted = if *what == "CREATE UNCHECKED" {
                nfsstat3::NFS3_OK
            } else {
                nfsstat3::NFS3ERR_EXIST
            };
            assert_eq!(answer.status, wanted, "{what}");
            assert_eq!(answer.before, None, "{what}: before");
            assert_eq!(answer.after, Some(after), "{what}: after");
            if wanted == nfsstat3::NFS3_OK {
                let (handle, attrs) = stage.object("taken").await;
                assert_eq!(
                    (answer.obj, answer.obj_attributes),
                    (Some(handle), Some(attrs))
                );
            }
        }
        // EXCLUSIVE, retransmitted: its own file, the directory after alone.
        let stage = Stage::new();
        let (_, exclusive, request) = MAKINGS[2];
        let arguments = request(&stage.root, "new");
        let (_, first, _) = stage.send(exclusive, &arguments, &root).await;
        assert_eq!(first.status, nfsstat3::NFS3_OK);
        stage.age();
        let (_, again, after) = stage.send(exclusive, &arguments, &root).await;
        assert_eq!(again.status, nfsstat3::NFS3_OK);
        assert_eq!((again.before, again.after), (None, Some(after)));
        assert_eq!(again.obj, first.obj, "the file the first made");
    }

    /// CREATE UNCHECKED of a taken name by a caller who may not write the
    /// directory: the file there, NFS3_OK (a taken name asks nothing more
    /// of the directory), with the directory after alone, the name looked
    /// at without the directory's section (a free name is the refusal:
    /// `a_refusal_answers_the_directory_after_alone`).
    #[tokio::test]
    async fn create_by_a_caller_who_may_not_write_answers_the_directory_after() {
        let stage = Stage::new();
        let path = stage.export.path();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stranger = Credentials::sys(4321, 4321);
        let (_, unchecked, request) = MAKINGS[0];
        let (_, kept, after) = stage
            .send(unchecked, &request(&stage.root, "taken"), &stranger)
            .await;
        assert_eq!(kept.status, nfsstat3::NFS3_OK);
        assert_eq!((kept.before, kept.after), (None, Some(after)));
        let (handle, attrs) = stage.object("taken").await;
        assert_eq!((kept.obj, kept.obj_attributes), (Some(handle), Some(attrs)));
    }

    /// MKDIR, SYMLINK and MKNOD of a name that is taken: NFS3ERR_EXIST, with
    /// the directory on both sides, as nfsd sends a making that failed.
    #[tokio::test]
    async fn a_making_that_fails_answers_both_sides() {
        for (what, number, request) in MAKINGS.iter().skip(3) {
            let stage = Stage::new();
            let (before, answer, after) = stage
                .send(
                    *number,
                    &request(&stage.root, "taken"),
                    &Credentials::root(),
                )
                .await;
            assert_eq!(answer.status, nfsstat3::NFS3ERR_EXIST, "{what}");
            assert_eq!(answer.before, Some(wcc(&before)), "{what}: before");
            assert_eq!(answer.after, Some(after), "{what}: after");
            assert_eq!(
                std::fs::read(stage.export.path().join("taken")).unwrap(),
                b"there"
            );
        }
    }

    /// Give the directory at `path` a POSIX ACL that denies the user `uid`
    /// everything, its other entries all `rwx` (so its mode reads 0o777);
    /// `false` where the filesystem has no ACLs.
    fn deny_by_acl(path: &std::path::Path, uid: u32) -> bool {
        // `system.posix_acl_access`: a version, then (tag, permission, id)
        // for the owner, the user, the group, the mask, the others
        // (include/uapi/linux/posix_acl_xattr.h, posix_acl.h).
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 0, uid),
            (4, 7, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 7, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let name = c"system.posix_acl_access";
        // SAFETY: both strings are NUL-terminated and the value is `acl`'s.
        let rc = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        rc == 0
    }

    /// The gate lets the caller in and the filesystem alone refuses the
    /// making as the caller (an ACL entry that denies that user
    /// everything, set once the gate was judged in the section: the gate
    /// reads the ACL too): NFS3ERR_ACCES, nothing made, by each procedure. CREATE answers the directory after alone (nfsd:
    /// `vfs_create` failing goes to `out` before `fh_fill_post_attrs`,
    /// nfs3proc.c v6.8 lines 314 to 317); MKDIR, SYMLINK and MKNOD both
    /// sides, as nfsd sends a making that failed.
    #[tokio::test]
    async fn the_filesystem_alone_refusing_the_making_is_acces() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let stranger = Credentials::sys(4321, 4321);
        for (what, number, request) in MAKINGS {
            let stage = Stage::new();
            let path = stage.export.path().to_path_buf();
            let hook = crate::fsal::local::before_making_in(&path.clone(), move || {
                assert!(deny_by_acl(&path, 4321), "no POSIX ACLs here");
            });
            stage.age();
            let (before, answer, after) = stage
                .send(number, &request(&stage.root, "new"), &stranger)
                .await;
            drop(hook);
            assert_eq!(answer.status, nfsstat3::NFS3ERR_ACCES, "{what}");
            let wanted_before = (!what.starts_with("CREATE")).then(|| wcc(&before));
            assert_eq!(answer.before, wanted_before, "{what}: before");
            assert_eq!(answer.after, Some(after), "{what}: after");
            assert!(!stage.export.path().join("new").exists(), "{what}");
        }
    }

    /// Set the inode flags of `path` (`FS_IOC_SETFLAGS`); whether the
    /// filesystem took them.
    fn set_flags(path: &std::path::Path, flags: libc::c_int) -> bool {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).unwrap();
        // SAFETY: the descriptor is open for the call, and the argument
        // points at an int, as FS_IOC_SETFLAGS reads.
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) == 0 }
    }

    /// `FS_IMMUTABLE_FL` (include/uapi/linux/fs.h).
    const FS_IMMUTABLE_FL: libc::c_int = 0x10;

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The kernel's refusal of a making as the caller is a refusal, by
    /// each procedure and mode: answered by its status (an ACL that
    /// denies the caller, EACCES, NFS3ERR_ACCES; an immutable directory,
    /// EPERM, NFS3ERR_PERM, as nfsd answers both by `nfserrno`), logged
    /// at `debug` and not at `warn`, and no error of the export. Nothing
    /// is made.
    fn the_kernels_refusal_of_a_making_is_logged_and_counted_as_a_refusal(alone) {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Capture(buf.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        alone.install(subscriber);
        // The level of each line that says a making failed.
        let logged = || {
            let lines = String::from_utf8(std::mem::take(&mut *buf.lock().unwrap())).unwrap();
            let failed = lines.lines().filter(|line| line.contains("A making failed"));
            let level = |line: &str| ["DEBUG", "WARN"].into_iter().find(|l| line.contains(l));
            failed.map(level).collect::<Vec<_>>()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stranger = Credentials::sys(4321, 4321);
        let mut answered = Vec::new();
        runtime.block_on(async {
            for (what, number, request) in MAKINGS {
                for errno in ["EACCES", "EPERM"] {
                    let stage = Stage::new();
                    let path = stage.export.path();
                    let fixed = errno == "EPERM";
                    let denied = path.to_path_buf();
                    // Once the gate was judged: the gate reads the ACL too.
                    let hook = (!fixed).then(|| {
                        crate::fsal::local::before_making_in(path, move || {
                            assert!(deny_by_acl(&denied, 4321), "no POSIX ACLs here");
                        })
                    });
                    if fixed {
                        assert!(set_flags(path, FS_IMMUTABLE_FL), "no inode flags here");
                    }
                    let errors = || stage.backend.export_metrics()[0].errors;
                    let before = errors();
                    logged();
                    let (_, answer, _) = stage
                        .send(number, &request(&stage.root, "new"), &stranger)
                        .await;
                    let counted = errors() - before;
                    let said = logged();
                    drop(hook);
                    if fixed {
                        assert!(set_flags(path, 0));
                    }
                    assert!(std::fs::symlink_metadata(path.join("new")).is_err(), "{what}");
                    answered.push((what, errno, answer.status, said, counted));
                }
            }
        });
        let wanted: Vec<_> = MAKINGS
            .iter()
            .flat_map(|(what, _, _)| {
                [
                    (*what, "EACCES", nfsstat3::NFS3ERR_ACCES, vec![Some("DEBUG")], 0),
                    (*what, "EPERM", nfsstat3::NFS3ERR_PERM, vec![Some("DEBUG")], 0),
                ]
            })
            .collect();
        assert_eq!(answered, wanted);
    }
    }

    /// A mode sent is the mode the object is made with, the set-uid bit
    /// included where the caller may give it (the superuser, unsquashed);
    /// none sent is 0 (`dispatcher::an_object_made_with_no_mode_sent_has_mode_0`).
    #[tokio::test]
    async fn a_mode_sent_is_the_mode_made() {
        let stage = Stage::new();
        let arguments = Wire::default()
            .bytes(&stage.root)
            .text("setuid")
            .put(1u32)
            .sattr(0o4755);
        let (_, answer, _) = stage.send(8, &arguments, &Credentials::root()).await;
        assert_eq!(answer.status, nfsstat3::NFS3_OK);
        let (_, attrs) = stage.object("setuid").await;
        assert_eq!(attrs.mode & 0o7777, 0o4755);
    }

    /// Each procedure and mode, refused by the gate (a stranger in a
    /// directory it may not write): its status, the directory as the gate
    /// judged it after, none before; nothing made.
    #[tokio::test]
    async fn a_refusal_answers_the_directory_after_alone() {
        for (what, number, request) in MAKINGS {
            let stage = Stage::new();
            std::fs::set_permissions(stage.export.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let stranger = Credentials::sys(4321, 4321);
            let (_, answer, after) = stage
                .send(number, &request(&stage.root, "new"), &stranger)
                .await;
            assert_eq!(answer.status, nfsstat3::NFS3ERR_ACCES, "{what}");
            assert_eq!((answer.before, answer.after), (None, Some(after)), "{what}");
            assert!(!stage.export.path().join("new").exists(), "{what}");
        }
    }
}
