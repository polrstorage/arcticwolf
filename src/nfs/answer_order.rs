//! What READ, WRITE, COMMIT and LOOKUP answer when two things are wrong
//! with a request at once, through the server's own entry
//! (`crate::nfs::dispatch`).
//!
//! The order is nfsd's: what the arguments themselves say (WRITE's size,
//! LOOKUP's name) before the handle, then the handle (`fh_verify`), the
//! kind of the object (`nfsd_mode_check`), the read-only export and the
//! caller's permission (`nfsd_permission`), and the operation last. The
//! cells here are those the other tables do not hold (the kind against
//! the caller is `handle_object_types`; the kind against a read-only
//! export, `access_check`'s
//! `on_a_read_only_export_the_kind_comes_first_and_the_permission_last`).

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{ExportConfig, Squash};
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::rpc::auth::Credentials;

    #[derive(Default, Clone)]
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
    }

    fn export(name: &str, uid: u32, path: std::path::PathBuf, read_only: bool) -> ExportConfig {
        ExportConfig {
            read_only: read_only,
            squash: Squash::None,
            ..ExportConfig::local(name, uid, path)
        }
    }

    /// Where a failure to open the object of a handle (not a handle that
    /// reaches nothing: a descriptor the daemon cannot have, say) is
    /// injected for `procedure`: the call that first opens it.
    fn opening(procedure: u32) -> Op {
        match procedure {
            6 => Op::ReadChecked,
            7 => Op::WriteChecked,
            21 => Op::CommitChecked,
            3 => Op::LookupChecked,
            _ => Op::Getattr,
        }
    }

    /// The export: a file 0600 and a directory 0700 of the owner, a file
    /// and a directory whose objects are gone, and a read-only export
    /// with a file and a gone one.
    struct Stage {
        _data: TempDir,
        _ro: TempDir,
        backend: FaultyBackend<crate::fsal::multi_export::InProcess>,
        file: FileHandle,
        dir: FileHandle,
        gone: FileHandle,
        gone_dir: FileHandle,
        ro_file: FileHandle,
        ro_gone: FileHandle,
        owner: Credentials,
        stranger: Credentials,
    }

    impl Stage {
        async fn new() -> Self {
            let data = TempDir::new().unwrap();
            let ro = TempDir::new().unwrap();
            let path = |name: &str| data.path().join(name);
            std::fs::write(path("file"), b"content").unwrap();
            std::fs::set_permissions(path("file"), PermissionsExt::from_mode(0o600)).unwrap();
            std::fs::create_dir(path("dir")).unwrap();
            std::fs::write(path("dir/entry"), b"e").unwrap();
            std::fs::set_permissions(path("dir"), PermissionsExt::from_mode(0o700)).unwrap();
            std::fs::write(path("doomed"), b"x").unwrap();
            std::fs::create_dir(path("doomed-dir")).unwrap();
            std::fs::write(ro.path().join("file"), b"x").unwrap();
            std::fs::write(ro.path().join("doomed"), b"x").unwrap();
            let router = MultiExportFilesystem::build_from_config(
                &[
                    export("/data", 1, data.path().to_path_buf(), false),
                    export("/ro", 2, ro.path().to_path_buf(), true),
                ],
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
            let root = router.root_handle_for("/data").unwrap();
            let ro_root = router.root_handle_for("/ro").unwrap();
            let handle = async |dir: &FileHandle, name: &str| {
                router.lookup(dir, &checked_lookup(name)).await.unwrap()
            };
            let file = handle(&root, "file").await;
            let dir = handle(&root, "dir").await;
            let gone = handle(&root, "doomed").await;
            let gone_dir = handle(&root, "doomed-dir").await;
            let ro_file = handle(&ro_root, "file").await;
            let ro_gone = handle(&ro_root, "doomed").await;
            std::fs::remove_file(path("doomed")).unwrap();
            std::fs::remove_dir(path("doomed-dir")).unwrap();
            std::fs::remove_file(ro.path().join("doomed")).unwrap();
            let owner_uid = std::fs::metadata(path("file")).unwrap().uid();
            Self {
                _data: data,
                _ro: ro,
                backend: FaultyBackend::new(router),
                file,
                dir,
                gone,
                gone_dir,
                ro_file,
                ro_gone,
                owner: Credentials::sys(owner_uid, owner_uid),
                stranger: Credentials::sys(owner_uid + 1, owner_uid + 1),
            }
        }

        /// The reply to procedure `number` with `arguments`, by `cred`.
        async fn reply(&self, number: u32, arguments: &Wire, cred: &Credentials) -> Vec<u8> {
            let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            crate::nfs::dispatch(&call, &arguments.0, &self.backend, &metrics, cred)
                .await
                .unwrap()
                .to_vec()
        }

        async fn status(&self, number: u32, arguments: &Wire, cred: &Credentials) -> nfsstat3 {
            let reply = self.reply(number, arguments, cred).await;
            let (status, _) = nfsstat3::unpack(&mut std::io::Cursor::new(&reply[24..28])).unwrap();
            status
        }
    }

    /// A handle no export would issue: too short to carry its own format.
    const MALFORMED: &[u8] = &[1, 2, 3];

    fn fh(handle: &[u8]) -> Wire {
        Wire::default().bytes(handle)
    }

    fn read(handle: &[u8]) -> Wire {
        fh(handle).put(0u64).put(4u32)
    }

    fn write(handle: &[u8], offset: u64) -> Wire {
        fh(handle).put(offset).put(1u32).put(0i32).bytes(b"x")
    }

    fn commit(handle: &[u8]) -> Wire {
        fh(handle).put(0u64).put(0u32)
    }

    /// Past the largest file: a write there is NFS3ERR_FBIG.
    const PAST_THE_END: u64 = u64::MAX - 1;

    /// The rows with a failure told to the operation (`failing(...)`) hold
    /// the order of `FaultyBackend`'s checked calls, which judge the gate
    /// on what a GETATTR reads and then fail as told without acting
    /// (`FaultyBackend::enter_checked`): what a handler answers when the
    /// gate refuses before the operation could fail. That the local
    /// backend refuses before it acts is held where it acts
    /// (`fsal::local`'s `a_checked_call_its_gate_refuses_does_nothing`).
    #[tokio::test]
    async fn two_things_wrong_are_answered_in_nfsds_order() {
        use nfsstat3::{
            NFS3ERR_ACCES as ACCES, NFS3ERR_BADHANDLE as BADHANDLE, NFS3ERR_FBIG as FBIG,
            NFS3ERR_IO as IO, NFS3ERR_NAMETOOLONG as NAMETOOLONG, NFS3ERR_NOSPC as NOSPC,
            NFS3ERR_ROFS as ROFS, NFS3ERR_STALE as STALE,
        };
        let long = "n".repeat(256);
        // (what, procedure, arguments, by the stranger, a fault, the status)
        type Case = (
            &'static str,
            u32,
            Wire,
            bool,
            Option<(Op, ErrorKind)>,
            nfsstat3,
        );
        let cases = |s: &Stage| -> Vec<Case> {
            let failing = |op| Some((op, ErrorKind::StorageFull));
            let unopened = |procedure| Some((opening(procedure), ErrorKind::PermissionDenied));
            vec![
                (
                    "READ: malformed, a stranger",
                    6,
                    read(MALFORMED),
                    true,
                    None,
                    BADHANDLE,
                ),
                (
                    "READ: gone, a stranger",
                    6,
                    read(&s.gone),
                    true,
                    None,
                    STALE,
                ),
                (
                    "READ: not opened, the owner",
                    6,
                    read(&s.file),
                    false,
                    unopened(6),
                    IO,
                ),
                (
                    "READ: not opened, a stranger",
                    6,
                    read(&s.file),
                    true,
                    unopened(6),
                    IO,
                ),
                (
                    "READ: a stranger, the read failing",
                    6,
                    read(&s.file),
                    true,
                    failing(Op::Read),
                    ACCES,
                ),
                (
                    "WRITE: too far, gone",
                    7,
                    write(&s.gone, PAST_THE_END),
                    false,
                    None,
                    FBIG,
                ),
                (
                    "WRITE: too far, malformed",
                    7,
                    write(MALFORMED, PAST_THE_END),
                    false,
                    None,
                    FBIG,
                ),
                (
                    "WRITE: too far, read-only export",
                    7,
                    write(&s.ro_file, PAST_THE_END),
                    false,
                    None,
                    FBIG,
                ),
                (
                    "WRITE: gone, read-only export",
                    7,
                    write(&s.ro_gone, 0),
                    false,
                    None,
                    STALE,
                ),
                (
                    "WRITE: a stranger, the write failing",
                    7,
                    write(&s.file, 0),
                    true,
                    failing(Op::Write),
                    ACCES,
                ),
                (
                    "WRITE: read-only export, the write failing",
                    7,
                    write(&s.ro_file, 0),
                    false,
                    failing(Op::Write),
                    ROFS,
                ),
                (
                    "WRITE: not opened",
                    7,
                    write(&s.file, 0),
                    false,
                    unopened(7),
                    IO,
                ),
                (
                    "COMMIT: gone, a stranger",
                    21,
                    commit(&s.gone),
                    true,
                    None,
                    STALE,
                ),
                (
                    "COMMIT: not opened",
                    21,
                    commit(&s.file),
                    false,
                    unopened(21),
                    IO,
                ),
                (
                    "COMMIT: a stranger, the commit failing",
                    21,
                    commit(&s.file),
                    true,
                    failing(Op::Commit),
                    ACCES,
                ),
                (
                    "COMMIT: the commit failing",
                    21,
                    commit(&s.file),
                    false,
                    failing(Op::Commit),
                    NOSPC,
                ),
                (
                    "LOOKUP: a name too long, gone",
                    3,
                    fh(&s.gone_dir).text(&long),
                    false,
                    None,
                    NAMETOOLONG,
                ),
                (
                    "LOOKUP: a name too long, a stranger",
                    3,
                    fh(&s.dir).text(&long),
                    true,
                    None,
                    NAMETOOLONG,
                ),
                (
                    "LOOKUP: gone, a stranger",
                    3,
                    fh(&s.gone_dir).text("entry"),
                    true,
                    None,
                    STALE,
                ),
                (
                    "LOOKUP: a stranger, no such entry",
                    3,
                    fh(&s.dir).text("missing"),
                    true,
                    None,
                    ACCES,
                ),
                (
                    "LOOKUP: malformed, a stranger",
                    3,
                    fh(MALFORMED).text("entry"),
                    true,
                    None,
                    BADHANDLE,
                ),
                (
                    "LOOKUP: not opened",
                    3,
                    fh(&s.dir).text("entry"),
                    false,
                    unopened(3),
                    IO,
                ),
            ]
        };
        let count = cases(&Stage::new().await).len();
        let mut wrong = Vec::new();
        for at in 0..count {
            // A stage of its own for each, so that no fault outlives it.
            let s = Stage::new().await;
            let (what, procedure, arguments, by_stranger, fault, status) =
                cases(&s).swap_remove(at);
            if let Some((op, kind)) = fault {
                s.backend.fail(op, kind);
            }
            let cred = if by_stranger { &s.stranger } else { &s.owner };
            let answer = s.status(procedure, &arguments, cred).await;
            if answer != status {
                wrong.push(format!("{what}: {answer:?}, not {status:?}"));
            }
        }
        assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
    }

    /// A COMMIT whose sync fails answers with the file's attributes, as
    /// they were before it: `wcc_data` with no `pre_op_attr` and a
    /// `post_op_attr` that follows.
    #[tokio::test]
    async fn a_commit_that_fails_carries_the_attributes_of_the_file() {
        let s = Stage::new().await;
        s.backend.fail(Op::Commit, ErrorKind::StorageFull);
        let reply = s.reply(21, &commit(&s.file), &s.owner).await;
        let word = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        assert_eq!(word(24), nfsstat3::NFS3ERR_NOSPC as u32);
        assert_eq!(
            (word(28), word(32)),
            (0, 1),
            "no pre_op_attr, a post_op_attr"
        );
        // The fattr3's size, after its type, mode, nlink, uid and gid.
        let size = u64::from_be_bytes(reply[56..64].try_into().unwrap());
        assert_eq!(size, 7);
    }

    /// An object whose last name goes the moment the request has opened
    /// it is still the request's: READ reads it, WRITE writes it, COMMIT
    /// commits it, LOOKUP looks in it, READLINK reads its text, and each
    /// answers NFS3_OK, as nfsd does once
    /// `fh_verify` holds the object's dentry. When the gate was a call of
    /// its own, the operation opened the handle a second time, found the
    /// object gone and answered NFS3ERR_STALE; the check and the act are
    /// one look at the object now (`Filesystem::read_checked`).
    #[tokio::test]
    async fn an_object_removed_once_opened_is_still_acted_on() {
        use crate::fsal::LocalFilesystem;
        let cases: [(&str, u32, fn(&[u8]) -> Wire); 5] = [
            ("READ", 6, read),
            ("WRITE", 7, |handle| write(handle, 0)),
            ("COMMIT", 21, commit),
            // A directory, looked up in by its own name.
            ("LOOKUP", 3, |handle| fh(handle).text(".")),
            ("READLINK", 5, fh),
        ];
        let mut wrong = Vec::new();
        for (what, procedure, arguments) in cases {
            let data = TempDir::new().unwrap();
            let victim = data.path().join("victim");
            if procedure == 3 {
                std::fs::create_dir(&victim).unwrap();
            } else if procedure == 5 {
                std::os::unix::fs::symlink("text", &victim).unwrap();
            } else {
                std::fs::write(&victim, b"content").unwrap();
            }
            let fs =
                LocalFilesystem::new(data.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
            let root = fs.root_file_handle();
            let handle = fs.lookup(&root, &checked_lookup("victim")).await.unwrap();
            let removed = victim.clone();
            fs.once_held(move || {
                if removed.is_dir() {
                    std::fs::remove_dir(&removed).unwrap();
                } else {
                    std::fs::remove_file(&removed).unwrap();
                }
            });

            let words = [7u32, 0, 2, 100003, 3, procedure, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let cred = Credentials::root();
            let reply = crate::nfs::dispatch(&call, &arguments(&handle).0, &fs, &metrics, &cred)
                .await
                .unwrap();
            let (status, _) = nfsstat3::unpack(&mut std::io::Cursor::new(&reply[24..28])).unwrap();
            if std::fs::symlink_metadata(&victim).is_ok() {
                wrong.push(format!("{what}: the file was not removed"));
            } else if status != nfsstat3::NFS3_OK {
                wrong.push(format!("{what}: {status:?}"));
            } else if procedure == 6 && !reply.ends_with(b"cont") {
                wrong.push(format!("{what}: not the data of the file"));
            } else if procedure == 5 && !reply.ends_with(b"text") {
                wrong.push(format!("{what}: not the text of the link"));
            }
        }
        assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
    }
}
