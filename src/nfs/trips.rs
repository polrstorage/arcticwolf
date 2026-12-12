//! How many trips to the blocking pool one request makes, procedure by
//! procedure, through the server's own entry (`crate::nfs::dispatch`).
//!
//! A trip costs a request two changes of thread and a wake-up
//! (`crate::fsal::local::pool`), which for a small request is a large part
//! of its cost. Each backend call is one trip at most
//! (`every_backend_call_makes_one_trip_to_the_pool`), and a read-only one
//! but READDIR none while the daemon's runtime has a place for it on a
//! worker (`on_the_daemons_runtime_a_read_only_call_makes_no_trip`); this
//! table counts the trips of a whole request, the permission gate and the reply's
//! attributes included, for the common successful case and for the
//! refusals that matter (no permission, a handle whose object is gone). A
//! change that adds a trip to a request, or takes one away, changes a
//! number here, in the same commit.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::rpc::auth::Credentials;

    /// Arguments in wire order.
    #[derive(Default, Clone)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn put(mut self, value: impl Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        /// A handle, a name or data: a length, the bytes, the padding.
        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }

        /// Bytes of a fixed-size opaque: a verifier.
        fn raw(mut self, bytes: &[u8]) -> Self {
            self.0.extend_from_slice(bytes);
            self
        }

        /// A `sattr3` that sets the mode given, if any, and nothing else.
        fn sattr(self, mode: Option<u32>) -> Self {
            let wire = match mode {
                Some(mode) => self.put(1u32).put(mode),
                None => self.put(0u32),
            };
            wire.put(0u32).put(0u32).put(0u32).put(0u32).put(0u32)
        }
    }

    fn export(name: &str, uid: u32, path: std::path::PathBuf, read_only: bool) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only,
            squash: Squash::None,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path,
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    /// The status procedure `number` answers `arguments` with, and the
    /// trips the request made. NULL has no status: it is answered OK.
    async fn run(
        backend: &MultiExportFilesystem,
        number: u32,
        arguments: &Wire,
        cred: &Credentials,
    ) -> (nfsstat3, usize) {
        let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
        let metrics = crate::metrics::Metrics::new();
        let request = crate::nfs::dispatch(&call, &arguments.0, backend, &metrics, cred);
        let (reply, trips) = crate::fsal::local::trips_of(request).await;
        let reply = reply.unwrap();
        // The status follows the 24-byte accepted RPC header.
        let Some(status) = reply.get(24..28) else {
            return (nfsstat3::NFS3_OK, trips);
        };
        let (status, _) = nfsstat3::unpack(&mut std::io::Cursor::new(status)).unwrap();
        (status, trips)
    }

    /// Every procedure, in its common successful case and the refusals
    /// that matter: (what, the status, the trips with no place on a
    /// worker, the trips with one free). In the order they are sent, which
    /// the cases that make and remove depend on.
    ///
    /// With no place (a runtime not the daemon's, or every place held) a
    /// backend call is one trip; with one free, the read-only calls but
    /// READDIR's make none (`crate::fsal::local::pool`, the door), but
    /// READ here: these exports are on tmpfs, which takes no read without
    /// waiting (`RWF_NOWAIT`), so the first READ is refused on the worker
    /// and every READ goes to the pool. On ext4, XFS and btrfs a READ of
    /// what is in memory makes none
    /// (`crate::fsal::local::door_tests`).
    const TABLE: &[(&str, nfsstat3, usize, usize)] = {
        use nfsstat3::{
            NFS3_OK as OK, NFS3ERR_ACCES as ACCES, NFS3ERR_ISDIR as ISDIR, NFS3ERR_NOENT as NOENT,
            NFS3ERR_NOTDIR as NOTDIR, NFS3ERR_PERM as PERM, NFS3ERR_ROFS as ROFS,
            NFS3ERR_STALE as STALE, NFS3ERR_XDEV as XDEV,
        };
        &[
            ("NULL", OK, 0, 0),
            ("GETATTR", OK, 1, 0),
            ("GETATTR, gone", STALE, 1, 0),
            ("SETATTR mode", OK, 1, 1),
            ("SETATTR mode, no permission", PERM, 1, 1),
            ("SETATTR mode, gone", STALE, 1, 1),
            ("LOOKUP", OK, 1, 0),
            ("LOOKUP in a directory", OK, 1, 0),
            ("LOOKUP of no entry", NOENT, 1, 0),
            ("LOOKUP ..", OK, 1, 0),
            ("LOOKUP, no permission", ACCES, 1, 0),
            ("LOOKUP, gone", STALE, 1, 0),
            ("LOOKUP in a file", NOTDIR, 1, 0),
            ("ACCESS", OK, 1, 0),
            ("ACCESS, a stranger", OK, 1, 0),
            ("ACCESS, gone", STALE, 1, 0),
            ("READLINK", OK, 3, 0),
            ("READLINK, gone", STALE, 2, 0),
            ("READ", OK, 1, 1),
            ("READ, no permission", ACCES, 1, 1),
            ("READ, gone", STALE, 1, 1),
            ("READ of a directory", ISDIR, 1, 1),
            ("WRITE FILE_SYNC", OK, 1, 1),
            ("WRITE UNSTABLE", OK, 1, 1),
            ("WRITE, no permission", ACCES, 1, 1),
            ("WRITE, gone", STALE, 1, 1),
            ("WRITE, read-only export", ROFS, 1, 1),
            ("COMMIT", OK, 1, 1),
            ("COMMIT, no permission", ACCES, 1, 1),
            ("COMMIT, gone", STALE, 1, 1),
            ("CREATE UNCHECKED", OK, 1, 1),
            ("CREATE UNCHECKED, the name taken", OK, 1, 1),
            ("CREATE GUARDED", OK, 1, 1),
            ("CREATE EXCLUSIVE", OK, 1, 1),
            ("CREATE, no permission", ACCES, 1, 1),
            ("CREATE, gone", STALE, 1, 1),
            ("MKDIR", OK, 1, 1),
            ("MKDIR, no permission", ACCES, 1, 1),
            ("MKDIR, gone", STALE, 1, 1),
            ("SYMLINK", OK, 1, 1),
            ("SYMLINK, no permission", ACCES, 1, 1),
            ("MKNOD", OK, 1, 1),
            ("MKNOD, no permission", ACCES, 1, 1),
            ("REMOVE", OK, 1, 1),
            ("REMOVE, no permission", ACCES, 1, 1),
            ("REMOVE, gone", STALE, 1, 1),
            ("REMOVE, sticky, another's entry", PERM, 1, 1),
            ("RMDIR", OK, 1, 1),
            ("RMDIR, no permission", ACCES, 1, 1),
            ("RENAME in a directory", OK, 1, 1),
            ("RENAME across directories", OK, 1, 1),
            ("RENAME, no permission", ACCES, 1, 1),
            ("RENAME, gone", STALE, 1, 1),
            ("RENAME across two exports", XDEV, 2, 0),
            ("LINK", OK, 1, 1),
            ("LINK, no permission", ACCES, 1, 1),
            ("LINK, gone", STALE, 1, 1),
            ("LINK across two exports", XDEV, 2, 0),
            ("READDIR", OK, 2, 1),
            ("READDIR, no permission", ACCES, 1, 0),
            ("READDIR, gone", STALE, 1, 0),
            ("READDIRPLUS", OK, 2, 1),
            ("READDIRPLUS, no permission", ACCES, 1, 0),
            ("READDIRPLUS, gone", STALE, 1, 0),
            ("FSSTAT", OK, 2, 0),
            ("FSSTAT, gone", STALE, 1, 0),
            ("FSINFO", OK, 1, 0),
            ("PATHCONF", OK, 2, 0),
        ]
    };

    /// With no place for a call on a worker: a runtime not the daemon's.
    #[tokio::test]
    async fn each_request_makes_the_trips_the_table_says() {
        let wrong = made_against_the_table(false).await;
        assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
    }

    /// With a place free: a runtime made as the daemon's, each request one
    /// at a time.
    #[test]
    fn with_a_place_free_each_request_makes_the_trips_the_table_says() {
        let (runtime, _places) = crate::fsal::local::daemons_runtime_for_test(4, 3);
        let wrong = crate::fsal::local::on_a_worker_of(&runtime, made_against_the_table(true));
        assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
    }

    /// Every request of the table, sent in turn: what it came to where it
    /// differs from the table's column for `free`.
    async fn made_against_the_table(free: bool) -> Vec<String> {
        let data = TempDir::new().unwrap();
        let ro = TempDir::new().unwrap();
        let other = TempDir::new().unwrap();
        let path = |name: &str| data.path().join(name);
        std::fs::write(path("file"), b"content").unwrap();
        std::fs::set_permissions(path("file"), PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::create_dir(path("dir")).unwrap();
        std::fs::write(path("dir/entry"), b"e").unwrap();
        std::fs::write(path("dir/other"), b"e").unwrap();
        std::fs::create_dir(path("dir/sub")).unwrap();
        std::fs::set_permissions(path("dir"), PermissionsExt::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("file", path("link")).unwrap();
        for i in 0..10 {
            std::fs::write(path(&format!("many{i}")), b"m").unwrap();
        }
        std::fs::write(path("doomed"), b"x").unwrap();
        std::fs::create_dir(path("doomed-dir")).unwrap();
        std::fs::create_dir(path("sticky")).unwrap();
        std::fs::write(path("sticky/theirs"), b"t").unwrap();
        std::fs::set_permissions(path("sticky"), PermissionsExt::from_mode(0o1777)).unwrap();
        std::fs::write(ro.path().join("file"), b"x").unwrap();
        std::fs::set_permissions(data.path(), PermissionsExt::from_mode(0o755)).unwrap();

        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/data", 1, data.path().to_path_buf(), false),
                export("/ro", 2, ro.path().to_path_buf(), true),
                export("/other", 3, other.path().to_path_buf(), false),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let ro_root = router.root_handle_for("/ro").unwrap();
        let other_root = router.root_handle_for("/other").unwrap();
        let handle = async |dir: &FileHandle, name: &str| {
            router.lookup(dir, &checked_lookup(name)).await.unwrap()
        };
        let file = handle(&root, "file").await;
        let dir = handle(&root, "dir").await;
        let link = handle(&root, "link").await;
        let ro_file = handle(&ro_root, "file").await;
        let sticky = handle(&root, "sticky").await;
        let gone = handle(&root, "doomed").await;
        let gone_dir = handle(&root, "doomed-dir").await;
        std::fs::remove_file(path("doomed")).unwrap();
        std::fs::remove_dir(path("doomed-dir")).unwrap();

        let owner_uid = std::fs::metadata(path("file")).unwrap().uid();
        let owner = Credentials::sys(owner_uid, owner_uid);
        let stranger = Credentials::sys(owner_uid + 1, owner_uid + 1);

        let fh = |handle: &FileHandle| Wire::default().bytes(handle);
        let named = |handle: &FileHandle, name: &str| fh(handle).text(name);
        let read = |handle: &FileHandle| fh(handle).put(0u64).put(4u32);
        let write = |handle: &FileHandle, stable: i32| {
            fh(handle).put(0u64).put(1u32).put(stable).bytes(b"x")
        };
        let commit = |handle: &FileHandle| fh(handle).put(0u64).put(0u32);
        let readdir = |handle: &FileHandle| fh(handle).put(0u64).raw(&[0; 8]).put(8192u32);
        let plus =
            |handle: &FileHandle| fh(handle).put(0u64).raw(&[0; 8]).put(8192u32).put(65536u32);
        let mode = |handle: &FileHandle| fh(handle).sattr(Some(0o600)).put(0u32);
        // UNCHECKED (0) and GUARDED (1) with a mode; EXCLUSIVE (2).
        let create = |handle: &FileHandle, name: &str, how: u32| {
            let wire = named(handle, name).put(how);
            if how == 2 {
                wire.raw(&[7; 8])
            } else {
                wire.sattr(Some(0o644))
            }
        };
        let mkdir = |handle: &FileHandle, name: &str| named(handle, name).sattr(Some(0o755));
        let symlink =
            |handle: &FileHandle, name: &str| named(handle, name).sattr(None).text("file");
        // A FIFO.
        let mknod =
            |handle: &FileHandle, name: &str| named(handle, name).put(7i32).sattr(Some(0o644));
        let rename = |from: &FileHandle, name: &str, to: &FileHandle, new: &str| {
            named(from, name).bytes(to).text(new)
        };
        let link_to =
            |file: &FileHandle, dir: &FileHandle, name: &str| fh(file).bytes(dir).text(name);
        let all = 0x3fu32;

        let requests: Vec<(u32, Wire, &Credentials)> = vec![
            (0, Wire::default(), &owner),
            (1, fh(&file), &owner),
            (1, fh(&gone), &owner),
            (2, mode(&file), &owner),
            (2, mode(&file), &stranger),
            (2, mode(&gone), &owner),
            (3, named(&root, "file"), &owner),
            (3, named(&dir, "entry"), &owner),
            (3, named(&root, "missing"), &owner),
            (3, named(&dir, ".."), &owner),
            (3, named(&dir, "entry"), &stranger),
            (3, named(&gone_dir, "entry"), &owner),
            (3, named(&file, "entry"), &owner),
            (4, fh(&file).put(all), &owner),
            (4, fh(&file).put(all), &stranger),
            (4, fh(&gone).put(all), &owner),
            (5, fh(&link), &owner),
            (5, fh(&gone), &owner),
            (6, read(&file), &owner),
            (6, read(&file), &stranger),
            (6, read(&gone), &owner),
            (6, read(&dir), &owner),
            (7, write(&file, 2), &owner),
            (7, write(&file, 0), &owner),
            (7, write(&file, 0), &stranger),
            (7, write(&gone, 0), &owner),
            (7, write(&ro_file, 0), &owner),
            (21, commit(&file), &owner),
            (21, commit(&file), &stranger),
            (21, commit(&gone), &owner),
            (8, create(&root, "made", 0), &owner),
            (8, create(&root, "made", 0), &owner),
            (8, create(&root, "guarded", 1), &owner),
            (8, create(&root, "exclusive", 2), &owner),
            (8, create(&dir, "made", 0), &stranger),
            (8, create(&gone_dir, "made", 0), &owner),
            (9, mkdir(&root, "made-dir"), &owner),
            (9, mkdir(&dir, "made-dir"), &stranger),
            (9, mkdir(&gone_dir, "made-dir"), &owner),
            (10, symlink(&root, "made-link"), &owner),
            (10, symlink(&dir, "made-link"), &stranger),
            (11, mknod(&root, "made-fifo"), &owner),
            (11, mknod(&dir, "made-fifo"), &stranger),
            (12, named(&root, "made"), &owner),
            (12, named(&dir, "other"), &stranger),
            (12, named(&gone_dir, "entry"), &owner),
            (12, named(&sticky, "theirs"), &stranger),
            (13, named(&root, "made-dir"), &owner),
            (13, named(&dir, "sub"), &stranger),
            (14, rename(&root, "guarded", &root, "renamed"), &owner),
            (14, rename(&root, "renamed", &dir, "moved"), &owner),
            (14, rename(&dir, "entry", &dir, "moved-too"), &stranger),
            (14, rename(&gone_dir, "entry", &root, "moved-too"), &owner),
            (14, rename(&root, "file", &other_root, "file"), &owner),
            (15, link_to(&file, &root, "second"), &owner),
            (15, link_to(&file, &dir, "second"), &stranger),
            (15, link_to(&gone, &root, "second"), &owner),
            (15, link_to(&file, &other_root, "second"), &owner),
            (16, readdir(&root), &owner),
            (16, readdir(&dir), &stranger),
            (16, readdir(&gone_dir), &owner),
            (17, plus(&root), &owner),
            (17, plus(&dir), &stranger),
            (17, plus(&gone_dir), &owner),
            (18, fh(&root), &owner),
            (18, fh(&gone), &owner),
            (19, fh(&root), &owner),
            (20, fh(&root), &owner),
        ];
        assert_eq!(requests.len(), TABLE.len(), "a request for every row");

        let mut wrong = Vec::new();
        for ((what, status, none, one), (number, arguments, cred)) in TABLE.iter().zip(&requests) {
            let trips = if free { one } else { none };
            let made = run(&router, *number, arguments, cred).await;
            if made != (*status, *trips) {
                wrong.push(format!(
                    "{what}: {:?} in {} trips, where the table says {status:?} in {trips}",
                    made.0, made.1
                ));
            }
        }
        wrong
    }
}
