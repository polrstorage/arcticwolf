//! What WRITE and SETATTR of the size leave of a file's set-uid and
//! set-gid bits, through the server's own entry (`crate::nfs::dispatch`),
//! for each caller and each mode a client can meet them in: the mode the
//! export holds afterwards and the mode the reply's attributes after say.
//!
//! The target is Linux nfsd's (fs/nfsd/vfs.c, v6.8 and v7.0):
//!
//! - WRITE is made as the caller (`nfsd_vfs_write` under `nfsd_setuser`),
//!   so the kernel's rule applies to it (`file_remove_privs`, fs/inode.c;
//!   `setattr_should_drop_suidgid`, fs/attr.c): a writer without
//!   `CAP_FSETID`, the owner as much as anyone, takes away the set-uid
//!   bit and a group-executable file's set-gid bit; the set-gid bit of a
//!   file without group execute only when it is outside the file's group.
//!   Root keeps both: nfsd raises `CAP_FSETID` for uid 0 and drops it for
//!   anyone else, a root the export squashes among them. This is the
//!   table a local process measures on Linux 6.8 and 7.0 (ext4).
//! - SETATTR of the size keeps both bits whoever asks: nfsd sets the size
//!   with `notify_change(ATTR_SIZE | ATTR_CTIME | ATTR_MTIME)` and no
//!   `ATTR_KILL_*` (`__nfsd_setattr`), where a local `ftruncate(2)` would
//!   take them (`do_truncate`, fs/open.c). The Linux client sends the size
//!   alone (`nfs_setattr` drops the mode its own `ATTR_KILL_*` made), and a
//!   truncation through it that is followed by a write (`echo > file`) is
//!   left as the write leaves it.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::{
        SETATTR3args, WRITE3args, fattr3, fhandle3, nfsstat3, nfstime3, sattr3, sattrguard3,
        set_size3, stable_how,
    };
    use crate::rpc::auth::Credentials;

    /// The owner of every file here, and its group.
    const OWNER: u32 = 1000;

    /// The modes: set-uid, set-gid, both, and set-gid without group
    /// execute (others may write each).
    const MODES: [u32; 4] = [0o4777, 0o2777, 0o6777, 0o2767];

    /// Who writes: a name, the export it writes through, its credential.
    struct Row {
        who: &'static str,
        export: &'static str,
        cred: Credentials,
    }

    /// The owner, a member of the file's group (by a supplementary group),
    /// another user, root on an export that does not squash it, and root
    /// on one that does (it acts as the anonymous ids, 65534).
    fn rows() -> Vec<Row> {
        let sys = |uid, gid, gids: &[u32]| Credentials::Sys {
            uid,
            gid,
            gids: gids.to_vec(),
        };
        vec![
            Row {
                who: "owner",
                export: "/data",
                cred: sys(OWNER, OWNER, &[]),
            },
            Row {
                who: "member",
                export: "/data",
                cred: sys(1001, 1001, &[OWNER]),
            },
            Row {
                who: "other",
                export: "/data",
                cred: sys(1002, 1002, &[]),
            },
            Row {
                who: "root",
                export: "/data",
                cred: Credentials::root(),
            },
            Row {
                who: "squashed root",
                export: "/squashed",
                cred: Credentials::root(),
            },
        ]
    }

    /// The kernel's table for a write, row by row, mode by mode
    /// ([`MODES`]): what the file has afterwards. (Measured as a local
    /// process, Linux 6.8 and 7.0, ext4.)
    fn after_a_write(who: &str) -> [u32; 4] {
        match who {
            "owner" | "member" => [0o777, 0o777, 0o777, 0o2767],
            "other" | "squashed root" => [0o777, 0o777, 0o777, 0o767],
            _ => MODES,
        }
    }

    fn export(name: &str, uid: u32, path: &Path, squash: Squash) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only: false,
            squash,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: path.to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    /// Two exports of directories anyone may write: `/data`, which does
    /// not squash, and `/squashed`, which squashes root.
    struct Stage {
        data: TempDir,
        squashed: TempDir,
        backend: MultiExportFilesystem,
    }

    impl Stage {
        fn new() -> Self {
            let (data, squashed) = (TempDir::new().unwrap(), TempDir::new().unwrap());
            for at in [data.path(), squashed.path()] {
                std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o777)).unwrap();
            }
            let exports = [
                export("/data", 1, data.path(), Squash::None),
                export("/squashed", 2, squashed.path(), Squash::Root),
            ];
            let key = crate::fsal::HandleKey::for_test();
            let backend = MultiExportFilesystem::build_from_config(&exports, key).unwrap();
            Stage {
                data,
                squashed,
                backend,
            }
        }

        fn path(&self, export: &str) -> &Path {
            match export {
                "/data" => self.data.path(),
                _ => self.squashed.path(),
            }
        }

        /// A file `name` in `export`: ten bytes, the owner's and its
        /// group's, of `mode`; its handle.
        async fn file(&self, export: &str, name: &str, mode: u32) -> FileHandle {
            let path = self.path(export).join(name);
            std::fs::write(&path, b"0123456789").unwrap();
            std::os::unix::fs::chown(&path, Some(OWNER), Some(OWNER)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let root = self.backend.root_handle_for(export).unwrap();
            self.backend
                .lookup(&root, &checked_lookup(name))
                .await
                .unwrap()
        }

        /// The mode of `name` in `export`, as the export holds it.
        fn mode(&self, export: &str, name: &str) -> u32 {
            std::fs::metadata(self.path(export).join(name))
                .unwrap()
                .mode()
                & 0o7777
        }

        /// Procedure `number` with `arguments` by `cred`, through the
        /// dispatcher: the reply.
        async fn send(&self, number: u32, arguments: &[u8], cred: &Credentials) -> Vec<u8> {
            let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let reply = crate::nfs::dispatch(&call, arguments, &self.backend, &metrics, cred)
                .await
                .unwrap();
            reply.to_vec()
        }

        /// A WRITE of one byte at the start of `handle`, asked `stable`:
        /// its status and the mode its attributes after say.
        async fn write(
            &self,
            handle: &FileHandle,
            stable: stable_how,
            cred: &Credentials,
        ) -> (nfsstat3, Option<u32>) {
            let mut wire = Vec::new();
            let args = WRITE3args {
                file: fhandle3(handle.clone()),
                offset: 0,
                count: 1,
                stable,
                data: b"x".to_vec(),
            };
            args.pack(&mut wire).unwrap();
            answered(&self.send(7, &wire, cred).await)
        }

        /// A SETATTR of the size alone, to three bytes: its status and the
        /// mode its attributes after say.
        async fn truncate(
            &self,
            handle: &FileHandle,
            cred: &Credentials,
        ) -> (nfsstat3, Option<u32>) {
            let mut wire = Vec::new();
            let args = SETATTR3args {
                object: fhandle3(handle.clone()),
                new_attributes: sattr3 {
                    size: set_size3::SET_SIZE(3),
                    ..Default::default()
                },
                guard: sattrguard3::DONT_CHECK,
            };
            args.pack(&mut wire).unwrap();
            answered(&self.send(2, &wire, cred).await)
        }
    }

    /// A reply of WRITE or SETATTR read back: the status after the 24-byte
    /// accepted header, then the `wcc_data`, of which the mode of the
    /// attributes after.
    fn answered(reply: &[u8]) -> (nfsstat3, Option<u32>) {
        let mut body = std::io::Cursor::new(&reply[24..]);
        let flag = |body: &mut std::io::Cursor<&[u8]>| u32::unpack(body).unwrap().0 == 1;
        let status = nfsstat3::unpack(&mut body).unwrap().0;
        if flag(&mut body) {
            u64::unpack(&mut body).unwrap();
            nfstime3::unpack(&mut body).unwrap();
            nfstime3::unpack(&mut body).unwrap();
        }
        let after = flag(&mut body).then(|| fattr3::unpack(&mut body).unwrap().0.mode & 0o7777);
        (status, after)
    }

    /// Each row and mode, a WRITE of one byte sent UNSTABLE and FILE_SYNC:
    /// NFS3_OK, and the mode the export holds afterwards, and the reply's
    /// attributes after say, the kernel's for that caller
    /// ([`after_a_write`]): the bits a write takes from a writer without
    /// `CAP_FSETID`, the owner too, and none from an unsquashed root. A
    /// plain file keeps its mode.
    #[tokio::test]
    async fn a_write_leaves_the_set_id_bits_as_the_kernel_leaves_them_for_its_caller() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        for (stable, how) in [
            (stable_how::UNSTABLE, "UNSTABLE"),
            (stable_how::FILE_SYNC, "FILE_SYNC"),
        ] {
            let stage = Stage::new();
            let (mut answered, mut wanted) = (Vec::new(), Vec::new());
            for row in rows() {
                for (at, mode) in MODES.into_iter().chain([0o777]).enumerate() {
                    let name = format!("{}-{mode:o}", row.who.replace(' ', "-"));
                    let file = stage.file(row.export, &name, mode).await;
                    let (status, after) = stage.write(&file, stable, &row.cred).await;
                    let held = stage.mode(row.export, &name);
                    answered.push((row.who, mode, status, after, held));
                    let kernels = after_a_write(row.who).get(at).copied().unwrap_or(mode);
                    wanted.push((row.who, mode, nfsstat3::NFS3_OK, Some(kernels), kernels));
                }
            }
            assert_eq!(answered, wanted, "{how}");
        }
    }

    /// Each row and mode, a SETATTR of the size alone: NFS3_OK, and the
    /// mode as it was, both on the export and in the reply's attributes
    /// after, as nfsd's size change leaves it.
    #[tokio::test]
    async fn a_change_of_the_size_keeps_the_set_id_bits_as_nfsd_keeps_them() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        let stage = Stage::new();
        let (mut answered, mut wanted) = (Vec::new(), Vec::new());
        for row in rows() {
            for mode in MODES {
                let name = format!("{}-{mode:o}", row.who.replace(' ', "-"));
                let file = stage.file(row.export, &name, mode).await;
                let (status, after) = stage.truncate(&file, &row.cred).await;
                let held = stage.mode(row.export, &name);
                let size = std::fs::metadata(stage.path(row.export).join(&name))
                    .unwrap()
                    .len();
                answered.push((row.who, mode, status, after, held, size));
                wanted.push((row.who, mode, nfsstat3::NFS3_OK, Some(mode), mode, 3));
            }
        }
        assert_eq!(answered, wanted);
    }
}
