//! What READ, WRITE, COMMIT, LOOKUP, REMOVE, RMDIR, RENAME, LINK and
//! SETATTR answer through the
//! server's own entry (`crate::nfs::dispatch`), on objects whose modes
//! give the owner, the group and the others different bits, and whose
//! owner and group are different ids: on an export that takes changes and
//! on a read-only one.
//!
//! `permission_table` holds the rules on attributes made up for it; this
//! table holds them as a request meets them: the attributes the backend
//! reads of the object, the permission each procedure asks for, the
//! read-only export, the owner override, the class a caller falls in by
//! its uid, its primary group or a supplementary group.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::protocol::v3::nfs::{
        nfsstat3, nfstime3, sattr3, set_atime, set_gid3, set_mode3, set_mtime, set_size3, set_uid3,
    };
    use crate::rpc::auth::Credentials;

    /// The owner and the group of every object here: two different ids.
    const OWNER: u32 = 1000;
    const GROUP: u32 = 2000;

    /// The regular files, by mode: owner, group and others each with bits
    /// of their own, and the bits apart (read alone, write alone, execute
    /// alone).
    const FILES: [u32; 6] = [0o640, 0o460, 0o604, 0o111, 0o200, 0o064];

    /// The directories, by mode, each holding an entry `e`: search for one
    /// class alone, and read without search.
    const DIRS: [u32; 5] = [0o710, 0o740, 0o701, 0o071, 0o470];

    /// The sticky directories, by mode, where REMOVE and RMDIR ask the
    /// sticky rule too: anyone may change the entries, and of a mode that
    /// lets the group alone.
    const STICKY: [u32; 2] = [0o1777, 0o1770];

    /// The callers, by name: the owner (whose primary group is not the
    /// object's), a member of the object's group by its primary gid, one
    /// by a supplementary gid, and one in neither.
    fn callers() -> [(&'static str, Credentials); 4] {
        let sys = |uid, gid, gids: &[u32]| Credentials::Sys {
            uid,
            gid,
            gids: gids.to_vec(),
        };
        [
            ("owner", sys(OWNER, 1500, &[])),
            ("group", sys(3000, GROUP, &[])),
            ("groups", sys(3001, 3001, &[7, GROUP])),
            ("other", sys(4000, 4000, &[7])),
        ]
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
    }

    /// The status procedure `number` answers `arguments` with, by `cred`.
    async fn status(
        backend: &MultiExportFilesystem,
        number: u32,
        arguments: &Wire,
        cred: &Credentials,
    ) -> nfsstat3 {
        let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
        let metrics = crate::metrics::Metrics::new();
        let reply = crate::nfs::dispatch(&call, &arguments.0, backend, &metrics, cred)
            .await
            .unwrap();
        let (status, _) = nfsstat3::unpack(&mut std::io::Cursor::new(&reply[24..28])).unwrap();
        status
    }

    /// One character for an answer.
    fn cell(status: nfsstat3) -> char {
        match status {
            nfsstat3::NFS3_OK => '.',
            nfsstat3::NFS3ERR_ACCES => 'A',
            nfsstat3::NFS3ERR_ROFS => 'R',
            nfsstat3::NFS3ERR_PERM => 'P',
            _ => '?',
        }
    }

    /// Give what is at `path` to the owner and the group, with `mode`.
    fn give(path: &std::path::Path, mode: u32) {
        std::os::unix::fs::chown(path, Some(OWNER), Some(GROUP)).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    async fn table() -> String {
        let (data, ro) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        for root in [data.path(), ro.path()] {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Where RENAME moves a directory to: anyone may change it.
            std::fs::create_dir(root.join("t")).unwrap();
            std::fs::set_permissions(root.join("t"), std::fs::Permissions::from_mode(0o777))
                .unwrap();
            for mode in FILES {
                let file = root.join(format!("f{mode:04o}"));
                std::fs::write(&file, b"content").unwrap();
                give(&file, mode);
            }
            for mode in DIRS.into_iter().chain(STICKY) {
                let dir = root.join(format!("d{mode:04o}"));
                std::fs::create_dir(&dir).unwrap();
                std::fs::write(dir.join("e"), b"").unwrap();
                // For each caller, by its place: a file to REMOVE and a
                // directory to RMDIR, the owner's; and the same, the
                // caller's own.
                for (at, (_, cred)) in callers().iter().enumerate() {
                    let Credentials::Sys { uid, .. } = cred else {
                        unreachable!()
                    };
                    // And to RENAME: the owner's file, the owner's
                    // directory (moved to another parent), the caller's
                    // own file.
                    for (name, owner, directory) in
                        [("v", OWNER, false), ("w", OWNER, true), ("y", *uid, false)]
                    {
                        let entry = dir.join(format!("{name}{at}"));
                        if directory {
                            std::fs::create_dir(&entry).unwrap();
                            let mode = std::fs::Permissions::from_mode(0o755);
                            std::fs::set_permissions(&entry, mode).unwrap();
                        } else {
                            std::fs::write(&entry, b"").unwrap();
                        }
                        std::os::unix::fs::chown(&entry, Some(owner), Some(GROUP)).unwrap();
                    }
                    for (file, sub, owner) in [("r", "s", OWNER), ("m", "n", *uid)] {
                        let file = dir.join(format!("{file}{at}"));
                        std::fs::write(&file, b"").unwrap();
                        let sub = dir.join(format!("{sub}{at}"));
                        std::fs::create_dir(&sub).unwrap();
                        for entry in [file, sub] {
                            std::os::unix::fs::chown(&entry, Some(owner), Some(GROUP)).unwrap();
                        }
                    }
                }
                give(&dir, mode);
            }
        }
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/data", 1, data.path().to_path_buf(), false),
                export("/ro", 2, ro.path().to_path_buf(), true),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let callers = callers();
        let mut lines = Vec::new();
        for (export, name) in [("rw", "/data"), ("ro", "/ro")] {
            let root = router.root_handle_for(name).unwrap();
            let handle = async |name: &str| -> FileHandle {
                router.lookup(&root, &checked_lookup(name)).await.unwrap()
            };
            for mode in FILES {
                let file = handle(&format!("f{mode:04o}")).await;
                let fh = || Wire::default().bytes(&file);
                // READ of 4 bytes; WRITE of one, FILE_SYNC; COMMIT.
                let requests = [
                    ("READ", 6, fh().put(0u64).put(4u32)),
                    ("WRITE", 7, fh().put(0u64).put(1u32).put(2i32).bytes(b"c")),
                    ("COMMIT", 21, fh().put(0u64).put(0u32)),
                ];
                for (what, number, arguments) in requests {
                    let mut cells = String::new();
                    for (_, cred) in &callers {
                        cells.push(cell(status(&router, number, &arguments, cred).await));
                    }
                    lines.push(format!("{export} file {mode:04o} {what}: {cells}"));
                }
            }
            for mode in DIRS {
                let dir = handle(&format!("d{mode:04o}")).await;
                let arguments = Wire::default().bytes(&dir).bytes(b"e");
                let mut cells = String::new();
                for (_, cred) in &callers {
                    cells.push(cell(status(&router, 3, &arguments, cred).await));
                }
                lines.push(format!("{export} dir {mode:04o} LOOKUP: {cells}"));
            }
            // REMOVE and RMDIR, each caller of the entry kept for it: the
            // owner's, then (in a sticky directory) the caller's own.
            for mode in DIRS.into_iter().chain(STICKY) {
                let dir = handle(&format!("d{mode:04o}")).await;
                let mut kinds = vec![("REMOVE", 12, "r"), ("RMDIR", 13, "s")];
                if STICKY.contains(&mode) {
                    kinds.extend([("REMOVE own", 12, "m"), ("RMDIR own", 13, "n")]);
                }
                for (what, number, entry) in kinds {
                    let mut cells = String::new();
                    for (at, (_, cred)) in callers.iter().enumerate() {
                        let name = format!("{entry}{at}");
                        let arguments = Wire::default().bytes(&dir).bytes(name.as_bytes());
                        cells.push(cell(status(&router, number, &arguments, cred).await));
                    }
                    lines.push(format!("{export} dir {mode:04o} {what}: {cells}"));
                }
            }
            // RENAME within the directory (the owner's file; in a sticky
            // one, the caller's own too) and of the owner's directory to
            // another parent anyone may change; LINK of the owner's file
            // into the directory.
            let target = handle("t").await;
            let file = handle("f0640").await;
            for mode in DIRS.into_iter().chain(STICKY) {
                let dir = handle(&format!("d{mode:04o}")).await;
                let mut kinds = vec![
                    ("RENAME", "v", &dir),
                    ("RENAME a directory out", "w", &target),
                ];
                if STICKY.contains(&mode) {
                    kinds.push(("RENAME own", "y", &dir));
                }
                for (what, entry, to) in kinds {
                    let mut cells = String::new();
                    for (at, (_, cred)) in callers.iter().enumerate() {
                        let (from, new) = (format!("{entry}{at}"), format!("{entry}{at}-{mode:o}"));
                        let arguments = Wire::default()
                            .bytes(&dir)
                            .bytes(from.as_bytes())
                            .bytes(to)
                            .bytes(new.as_bytes());
                        cells.push(cell(status(&router, 14, &arguments, cred).await));
                    }
                    lines.push(format!("{export} dir {mode:04o} {what}: {cells}"));
                }
                let mut cells = String::new();
                for (at, (_, cred)) in callers.iter().enumerate() {
                    let name = format!("l{at}");
                    let arguments = Wire::default()
                        .bytes(&file)
                        .bytes(&dir)
                        .bytes(name.as_bytes());
                    cells.push(cell(status(&router, 15, &arguments, cred).await));
                }
                lines.push(format!("{export} dir {mode:04o} LINK: {cells}"));
            }
            // SETATTR of each file by each kind of change: on the export
            // that takes changes, every mode; on the read-only one, the
            // first. The file is given back as it was after each request.
            let at = if export == "rw" {
                data.path()
            } else {
                ro.path()
            };
            let modes = if export == "rw" {
                &FILES[..]
            } else {
                &FILES[..1]
            };
            for &mode in modes {
                let name = format!("f{mode:04o}");
                let file = handle(&name).await;
                for (what, sattr) in setattr_changes() {
                    let mut cells = String::new();
                    for (_, cred) in &callers {
                        let arguments = Wire::default().bytes(&file).put(sattr).put(0u32);
                        cells.push(cell(status(&router, 2, &arguments, cred).await));
                        std::fs::write(at.join(&name), b"content").unwrap();
                        give(&at.join(&name), mode);
                    }
                    lines.push(format!("{export} file {mode:04o} {what}: {cells}"));
                }
            }
        }
        lines.join("\n")
    }

    /// The changes SETATTR is asked for, each alone: a mode; the owner and
    /// the group the file has (a change of nothing, which still takes its
    /// owner); a size; both times to the server's (`touch`); a time of the
    /// client's.
    fn setattr_changes() -> [(&'static str, sattr3); 6] {
        let client = nfstime3 {
            seconds: 5,
            nseconds: 0,
        };
        [
            (
                "SETATTR mode",
                sattr3 {
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
            (
                "SETATTR owner",
                sattr3 {
                    uid: set_uid3::SET_UID(OWNER),
                    ..Default::default()
                },
            ),
            (
                "SETATTR group",
                sattr3 {
                    gid: set_gid3::SET_GID(GROUP),
                    ..Default::default()
                },
            ),
            (
                "SETATTR size",
                sattr3 {
                    size: set_size3::SET_SIZE(0),
                    ..Default::default()
                },
            ),
            (
                "SETATTR server times",
                sattr3 {
                    atime: set_atime::SET_TO_SERVER_TIME,
                    mtime: set_mtime::SET_TO_SERVER_TIME,
                    ..Default::default()
                },
            ),
            (
                "SETATTR client time",
                sattr3 {
                    mtime: set_mtime::SET_TO_CLIENT_TIME(client),
                    ..Default::default()
                },
            ),
        ]
    }

    /// The table, as the server answered when it was written: by the
    /// owner, the group by its primary gid, the group by a supplementary
    /// gid, and the others, in that order. `.` is NFS3_OK, `A`
    /// NFS3ERR_ACCES, `R` NFS3ERR_ROFS, `P` NFS3ERR_PERM (the sticky rule).
    /// REMOVE and RMDIR ask write and search permission on the directory,
    /// and in a sticky one that the entry or the directory is the
    /// caller's: the owner's entries, then the caller's own. RENAME asks
    /// the same of both its directories and of the entry moved, and, of a
    /// directory moved to another parent, write permission on it (the
    /// owner's, 0755: its owner alone moves it); LINK write and search on
    /// the directory of the new name. SETATTR asks the owner of a mode,
    /// an owner, a group or a time of the client's (`P`, NFS3ERR_PERM),
    /// and of a size or the server's times write permission with the
    /// owner override. Written on `upstream/main` as it was before RENAME
    /// and LINK, and then SETATTR, were judged in the backend, and
    /// answered the same after.
    const WRITTEN: &str = r"
rw file 0640 READ: ...A
rw file 0640 WRITE: .AAA
rw file 0640 COMMIT: .AAA
rw file 0460 READ: ...A
rw file 0460 WRITE: ...A
rw file 0460 COMMIT: ...A
rw file 0604 READ: .AA.
rw file 0604 WRITE: .AAA
rw file 0604 COMMIT: .AAA
rw file 0111 READ: ....
rw file 0111 WRITE: .AAA
rw file 0111 COMMIT: .AAA
rw file 0200 READ: .AAA
rw file 0200 WRITE: .AAA
rw file 0200 COMMIT: .AAA
rw file 0064 READ: ....
rw file 0064 WRITE: ...A
rw file 0064 COMMIT: ...A
rw dir 0710 LOOKUP: ...A
rw dir 0740 LOOKUP: .AAA
rw dir 0701 LOOKUP: .AA.
rw dir 0071 LOOKUP: A...
rw dir 0470 LOOKUP: A..A
rw dir 0710 REMOVE: .AAA
rw dir 0710 RMDIR: .AAA
rw dir 0740 REMOVE: .AAA
rw dir 0740 RMDIR: .AAA
rw dir 0701 REMOVE: .AAA
rw dir 0701 RMDIR: .AAA
rw dir 0071 REMOVE: A..A
rw dir 0071 RMDIR: A..A
rw dir 0470 REMOVE: A..A
rw dir 0470 RMDIR: A..A
rw dir 1777 REMOVE: .PPP
rw dir 1777 RMDIR: .PPP
rw dir 1777 REMOVE own: ....
rw dir 1777 RMDIR own: ....
rw dir 1770 REMOVE: .PPA
rw dir 1770 RMDIR: .PPA
rw dir 1770 REMOVE own: ...A
rw dir 1770 RMDIR own: ...A
rw dir 0710 RENAME: .AAA
rw dir 0710 RENAME a directory out: .AAA
rw dir 0710 LINK: .AAA
rw dir 0740 RENAME: .AAA
rw dir 0740 RENAME a directory out: .AAA
rw dir 0740 LINK: .AAA
rw dir 0701 RENAME: .AAA
rw dir 0701 RENAME a directory out: .AAA
rw dir 0701 LINK: .AAA
rw dir 0071 RENAME: A..A
rw dir 0071 RENAME a directory out: AAAA
rw dir 0071 LINK: A..A
rw dir 0470 RENAME: A..A
rw dir 0470 RENAME a directory out: AAAA
rw dir 0470 LINK: A..A
rw dir 1777 RENAME: .PPP
rw dir 1777 RENAME a directory out: .PPP
rw dir 1777 RENAME own: ....
rw dir 1777 LINK: ....
rw dir 1770 RENAME: .PPA
rw dir 1770 RENAME a directory out: .PPA
rw dir 1770 RENAME own: ...A
rw dir 1770 LINK: ...A
rw file 0640 SETATTR mode: .PPP
rw file 0640 SETATTR owner: .PPP
rw file 0640 SETATTR group: .PPP
rw file 0640 SETATTR size: .AAA
rw file 0640 SETATTR server times: .AAA
rw file 0640 SETATTR client time: .PPP
rw file 0460 SETATTR mode: .PPP
rw file 0460 SETATTR owner: .PPP
rw file 0460 SETATTR group: .PPP
rw file 0460 SETATTR size: ...A
rw file 0460 SETATTR server times: ...A
rw file 0460 SETATTR client time: .PPP
rw file 0604 SETATTR mode: .PPP
rw file 0604 SETATTR owner: .PPP
rw file 0604 SETATTR group: .PPP
rw file 0604 SETATTR size: .AAA
rw file 0604 SETATTR server times: .AAA
rw file 0604 SETATTR client time: .PPP
rw file 0111 SETATTR mode: .PPP
rw file 0111 SETATTR owner: .PPP
rw file 0111 SETATTR group: .PPP
rw file 0111 SETATTR size: .AAA
rw file 0111 SETATTR server times: .AAA
rw file 0111 SETATTR client time: .PPP
rw file 0200 SETATTR mode: .PPP
rw file 0200 SETATTR owner: .PPP
rw file 0200 SETATTR group: .PPP
rw file 0200 SETATTR size: .AAA
rw file 0200 SETATTR server times: .AAA
rw file 0200 SETATTR client time: .PPP
rw file 0064 SETATTR mode: .PPP
rw file 0064 SETATTR owner: .PPP
rw file 0064 SETATTR group: .PPP
rw file 0064 SETATTR size: ...A
rw file 0064 SETATTR server times: ...A
rw file 0064 SETATTR client time: .PPP
ro file 0640 READ: ...A
ro file 0640 WRITE: RRRR
ro file 0640 COMMIT: .AAA
ro file 0460 READ: ...A
ro file 0460 WRITE: RRRR
ro file 0460 COMMIT: ...A
ro file 0604 READ: .AA.
ro file 0604 WRITE: RRRR
ro file 0604 COMMIT: .AAA
ro file 0111 READ: ....
ro file 0111 WRITE: RRRR
ro file 0111 COMMIT: .AAA
ro file 0200 READ: .AAA
ro file 0200 WRITE: RRRR
ro file 0200 COMMIT: .AAA
ro file 0064 READ: ....
ro file 0064 WRITE: RRRR
ro file 0064 COMMIT: ...A
ro dir 0710 LOOKUP: ...A
ro dir 0740 LOOKUP: .AAA
ro dir 0701 LOOKUP: .AA.
ro dir 0071 LOOKUP: A...
ro dir 0470 LOOKUP: A..A
ro dir 0710 REMOVE: RRRR
ro dir 0710 RMDIR: RRRR
ro dir 0740 REMOVE: RRRR
ro dir 0740 RMDIR: RRRR
ro dir 0701 REMOVE: RRRR
ro dir 0701 RMDIR: RRRR
ro dir 0071 REMOVE: RRRR
ro dir 0071 RMDIR: RRRR
ro dir 0470 REMOVE: RRRR
ro dir 0470 RMDIR: RRRR
ro dir 1777 REMOVE: RRRR
ro dir 1777 RMDIR: RRRR
ro dir 1777 REMOVE own: RRRR
ro dir 1777 RMDIR own: RRRR
ro dir 1770 REMOVE: RRRR
ro dir 1770 RMDIR: RRRR
ro dir 1770 REMOVE own: RRRR
ro dir 1770 RMDIR own: RRRR
ro dir 0710 RENAME: RRRR
ro dir 0710 RENAME a directory out: RRRR
ro dir 0710 LINK: RRRR
ro dir 0740 RENAME: RRRR
ro dir 0740 RENAME a directory out: RRRR
ro dir 0740 LINK: RRRR
ro dir 0701 RENAME: RRRR
ro dir 0701 RENAME a directory out: RRRR
ro dir 0701 LINK: RRRR
ro dir 0071 RENAME: RRRR
ro dir 0071 RENAME a directory out: RRRR
ro dir 0071 LINK: RRRR
ro dir 0470 RENAME: RRRR
ro dir 0470 RENAME a directory out: RRRR
ro dir 0470 LINK: RRRR
ro dir 1777 RENAME: RRRR
ro dir 1777 RENAME a directory out: RRRR
ro dir 1777 RENAME own: RRRR
ro dir 1777 LINK: RRRR
ro dir 1770 RENAME: RRRR
ro dir 1770 RENAME a directory out: RRRR
ro dir 1770 RENAME own: RRRR
ro dir 1770 LINK: RRRR
ro file 0640 SETATTR mode: RRRR
ro file 0640 SETATTR owner: RRRR
ro file 0640 SETATTR group: RRRR
ro file 0640 SETATTR size: RRRR
ro file 0640 SETATTR server times: RRRR
ro file 0640 SETATTR client time: RRRR
";

    #[tokio::test]
    async fn each_caller_is_answered_by_its_class_of_the_mode() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to give the objects to another owner");
            return;
        }
        let table = table().await;
        let wrong: Vec<String> = table
            .lines()
            .zip(WRITTEN.trim_start().lines())
            .filter(|(made, written)| made != written)
            .map(|(made, written)| format!("{made}  (written: {written})"))
            .collect();
        assert!(
            wrong.is_empty() && table.lines().count() == WRITTEN.trim_start().lines().count(),
            "\n{}\n\nThe whole table now:\n{table}\n",
            wrong.join("\n")
        );
    }
}
