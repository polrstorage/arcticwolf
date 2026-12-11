//! What SETATTR puts on the wire, through the server's own entry
//! (`crate::nfs::dispatch`): the object's `wcc_data` against its
//! attributes read just before and just after the request, for a change of
//! each kind and for each refusal and failure whose attributes the design
//! settles:
//!
//! - a change made, or one that failed once attempted (a sync that
//!   failed among them): both sides from the backend's section, as nfsd
//!   v6.12 and v7.0 send them from under the inode's lock (`nfsd_setattr`,
//!   fs/nfsd/vfs.c v6.12 lines 554 and 602);
//! - a refusal by the kind, a read-only export or write permission (nfsd's
//!   `fh_verify`): the attributes judged as the attributes after, none
//!   before;
//! - a refusal by the guard, a size too large or ownership (under nfsd's
//!   lock): both sides, from the one read judged;
//! - a value the server cannot store, or a handle that reaches nothing:
//!   neither;
//! - a change that failed, answered by the trait's default body: the
//!   attributes after alone.

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, ExportConfig, Squash};
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem, NfsBackend};
    use crate::protocol::v3::nfs::{
        NfsMessage, SETATTR3args, fattr3, fhandle3, nfsstat3, nfstime3, sattr3, sattrguard3,
        set_atime, set_gid3, set_mode3, set_mtime, set_size3, set_uid3,
    };
    use crate::protocol::v3::reply::WccAttr;
    use crate::rpc::auth::Credentials;

    /// One `wcc_data`, read back.
    #[derive(Debug, Clone, PartialEq)]
    struct Wcc {
        before: Option<WccAttr>,
        after: Option<fattr3>,
    }

    /// SETATTR's reply read back: the status (after the 24-byte accepted
    /// header), then the object's `wcc_data`.
    fn answered(reply: &[u8]) -> (nfsstat3, Wcc) {
        let mut body = std::io::Cursor::new(&reply[24..]);
        let flag = |body: &mut std::io::Cursor<&[u8]>| u32::unpack(body).unwrap().0 == 1;
        let status = nfsstat3::unpack(&mut body).unwrap().0;
        let before = flag(&mut body).then(|| WccAttr {
            size: u64::unpack(&mut body).unwrap().0,
            mtime: nfstime3::unpack(&mut body).unwrap().0,
            ctime: nfstime3::unpack(&mut body).unwrap().0,
        });
        let after = flag(&mut body).then(|| fattr3::unpack(&mut body).unwrap().0);
        assert_eq!(body.position() as usize, reply.len() - 24, "nothing after");
        (status, Wcc { before, after })
    }

    /// The `wcc_attr` of what `attrs` describe.
    fn wcc(attrs: &fattr3) -> WccAttr {
        WccAttr {
            size: attrs.size,
            mtime: attrs.mtime,
            ctime: attrs.ctime,
        }
    }

    /// SETATTR3args for `handle`: `sattr`, and the guard when there is one.
    fn args(handle: &FileHandle, sattr: sattr3, guard: Option<nfstime3>) -> Vec<u8> {
        let guard = match guard {
            Some(ctime) => sattrguard3::CHECK(ctime),
            None => sattrguard3::DONT_CHECK,
        };
        let mut wire = Vec::new();
        SETATTR3args {
            object: fhandle3(handle.clone()),
            new_attributes: sattr,
            guard,
        }
        .pack(&mut wire)
        .unwrap();
        wire
    }

    fn export(name: &str, uid: u32, path: &Path, read_only: bool) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only,
            squash: Squash::None,
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path: path.to_path_buf(),
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    /// Two exports, `/data` and `/ro` (read-only), each holding a file
    /// `file` (ten bytes, 0644) and a directory `d`.
    struct Stage {
        _data: TempDir,
        _ro: TempDir,
        backend: FaultyBackend<MultiExportFilesystem>,
    }

    impl Stage {
        fn new() -> Self {
            let (data, ro) = (TempDir::new().unwrap(), TempDir::new().unwrap());
            for at in [data.path(), ro.path()] {
                std::fs::write(at.join("file"), b"0123456789").unwrap();
                std::fs::set_permissions(at.join("file"), std::fs::Permissions::from_mode(0o644))
                    .unwrap();
                std::fs::create_dir(at.join("d")).unwrap();
            }
            let exports = [
                export("/data", 1, data.path(), false),
                export("/ro", 2, ro.path(), true),
            ];
            let router = MultiExportFilesystem::build_from_config(
                &exports,
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap();
            Stage {
                _data: data,
                _ro: ro,
                backend: FaultyBackend::new(router),
            }
        }

        async fn handle(&self, export: &str, name: &str) -> FileHandle {
            let root = self.backend.inner().root_handle_for(export).unwrap();
            self.backend
                .lookup(&root, &checked_lookup(name))
                .await
                .unwrap()
        }

        async fn attributes(&self, handle: &FileHandle) -> fattr3 {
            NfsMessage::fsal_to_fattr3(&self.backend.getattr(handle).await.unwrap())
        }

        /// SETATTR of `wire` by `cred`, through the dispatcher: the object's
        /// attributes before, the answer, its attributes after.
        async fn setattr(
            &self,
            handle: &FileHandle,
            wire: &[u8],
            cred: &Credentials,
        ) -> (fattr3, (nfsstat3, Wcc), fattr3) {
            let before = self.attributes(handle).await;
            let words = [7u32, 0, 2, 100003, 3, 2, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
            let metrics = crate::metrics::Metrics::new();
            let backend: &dyn NfsBackend = &self.backend;
            let reply = crate::nfs::dispatch(&call, wire, backend, &metrics, cred)
                .await
                .unwrap();
            let after = self.attributes(handle).await;
            (before, answered(&reply), after)
        }
    }

    fn root() -> Credentials {
        Credentials::root()
    }

    /// A change of each kind, a mode, an owner, a size, the times (the
    /// client's and the server's), is answered with both sides: before the
    /// object as it was read just before the request, after as it is read
    /// just after it.
    #[tokio::test]
    async fn a_change_is_answered_with_the_object_before_and_after() {
        let s = Stage::new();
        let file = s.handle("/data", "file").await;
        let changes = [
            (
                "mode",
                sattr3 {
                    mode: set_mode3::SET_MODE(0o600),
                    ..Default::default()
                },
            ),
            (
                "owner",
                sattr3 {
                    uid: set_uid3::SET_UID(1234),
                    gid: set_gid3::SET_GID(4321),
                    ..Default::default()
                },
            ),
            (
                "size",
                sattr3 {
                    size: set_size3::SET_SIZE(3),
                    ..Default::default()
                },
            ),
            (
                "times",
                sattr3 {
                    atime: set_atime::SET_TO_SERVER_TIME,
                    mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
                        seconds: 77,
                        nseconds: 7,
                    }),
                    ..Default::default()
                },
            ),
        ];
        for (what, sattr) in changes {
            let (before, (status, answer), after) =
                s.setattr(&file, &args(&file, sattr, None), &root()).await;
            assert_eq!(status, nfsstat3::NFS3_OK, "{what}");
            let expected = Wcc {
                before: Some(wcc(&before)),
                after: Some(after),
            };
            assert_eq!(answer, expected, "{what}");
        }
        let now = s.attributes(&file).await;
        assert_eq!(
            (now.mode, now.uid, now.gid, now.size),
            (0o600, 1234, 4321, 3)
        );
        assert_eq!((now.mtime.seconds, now.mtime.nseconds), (77, 7));
    }

    /// Each refusal and failure carries what the design settles (see the
    /// module's comment), and nothing is set by a refusal.
    #[tokio::test]
    async fn each_refusal_and_failure_answers_what_it_settles() {
        let s = Stage::new();
        let file = s.handle("/data", "file").await;
        let dir = s.handle("/data", "d").await;
        let read_only = s.handle("/ro", "file").await;
        let stranger = Credentials::sys(2000, 2000);
        let mode = sattr3 {
            mode: set_mode3::SET_MODE(0o600),
            ..Default::default()
        };
        let size = |size| sattr3 {
            size: set_size3::SET_SIZE(size),
            ..Default::default()
        };
        let stale = nfstime3 {
            seconds: 9,
            nseconds: 9,
        };
        // (what, the object, the request, by whom, the status, both sides)
        let cases = [
            (
                "kind",
                &dir,
                args(&dir, size(0), None),
                root(),
                nfsstat3::NFS3ERR_ISDIR,
                false,
            ),
            (
                "read-only",
                &read_only,
                args(&read_only, mode, None),
                root(),
                nfsstat3::NFS3ERR_ROFS,
                false,
            ),
            (
                "write permission",
                &file,
                args(&file, size(0), None),
                stranger.clone(),
                nfsstat3::NFS3ERR_ACCES,
                false,
            ),
            (
                "guard",
                &file,
                args(&file, mode, Some(stale)),
                root(),
                nfsstat3::NFS3ERR_NOT_SYNC,
                true,
            ),
            (
                "too large",
                &file,
                args(&file, size(1 << 63), None),
                root(),
                nfsstat3::NFS3ERR_FBIG,
                true,
            ),
            (
                "ownership",
                &file,
                args(&file, mode, None),
                stranger.clone(),
                nfsstat3::NFS3ERR_PERM,
                true,
            ),
        ];
        for (what, handle, wire, cred, wanted, both) in cases {
            let (before, (status, answer), after) = s.setattr(handle, &wire, &cred).await;
            assert_eq!(status, wanted, "{what}");
            assert_eq!(before, after, "{what}: nothing set");
            let expected = Wcc {
                before: both.then(|| wcc(&before)),
                after: Some(before),
            };
            assert_eq!(answer, expected, "{what}");
        }

        // A value the server cannot store, and a handle that reaches
        // nothing: neither side.
        let none = sattr3 {
            uid: set_uid3::SET_UID(u32::MAX),
            ..Default::default()
        };
        let (_, (status, answer), _) = s.setattr(&file, &args(&file, none, None), &root()).await;
        assert_eq!(status, nfsstat3::NFS3ERR_INVAL);
        assert_eq!((answer.before, answer.after), (None, None));
        let gone = s.handle("/data", "d").await;
        std::fs::remove_dir(s._data.path().join("d")).unwrap();
        let wire = args(&gone, mode, None);
        let words = [7u32, 0, 2, 100003, 3, 2, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
        let metrics = crate::metrics::Metrics::new();
        let reply = crate::nfs::dispatch(&call, &wire, &s.backend, &metrics, &root())
            .await
            .unwrap();
        let (status, answer) = answered(&reply);
        assert_eq!(status, nfsstat3::NFS3ERR_STALE);
        assert_eq!((answer.before, answer.after), (None, None));

        // A change whose sync fails: its sync's status, both sides, the
        // change made in them.
        {
            use crate::fsal::durable::record;
            let _failing = record::fail_syncs_of(record::at(&s._data.path().join("file")));
            let (before, (status, answer), after) =
                s.setattr(&file, &args(&file, mode, None), &root()).await;
            assert_eq!(status, nfsstat3::NFS3ERR_IO);
            assert_eq!(after.mode, 0o600);
            let expected = Wcc {
                before: Some(wcc(&before)),
                after: Some(after),
            };
            assert_eq!(answer, expected, "a sync that failed");
        }

        // A change that failed, answered by the trait's default body:
        // the attributes after alone, nothing vouched for before.
        s.backend.fail_with(Op::Setattr, libc::EIO);
        let other = sattr3 {
            mode: set_mode3::SET_MODE(0o640),
            ..Default::default()
        };
        let (_, (status, answer), after) =
            s.setattr(&file, &args(&file, other, None), &root()).await;
        assert_eq!(status, nfsstat3::NFS3ERR_IO);
        assert_eq!(
            answer,
            Wcc {
                before: None,
                after: Some(after)
            }
        );
    }
}
