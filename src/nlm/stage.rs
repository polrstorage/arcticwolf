//! For the handlers' tests: a server with locks on, over a real export,
//! and lock calls made as a Linux client makes them (design 1.3:
//! `caller_name` the host name, `oh` "<svid>@<host name>", the state
//! number of the client's statd), sent through the dispatcher. Time is a
//! clock the test sets, and so is the grace period: no test sleeps.
//!
//! All of it is test code, in a test module (`tests/test_architecture.rs`
//! reads a file's test module as such), named from here.

#[cfg(test)]
pub(crate) use tests::*;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::clients::Client;
    use crate::config::{ExportConfig, Squash};
    use crate::fsal::faulty::FaultyBackend;
    use crate::fsal::multi_export::InProcess;
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem, NfsBackend};
    use crate::locks::{Books, Bounds, ClientName, ClientRecords, Clock, Counts, Grace};
    use crate::metrics::Metrics;
    use crate::nlm::service::LockService;
    use crate::nlm::{Call, Locks, Procedure, handle_nlm_call};
    use crate::protocol::v3::nlm::*;
    use crate::protocol::v3::rpc::RpcMessage;
    use crate::rpc::auth::Credentials;
    use crate::rpc::peer::Peer;

    /// The books' clock, in whole seconds the test sets.
    #[derive(Default)]
    pub struct TestClock(AtomicU64);

    impl Clock for TestClock {
        fn now(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    /// The grace period, on while the test says so.
    #[derive(Default)]
    pub struct TestGrace(pub AtomicBool);

    impl Grace for TestGrace {
        fn in_grace(&self, _now: Duration) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Client records that remember whom they recorded.
    #[derive(Default)]
    pub struct Recorded(pub Mutex<Vec<ClientName>>);

    #[async_trait]
    impl ClientRecords for Recorded {
        async fn record(&self, client: &ClientName) -> anyhow::Result<()> {
            self.0.lock().unwrap().push(client.clone());
            Ok(())
        }
    }

    /// How long a call may take before the test fails: none waits.
    const DEADLINE: Duration = Duration::from_secs(10);

    /// A host: its address and its name, as its lockd sends them.
    #[derive(Clone, Copy)]
    pub struct Host {
        pub address: &'static str,
        pub name: &'static str,
    }

    pub const A: Host = Host {
        address: "192.0.2.10",
        name: "client-a",
    };
    pub const B: Host = Host {
        address: "192.0.2.11",
        name: "client-b",
    };

    /// A lock owner of a host: a process, as Linux numbers them (`svid`).
    #[derive(Clone, Copy)]
    pub struct Who {
        pub host: Host,
        pub svid: i32,
        /// The uid the process locks as (AUTH_SYS).
        pub uid: u32,
    }

    impl Host {
        pub fn process(self, svid: i32) -> Who {
            Who {
                host: self,
                svid,
                uid: 1000,
            }
        }
    }

    impl Who {
        pub fn as_uid(self, uid: u32) -> Who {
            Who { uid, ..self }
        }

        fn peer(self) -> Peer {
            Peer::new(SocketAddr::new(self.host.address.parse().unwrap(), 801))
        }

        fn cred(self) -> Credentials {
            Credentials::Sys {
                uid: self.uid,
                gid: self.uid,
                gids: Vec::new(),
            }
        }

        /// The `nlm4_lock` of bytes `offset` to `offset + length` of `fh`.
        pub fn alock(self, fh: &FileHandle, offset: u64, length: u64) -> nlm4_lock {
            nlm4_lock {
                caller_name: lm_name(self.host.name.as_bytes().to_vec()),
                fh: netobj(fh.clone()),
                oh: netobj(format!("{}@{}", self.svid, self.host.name).into_bytes()),
                svid: self.svid,
                l_offset: offset,
                l_len: length,
            }
        }
    }

    /// A LOCK's flags and state, as a Linux client sends them.
    #[derive(Clone, Copy)]
    pub struct Asking {
        pub exclusive: bool,
        pub block: bool,
        pub reclaim: bool,
        pub state: i32,
    }

    /// `F_SETLK` of a write lock, state 3 (measured).
    pub const WRITE: Asking = Asking {
        exclusive: true,
        block: false,
        reclaim: false,
        state: 3,
    };

    /// `F_SETLK` of a read lock.
    pub const READ: Asking = Asking {
        exclusive: false,
        ..WRITE
    };

    /// `F_SETLKW` of a write lock.
    pub const WAIT: Asking = Asking {
        block: true,
        ..WRITE
    };

    /// A reclaim of a write lock: `reclaim` set and state 0
    /// (`nlmclnt_reclaim`).
    pub const RECLAIM: Asking = Asking {
        reclaim: true,
        state: 0,
        ..WRITE
    };

    /// A server with locks on over one export, and what it is made of.
    pub struct Stage {
        pub export: TempDir,
        /// The export's backend, as a caller in the process reaches it,
        /// whose calls a test can fail or hold.
        pub backend: Arc<FaultyBackend<InProcess>>,
        pub books: Arc<Books>,
        pub clock: Arc<TestClock>,
        pub grace: Arc<TestGrace>,
        pub locks: Locks,
        pub metrics: Metrics,
    }

    impl Stage {
        /// An export with squash "none", writable.
        pub fn new() -> Self {
            Self::of(false, Squash::None)
        }

        pub fn of(read_only: bool, squash: Squash) -> Self {
            Self::with(read_only, squash, Bounds::default())
        }

        pub fn with(read_only: bool, squash: Squash, bounds: Bounds) -> Self {
            let export = TempDir::new().unwrap();
            std::fs::set_permissions(export.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let config = ExportConfig {
                read_only,
                squash,
                ..ExportConfig::local("/data", 1, export.path())
            };
            let key = crate::fsal::HandleKey::for_test();
            let backend = MultiExportFilesystem::build_from_config(&[config], key)
                .unwrap()
                .serving(Client::IN_PROCESS);
            let backend = Arc::new(FaultyBackend::new(backend));
            let (clock, grace) = (
                Arc::new(TestClock::default()),
                Arc::new(TestGrace::default()),
            );
            let books = Books::new(
                bounds,
                clock.clone(),
                grace.clone(),
                Arc::new(Recorded::default()),
            );
            let service = Arc::new(LockService::new(books.clone()));
            let locks = Locks::On(service);
            Stage {
                export,
                backend,
                books,
                clock,
                grace,
                locks,
                metrics: Metrics::new(),
            }
        }

        /// The lock service the stage's calls are decided by.
        pub fn service(&self) -> Arc<LockService> {
            match &self.locks {
                Locks::On(service) => service.clone(),
                Locks::Off => unreachable!("a stage has locks on"),
            }
        }

        pub fn path(&self, name: &str) -> PathBuf {
            self.export.path().join(name)
        }

        /// A regular file at `name`, owned by `uid`, of mode `mode`: its
        /// handle.
        pub async fn file(&self, name: &str, uid: u32, mode: u32) -> FileHandle {
            let path = self.path(name);
            std::fs::write(&path, b"data").unwrap();
            std::os::unix::fs::chown(&path, Some(uid), Some(uid)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            self.handle(name).await
        }

        /// The handle of `name`, below the export's root.
        pub async fn handle(&self, name: &str) -> FileHandle {
            let root = self.backend.root_handle_for("/data").unwrap();
            self.backend
                .lookup(&root, &checked_lookup(name))
                .await
                .unwrap()
        }

        /// The export's root, a directory.
        pub fn root(&self) -> FileHandle {
            self.backend.root_handle_for("/data").unwrap()
        }

        /// The clock at `seconds`.
        pub fn at(&self, seconds: u64) {
            self.clock.0.store(seconds, Ordering::SeqCst);
        }

        pub fn in_grace(&self, on: bool) {
            self.grace.0.store(on, Ordering::SeqCst);
        }

        pub fn counts(&self) -> Counts {
            self.books.counts()
        }

        /// `procedure` with `args`, by `who`, through the dispatcher: the
        /// reply after its accepted header (six words), checked.
        pub async fn send(
            &self,
            procedure: Procedure,
            args: impl Pack<Vec<u8>>,
            who: Who,
        ) -> Vec<u8> {
            self.send_to(self.backend.as_ref(), procedure, args, who)
                .await
        }

        /// The export as a caller at `client` reaches it: what the server
        /// hands the dispatcher for a call from there.
        pub fn reached_from(&self, client: Client) -> impl NfsBackend + '_ {
            self.backend.inner().router().for_client(client)
        }

        /// As [`send`](Self::send), the export reached as `backend` has it.
        pub async fn send_to(
            &self,
            backend: &dyn NfsBackend,
            procedure: Procedure,
            args: impl Pack<Vec<u8>>,
            who: Who,
        ) -> Vec<u8> {
            let mut wire = Vec::new();
            args.pack(&mut wire).unwrap();
            let mut header = Vec::new();
            for word in [
                9u32,
                0,
                2,
                crate::nlm::NLM_PROGRAM,
                crate::nlm::NLM_V4,
                procedure as u32,
                0,
                0,
                0,
                0,
            ] {
                header.extend_from_slice(&word.to_be_bytes());
            }
            let msg = RpcMessage::deserialize_call(&header).unwrap();
            let cred = who.cred();
            let asked = Call {
                msg: &msg,
                cred: &cred,
                peer: who.peer(),
            };
            let reply =
                handle_nlm_call(procedure, asked, &wire, backend, &self.locks, &self.metrics);
            let reply = tokio::time::timeout(DEADLINE, reply)
                .await
                .expect("past the test's deadline")
                .expect("a reply");
            assert_eq!(
                reply[..24],
                [
                    0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                ]
            );
            reply[24..].to_vec()
        }

        /// LOCK of `offset`, `length` of `fh` by `who`, as `asking` says.
        pub async fn lock(
            &self,
            who: Who,
            fh: &FileHandle,
            (offset, length): (u64, u64),
            asking: Asking,
        ) -> nlm4_stats {
            let args = nlm4_lockargs {
                cookie: netobj(vec![1, 2, 3, 4]),
                block: asking.block,
                exclusive: asking.exclusive,
                alock: who.alock(fh, offset, length),
                reclaim: asking.reclaim,
                state: asking.state,
            };
            let reply = self.send(Procedure::Lock, args, who).await;
            res(&reply)
        }

        /// TEST of `offset`, `length` of `fh` by `who`.
        pub async fn test(
            &self,
            who: Who,
            fh: &FileHandle,
            (offset, length): (u64, u64),
            exclusive: bool,
        ) -> nlm4_testrply {
            let args = nlm4_testargs {
                cookie: netobj(vec![1, 2, 3, 4]),
                exclusive,
                alock: who.alock(fh, offset, length),
            };
            let reply = self.send(Procedure::Test, args, who).await;
            let (answer, _) = nlm4_testres::unpack(&mut std::io::Cursor::new(&reply[..])).unwrap();
            assert_eq!(answer.cookie, netobj(vec![1, 2, 3, 4]));
            answer.test_stat
        }

        /// CANCEL of `offset`, `length` of `fh` by `who`.
        pub async fn cancel(
            &self,
            who: Who,
            fh: &FileHandle,
            (offset, length): (u64, u64),
            exclusive: bool,
        ) -> nlm4_stats {
            let args = nlm4_cancargs {
                cookie: netobj(vec![1, 2, 3, 4]),
                block: true,
                exclusive,
                alock: who.alock(fh, offset, length),
            };
            res(&self.send(Procedure::Cancel, args, who).await)
        }

        /// UNLOCK of `offset`, `length` of `fh` by `who`.
        pub async fn unlock(
            &self,
            who: Who,
            fh: &FileHandle,
            (offset, length): (u64, u64),
        ) -> nlm4_stats {
            let args = nlm4_unlockargs {
                cookie: netobj(vec![1, 2, 3, 4]),
                alock: who.alock(fh, offset, length),
            };
            res(&self.send(Procedure::Unlock, args, who).await)
        }
    }

    /// The status of an `nlm4_res`, its cookie checked.
    fn res(reply: &[u8]) -> nlm4_stats {
        let (answer, _) = nlm4_res::unpack(&mut std::io::Cursor::new(reply)).unwrap();
        assert_eq!(answer.cookie, netobj(vec![1, 2, 3, 4]));
        answer.stat.stat
    }

    /// The whole file.
    pub const ALL: (u64, u64) = (0, 0);
}
