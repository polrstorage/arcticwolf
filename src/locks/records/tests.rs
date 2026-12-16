//! The records' tests, on the test's own state directory, with the books
//! a start on it makes (`super::super::restart`). Time is the books'
//! clock, which the tests move; a test that waits has a deadline.
//!
//! In a test module of its own: `tests/test_architecture.rs` reads a
//! file's test module as test code, and these name files.

#[cfg(test)]
mod cases {
    use std::collections::HashSet;
    use std::sync::atomic::AtomicU64;

    use super::super::*;
    use crate::fsal::locks::memory::MemoryArbiter;
    use crate::fsal::locks::{LockKey, LockObject, Mode, Range};
    use crate::fsal::state::{Record, Step};
    use crate::locks::restart::{Restarted, restart};
    use crate::locks::{Bounds, Epoch, Outcome, Owner, Request};

    #[derive(Default)]
    struct TestClock(AtomicU64);

    impl Clock for TestClock {
        fn now(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    const DEADLINE: Duration = Duration::from_secs(10);

    async fn within<T>(call: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(DEADLINE, call)
            .await
            .expect("past the test's deadline")
    }

    fn shown(client: &ClientName) -> String {
        format!("{:?}", String::from_utf8_lossy(client.bytes()))
    }

    fn client(name: &str) -> ClientName {
        ClientName::new(Front::Nlm, name.as_bytes()).unwrap()
    }

    struct World {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        clock: Arc<TestClock>,
        started: Restarted,
        arbiter: Arc<MemoryArbiter>,
    }

    impl World {
        fn new(bounds: Bounds) -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().to_path_buf();
            let clock = Arc::new(TestClock::default());
            let opened = StateDir::open(&path).unwrap();
            let started = restart(opened, bounds, clock.clone(), shown);
            Self {
                _dir: dir,
                path,
                clock,
                started,
                arbiter: Arc::new(MemoryArbiter::default()),
            }
        }

        fn records(&self) -> &Arc<DurableRecords> {
            &self.started.records
        }

        fn at(&self, seconds: u64) {
            self.clock.0.store(seconds, Ordering::SeqCst);
        }

        fn on_disk(&self) -> HashSet<String> {
            on_disk(&self.path)
        }

        fn file_of(name: &str) -> String {
            record_of(&client(name)).file_name()
        }

        /// A lock of the whole of object `n` by `name`'s owner 1.
        async fn lock(&self, name: &str, n: u8, reclaim: bool) -> Outcome {
            let request = Request {
                object: LockObject {
                    key: LockKey::new("test", &[n]),
                    arbiter: self.arbiter.clone(),
                },
                owner: Owner::new(client(name), &[1]).unwrap(),
                epoch: Epoch(1),
                range: Range::WHOLE,
                mode: Mode::Exclusive,
                blocking: false,
                reclaim,
            };
            within(self.started.books.lock(request)).await
        }

        async fn unlock(&self, name: &str, n: u8) {
            let object = LockObject {
                key: LockKey::new("test", &[n]),
                arbiter: self.arbiter.clone(),
            };
            let owner = Owner::new(client(name), &[1]).unwrap();
            within(self.started.books.unlock(&object, &owner, Range::WHOLE)).await;
        }

        /// Counts the records written from now on.
        fn count_writes(&self) -> Arc<AtomicUsize> {
            let writes = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&writes);
            self.records().store.hook(Some(Box::new(move |step| {
                if step == Step::Written {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            })));
            writes
        }
    }

    /// A client's first lock writes its record; every later one, and its
    /// lock of another object, writes nothing.
    #[tokio::test]
    async fn a_later_lock_costs_no_sync() {
        let w = World::new(Bounds::default());
        let writes = w.count_writes();
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("a")]));
        w.unlock("a", 0).await;
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(w.lock("a", 1, false).await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert_eq!(w.lock("b", 2, false).await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 2);
    }

    /// Forgotten only once it has held nothing and asked for nothing for 300
    /// s: not while it holds a lock, not at 299 s; at 300 s its record goes,
    /// and its next lock writes it again.
    #[tokio::test]
    async fn forgotten_only_after_holding_nothing_for_300_s() {
        let w = World::new(Bounds::default());
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        w.at(1000);
        assert_eq!(
            within(w.records().sweep(w.clock.now())).await,
            0,
            "holds a lock"
        );
        w.at(1200);
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted, "asks again");
        w.unlock("a", 0).await;
        assert_eq!(w.records().count(), 1);
        w.at(1499);
        assert_eq!(within(w.records().sweep(w.clock.now())).await, 0, "299 s");
        w.at(1500);
        assert_eq!(within(w.records().sweep(w.clock.now())).await, 1, "300 s");
        assert!(w.on_disk().is_empty());
        assert_eq!(w.records().count(), 0);
        let writes = w.count_writes();
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1, "recorded anew");
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("a")]));
    }

    /// The sweep decides to forget a client, and before it removes the
    /// record the same client asks for a lock: that ask waits for the forget
    /// and then writes its record anew, so that once it is granted the
    /// record is there.
    #[tokio::test]
    async fn a_forget_never_wins_against_the_same_clients_new_record() {
        let w = World::new(Bounds::default());
        let records = Arc::clone(w.records());
        let a = client("a");
        within(records.record(&a)).await.unwrap();
        w.at(FORGET_AFTER.as_secs());
        let late: Arc<Mutex<Option<tokio::task::JoinHandle<anyhow::Result<Recorded>>>>> =
            Arc::default();
        let (asking, entered) = (Arc::clone(&records), Arc::clone(&late));
        let old = unpoisoned(&records.clients).get(&a).cloned().unwrap();
        records.between(Box::new(move || {
            Box::pin(async move {
                let late_client = a.clone();
                let task = tokio::spawn(async move { asking.record(&late_client).await });
                // On until the late ask waits on the entry, or has ended.
                within(async {
                    while !(task.is_finished() || old.guards.load(Ordering::SeqCst) == 1) {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                *unpoisoned(&entered) = Some(task);
            })
        }));
        assert_eq!(within(records.sweep(w.clock.now())).await, 1);
        let task = unpoisoned(&late).take().expect("the late ask");
        let _recorded = within(task).await.unwrap().unwrap();
        assert_eq!(
            w.on_disk(),
            HashSet::from([World::file_of("a")]),
            "the late ask's record"
        );
        assert_eq!(records.guards(&client("a")), 1);
    }

    /// A lock asked while the sweep runs: its record is written and the
    /// arbiter is being asked, so the books do not know the client yet.
    /// The record is not forgotten: the lock about to be granted rests on
    /// it (what `record` answers is held until the books have the lock).
    #[tokio::test]
    async fn a_record_is_not_forgotten_while_its_lock_is_asked() {
        let w = World::new(Bounds::default());
        let gated = Arc::new(crate::locks::double::Foreign::new());
        gated.gated.store(true, Ordering::SeqCst);
        let request = Request {
            object: LockObject {
                key: LockKey::new("test", &[9]),
                arbiter: gated.clone(),
            },
            owner: Owner::new(client("a"), &[1]).unwrap(),
            epoch: Epoch(1),
            range: Range::WHOLE,
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
        };
        let books = Arc::clone(&w.started.books);
        let asked = tokio::spawn(async move { books.lock(request).await });
        within(gated.entered.notified()).await;
        assert!(!w.started.books.knows(&client("a")));
        w.at(FORGET_AFTER.as_secs());
        assert_eq!(within(w.records().sweep(w.clock.now())).await, 0);
        gated.gated.store(false, Ordering::SeqCst);
        gated.gate.add_permits(1);
        assert_eq!(within(asked).await.unwrap(), Outcome::Granted);
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("a")]));
    }

    /// The sweep asks for the guards first and the books second: a
    /// request held in the arbiter with its guard, let finish between the
    /// two questions (its lock noted, its guard given back), is seen by
    /// the books at the second, and its record stays. Asked the other way
    /// round, the books do not know it yet and the guard is gone by then.
    #[tokio::test]
    async fn a_lock_noted_between_the_sweeps_questions_keeps_its_record() {
        let w = World::new(Bounds::default());
        let gated = Arc::new(crate::locks::double::Foreign::new());
        gated.gated.store(true, Ordering::SeqCst);
        let request = Request {
            object: LockObject {
                key: LockKey::new("test", &[9]),
                arbiter: gated.clone(),
            },
            owner: Owner::new(client("a"), &[1]).unwrap(),
            epoch: Epoch(1),
            range: Range::WHOLE,
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
        };
        let books = Arc::clone(&w.started.books);
        let asked = tokio::spawn(async move { books.lock(request).await });
        within(gated.entered.notified()).await;
        let (opened, records) = (gated.clone(), Arc::clone(w.records()));
        let books = Arc::clone(&w.started.books);
        w.records().between_questions(Box::new(move || {
            Box::pin(async move {
                opened.gated.store(false, Ordering::SeqCst);
                opened.gate.add_permits(1);
                within(async {
                    while !(books.knows(&client("a")) && records.guards(&client("a")) == 0) {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
            })
        }));
        w.at(FORGET_AFTER.as_secs());
        assert_eq!(within(w.records().sweep(w.clock.now())).await, 0);
        if gated.gated.swap(false, Ordering::SeqCst) {
            gated.gate.add_permits(1);
        }
        assert_eq!(within(asked).await.unwrap(), Outcome::Granted);
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("a")]));
    }

    /// A client recorded before the start holds nothing until it reclaims:
    /// it is kept through the grace period, even by a full table's sweep,
    /// and forgotten 300 s after the start if it never comes back.
    #[tokio::test]
    async fn loaded_clients_are_kept_through_the_grace() {
        let w = World::new(Bounds::default());
        within(w.records().record(&client("a"))).await.unwrap();
        let World {
            _dir,
            path,
            clock,
            started,
            ..
        } = w;
        drop(started);
        let bounds = Bounds {
            clients: 1,
            ..Bounds::default()
        };
        let opened = StateDir::open(&path).unwrap();
        let started = restart(opened, bounds, clock.clone(), shown);
        let w = Later { path, clock };
        assert_eq!(started.clients, vec![client("a")]);
        assert!(started.books.in_grace());
        let records = &started.records;
        let refused = within(records.record(&client("b"))).await;
        assert!(refused.is_err(), "the table is full and a is kept");
        w.at(100);
        assert!(!started.books.in_grace());
        assert_eq!(within(records.sweep(w.clock.now())).await, 0, "100 s");
        w.at(300);
        assert_eq!(within(records.sweep(w.clock.now())).await, 1);
        within(records.record(&client("b"))).await.unwrap();
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("b")]));
        drop(_dir);
    }

    /// What a test keeps of a [`World`] once its books are dropped.
    struct Later {
        path: std::path::PathBuf,
        clock: Arc<TestClock>,
    }

    impl Later {
        fn at(&self, seconds: u64) {
            self.clock.0.store(seconds, Ordering::SeqCst);
        }

        fn on_disk(&self) -> HashSet<String> {
            on_disk(&self.path)
        }
    }

    fn on_disk(path: &std::path::Path) -> HashSet<String> {
        std::fs::read_dir(path.join("clients"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// A full table makes room by forgetting a client that holds nothing,
    /// however recently it asked; one that holds a lock is kept, and the new
    /// client refused.
    #[tokio::test]
    async fn a_full_table_forgets_a_client_that_holds_nothing() {
        let w = World::new(Bounds {
            clients: 1,
            ..Bounds::default()
        });
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(w.lock("b", 1, false).await, Outcome::NoResources);
        w.unlock("a", 0).await;
        assert_eq!(w.lock("b", 1, false).await, Outcome::Granted);
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("b")]));
    }

    /// A record that could not be written is refused, the client holds
    /// nothing, and its next lock writes it.
    #[tokio::test]
    async fn a_failed_write_is_no_resources_and_the_next_lock_writes_it() {
        let w = World::new(Bounds::default());
        w.records().store.hook(Some(Box::new(|step| match step {
            Step::DirSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert_eq!(w.lock("a", 0, false).await, Outcome::NoResources);
        assert_eq!(w.started.books.counts().locks, 0);
        assert!(!w.started.books.knows(&client("a")));
        w.records().store.hook(None);
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(w.on_disk(), HashSet::from([World::file_of("a")]));
    }

    /// The records' bytes are a client's front and name, and back; a kind
    /// this server does not know is no client.
    #[test]
    fn a_record_is_its_client_and_back() {
        for client in [
            client("a"),
            ClientName::new(Front::Nfs4, b"owner\x00id").unwrap(),
        ] {
            assert_eq!(client_of(&record_of(&client)), Some(client.clone()));
        }
        let unknown = Record {
            kind: 9,
            name: b"x".to_vec(),
            extra: Vec::new(),
        };
        assert_eq!(client_of(&unknown), None);
    }
}
