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
    use crate::fsal::state::{NotRecorded, Record, Step};
    use crate::locks::offers::{CannotTell, Ticket};
    use crate::locks::restart::{Restarted, restart};
    use crate::locks::{Bounds, Epoch, File, Outcome, Owner, Request};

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

    /// The contact `name`: a server address, as the front end gives it.
    fn at(name: &str) -> Contact {
        Contact::new(name.as_bytes()).unwrap()
    }

    /// A probe that remembers what it was asked, and fails for the
    /// contacts it is told to.
    #[derive(Default)]
    struct Probed {
        asked: Mutex<Vec<(ClientName, Contact)>>,
        silent: Mutex<HashSet<Contact>>,
        /// The contacts it says are no longer the server's.
        gone: Mutex<HashSet<Contact>>,
    }

    impl Probed {
        fn asked(&self) -> Vec<Contact> {
            unpoisoned(&self.asked)
                .iter()
                .map(|(_, contact)| contact.clone())
                .collect()
        }

        fn silence(&self, contact: &Contact) {
            unpoisoned(&self.silent).insert(contact.clone());
        }
    }

    #[async_trait]
    impl Probe for Probed {
        async fn probe(&self, client: &ClientName, contact: &Contact) -> Result<(), String> {
            unpoisoned(&self.asked).push((client.clone(), contact.clone()));
            if unpoisoned(&self.silent).contains(contact) {
                return Err("silent".into());
            }
            Ok(())
        }

        fn gone(&self, recorded: &[Contact]) -> Vec<bool> {
            let gone = unpoisoned(&self.gone);
            recorded
                .iter()
                .map(|contact| gone.contains(contact))
                .collect()
        }
    }

    struct World {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        clock: Arc<TestClock>,
        started: Restarted,
        arbiter: Arc<MemoryArbiter>,
        probed: Arc<Probed>,
    }

    impl World {
        fn new(bounds: Bounds) -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().to_path_buf();
            let clock = Arc::new(TestClock::default());
            let opened = StateDir::open(&path).unwrap();
            let probed = Arc::new(Probed::default());
            let started = restart(
                opened,
                bounds,
                clock.clone(),
                shown,
                probed.clone(),
                Arc::new(CannotTell),
            );
            Self {
                _dir: dir,
                path,
                clock,
                started,
                arbiter: Arc::new(MemoryArbiter::default()),
                probed,
            }
        }

        /// The clients a start on this directory would find now, and their
        /// contacts, read from stable storage.
        fn read_back(&self) -> Vec<(ClientName, Vec<Contact>)> {
            std::fs::read_dir(self.path.join("clients"))
                .unwrap()
                .map(|entry| {
                    let bytes = std::fs::read(entry.unwrap().path()).unwrap();
                    let record = Record::decoded(&bytes).unwrap();
                    (client_of(&record).unwrap(), contacts_of(&record).unwrap())
                })
                .collect()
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

        /// A lock of the whole of object `n` by `name`'s owner 1, reaching
        /// the server at "s1".
        async fn lock(&self, name: &str, n: u8, reclaim: bool) -> Outcome {
            self.lock_at(name, n, reclaim, "s1").await
        }

        /// [`World::lock`], reaching the server at `contact`.
        async fn lock_at(&self, name: &str, n: u8, reclaim: bool, contact: &str) -> Outcome {
            self.lock_in(1, name, n, reclaim, contact).await
        }

        /// [`World::lock_at`], in `epoch`.
        async fn lock_in(
            &self,
            epoch: u64,
            name: &str,
            n: u8,
            reclaim: bool,
            contact: &str,
        ) -> Outcome {
            let request = Request {
                object: LockObject {
                    key: LockKey::new("test", &[n]),
                    arbiter: self.arbiter.clone(),
                },
                file: File {
                    export: 1,
                    fileid: u64::from(n),
                },
                owner: Owner::new(client(name), &[1]).unwrap(),
                epoch: Epoch(epoch),
                range: Range::WHOLE,
                mode: Mode::Exclusive,
                blocking: false,
                reclaim,
                contact: at(contact),
                ticket: Ticket::empty(),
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
            self.records().store().hook(Some(Box::new(move |step| {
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

    /// The epoch `name`'s record has on stable storage.
    fn epoch_of(w: &World, name: &str) -> u64 {
        let file = w.path.join("clients").join(World::file_of(name));
        Record::decoded(&std::fs::read(file).unwrap())
            .unwrap()
            .epoch
    }

    /// A lock in a higher epoch writes the record once, probing nothing;
    /// one in a lower epoch, or in 0, writes nothing, and a new contact
    /// then keeps the higher.
    #[tokio::test]
    async fn a_higher_epoch_is_written_once_and_a_lower_never() {
        let w = World::new(Bounds::default());
        let writes = w.count_writes();
        for (n, (epoch, contact, written, kept)) in (0..).zip([
            (5, "s1", 1, 5),
            (7, "s1", 2, 7),
            (7, "s1", 2, 7),
            (5, "s1", 2, 7),
            (0, "s1", 2, 7),
            (5, "s2", 3, 7),
        ]) {
            let locked = w.lock_in(epoch, "a", n, false, contact).await;
            assert_eq!(locked, Outcome::Granted);
            assert_eq!(writes.load(Ordering::SeqCst), written, "lock {n}");
            assert_eq!(epoch_of(&w, "a"), kept, "lock {n}");
        }
        assert_eq!(w.probed.asked(), [at("s1"), at("s2")]);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1"), at("s2")])]);
    }

    /// A higher epoch whose write fails after its rename, the disk having
    /// it already: nothing is granted in it, and the next lock in it
    /// writes again before it is granted.
    #[tokio::test]
    async fn a_failed_epoch_write_is_written_again() {
        let w = World::new(Bounds::default());
        let first = w.lock_in(5, "a", 0, false, "s1").await;
        assert_eq!(first, Outcome::Granted);
        w.records().store().hook(Some(Box::new(|step| match step {
            Step::DirSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        let failed = w.lock_in(7, "a", 1, false, "s1").await;
        assert_eq!(failed, Outcome::NoResources);
        assert_eq!((epoch_of(&w, "a"), w.started.books.counts().locks), (7, 1));
        let writes = w.count_writes();
        let again = w.lock_in(7, "a", 1, false, "s1").await;
        assert_eq!(again, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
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
        within(records.record(&a, &at("s1"), Epoch(1)))
            .await
            .unwrap();
        w.at(FORGET_AFTER.as_secs());
        let late: Arc<Mutex<Option<tokio::task::JoinHandle<Result<Recorded, NotRecorded>>>>> =
            Arc::default();
        let (asking, entered) = (Arc::clone(&records), Arc::clone(&late));
        let old = unpoisoned(&records.clients).get(&a).cloned().unwrap();
        records.between(Box::new(move || {
            Box::pin(async move {
                let late_client = a.clone();
                let task =
                    tokio::spawn(
                        async move { asking.record(&late_client, &at("s1"), Epoch(1)).await },
                    );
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
            file: File {
                export: 1,
                fileid: 9,
            },
            owner: Owner::new(client("a"), &[1]).unwrap(),
            epoch: Epoch(1),
            range: Range::WHOLE,
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
            contact: at("s1"),
            ticket: Ticket::empty(),
        };
        let books = Arc::clone(&w.started.books);
        let asked = tokio::spawn(async move { books.lock(request).await });
        within(gated.entered.notified()).await;
        assert!(!w.started.books.knows(&client("a")));
        w.at(FORGET_AFTER.as_secs());
        assert_eq!(within(w.records().sweep(w.clock.now())).await, 0);
        // Nor by an operator who clears the client meanwhile.
        let forgotten = within(w.records().forget(&client("a"))).await;
        assert_eq!(forgotten, Forgotten::InUse);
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
            file: File {
                export: 1,
                fileid: 9,
            },
            owner: Owner::new(client("a"), &[1]).unwrap(),
            epoch: Epoch(1),
            range: Range::WHOLE,
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
            contact: at("s1"),
            ticket: Ticket::empty(),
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
        within(w.records().record(&client("a"), &at("s1"), Epoch(1)))
            .await
            .unwrap();
        let World {
            _dir,
            path,
            clock,
            started,
            probed,
            ..
        } = w;
        drop(started);
        let bounds = Bounds {
            clients: 1,
            ..Bounds::default()
        };
        let opened = StateDir::open(&path).unwrap();
        let started = restart(
            opened,
            bounds,
            clock.clone(),
            shown,
            probed,
            Arc::new(CannotTell),
        );
        let w = Later { path, clock };
        let recalled = crate::locks::restart::Recalled {
            client: client("a"),
            contacts: vec![at("s1")],
            epoch: Epoch(1),
        };
        assert_eq!(started.clients, vec![recalled]);
        assert!(started.books.in_grace());
        let records = &started.records;
        let refused = within(records.record(&client("b"), &at("s1"), Epoch(1))).await;
        assert!(refused.is_err(), "the table is full and a is kept");
        w.at(100);
        assert!(!started.books.in_grace());
        assert_eq!(within(records.sweep(w.clock.now())).await, 0, "100 s");
        w.at(300);
        assert_eq!(within(records.sweep(w.clock.now())).await, 1);
        within(records.record(&client("b"), &at("s1"), Epoch(1)))
            .await
            .unwrap();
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
        w.records().store().hook(Some(Box::new(|step| match step {
            Step::DirSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert_eq!(w.lock("a", 0, false).await, Outcome::NoResources);
        assert_eq!(w.started.books.counts().locks, 0);
        assert!(!w.started.books.knows(&client("a")));
        w.records().store().hook(None);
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
            epoch: 0,
            name: b"x".to_vec(),
            extra: Vec::new(),
        };
        assert_eq!(client_of(&unknown), None);
        let four = [at("s1"), at(""), at(&"x".repeat(32)), at("s4")];
        let record = record_with(&client("a"), &four, Epoch(5));
        assert_eq!(record.epoch, 5);
        assert_eq!(record.file_name(), record_of(&client("a")).file_name());
        assert_eq!(contacts_of(&record), Some(four.to_vec()));
        let five = [four.as_slice(), &[at("s5")]].concat();
        assert_eq!(
            contacts_of(&record_with(&client("a"), &five, Epoch(5))),
            None
        );
        for extra in [vec![2, b'x'], vec![33; 34]] {
            let torn = Record {
                extra,
                ..record.clone()
            };
            assert_eq!(contacts_of(&torn), None, "{:?}", torn.extra);
        }
    }

    /// A client's first lock is probed at its contact, and refused with
    /// nothing written when the probe fails (D1); answered, the record is
    /// written once, and the client's later locks there probe nothing.
    #[tokio::test]
    async fn a_first_lock_is_probed_and_an_unreachable_one_writes_nothing() {
        let w = World::new(Bounds::default());
        let writes = w.count_writes();
        w.probed.silence(&at("s1"));
        assert_eq!(w.lock("a", 0, false).await, Outcome::NoResources);
        assert_eq!(w.lock("a", 0, false).await, Outcome::NoResources);
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        assert!(w.on_disk().is_empty());
        assert!(!w.started.books.knows(&client("a")));
        unpoisoned(&w.probed.silent).clear();
        assert_eq!(w.lock("a", 0, false).await, Outcome::Granted);
        assert_eq!(w.lock("a", 1, false).await, Outcome::Granted);
        assert_eq!(w.probed.asked(), vec![at("s1"); 3]);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1")])]);
    }

    /// Change C: a known client that reaches the server at a new address
    /// is probed there and its record rewritten, naming both, before that
    /// lock is granted; one that does not answer there is refused and its
    /// record left as it was, its locks at the first address untouched.
    #[tokio::test]
    async fn a_new_address_is_probed_and_recorded_before_its_lock() {
        let w = World::new(Bounds::default());
        assert_eq!(w.lock_at("a", 0, false, "s1").await, Outcome::Granted);
        w.probed.silence(&at("s2"));
        assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::NoResources);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1")])]);
        assert_eq!(w.lock_at("a", 2, false, "s1").await, Outcome::Granted);
        unpoisoned(&w.probed.silent).clear();
        let writes = w.count_writes();
        assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1"), at("s2")])]);
        assert_eq!(w.lock_at("a", 3, false, "s2").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1, "known at s2 now");
        assert_eq!(w.probed.asked(), [at("s1"), at("s2"), at("s2")]);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The log says a client's first record once, then each address more,
    /// and the addresses left out when some are.
    fn the_log_says_a_first_record_and_an_address_more(alone) {
        let logged = alone.capture();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let w = World::new(Bounds::default());
            assert_eq!(w.lock_at("a", 0, false, "s1").await, Outcome::Granted);
            assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::Granted);
            unpoisoned(&w.probed.gone).insert(at("s1"));
            assert_eq!(w.lock_at("a", 2, false, "s3").await, Outcome::Granted);
        });
        let first = "recorded, so that its locks can be reclaimed";
        assert_eq!(logged.lines(first).len(), 1);
        // s2, then s3 with s1 left out: two addresses each time.
        let more = "recorded at a server address more (2 now)";
        assert_eq!(logged.lines(more).len(), 2);
        let left_out = "1 server address(es) left out of its record: no longer";
        assert_eq!(logged.lines("left out").len(), 1);
        assert_eq!(logged.lines(left_out).len(), 1);
    }
    }

    /// Change C: a record whose rewrite fails is left as it was, and the
    /// lock at the new address is refused; the next one writes it.
    #[tokio::test]
    async fn a_failed_rewrite_refuses_the_new_address() {
        let w = World::new(Bounds::default());
        assert_eq!(w.lock_at("a", 0, false, "s1").await, Outcome::Granted);
        w.records().store().hook(Some(Box::new(|step| match step {
            Step::DirSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::NoResources);
        // Only a contact added: s1 stays in memory, and costs no write.
        let writes = w.count_writes();
        assert_eq!(w.lock_at("a", 3, false, "s1").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        w.records().store().hook(None);
        assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::Granted);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1"), at("s2")])]);
    }

    /// Change C: four addresses are kept; a lock at a fifth is refused,
    /// unprobed, and none of the four is dropped for it.
    #[tokio::test]
    async fn a_fifth_address_is_refused_never_dropped() {
        let w = World::new(Bounds::default());
        let four = ["s1", "s2", "s3", "s4"];
        for (n, contact) in (0..).zip(four) {
            assert_eq!(w.lock_at("a", n, false, contact).await, Outcome::Granted);
        }
        assert_eq!(w.lock_at("a", 9, false, "s5").await, Outcome::NoResources);
        assert_eq!(w.probed.asked().len(), 4, "the fifth is not probed");
        let kept: Vec<Contact> = four.iter().map(|contact| at(contact)).collect();
        assert_eq!(w.read_back(), vec![(client("a"), kept)]);
        assert_eq!(w.lock_at("a", 9, false, "s4").await, Outcome::Granted);
    }

    /// Addresses left out of a list that is not written: a probe that
    /// fails changes nothing at all; a write that fails before its rename
    /// leaves every old address on disk, and memory only those both
    /// records name, so a lock at one left out is written again.
    #[tokio::test]
    async fn a_failed_probe_or_write_after_leaving_out_keeps_the_disk() {
        let w = World::new(Bounds::default());
        let four = ["s1", "s2", "s3", "s4"];
        for (n, contact) in (0..).zip(four) {
            assert_eq!(w.lock_at("a", n, false, contact).await, Outcome::Granted);
        }
        let kept: Vec<Contact> = four.iter().map(|contact| at(contact)).collect();
        unpoisoned(&w.probed.gone).extend([at("s1"), at("s2"), at("s3")]);
        w.probed.silence(&at("s5"));
        assert_eq!(w.lock_at("a", 9, false, "s5").await, Outcome::NoResources);
        assert_eq!(w.read_back(), vec![(client("a"), kept.clone())]);
        let writes = w.count_writes();
        assert_eq!(w.lock_at("a", 8, false, "s1").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 0, "s1 is still in memory");
        unpoisoned(&w.probed.silent).clear();
        // Before the rename: the old record stays the one on disk.
        w.records().store().hook(Some(Box::new(|step| match step {
            Step::FileSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert_eq!(w.lock_at("a", 9, false, "s5").await, Outcome::NoResources);
        assert_eq!(w.read_back(), vec![(client("a"), kept)]);
        let writes = w.count_writes();
        assert_eq!(w.lock_at("a", 7, false, "s1").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1, "s1 left memory");
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s4"), at("s1")])]);
        assert_eq!(w.lock_at("a", 9, false, "s5").await, Outcome::Granted);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s4"), at("s5")])]);
    }

    /// The reviewer's sequence: A left out, the write of [B] fails after
    /// its rename, so the disk names B alone; a lock at A, back again, is
    /// not answered from memory but written, granted, and A on disk.
    #[tokio::test]
    async fn a_write_failed_after_its_rename_leaves_no_contact_in_memory_alone() {
        let w = World::new(Bounds::default());
        assert_eq!(w.lock_at("a", 0, false, "s1").await, Outcome::Granted);
        unpoisoned(&w.probed.gone).insert(at("s1"));
        w.records().store().hook(Some(Box::new(|step| match step {
            Step::DirSynced => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert_eq!(w.lock_at("a", 1, false, "s2").await, Outcome::NoResources);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s2")])]);
        unpoisoned(&w.probed.gone).clear();
        let writes = w.count_writes();
        assert_eq!(w.lock_at("a", 2, false, "s1").await, Outcome::Granted);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        assert_eq!(w.read_back(), vec![(client("a"), vec![at("s1")])]);
    }

    /// A restart finds each client with the contacts its record names, and
    /// a record whose contacts do not read back is a damaged one.
    #[test]
    fn a_restart_finds_the_contacts_and_a_torn_list_is_damaged() {
        let dir = tempfile::TempDir::new().unwrap();
        drop(StateDir::open(dir.path()).unwrap());
        let good = record_with(&client("a"), &[at("s1"), at("s2")], Epoch(5));
        let torn = Record {
            extra: vec![9, 1],
            ..record_of(&client("b"))
        };
        for record in [&good, &torn] {
            let path = dir.path().join("clients").join(record.file_name());
            std::fs::write(path, record.encoded().unwrap()).unwrap();
        }
        let opened = StateDir::open(dir.path()).unwrap();
        let clock = Arc::new(TestClock::default());
        let started = restart(
            opened,
            Bounds::default(),
            clock,
            shown,
            Arc::new(Probed::default()),
            Arc::new(CannotTell),
        );
        let recalled = crate::locks::restart::Recalled {
            client: client("a"),
            contacts: vec![at("s1"), at("s2")],
            epoch: Epoch(5),
        };
        assert_eq!(started.clients, vec![recalled]);
        assert_eq!(started.grace.kind(), crate::locks::grace::Kind::Full);
        assert!(
            started
                .said
                .iter()
                .any(|line| line.contains("server addresses")),
            "{:?}",
            started.said
        );
    }
}
