//! LOCK across a restart of the server, through the dispatcher, with the
//! books a start on a state directory makes (`crate::locks::restart`):
//! in one process (the books dropped, the directory opened again), and
//! with the power cut under a real filesystem (dm-flakey, as
//! `crate::fsal::local::crash_tests`). Time is the stage's clock.
//!
//! All of it is test code, in a test module (`tests/test_architecture.rs`
//! reads a file's test module as such).

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use tempfile::TempDir;

    use crate::fsal::durable::record as events;
    use crate::fsal::state::{StateDir, Step};
    use crate::locks::records::{record_of, record_with};
    use crate::locks::{ClientName, Clock, Epoch};
    use crate::nlm::edge;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;

    /// The books' client of `who`'s host.
    fn client_of(who: Who) -> ClientName {
        let address: IpAddr = who.host.address.parse().unwrap();
        let fh = vec![0; 8];
        edge::owner(address, &who.alock(&fh, 0, 0))
            .unwrap()
            .client()
            .clone()
    }

    /// After a restart with a client recorded: a lock that is not a
    /// reclaim is NLM4_DENIED_GRACE_PERIOD, a reclaim is granted; at 45 s
    /// on the stage's clock the grace period is over, a reclaim is
    /// refused, and the others are decided as any lock.
    #[tokio::test]
    async fn after_a_restart_only_a_reclaim_is_granted_until_45_s_then_no_reclaim() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        assert!(!s.books.in_grace(), "a first start");
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        let before = s.on().number.get();
        s.at(10);
        s.restart();
        assert_eq!(s.on().number.get(), before + 2);
        let end = std::time::Duration::from_secs(55);
        assert_eq!(s.on().grace.end(), end, "45 s from the start");
        assert_eq!(s.on().clients, vec![client_of(a)]);
        assert!(
            s.on()
                .said
                .iter()
                .any(|line| line.contains("1 client(s) recorded")),
            "{:?}",
            s.on().said
        );
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED);
        s.at(54);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_DENIED_GRACE_PERIOD);
        s.at(55);
        assert_eq!(
            s.lock(b, &f, ALL, WRITE).await,
            NLM4_DENIED,
            "a reclaimed it"
        );
        let g = s.file("g", 1000, 0o644).await;
        assert_eq!(s.lock(a, &g, ALL, RECLAIM).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_GRANTED);
        // The one reclaim in the grace period granted, the late one refused.
        let restart = &s.metrics.nlm_restart;
        assert_eq!(restart.count("reclaims_granted"), 1);
        assert_eq!(restart.count("reclaims_refused"), 1);
        assert_eq!(restart.count("late_reclaims_granted"), 0);
    }

    /// The grace period waits for the reclaim of a client that was told:
    /// one that arrives 12 s after the notice, as behind a Kubernetes
    /// Service, is granted. Its arrival is what ends it, 5 s later, also
    /// when it is refused (a handle that names nothing), and another
    /// client's LOCK that is no reclaim does not.
    #[tokio::test]
    async fn a_reclaim_12_s_after_the_notice_is_granted_and_ends_the_grace() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let (f, g) = (
            s.file("f", 1000, 0o644).await,
            s.file("g", 1000, 0o644).await,
        );
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &g, ALL, WRITE).await, NLM4_GRANTED);
        s.restart();
        let end = |s: &Stage| s.on().grace.end().as_secs();
        s.at(1);
        s.on().grace.told(&client_of(a), s.books.unfrozen().now());
        s.on().grace.told(&client_of(b), s.books.unfrozen().now());
        s.at(7);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(end(&s), 26, "asked for a lock, reclaimed none");
        s.at(13);
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED);
        assert_eq!(end(&s), 26, "b is waited for");
        let mut forged = g.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(s.lock(b, &forged, ALL, RECLAIM).await, NLM4_STALE_FH);
        assert_eq!(end(&s), 18);
        s.at(17);
        assert_eq!(s.lock(b, &g, ALL, RECLAIM).await, NLM4_GRANTED);
        assert_eq!(end(&s), 22);
        s.at(22);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_DENIED);
        assert_eq!(s.lock(a, &g, ALL, WRITE).await, NLM4_DENIED);
    }

    /// What ends the wait for a client is a reclaim: its LOCK that is no
    /// reclaim, refused for its handle, does not.
    #[tokio::test]
    async fn a_lock_refused_for_its_handle_is_no_reclaim() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        s.restart();
        s.at(1);
        s.on().grace.told(&client_of(a), s.books.unfrozen().now());
        let mut forged = f.clone();
        *forged.last_mut().unwrap() ^= 1;
        s.at(7);
        assert_eq!(s.lock(a, &forged, ALL, WRITE).await, NLM4_STALE_FH);
        assert_eq!(s.on().grace.end().as_secs(), 26, "still waited for");
        assert_eq!(s.lock(a, &forged, ALL, RECLAIM).await, NLM4_STALE_FH);
        assert_eq!(s.on().grace.end().as_secs(), 12);
    }

    /// Change A: a notice after the grace period makes a Linux client
    /// reclaim every lock it holds (fs/lockd/clntlock.c, `reclaimer`):
    /// the one it took after the restart is answered GRANTED, so it stays
    /// on the client's list; the one lost in the restart is refused.
    #[tokio::test]
    async fn a_late_notice_keeps_the_locks_taken_after_the_restart() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let (f, g) = (
            s.file("f", 1000, 0o644).await,
            s.file("g", 1000, 0o644).await,
        );
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        s.restart();
        s.at(60);
        assert!(!s.books.in_grace());
        assert_eq!(s.lock(a, &g, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &g, ALL, RECLAIM).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.lock(b, &g, ALL, WRITE).await, NLM4_DENIED);
        // Two adjacent ranges taken one after the other are one lock in
        // the client (fs/locks.c, `posix_lock_inode`), reclaimed as one.
        let h = s.file("h", 1000, 0o644).await;
        assert_eq!(s.lock(a, &h, (0, 100), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &h, (100, 100), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &h, (0, 200), RECLAIM).await, NLM4_GRANTED);
        assert_eq!(
            s.lock(a, &h, (0, 201), RECLAIM).await,
            NLM4_DENIED_GRACE_PERIOD
        );
        assert_eq!(s.lock(b, &h, (199, 1), WRITE).await, NLM4_DENIED);
        // Change A's grants counted apart from the grace period's.
        let restart = &s.metrics.nlm_restart;
        assert_eq!(restart.count("late_reclaims_granted"), 2);
        assert_eq!(restart.count("reclaims_refused"), 2);
        assert_eq!(restart.count("reclaims_granted"), 0);
    }

    /// No client recorded at the start, the number kept: no grace period.
    /// A client forgotten before the restart is no client recorded.
    #[tokio::test]
    async fn a_restart_with_no_client_recorded_has_no_grace() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        assert!(
            s.on()
                .said
                .iter()
                .any(|line| line.contains("taken as a first start")),
            "{:?}",
            s.on().said
        );
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        s.at(300);
        assert_eq!(s.on().records.sweep(s.clock.now()).await, 1);
        s.restart();
        assert!(s.on().clients.is_empty());
        assert!(!s.books.in_grace());
        assert!(
            !s.on().said.iter().any(|line| line.contains("first start")),
            "the number was kept: {:?}",
            s.on().said
        );
        assert_eq!(s.lock(B.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_DENIED_GRACE_PERIOD);
    }

    /// A reclaim in the grace period from a client with no record (its
    /// record lost, say) is recorded first, then granted, as lockd grants
    /// a reclaim in its grace period from a host it does not know
    /// (`nlmsvc_lock`, fs/lockd/svclock.c, v6.12 and v7.0); the next
    /// start knows it.
    #[tokio::test]
    async fn a_reclaim_from_an_unrecorded_client_is_recorded_then_granted() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, (0, 1), WRITE).await, NLM4_GRANTED);
        s.restart();
        assert!(s.books.in_grace());
        assert_eq!(s.lock(b, &f, (5, 1), RECLAIM).await, NLM4_GRANTED);
        s.at(100);
        s.restart();
        let mut clients = s.on().clients.clone();
        clients.sort_by(|x, y| x.bytes().cmp(y.bytes()));
        assert_eq!(clients, vec![client_of(a), client_of(b)]);
    }

    /// A named server whose address changes at each start, as a pod's
    /// behind a Service: through the NLM front, the client's reclaim at
    /// the fifth address is granted, the four gone left out of its record.
    #[tokio::test]
    async fn a_named_server_moved_four_times_grants_the_reclaim_at_the_fifth() {
        use crate::nlm::reach::Prober;
        use crate::nlm::reach::tests::{Monitor, Says};
        use crate::rpc::outbound::Owned;
        let dir = TempDir::new().unwrap();
        let monitor = Monitor::new(Says::Answers);
        let clock = std::sync::Arc::new(TestClock::default());
        let prober = Prober::new(monitor.clone(), clock, edge::shown, Default::default());
        let mut s = Stage::probed_by(dir.path(), std::sync::Arc::new(prober.naming(true)));
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        for n in 1..=4 {
            let moved = IpAddr::from([10, 42, 0, n]);
            let was = std::mem::replace(&mut *s.server.lock().unwrap(), moved);
            monitor.own(was, Owned::Gone);
            s.at(u64::from(n) * 100);
            s.restart();
            assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED, "move {n}");
        }
        let probed: Vec<IpAddr> = monitor.asked().iter().map(|(t, ..)| t.from).collect();
        assert_eq!(probed.last(), Some(&IpAddr::from([10, 42, 0, 4])));
        assert_eq!(probed.len(), 5, "once at each address");
    }

    /// A record that cannot be synced: the LOCK is NLM4_DENIED_NOLOCKS
    /// (ENOLCK at once to the application), nothing is held, and the next
    /// LOCK, the sync working again, is granted with its record written.
    #[tokio::test]
    async fn a_failed_record_is_no_locks_and_nothing_held() {
        let dir = TempDir::new().unwrap();
        let s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        let failing = events::fail_syncs_of(events::at(&dir.path().join("clients")));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_NOLOCKS);
        assert_eq!((s.counts().locks, s.counts().clients), (0, 0));
        drop(failing);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        let file = dir
            .path()
            .join("clients")
            .join(record_of(&client_of(a)).file_name());
        assert!(file.exists());
    }

    /// A LOCK in a higher state than the one a client's reclaim is known
    /// by releases what it reclaimed. Where the record of that state fails
    /// nothing is granted, and what went is gone; a server that stops
    /// there, the record written and the lock not granted, knows the
    /// client by the higher state.
    #[tokio::test]
    async fn a_lock_in_a_higher_state_releases_what_was_reclaimed() {
        let dir = TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        let client = client_of(a);
        let asking = |state, how| Asking { state, ..how };
        let known = |s: &Stage| s.books.epoch(&client).map(|epoch| epoch.0);
        assert_eq!(s.lock(a, &f, (0, 1), asking(5, WRITE)).await, NLM4_GRANTED);
        s.restart();
        assert_eq!(s.lock(a, &f, (0, 1), RECLAIM).await, NLM4_GRANTED);
        assert_eq!(known(&s), Some(5));
        s.at(100);
        s.on()
            .records
            .store()
            .hook(Some(Box::new(|step| match step {
                Step::Confirmed => Err(std::io::Error::other("stopped here")),
                _ => Ok(()),
            })));
        let higher = asking(7, WRITE);
        assert_eq!(s.lock(a, &f, (5, 1), higher).await, NLM4_DENIED_NOLOCKS);
        assert_eq!(s.counts().locks, 0);
        s.restart();
        assert_eq!(s.lock(a, &f, (5, 1), RECLAIM).await, NLM4_GRANTED);
        assert_eq!(known(&s), Some(7));
        // A state a reclaim has is its own; a lock of state 0 has none.
        s.restart();
        assert_eq!(s.lock(a, &f, ALL, asking(4, RECLAIM)).await, NLM4_GRANTED);
        assert_eq!(known(&s), Some(4));
        s.restart();
        s.at(200);
        assert_eq!(s.lock(a, &f, ALL, asking(0, WRITE)).await, NLM4_GRANTED);
        assert_eq!(known(&s), None);
    }

    /// How the power is cut around a LOCK.
    #[derive(Clone, Copy, Debug)]
    enum Cut {
        /// At this step of the record's write: the server stops there (a
        /// panic of the step's hook, so that nothing after it is done),
        /// and its answer is never seen.
        At(Step),
        /// After the answer.
        After,
        /// The device fails every write from before the LOCK.
        DeviceDead,
        /// As `DeviceDead`, and another writer's sync of the filesystem
        /// takes the failure between the record's write and its sync.
        DeviceDeadBetween,
        /// The device works until this step of the record's write (its
        /// file synced, or renamed too), then fails every write, and
        /// another writer's sync takes the failed commit: the directory's
        /// fsync that follows may answer 0 for a change that is gone,
        /// which only the canary's confirmation tells (ext4:
        /// `crate::fsal::durable::Canary`).
        DeviceDiesAt(Step),
    }

    /// Another writer's change in `at`, and a sync of the filesystem: on a
    /// dead device, it takes the failure before the record's own syncs.
    fn another_writer(at: &std::path::Path) {
        let _written = std::fs::write(at.join("elsewhere"), b"another");
        let held = crate::test_volumes::held_as_a_root(at);
        let _failed = rustix::fs::syncfs(&held);
    }

    /// A LOCK on a stage on a state directory of a `kind` filesystem, the
    /// power cut each way; then the directory read back. What is not so.
    fn power_cuts(kind: &'static str) -> Vec<String> {
        let base = tempfile::TempDir::with_prefix("nlm-state-").unwrap();
        let mut volume = crate::test_volumes::Flakey::make(kind, base.path(), kind);
        let dir = volume.at.join("state");
        std::fs::create_dir(&dir).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cuts = [
            Cut::At(Step::Written),
            Cut::At(Step::FileSynced),
            Cut::At(Step::Renamed),
            Cut::At(Step::DirSynced),
            Cut::At(Step::Confirmed),
            Cut::After,
            Cut::DeviceDead,
            Cut::DeviceDeadBetween,
            Cut::DeviceDiesAt(Step::FileSynced),
            Cut::DeviceDiesAt(Step::Renamed),
        ];
        let mut wrong = Vec::new();
        for (n, cut) in cuts.into_iter().enumerate() {
            let host = Host {
                address: Box::leak(format!("192.0.2.{}", 30 + n).into_boxed_str()),
                name: Box::leak(format!("cut-{n}").into_boxed_str()),
            };
            let who = host.process(0);
            volume.settle();
            let answer = runtime.block_on(async {
                let mut s = Stage::on_state(&dir);
                let f = s.file("f", 1000, 0o644).await;
                // Past the grace period the earlier cuts' records give.
                s.at(100);
                let store = s.on().records.store();
                match cut {
                    Cut::At(at) => store.hook(Some(Box::new(move |step| {
                        assert_ne!(step, at, "the power is cut here");
                        Ok(())
                    }))),
                    Cut::After => {}
                    Cut::DeviceDead => volume.fail_writes(),
                    Cut::DeviceDeadBetween => {
                        volume.fail_writes();
                        let at = volume.at.clone();
                        store.hook(Some(Box::new(move |step| {
                            if step == Step::Written {
                                another_writer(&at);
                            }
                            Ok(())
                        })));
                    }
                    Cut::DeviceDiesAt(dies) => {
                        let (fail, at) = (volume.failer(), volume.at.clone());
                        store.hook(Some(Box::new(move |step| {
                            if step == dies {
                                fail();
                                another_writer(&at);
                            }
                            Ok(())
                        })));
                    }
                }
                let answer = s.lock(who, &f, ALL, WRITE).await;
                s.stop();
                answer
            });
            volume.crash();
            let told = !matches!(cut, Cut::At(_));
            match (cut, answer) {
                (Cut::At(_), answer) if answer != NLM4_DENIED_NOLOCKS => {
                    wrong.push(format!("{cut:?}: answered {answer:?}, the cut not reached"))
                }
                (Cut::After, answer) if answer != NLM4_GRANTED => {
                    wrong.push(format!("{cut:?}: answered {answer:?}"))
                }
                _ => {}
            }
            let opened = StateDir::open(&dir).unwrap();
            if !opened.damaged.is_empty() {
                wrong.push(format!("{cut:?}: damaged {:?}", opened.damaged));
            }
            let record = record_with(&client_of(who), &[server_contact()], Epoch(3));
            if told && answer == NLM4_GRANTED && !opened.records.contains(&record) {
                wrong.push(format!("{cut:?}: granted, and not recorded after the cut"));
            }
        }
        wrong
    }

    fn survives(kind: &'static str) {
        let wrong = power_cuts(kind);
        assert!(
            wrong.is_empty(),
            "{kind}: a LOCK granted whose record is not there after a power cut:\n{}",
            wrong.join("\n")
        );
    }

    crate::test_volumes::volume_test! {
    /// ext4: once LOCK is answered GRANTED the client's record is there
    /// after a power cut, at every point a cut can come.
    fn a_client_answered_granted_is_recorded_after_a_power_cut_on_ext4() {
        survives("ext4");
    }
    }

    crate::test_volumes::volume_test! {
    /// XFS: as on ext4.
    fn a_client_answered_granted_is_recorded_after_a_power_cut_on_xfs() {
        survives("xfs");
    }
    }

    crate::test_volumes::volume_test! {
    /// btrfs: as on ext4.
    fn a_client_answered_granted_is_recorded_after_a_power_cut_on_btrfs() {
        survives("btrfs");
    }
    }
}
