//! The state directory's tests, on the test's own directory; the power
//! cuts, on dm-flakey volumes, are with the lock handler's
//! (`crate::nlm::restart_tests`), and the number's below.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};

use super::*;
use crate::fsal::durable::{Event, How, record as events};

fn nlm(name: &str) -> Record {
    Record {
        kind: 1,
        epoch: 0,
        name: name.as_bytes().to_vec(),
        extra: Vec::new(),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn on_disk(dir: &Path) -> HashSet<String> {
    fs::read_dir(dir.join("clients"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// A record is its bytes back, whatever they are; an NFSv4 client's, with
/// its verifier as the extra, keeps the file's name of its kind and name
/// alone. Too long a name is no record.
#[test]
fn a_record_reads_back_as_written() {
    let v4 = Record {
        kind: 2,
        epoch: u64::MAX,
        name: vec![0, 1, 2, 0xff],
        extra: 7u64.to_be_bytes().to_vec(),
    };
    for record in [nlm(""), nlm("\u{4}\u{c0}\u{0}\u{2}\u{a}host"), v4.clone()] {
        let bytes = record.encoded().unwrap();
        assert_eq!(Record::decoded(&bytes), Ok(record.clone()));
    }
    let newer = Record {
        extra: 8u64.to_be_bytes().to_vec(),
        ..v4.clone()
    };
    assert_eq!(newer.file_name(), v4.file_name());
    assert_ne!(nlm("a").file_name(), nlm("b").file_name());
    assert_eq!(nlm("a").file_name().len(), 32);
    let long = nlm(&"x".repeat(MOST_PART_BYTES + 1));
    assert_eq!(long.encoded(), None);
    assert!(nlm(&"x".repeat(MOST_PART_BYTES)).encoded().is_some());
}

/// Every byte changed, every length cut, and every byte added is told
/// from a whole record, with why.
#[test]
fn a_torn_or_changed_record_is_never_taken_for_a_whole_one() {
    let bytes = nlm("client").encoded().unwrap();
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[at] ^= 0x01;
        assert!(Record::decoded(&changed).is_err(), "byte {at} changed");
        assert!(Record::decoded(&bytes[..at]).is_err(), "cut at {at}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Record::decoded(&longer).is_err());
    // Whole, and of another version: refused, saying so.
    let mut body = bytes[..bytes.len() - DIGEST].to_vec();
    body[4] = 3;
    let digest = Sha256::digest(&body);
    body.extend_from_slice(&digest);
    let why = Record::decoded(&body).unwrap_err();
    assert!(why.contains("version"), "{why}");
}

/// A record's bytes, version 2; and the same client's as a build before
/// 0.1.0 wrote it, version 1, which is read as one of epoch 0 and left as
/// it is.
#[test]
fn a_record_of_version_1_is_read_at_no_epoch() {
    let sealed = |body: &[u8]| [body, Sha256::digest(body).as_slice()].concat();
    let record = Record {
        epoch: 0x0105,
        extra: b"\x02s1".to_vec(),
        ..nlm("ab")
    };
    let newer = sealed(b"awcr\x02\x01\0\0\0\0\0\0\x01\x05\0\x02ab\0\x03\x02s1");
    assert_eq!(record.encoded(), Some(newer));
    let older = sealed(b"awcr\x01\x01\0\x02ab\0\x03\x02s1");
    let base = tempfile::TempDir::new().unwrap();
    drop(StateDir::open(base.path()).unwrap());
    let file = base.path().join("clients").join(record.file_name());
    fs::write(&file, &older).unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    assert_eq!(opened.records, vec![Record { epoch: 0, ..record }]);
    assert!(opened.damaged.is_empty(), "{:?}", opened.damaged);
    assert_eq!(fs::read(&file).unwrap(), older);
}

/// Records written and forgotten at random, and the directory opened
/// again now and then: what it reads back is always the model's, and the
/// number grows by 2 at each opening.
#[test]
fn records_match_a_model_across_writes_forgets_and_reloads() {
    let base = tempfile::TempDir::new().unwrap();
    let runtime = runtime();
    let mut model: HashSet<Record> = HashSet::new();
    let mut opened = StateDir::open(base.path()).unwrap();
    assert_eq!(opened.found, Number::Absent);
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    for _ in 0..300 {
        let record = nlm(&format!("client-{}", next(8)));
        match next(10) {
            0 => {
                let before = opened.number.get();
                runtime.block_on(opened.store.give_back()).unwrap();
                drop(opened);
                opened = StateDir::open(base.path()).unwrap();
                assert_eq!(opened.found, Number::Kept);
                assert_eq!(opened.number.get(), before + 2);
                let read: HashSet<Record> = opened.records.iter().cloned().collect();
                assert_eq!(read, model);
                assert!(opened.damaged.is_empty());
            }
            1..=5 => {
                runtime.block_on(opened.store.record(&record)).unwrap();
                model.insert(record);
            }
            _ => {
                runtime.block_on(opened.store.forget(&record)).unwrap();
                model.remove(&record);
            }
        }
        let names: HashSet<String> = model.iter().map(Record::file_name).collect();
        assert_eq!(on_disk(base.path()), names);
    }
}

/// A temporary file left by a write that did not end is no record, and
/// is removed; a record that does not read back whole, or is not under
/// its own name, is moved to `damaged/` and named, never taken for one.
#[test]
fn a_torn_temp_file_is_removed_and_a_damaged_record_moved_aside() {
    let base = tempfile::TempDir::new().unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    let whole = nlm("whole");
    runtime().block_on(opened.store.record(&whole)).unwrap();
    drop(opened);
    let clients = base.path().join("clients");
    let torn = nlm("torn").encoded().unwrap();
    fs::write(
        clients.join(format!(".tmp-{}-0", nlm("torn").file_name())),
        &torn[..9],
    )
    .unwrap();
    fs::write(clients.join(nlm("cut").file_name()), &torn[..20]).unwrap();
    fs::write(clients.join(nlm("elsewhere").file_name()), &torn).unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    assert_eq!(opened.records, vec![whole.clone()]);
    assert_eq!(opened.damaged.len(), 2, "{:?}", opened.damaged);
    assert!(
        opened
            .damaged
            .iter()
            .any(|why| why.contains("not the name of what it holds")),
        "{:?}",
        opened.damaged
    );
    assert_eq!(on_disk(base.path()), HashSet::from([whole.file_name()]));
    assert_eq!(
        fs::read_dir(base.path().join("damaged")).unwrap().count(),
        2
    );
    drop(opened);
    let again = StateDir::open(base.path()).unwrap();
    assert!(again.damaged.is_empty(), "moved aside once");
}

/// A listing that fails part way is an error, never the names read
/// before it: a client not read would be one never recorded.
#[test]
fn a_directory_half_read_is_an_error() {
    let name = |n: &[u8]| Ok(n.to_vec());
    let failed = || Err(io::Error::from_raw_os_error(libc::EIO));
    assert_eq!(
        names_of([name(b"."), name(b"a"), name(b".."), name(b"b")]).unwrap(),
        vec![b"a".to_vec(), b"b".to_vec()]
    );
    let half = names_of([name(b"a"), failed(), name(b"b")]);
    assert_eq!(half.unwrap_err().raw_os_error(), Some(libc::EIO));
    assert_eq!(shown_name(b"a\xff\n\""), r#""a\xff\n\"""#);
}

/// A file in `clients/` whose name is not UTF-8 is not one of ours: it is
/// moved to `damaged/` by its bytes and named, escaped, in what `open`
/// says, and the records beside it are read.
#[test]
fn a_name_that_is_not_utf8_is_moved_aside() {
    use std::os::unix::ffi::OsStrExt;
    let base = tempfile::TempDir::new().unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    let whole = nlm("whole");
    runtime().block_on(opened.store.record(&whole)).unwrap();
    drop(opened);
    let stray = std::ffi::OsStr::from_bytes(b"stray-\xff\xfe");
    fs::write(base.path().join("clients").join(stray), b"anything").unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    assert_eq!(opened.records, vec![whole.clone()]);
    assert_eq!(opened.damaged.len(), 1, "{:?}", opened.damaged);
    assert!(
        opened.damaged[0].starts_with(r#""stray-\xff\xfe" (now damaged/"#),
        "{:?}",
        opened.damaged
    );
    assert_eq!(on_disk(base.path()), HashSet::from([whole.file_name()]));
    assert_eq!(
        fs::read_dir(base.path().join("damaged")).unwrap().count(),
        1
    );
}

/// The number: odd, never 0, 2 more than the one kept (made odd first),
/// and 1 again past the largest positive `int`.
#[test]
fn the_state_number_is_odd_never_zero_and_grows_by_two() {
    assert_eq!(StateNumber::after(0).get(), 3);
    assert_eq!(StateNumber::after(1).get(), 3);
    assert_eq!(StateNumber::after(2).get(), 5);
    assert_eq!(StateNumber::after(7).get(), 9);
    let top = i32::MAX.unsigned_abs();
    assert_eq!(StateNumber::after(top - 2).get(), top);
    assert_eq!(StateNumber::after(top).get(), 1);
    assert_eq!(StateNumber::after(u32::MAX).get(), 1);
    assert_eq!(StateNumber::after(top).nsm(), 1);
    assert_eq!(StateNumber::after(top - 2).nsm(), i32::MAX);
    // A drawn number: odd, from 2^16 + 1 to the largest positive `int`,
    // at both ends; and not the same at each draw.
    let span = u64::from(top - (1 << 16));
    assert_eq!(StateNumber::odd_from(0).get(), (1 << 16) + 1);
    assert_eq!(StateNumber::odd_from(span - 1).get(), top);
    assert_eq!(StateNumber::odd_from(span).get(), (1 << 16) + 1);
    assert_eq!(StateNumber::odd_from(span + 2).get(), (1 << 16) + 3);
    let draws: HashSet<u32> = (0..16)
        .map(|_| StateNumber::drawn().unwrap().get())
        .collect();
    assert!(draws.len() > 1, "{draws:?}");
    for drawn in draws {
        assert!(drawn % 2 == 1 && drawn > 1 << 16 && drawn <= top, "{drawn}");
    }
}

/// A directory without a number draws one; one whose number does not
/// read back draws one too and says why; one that has its number goes on
/// from it.
#[test]
fn a_directory_without_its_number_draws_one() {
    let base = tempfile::TempDir::new().unwrap();
    let first = StateDir::open(base.path()).unwrap();
    assert_eq!(first.found, Number::Absent);
    assert!(first.number.get() >= 1 << 16 && first.number.get() % 2 == 1);
    let number = first.number.get();
    drop(first);
    let second = StateDir::open(base.path()).unwrap();
    assert_eq!(
        (second.found.clone(), second.number.get()),
        (Number::Kept, number + 2)
    );
    drop(second);
    let state = base.path().join("state");
    let mut bytes = fs::read(&state).unwrap();
    bytes[6] ^= 1;
    fs::write(&state, &bytes).unwrap();
    let third = StateDir::open(base.path()).unwrap();
    let Number::Unreadable(why) = &third.found else {
        panic!("{:?}", third.found);
    };
    assert!(why.contains("torn or changed"), "{why}");
    assert_ne!(third.number.get(), number + 4);
    drop(third);
    // A number that cannot be read at all (a link that leads nowhere):
    // unreadable, not absent.
    fs::remove_file(&state).unwrap();
    std::os::unix::fs::symlink("state", &state).unwrap();
    let fourth = StateDir::open(base.path()).unwrap();
    assert!(
        matches!(fourth.found, Number::Unreadable(_)),
        "{:?}",
        fourth.found
    );
}

/// The state file is its magic, its version and its number, checksummed:
/// a whole one of another magic or version is not a number.
#[test]
fn a_state_number_reads_back_only_as_written() {
    let bytes = state_encoded(StateNumber(7));
    assert_eq!(state_decoded(&bytes), Ok(7));
    let sealed = |body: &[u8]| {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&Sha256::digest(body));
        bytes
    };
    let other = sealed(b"awcr\x01\x00\x00\x00\x07");
    assert_eq!(state_decoded(&other), Err("not a state number".into()));
    let newer = state_decoded(&sealed(b"awst\x02\x00\x00\x00\x07")).unwrap_err();
    assert!(newer.contains("version 2"), "{newer}");
    assert!(state_decoded(&bytes[..bytes.len() - 1]).is_err());
}

/// The longest record there may be (a name and an extra of 1024 bytes
/// each) reads back whole through a reopening.
#[test]
fn the_longest_record_reads_back() {
    let base = tempfile::TempDir::new().unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    let longest = Record {
        kind: 2,
        epoch: u64::MAX,
        name: vec![b'n'; MOST_PART_BYTES],
        extra: vec![b'e'; MOST_PART_BYTES],
    };
    runtime().block_on(opened.store.record(&longest)).unwrap();
    drop(opened);
    let again = StateDir::open(base.path()).unwrap();
    assert_eq!(again.records, vec![longest]);
    assert!(again.damaged.is_empty(), "{:?}", again.damaged);
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A directory closed is opened again at once, whatever children the
/// process is starting: each holds a copy of the closed descriptor, and
/// the lock with it, until its exec
/// (`crate::test_children::until_no_child_holds`, without which one
/// opening in seven here is refused).
fn a_directory_closed_is_opened_again_beside_children_being_started(_alone) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    let base = tempfile::TempDir::new().unwrap();
    let (started, stop) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let starter = {
        let (started, stop) = (Arc::clone(&started), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::process::Command::new("true").status().unwrap();
                started.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut openings = 0;
    while openings < 500 || started.load(Ordering::Relaxed) < 100 {
        assert!(
            Instant::now() < deadline,
            "{openings} openings beside {} children in a minute",
            started.load(Ordering::Relaxed)
        );
        drop(StateDir::open(base.path()).unwrap());
        openings += 1;
    }
    stop.store(true, Ordering::Relaxed);
    starter.join().unwrap();
}
}

/// One directory, one server: a second `open` is refused while the first
/// lives, and taken once it is gone.
#[test]
fn a_second_server_on_the_directory_is_refused() {
    let base = tempfile::TempDir::new().unwrap();
    let first = StateDir::open(base.path()).unwrap();
    // Refused at once by a server; here after the wait that test builds
    // make first (`crate::test_children::until_no_child_holds`).
    let refused = StateDir::open(base.path()).err().expect("a second server");
    assert!(
        format!("{refused:#}").contains("held by another server"),
        "{refused:#}"
    );
    drop(first);
    StateDir::open(base.path()).unwrap();
    let missing = StateDir::open(&base.path().join("none"))
        .err()
        .expect("no directory");
    assert!(
        format!("{missing:#}").contains("the state directory"),
        "{missing:#}"
    );
}

/// A record's steps, in order; its file synced, then the directory, each
/// by an `fsync`, before it returns; and the number's alike, before
/// `open` returns.
#[test]
fn a_record_syncs_the_file_then_the_directory_then_confirms() {
    let base = tempfile::TempDir::new().unwrap();
    let steps = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&steps);
    let mark = events::mark();
    let opened = StateDir::open_hooked(
        base.path(),
        Box::new(move |step| {
            seen.lock().unwrap().push(step);
            Ok(())
        }),
    )
    .unwrap();
    let all = [
        Step::Written,
        Step::FileSynced,
        Step::Renamed,
        Step::DirSynced,
        Step::Confirmed,
    ];
    assert_eq!(*steps.lock().unwrap(), all, "the number's");
    let (state, dir) = (
        events::at(&base.path().join("state")),
        events::at(base.path()),
    );
    let synced = Event::Synced(How::Fsync);
    assert_eq!(
        events::since(mark, &[state, dir]),
        vec![(state, synced), (dir, synced)]
    );
    // The canary's own count, not the store's markers: the confirmation
    // was given (`Canary::confirm`).
    assert_eq!(opened.store.confirms(), 1, "the number's confirmed");

    steps.lock().unwrap().clear();
    let mark = events::mark();
    let record = nlm("client");
    runtime().block_on(opened.store.record(&record)).unwrap();
    assert_eq!(*steps.lock().unwrap(), all, "the record's");
    let file = events::at(&base.path().join("clients").join(record.file_name()));
    let clients = events::at(&base.path().join("clients"));
    assert_eq!(
        events::since(mark, &[file, clients]),
        vec![(file, synced), (clients, synced)]
    );
    assert_eq!(opened.store.confirms(), 2, "the record's confirmed");
}

/// A sync of the directory that fails: the record is refused; written
/// again, it goes through a new file, whose own syncs are believed, not
/// a second sync of the one that failed.
#[test]
fn a_failed_sync_records_nothing_and_the_next_writes_anew() {
    let base = tempfile::TempDir::new().unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    let runtime = runtime();
    let record = nlm("client");
    let path = base.path().join("clients").join(record.file_name());
    let failing = events::fail_syncs_of(events::at(&base.path().join("clients")));
    let refused = runtime.block_on(opened.store.record(&record));
    let Err(NotRecorded::Refused(why)) = refused else {
        panic!("{refused:?}");
    };
    let why = why.downcast_ref::<io::Error>().unwrap();
    assert_eq!(why.raw_os_error(), Some(libc::EIO));
    let first = fs::metadata(&path).unwrap().ino();
    drop(failing);
    runtime.block_on(opened.store.record(&record)).unwrap();
    assert_ne!(fs::metadata(&path).unwrap().ino(), first, "a new file");
    assert_eq!(on_disk(base.path()), HashSet::from([record.file_name()]));
}

/// A write that fails before its rename leaves no temporary file and no
/// record; the next one, nothing failing, is written.
#[test]
fn a_write_that_fails_leaves_nothing_behind() {
    let base = tempfile::TempDir::new().unwrap();
    let opened = StateDir::open(base.path()).unwrap();
    let runtime = runtime();
    let record = nlm("client");
    opened.store.hook(Some(Box::new(|step| match step {
        Step::FileSynced => Err(io::Error::from_raw_os_error(libc::EIO)),
        _ => Ok(()),
    })));
    assert!(runtime.block_on(opened.store.record(&record)).is_err());
    assert!(on_disk(base.path()).is_empty());
    opened.store.hook(None);
    runtime.block_on(opened.store.record(&record)).unwrap();
    assert_eq!(on_disk(base.path()), HashSet::from([record.file_name()]));
}

crate::test_volumes::volume_test! {
/// A state directory on an ext4 without a journal is refused, as an
/// export there is, saying why; on one with a journal it is used, with
/// nothing to warn of.
fn a_state_directory_on_ext4_needs_a_journal() {
    use crate::test_volumes::Volume;
    let base = tempfile::TempDir::with_prefix("state-journal-").unwrap();
    let without = Volume::make_with("ext4", base.path(), "without", &["-O", "^has_journal"]);
    let refused = StateDir::open(&without.at).err().expect("used without a journal");
    let said = format!("{refused:#}");
    assert!(
        said.contains("cannot be used") && said.contains("ext4 without a journal"),
        "{said}"
    );
    drop(without);
    let with = Volume::make_with("ext4", base.path(), "with", &[]);
    let opened = StateDir::open(&with.at).unwrap();
    assert!(opened.warnings.is_empty(), "{:?}", opened.warnings);
    drop(opened);
    // A server's directory there too: a disk keeps it.
    let kept = StateDir::open_kept(&with.at).unwrap();
    assert!(kept.warnings.is_empty(), "{:?}", kept.warnings);
}
}

/// A server's state directory on a tmpfs (the test's own, TEST_RUN_NOTE
/// in the Earthfile) is refused, saying on what and why, and nothing is
/// made in it; the tests' `open` takes it.
#[test]
fn a_state_dir_on_tmpfs_or_overlay_is_refused() {
    let base = tempfile::TempDir::new().unwrap();
    let held = fs::File::open(base.path()).unwrap();
    let magic = rustix::fs::fstatfs(&held).unwrap().f_type;
    assert_eq!(magic, 0x0102_1994, "the test's directory is not on a tmpfs");
    let refused = StateDir::open_kept(base.path())
        .err()
        .expect("a tmpfs taken");
    let said = format!("{refused:#}");
    assert!(
        said.contains("cannot be used")
            && said.contains("it is on tmpfs, whose files are gone at a restart"),
        "{said}"
    );
    assert!(!base.path().join("state").exists());
    assert!(StateDir::open(base.path()).is_ok());
}

crate::test_volumes::volume_test! {
/// The number after a power cut at each step of its write (the operation
/// stops there, and what was not on the device is lost) is never one an
/// `open` that returned had: on ext4, XFS and btrfs.
fn the_state_number_after_a_cut_was_never_served() {
    for kind in ["ext4", "xfs", "btrfs"] {
        let base = tempfile::TempDir::with_prefix("state-").unwrap();
        let mut volume = crate::test_volumes::Flakey::make(kind, base.path(), kind);
        let dir = volume.at.join("state");
        fs::create_dir(&dir).unwrap();
        let mut served = vec![StateDir::open(&dir).unwrap().number.get()];
        for cut in [Step::Written, Step::FileSynced, Step::Renamed, Step::DirSynced, Step::Confirmed] {
            volume.settle();
            let stopped = std::panic::catch_unwind(|| {
                StateDir::open_hooked(
                    &dir,
                    Box::new(move |step| {
                        assert_ne!(step, cut, "the power is cut here");
                        Ok(())
                    }),
                )
                .map(|opened| opened.number.get())
            });
            assert!(stopped.is_err(), "{kind}, {cut:?}: the cut was not reached");
            volume.crash();
            let after = StateDir::open(&dir).unwrap();
            assert!(after.damaged.is_empty(), "{kind}, {cut:?}: {:?}", after.damaged);
            let number = after.number.get();
            assert!(!served.contains(&number), "{kind}, {cut:?}: {number} in {served:?}");
            served.push(number);
            drop(after);
            volume.settle();
        }
    }
}
}
