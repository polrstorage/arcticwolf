// The sections, held to their rules through the backend's own calls
//
// `handles::sections` states the rules: every change the server makes is
// made in the section of the object it changes; a second change of the
// object waits for the first to leave; no sync is made, nor waited for,
// inside a section; a section never waits for itself (two objects on one
// stripe, one directory given twice). These tests hold each through the
// calls a request makes, with a deadline wherever one could wait for
// ever.

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tempfile::TempDir;

use super::handles::sections::{self, Key, Section};
use super::{LocalFilesystem, ObjectId, Pinned};
use crate::fsal::access::{EXEC, Identity, WRITE, Want};
use crate::fsal::name::{checked_entry, checked_lookup};
use crate::fsal::{
    Caller, FileType, Filesystem, Gate, HandleKey, Refused, Requires, SetAttributes, SetTime,
    Stability, Stopped, WriteAt, durable,
};

/// Longer than any of these requests takes, short enough to fail a test
/// that would wait for ever.
const DEADLINE: Duration = Duration::from_secs(20);

/// How long a request that waits is given to show that it waits.
const A_MOMENT: Duration = Duration::from_millis(300);

fn identity(path: &std::path::Path) -> ObjectId {
    let meta = std::fs::symlink_metadata(path).unwrap();
    ObjectId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

fn fifo(path: &std::path::Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
}

/// A section reads its object's attributes as it is taken and as it
/// ends, through the descriptor held, and holds the object's stripe in
/// between and only then.
#[test]
fn a_section_reads_its_object_before_and_after() {
    let tree = TempDir::new().unwrap();
    let dir = Pinned::open_for_test(tree.path(), Requires::Directory).unwrap();
    let id = identity(tree.path());
    let section = Section::of(&dir).unwrap();
    assert!(sections::is_held(Key::of(&dir)));
    std::fs::write(tree.path().join("new"), b"x").unwrap();
    let ends = section.ended();
    let (before, after) = (ends.before(), ends.after().unwrap());
    assert_eq!(before.ino(), id.ino);
    assert!((after.mtime(), after.mtime_nsec()) >= (before.mtime(), before.mtime_nsec()));
    assert_ne!(after.size(), 0);
    assert_eq!(after.nlink(), before.nlink());
    assert!(!sections::is_held(Key::of(&dir)));
    assert_eq!(durable::sections_held(), 0);
}

/// The mode of the directory `tree` names.
fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().mode() & 0o7777
}

/// Set the mode of what `path` names.
fn chmod(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What a section reads before is read once its stripe is had, and what
/// it reads after, before it is given up: a change made the moment the
/// stripe is had shows in `before`, and one made as the section ends,
/// the stripe still held but the object read, shows in neither. (Read
/// before the stripe, or after it was given up, the attributes would not
/// vouch for what came between.) On a directory of the test's own: the
/// hooks of every other test's sections pass it by.
#[test]
fn before_is_read_once_the_stripe_is_had_and_after_before_it_goes() {
    let tree = TempDir::new().unwrap();
    let path = tree.path().join("d");
    std::fs::create_dir(&path).unwrap();
    chmod(&path, 0o755);
    let dir = Pinned::open_for_test(&path, Requires::Directory).unwrap();
    let id = dir.id();
    let (inside, leaving) = (path.clone(), path.clone());
    sections::inside::set(Some(Arc::new(move |of| {
        if of == id {
            chmod(&inside, 0o700);
        }
    })));
    sections::leaving::set(Some(Arc::new(move |of| {
        if of == id {
            chmod(&leaving, 0o750);
        }
    })));
    let ends = Section::of(&dir).map(Section::ended);
    sections::inside::set(None);
    sections::leaving::set(None);
    let ends = ends.unwrap();
    assert_eq!(
        ends.before().mode() & 0o7777,
        0o700,
        "before: read once had"
    );
    assert_eq!(
        ends.after().unwrap().mode() & 0o7777,
        0o700,
        "after: read before it goes"
    );
    assert_eq!(mode_of(&path), 0o750);
}

/// REMOVE's gate, and the sticky rule's directory side, are judged again
/// on the directory as the section read it: a change of the directory's
/// mode that falls between the open (where the gate was first judged)
/// and the section stops the removal. Write permission taken away: the
/// gate refuses, `Stopped::Refused` with the directory as the section
/// read it, and the entry stays. The sticky bit set: the sticky rule
/// refuses a stranger's removal of an entry not its own, and the entry
/// stays.
#[tokio::test]
async fn a_directory_changed_before_the_section_is_judged_as_it_is_then() {
    for (changed_to, refused) in [(0o755, None), (0o1777, Some(Refused::Sticky))] {
        let tree = TempDir::new().unwrap();
        let path = tree.path().join("d");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("entry"), b"e").unwrap();
        chmod(&path, 0o777);
        let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
        let dir = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("d"))
            .await
            .unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();
        let stranger = Identity::new(owner.wrapping_add(1).max(1), 65000, []);
        let gate = Gate {
            kind: Requires::Directory,
            read_only: false,
            who: stranger,
            want: Want::Bits(WRITE | EXEC),
        };
        let id = identity(&path);
        let changed = path.clone();
        sections::inside::set(Some(Arc::new(move |of| {
            if of == id {
                chmod(&changed, changed_to);
            }
        })));
        let answer = fs.remove_checked(&dir, gate, &checked_entry("entry")).await;
        sections::inside::set(None);
        match refused {
            None => match answer {
                Err(Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(seen),
                }) => assert_eq!(seen.mode, 0o755),
                other => panic!("{changed_to:o}: {other:?}"),
            },
            Some(refused) => {
                let changed = answer.unwrap();
                let error = changed.done.unwrap_err();
                assert_eq!(error.downcast_ref::<Refused>(), Some(&refused));
                assert!(
                    changed.around.before.is_some(),
                    "the sticky refusal: both sides"
                );
            }
        }
        assert!(
            path.join("entry").exists(),
            "{changed_to:o}: the entry stays"
        );
    }
}

/// A WRITE's `pwrite` is made inside the file's shared section, and the
/// section is given up before the sync the write is answered from.
#[tokio::test]
async fn a_write_is_made_in_the_files_shared_section_and_synced_outside_it() {
    let tree = TempDir::new().unwrap();
    std::fs::write(tree.path().join("file"), b"content").unwrap();
    let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
    let file = fs
        .lookup(&fs.root_file_handle(), &checked_lookup("file"))
        .await
        .unwrap();
    let id = identity(&tree.path().join("file"));
    let seen = Arc::new(AtomicUsize::new(0));
    let noted = Arc::clone(&seen);
    fs.export.before_each_write(move || {
        // Shared: held, and not by this thread for writing.
        assert!(sections::is_held(Key::file(id)));
        assert_eq!(durable::sections_held(), 1);
        noted.fetch_add(1, Ordering::SeqCst);
    });
    let held_at_sync = Arc::new(AtomicUsize::new(0));
    let noted = Arc::clone(&held_at_sync);
    fs.export.before_each_sync(move || {
        noted.fetch_add(durable::sections_held(), Ordering::SeqCst);
    });
    for how in [Stability::FileSync, Stability::Unstable] {
        let at = WriteAt::new(0, b"x").unwrap().asking(how);
        fs.write(&file, at).await.unwrap();
    }
    fs.commit(&file, 0, 0).await.unwrap();
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    assert_eq!(held_at_sync.load(Ordering::SeqCst), 0);
    assert!(!sections::is_held(Key::file(id)));
}

/// A second change of a directory, started while a first is inside the
/// directory's section, has not completed when the first is let go from
/// there, and completes after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_change_of_a_directory_waits_for_the_first_to_leave() {
    let tree = TempDir::new().unwrap();
    std::fs::create_dir(tree.path().join("dir")).unwrap();
    std::fs::write(tree.path().join("dir/doomed"), b"x").unwrap();
    let fs = Arc::new(LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap());
    let dir = fs
        .lookup(&fs.root_file_handle(), &checked_lookup("dir"))
        .await
        .unwrap();
    let id = identity(&tree.path().join("dir"));

    // The first section of `dir` waits inside until told to go on.
    let (inside, mut is_inside) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (go_on, gone_on) = std::sync::mpsc::channel::<()>();
    let gone_on = std::sync::Mutex::new(gone_on);
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    sections::inside::set(Some(Arc::new(move |of| {
        if of == id && first.swap(false, Ordering::SeqCst) {
            inside.send(()).unwrap();
            let _ = gone_on.lock().unwrap().recv_timeout(DEADLINE);
        }
    })));

    let (removing, made) = (Arc::clone(&fs), dir.clone());
    let remove =
        tokio::spawn(async move { removing.remove(&made, &checked_entry("doomed")).await });
    tokio::time::timeout(DEADLINE, is_inside.recv())
        .await
        .expect("the first change came into its section");
    let (creating, made) = (Arc::clone(&fs), dir.clone());
    let create = tokio::spawn(async move {
        creating
            .create(&made, &checked_entry("new"), 0o644, &Caller::DAEMON)
            .await
    });
    tokio::time::sleep(A_MOMENT).await;
    let waited = !create.is_finished();
    go_on.send(()).unwrap();
    let removed = tokio::time::timeout(DEADLINE, remove).await;
    let created = tokio::time::timeout(DEADLINE, create).await;
    sections::inside::set(None);
    assert!(waited, "the second change did not wait for the first");
    assert!(removed.unwrap().unwrap().is_ok());
    assert!(created.unwrap().unwrap().is_ok());
    assert!(tree.path().join("dir/new").exists());
    assert!(!tree.path().join("dir/doomed").exists());
}

/// Two directories on one stripe, renamed between at once both ways, and
/// a rename within one directory: nothing waits for itself or for the
/// other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_directories_on_one_stripe_and_one_directory_twice_do_not_deadlock() {
    let tree = TempDir::new().unwrap();
    let root = tree.path();
    std::fs::create_dir(root.join("a")).unwrap();
    let stripe = sections::stripe_of(identity(&root.join("a")));
    let mut other = None;
    for at in 0..100_000 {
        let path = root.join(format!("b{at}"));
        std::fs::create_dir(&path).unwrap();
        if sections::stripe_of(identity(&path)) == stripe {
            other = Some(format!("b{at}"));
            break;
        }
    }
    let other = other.expect("a directory on the stripe of `a`");
    let fs = Arc::new(LocalFilesystem::new(root, 1, HandleKey::for_test()).unwrap());
    let top = fs.root_file_handle();
    let a = fs.lookup(&top, &checked_lookup("a")).await.unwrap();
    let b = fs.lookup(&top, &checked_lookup(&other)).await.unwrap();
    std::fs::write(root.join("a/one"), b"1").unwrap();
    std::fs::write(root.join(&other).join("two"), b"2").unwrap();

    let mut moves = Vec::new();
    for round in 0..20 {
        let (fs1, a1, b1) = (Arc::clone(&fs), a.clone(), b.clone());
        moves.push(tokio::spawn(async move {
            let (from, to) = if round % 2 == 0 {
                (&a1, &b1)
            } else {
                (&b1, &a1)
            };
            let _ = fs1
                .rename(from, &checked_entry("one"), to, &checked_entry("one"))
                .await;
        }));
        let (fs2, a2, b2) = (Arc::clone(&fs), a.clone(), b.clone());
        moves.push(tokio::spawn(async move {
            let (from, to) = if round % 2 == 0 {
                (&b2, &a2)
            } else {
                (&a2, &b2)
            };
            let _ = fs2
                .rename(from, &checked_entry("two"), to, &checked_entry("two"))
                .await;
        }));
        let (fs3, a3) = (Arc::clone(&fs), a.clone());
        moves.push(tokio::spawn(async move {
            let (x, y) = (checked_entry("in-a"), checked_entry("in-a-too"));
            let _ = fs3.create(&a3, &x, 0o644, &Caller::DAEMON).await;
            let _ = fs3.rename(&a3, &x, &a3, &y).await;
            let _ = fs3.remove(&a3, &y).await;
        }));
    }
    let all = futures_util::future::join_all(moves);
    let done = tokio::time::timeout(DEADLINE, all).await;
    assert!(done.is_ok(), "the renames waited for one another");
    assert_eq!(durable::sections_held(), 0);
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// No stripe is held by anyone when a sync starts: every changing call of
/// the backend, each through every branch of its syncs (EXCLUSIVE CREATE
/// retransmitted, LINK and SETATTR of objects that are synced with their
/// filesystem, a kept file synced by a WRITE, a COMMIT and at shutdown),
/// with a sync for each. Alone in its process, so that no other test's
/// section is seen.
fn no_stripe_is_held_at_any_sync(_alone) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let tree = TempDir::new().unwrap();
        let root = tree.path();
        for name in ["sub", "gone-dir", "gone-dir-too"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        for name in ["file", "gone", "gone-too", "moving"] {
            std::fs::write(root.join(name), b"content").unwrap();
        }
        std::os::unix::fs::symlink("file", root.join("link")).unwrap();
        fifo(&root.join("fifo"));
        let fs = LocalFilesystem::new(root, 1, HandleKey::for_test()).unwrap();
        let top = fs.root_file_handle();
        let handle = async |name: &str| fs.lookup(&top, &checked_lookup(name)).await.unwrap();
        let (file, link, pipe, sub) = (
            handle("file").await,
            handle("link").await,
            handle("fifo").await,
            handle("sub").await,
        );

        let syncs = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicUsize::new(0));
        let (counted, wrong) = (Arc::clone(&syncs), Arc::clone(&held));
        durable::at_each_sync::set(Some(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            if !sections::all_free() || durable::sections_held() != 0 {
                wrong.fetch_add(1, Ordering::SeqCst);
            }
        })));
        let mut silent = Vec::new();
        let mut each = |what: &'static str, before: usize| {
            if syncs.load(Ordering::SeqCst) == before {
                silent.push(what);
            }
            syncs.load(Ordering::SeqCst)
        };
        let new = |name: &str| checked_entry(name);
        let own = &Caller::DAEMON;
        let mode = SetAttributes { mode: Some(0o640), ..Default::default() };
        let times = SetAttributes { mtime: SetTime::ServerTime, ..Default::default() };
        let mut at = syncs.load(Ordering::SeqCst);

        fs.create(&top, &new("made"), 0o644, own).await.unwrap();
        at = each("CREATE", at);
        fs.create_exclusive(&top, &new("excl"), own, [1; 8]).await.unwrap();
        at = each("CREATE EXCLUSIVE", at);
        fs.create_exclusive(&top, &new("excl"), own, [1; 8]).await.unwrap();
        at = each("CREATE EXCLUSIVE, retransmitted", at);
        fs.mkdir(&top, &new("made-dir"), 0o755, own).await.unwrap();
        at = each("MKDIR", at);
        fs.symlink(&top, &new("made-link"), "file", own).await.unwrap();
        at = each("SYMLINK", at);
        fs.mknod(&top, &new("made-fifo"), FileType::NamedPipe, 0o644, (0, 0), own)
            .await
            .unwrap();
        at = each("MKNOD", at);
        fs.setattr(&file, &mode).await.unwrap();
        at = each("SETATTR of a file", at);
        fs.setattr(&sub, &mode).await.unwrap();
        at = each("SETATTR of a directory", at);
        fs.setattr(&pipe, &mode).await.unwrap();
        at = each("SETATTR of a FIFO, synced with its filesystem", at);
        fs.setattr(&link, &times).await.unwrap();
        at = each("SETATTR of a link, synced with its filesystem", at);
        let size = SetAttributes { size: Some(3), ..Default::default() };
        fs.setattr(&file, &size).await.unwrap();
        at = each("SETATTR of the size", at);
        fs.link(&file, &sub, &new("second")).await.unwrap();
        at = each("LINK of a file", at);
        fs.link(&pipe, &sub, &new("second-fifo")).await.unwrap();
        at = each("LINK of a FIFO, synced with its filesystem", at);
        fs.rename(&top, &new("moving"), &top, &new("moved")).await.unwrap();
        at = each("RENAME in a directory", at);
        fs.rename(&top, &new("moved"), &sub, &new("moved")).await.unwrap();
        at = each("RENAME across directories", at);
        fs.remove(&top, &new("gone")).await.unwrap();
        at = each("REMOVE", at);
        fs.rmdir(&top, &new("gone-dir")).await.unwrap();
        at = each("RMDIR", at);
        let directory = || Gate::without_permission(Requires::Directory, false);
        let removed = fs.remove_checked(&top, directory(), &new("gone-too")).await;
        removed.unwrap().done.unwrap();
        at = each("REMOVE, checked", at);
        let removed = fs.rmdir_checked(&top, directory(), &new("gone-dir-too")).await;
        removed.unwrap().done.unwrap();
        at = each("RMDIR, checked", at);
        let stable = WriteAt::new(0, b"x").unwrap().asking(Stability::FileSync);
        fs.write(&file, stable).await.unwrap();
        at = each("WRITE FILE_SYNC", at);
        let unstable = WriteAt::new(1, b"y").unwrap().asking(Stability::Unstable);
        fs.write(&file, unstable).await.unwrap();
        fs.commit(&file, 0, 0).await.unwrap();
        at = each("WRITE UNSTABLE and COMMIT", at);
        let unstable = WriteAt::new(2, b"z").unwrap().asking(Stability::Unstable);
        fs.write(&file, unstable).await.unwrap();
        let open_files = Arc::clone(&fs.open_files);
        super::blocking(move || open_files.sync_all()).await.unwrap();
        each("a kept file synced at shutdown", at);
        durable::at_each_sync::set(None);

        assert!(silent.is_empty(), "made no sync: {silent:?}");
        assert_eq!(held.load(Ordering::SeqCst), 0, "a sync with a stripe held");
    });
}
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// The sticky rule fails closed: where it has to see the entry and cannot
/// for want of a descriptor (`EMFILE`, which `unlinkat` would not need),
/// a stranger's removal in a sticky directory is refused with that
/// error, and the entry stays; only an entry that is not there passes on
/// to the removal. Alone in its process: it lowers the descriptor limit.
fn the_sticky_rule_fails_closed_when_the_entry_cannot_be_seen(_alone) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let tree = TempDir::new().unwrap();
        let path = tree.path().join("d");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("entry"), b"e").unwrap();
        chmod(&path, 0o1777);
        let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
        let dir = fs
            .lookup(&fs.root_file_handle(), &checked_lookup("d"))
            .await
            .unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();
        let stranger = Identity::new(owner.wrapping_add(1).max(1), 65000, []);
        let gate = Gate {
            kind: Requires::Directory,
            read_only: false,
            who: stranger,
            want: Want::Bits(WRITE | EXEC),
        };
        let entry = checked_entry("entry");
        // One descriptor: the directory's. The entry cannot be held.
        let was = super::descriptors_per_request::leave_free(1);
        let answer = fs.remove_checked(&dir, gate, &entry).await;
        super::descriptors_per_request::restore(was);
        let error = answer.unwrap().done.unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_none(), "{error:#}");
        assert!(format!("{error:#}").contains("sticky rule"), "{error:#}");
        assert!(path.join("entry").exists(), "the entry stays");
    });
}
}
