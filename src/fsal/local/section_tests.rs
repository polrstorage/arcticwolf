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
use std::time::{Duration, SystemTime};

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
    let inside_hook = sections::inside::add(Arc::new(move |of| {
        if of == id {
            chmod(&inside, 0o700);
        }
    }));
    let leaving_hook = sections::leaving::add(Arc::new(move |of| {
        if of == id {
            chmod(&leaving, 0o750);
        }
    }));
    let ends = Section::of(&dir).map(Section::ended);
    drop(inside_hook);
    drop(leaving_hook);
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
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                chmod(&changed, changed_to);
            }
        }));
        let answer = fs.remove_checked(&dir, gate, &checked_entry("entry")).await;
        drop(inside_hook);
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

/// REMOVE's gate is judged again in the section on the directory's ACL
/// as the section reads it: an ACL that lets the stranger in when the
/// directory is opened (his own entry `rwx`, and everyone's: mode 0o777)
/// and denies him by his own entry once the section is had (others still
/// `rwx`) stops the removal: `Stopped::Refused`, and the entry stays. A
/// section judging on the mode alone, or on the ACL its open read, would
/// let him through.
#[tokio::test]
async fn an_acl_changed_before_the_section_is_judged_as_it_is_then() {
    let tree = TempDir::new().unwrap();
    let path = tree.path().join("d");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("entry"), b"e").unwrap();
    let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
    let dir = fs
        .lookup(&fs.root_file_handle(), &checked_lookup("d"))
        .await
        .unwrap();
    let owner = std::fs::metadata(&path).unwrap().uid();
    let uid = owner.wrapping_add(1).max(1);
    if !acl_for(&path, uid, 7, 7) {
        eprintln!("skipping: no POSIX ACLs here");
        return;
    }
    let gate = Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(uid, 65000, []),
        want: Want::Bits(WRITE | EXEC),
    };
    let (id, changed) = (identity(&path), path.clone());
    let inside_hook = sections::inside::add(Arc::new(move |of| {
        if of == id {
            assert!(acl_for(&changed, uid, 0, 7));
        }
    }));
    let answer = fs.remove_checked(&dir, gate, &checked_entry("entry")).await;
    drop(inside_hook);
    assert!(
        matches!(
            answer,
            Err(Stopped::Refused {
                refused: Refused::Denied,
                ..
            })
        ),
        "{answer:?}"
    );
    assert!(path.join("entry").exists(), "the entry stays");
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
    let inside_hook = sections::inside::add(Arc::new(move |of| {
        if of == id && first.swap(false, Ordering::SeqCst) {
            inside.send(()).unwrap();
            let _ = gone_on.lock().unwrap().recv_timeout(DEADLINE);
        }
    }));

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
    drop(inside_hook);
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
        fs.symlink(&top, &new("made-link"), &crate::fsal::name::checked_text("file"), own).await.unwrap();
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
        // The checked SETATTR: of a file, and of a FIFO, synced with its
        // filesystem.
        let anything = || Gate { kind: Requires::Any, ..making() };
        let set = fs.setattr_checked(&file, anything(), mode, None).await;
        set.unwrap().done.unwrap();
        at = each("SETATTR of a file, checked", at);
        let set = fs.setattr_checked(&pipe, anything(), mode, None).await;
        set.unwrap().done.unwrap();
        at = each("SETATTR of a FIFO, checked, synced with its filesystem", at);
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
        // The checked RENAME and LINK: within one directory, across two,
        // onto a name that is taken, and LINK of a file and of a FIFO.
        fn end<'a>(
            dir: &'a crate::fsal::FileHandle,
            name: &'a crate::fsal::EntryName,
        ) -> crate::fsal::RenameEnd<'a> {
            crate::fsal::RenameEnd {
                dir,
                gate: making(),
                name,
            }
        }
        let renamed = fs
            .rename_checked(end(&sub, &new("moved")), end(&sub, &new("moved-in")))
            .await;
        renamed.unwrap().done.unwrap();
        at = each("RENAME in a directory, checked", at);
        let renamed = fs
            .rename_checked(end(&sub, &new("moved-in")), end(&top, &new("made")))
            .await;
        renamed.unwrap().done.unwrap();
        at = each("RENAME across directories onto a name taken, checked", at);
        let files = || Gate::without_permission(Requires::NotDirectory, false);
        let linked = fs.link_checked(&file, files(), &sub, making(), &new("third")).await;
        linked.unwrap().done.unwrap();
        at = each("LINK of a file, checked", at);
        let linked = fs.link_checked(&pipe, files(), &sub, making(), &new("third-fifo")).await;
        linked.unwrap().done.unwrap();
        at = each("LINK of a FIFO, checked, synced with its filesystem", at);
        let removed = fs.remove_checked(&top, directory(), &new("gone-too")).await;
        removed.unwrap().done.unwrap();
        at = each("REMOVE, checked", at);
        let removed = fs.rmdir_checked(&top, directory(), &new("gone-dir-too")).await;
        removed.unwrap().done.unwrap();
        at = each("RMDIR, checked", at);
        // The creating checked calls, in every mode and with the rest of
        // what they were sent set on what they made (a second sync of it,
        // with its filesystem for a link and a FIFO).
        use crate::fsal::CreateHow::{Exclusive, Guarded, Unchecked};
        let made = |answer: Result<crate::fsal::Changed<crate::fsal::Durable<crate::fsal::Made>>, Stopped>| {
            let made = answer.unwrap().done.unwrap().into_inner();
            assert!(made.not_set.is_none(), "{:?}", made.not_set);
        };
        let none = SetAttributes::default();
        let sized = SetAttributes { size: Some(1), ..client_times() };
        made(fs.create_checked(&top, making(), &new("made-c"), Guarded(none)).await);
        at = each("CREATE GUARDED, checked", at);
        made(fs.create_checked(&top, making(), &new("made-c2"), Unchecked(sized)).await);
        at = each("CREATE UNCHECKED with the rest, checked", at);
        made(fs.create_checked(&top, making(), &new("excl-c"), Exclusive([2; 8])).await);
        at = each("CREATE EXCLUSIVE, checked", at);
        made(fs.create_checked(&top, making(), &new("excl-c"), Exclusive([2; 8])).await);
        at = each("CREATE EXCLUSIVE, checked, retransmitted", at);
        let size = SetAttributes { size: Some(0), ..Default::default() };
        made(fs.create_checked(&top, making(), &new("file"), Unchecked(size)).await);
        at = each("CREATE UNCHECKED of a file there, its size set, checked", at);
        made(fs.create_checked(&top, making(), &new("file"), Unchecked(none)).await);
        at = each("CREATE UNCHECKED of a file there, checked", at);
        made(fs.mkdir_checked(&top, making(), &new("dir-c"), none).await);
        at = each("MKDIR, checked", at);
        made(fs.mkdir_checked(&top, making(), &new("dir-c2"), client_times()).await);
        at = each("MKDIR with the rest, checked", at);
        made(fs.symlink_checked(&top, making(), &new("link-c"), &crate::fsal::name::checked_text("file"), none).await);
        at = each("SYMLINK, checked", at);
        made(fs.symlink_checked(&top, making(), &new("link-c2"), &crate::fsal::name::checked_text("file"), client_times()).await);
        at = each("SYMLINK with the rest, checked", at);
        let node = (FileType::NamedPipe, (0, 0));
        made(fs.mknod_checked(&top, making(), &new("fifo-c"), node, none).await);
        at = each("MKNOD, checked", at);
        made(fs.mknod_checked(&top, making(), &new("fifo-c2"), node, client_times()).await);
        at = each("MKNOD with the rest, checked", at);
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

/// The gate of the daemon itself making an entry: this process, which
/// asks no permission but search (CREATE's first half).
fn making() -> Gate {
    Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
            [],
        ),
        want: Want::Nothing,
    }
}

/// The gate of a stranger to the directory at `path` making an entry in
/// it: write and search asked.
fn strangers(path: &std::path::Path) -> Gate {
    let owner = std::fs::metadata(path).unwrap().uid();
    Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(owner.wrapping_add(1).max(1), 65000, []),
        want: Want::Bits(WRITE | EXEC),
    }
}

/// Times a client sets, and nothing else: the rest of what a creating
/// procedure sends, as a client's `touch` of what it made.
fn client_times() -> SetAttributes {
    let time = SetTime::ClientTime(crate::fsal::FileTime {
        seconds: 1_000_000,
        nseconds: 0,
    });
    SetAttributes {
        atime: time,
        mtime: time,
        ..SetAttributes::default()
    }
}

/// Which creating procedure a test makes its entry with: CREATE GUARDED
/// (`Create`), EXCLUSIVE or UNCHECKED, MKDIR, SYMLINK, MKNOD.
#[derive(Clone, Copy, Debug)]
enum Maker {
    Create,
    Exclusive,
    Unchecked,
    Mkdir,
    Symlink,
    Mknod,
}

const MAKERS: [Maker; 5] = [
    Maker::Create,
    Maker::Exclusive,
    Maker::Mkdir,
    Maker::Symlink,
    Maker::Mknod,
];

/// `maker`'s checked call of `name` in `dir`, by `gate`, the rest `sent`.
async fn make(
    fs: &LocalFilesystem,
    dir: &crate::fsal::FileHandle,
    gate: Gate,
    name: &str,
    maker: Maker,
    sent: SetAttributes,
) -> Result<crate::fsal::Changed<crate::fsal::Durable<crate::fsal::Made>>, Stopped> {
    let name = &checked_entry(name);
    match maker {
        Maker::Create => {
            let how = crate::fsal::CreateHow::Guarded(sent);
            fs.create_checked(dir, gate, name, how).await
        }
        Maker::Exclusive => {
            let how = crate::fsal::CreateHow::Exclusive([3; 8]);
            fs.create_checked(dir, gate, name, how).await
        }
        Maker::Unchecked => {
            let how = crate::fsal::CreateHow::Unchecked(sent);
            fs.create_checked(dir, gate, name, how).await
        }
        Maker::Mkdir => fs.mkdir_checked(dir, gate, name, sent).await,
        Maker::Symlink => {
            fs.symlink_checked(dir, gate, name, &crate::fsal::name::checked_text("x"), sent)
                .await
        }
        Maker::Mknod => {
            let node = (FileType::NamedPipe, (0, 0));
            fs.mknod_checked(dir, gate, name, node, sent).await
        }
    }
}

/// An export whose root holds a directory `d` of mode `mode`, and the
/// handle of `d`.
async fn with_a_directory(mode: u32) -> (TempDir, LocalFilesystem, crate::fsal::FileHandle) {
    let tree = TempDir::new().unwrap();
    let path = tree.path().join("d");
    std::fs::create_dir(&path).unwrap();
    chmod(&path, mode);
    let fs = LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap();
    let dir = fs
        .lookup(&fs.root_file_handle(), &checked_lookup("d"))
        .await
        .unwrap();
    (tree, fs, dir)
}

/// The directory's attributes before a creating call are read once its
/// stripe is had, and those after before it is given up: a chmod made the
/// moment the stripe is had shows in both (its ctime before, its mode
/// after), and one made as the section ends shows in neither. Each
/// creating call, on a directory of the test's own.
#[tokio::test]
async fn a_making_reads_its_directory_once_had_and_before_it_goes() {
    for maker in MAKERS {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        std::thread::sleep(Duration::from_millis(20));
        let id = identity(&path);
        let (inside, leaving) = (path.clone(), path.clone());
        let seen = Arc::new(std::sync::Mutex::new(None));
        let noted = Arc::clone(&seen);
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                chmod(&inside, 0o775);
                let meta = std::fs::metadata(&inside).unwrap();
                *noted.lock().unwrap() = Some((meta.ctime(), meta.ctime_nsec()));
            }
        }));
        let leaving_hook = sections::leaving::add(Arc::new(move |of| {
            if of == id {
                chmod(&leaving, 0o770);
            }
        }));
        let answer = make(&fs, &dir, making(), "new", maker, SetAttributes::default()).await;
        drop(inside_hook);
        drop(leaving_hook);
        let around = answer.unwrap().around;
        let before = around.before.expect("before, from the section");
        let after = around.after.expect("after, from the section");
        let ctime = seen.lock().unwrap().expect("the hook ran");
        assert_eq!(
            (before.ctime.seconds, i64::from(before.ctime.nseconds)),
            ctime,
            "{maker:?}: before, read once had"
        );
        assert_eq!(
            after.mode & 0o7777,
            0o775,
            "{maker:?}: after, read before it goes"
        );
        assert_eq!(mode_of(&path), 0o770, "{maker:?}");
    }
}

/// Each making the kernel refuses the caller, made as the caller once the
/// gate let it through: an ACL that denies the caller, set once the gate
/// was judged in the section (the gate reads the ACL too, and would
/// refuse first), EACCES; and an immutable directory, EPERM. The answer is
/// the making's error, and it carries the kernel's refusal as the
/// `Refused` (`Denied`, `NotPermitted`), whatever context is around it
/// (MKNOD's words, CREATE's directory, the entry's name); nothing is
/// made. Each creating call, CREATE in each of its modes (EXCLUSIVE has
/// looked for a file of its verifier at the name before it answers).
#[tokio::test]
async fn a_making_the_kernel_refuses_the_caller_carries_the_refusal() {
    use super::handles::as_caller::tests::{FS_IMMUTABLE_FL, deny_by_acl, set_flags};
    let stranger = || Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(4321, 4321, []),
        want: Want::Bits(WRITE | EXEC),
    };
    for maker in MAKERS.into_iter().chain([Maker::Unchecked]) {
        for wanted in [Refused::Denied, Refused::NotPermitted] {
            let (tree, fs, dir) = with_a_directory(0o777).await;
            let path = tree.path().join("d");
            let fixed = wanted == Refused::NotPermitted;
            let (id, denied) = (identity(&path), path.clone());
            let making_hook = (!fixed).then(|| {
                crate::fsal::local::before_making::add(Arc::new(move |of| {
                    if of == id {
                        assert!(deny_by_acl(&denied, 4321), "no POSIX ACLs here");
                    }
                }))
            });
            if fixed {
                assert!(set_flags(&path, FS_IMMUTABLE_FL), "no inode flags here");
            }
            let sent = SetAttributes::default();
            let answer = make(&fs, &dir, stranger(), "new", maker, sent).await;
            drop(making_hook);
            if fixed {
                assert!(set_flags(&path, 0));
            }
            let error = match answer {
                Ok(changed) => changed.done.err(),
                Err(stopped) => panic!("{maker:?}, {wanted:?}: stopped, {stopped:?}"),
            };
            let error = error.unwrap_or_else(|| panic!("{maker:?}, {wanted:?}: made"));
            let carried = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<Refused>())
                .copied();
            assert_eq!(carried, Some(wanted), "{maker:?}: {error:#}");
            let made = std::fs::symlink_metadata(path.join("new"));
            assert!(made.is_err(), "{maker:?}, {wanted:?}: made");
        }
    }
}

/// The gate of each creating call is judged again on the directory as
/// the section read it: write permission taken away between the open and
/// the section refuses the making, `Stopped::Refused` with the directory
/// as the section read it (none before: nothing was changed), and nothing
/// is made. A caller refused on what the open read takes no stripe.
#[tokio::test]
async fn a_making_is_judged_again_in_the_directorys_section() {
    for maker in MAKERS {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        let gate = strangers(&path);
        let id = identity(&path);
        let changed = path.clone();
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                chmod(&changed, 0o755);
            }
        }));
        let answer = make(
            &fs,
            &dir,
            gate.clone(),
            "new",
            maker,
            SetAttributes::default(),
        )
        .await;
        drop(inside_hook);
        match answer {
            Err(Stopped::Refused {
                refused: Refused::Denied,
                seen: Some(seen),
            }) => assert_eq!(seen.mode & 0o7777, 0o755, "{maker:?}"),
            other => panic!("{maker:?}: {other:?}"),
        }
        assert!(!path.join("new").exists(), "{maker:?}: nothing made");

        // Refused on what the open read: no section of the directory.
        let entered = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&entered);
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let answer = make(&fs, &dir, gate, "new", maker, SetAttributes::default()).await;
        drop(inside_hook);
        assert!(
            matches!(answer, Err(Stopped::Refused { .. })),
            "{maker:?}: {answer:?}"
        );
        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "{maker:?}: a stripe taken"
        );
    }
}

/// Give the directory at `path` a POSIX ACL that gives the user `uid`
/// `perm`, the owner and the group `rwx` and others `other` (0: its mode
/// reads 0o770, and only the ACL can let the user in); `false` where the
/// filesystem has no ACLs.
fn acl_for(path: &std::path::Path, uid: u32, perm: u16, other: u16) -> bool {
    // `system.posix_acl_access`: a version, then (tag, permission, id)
    // for the owner, the user, the group, the mask, the others
    // (include/uapi/linux/posix_acl_xattr.h, posix_acl.h).
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 7u16, u32::MAX),
        (2, perm, uid),
        (4, 7, u32::MAX),
        (0x10, 7, u32::MAX),
        (0x20, other, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let name = c"system.posix_acl_access";
    // SAFETY: both strings are NUL-terminated and the value is `acl`'s.
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    };
    rc == 0
}

/// The gate is judged in the directory's section on the ACL as the
/// section reads it, before the making: an ACL lets the stranger in when
/// the backend opens the directory (its mode, 0o770, lets him in nowhere)
/// and is changed to one that denies him between that open and the
/// section. The gate there refuses (`Stopped::Refused`), and nothing is
/// made; a gate that carried the ACL its open read would let the making
/// through to the kernel, whose refusal is the making's error, not this.
/// With the ACL left as it is, the stranger the ACL alone lets in makes
/// the entry: the gate lets him through, and the kernel lets him in.
#[tokio::test]
async fn the_gate_in_the_section_comes_before_the_making() {
    if !nix::unistd::geteuid().is_root() {
        eprintln!("skipping: needs root to act as another uid");
        return;
    }
    for maker in MAKERS {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        let gate = strangers(&path);
        let uid = gate.who.uid;
        if !acl_for(&path, uid, 7, 0) {
            eprintln!("skipping: no POSIX ACLs here");
            return;
        }
        let id = identity(&path);
        let changed = path.clone();
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                assert!(acl_for(&changed, uid, 0, 0));
            }
        }));
        let answer = make(&fs, &dir, gate.clone(), "new", maker, Default::default()).await;
        drop(inside_hook);
        assert!(acl_for(&path, uid, 7, 0));
        let made = make(&fs, &dir, gate, "made", maker, Default::default()).await;
        let made = made.map(|changed| changed.done.map(|_| ()));
        assert!(matches!(made, Ok(Ok(()))), "{maker:?}: {made:?}");
        assert!(
            std::fs::symlink_metadata(path.join("made")).is_ok(),
            "{maker:?}"
        );
        assert!(
            matches!(
                answer,
                Err(Stopped::Refused {
                    refused: Refused::Denied,
                    ..
                })
            ),
            "{maker:?}: {answer:?}"
        );
        assert!(
            !path.join("new").exists(),
            "{maker:?}: made before the gate"
        );
    }
}

/// CREATE UNCHECKED of a name that is taken acts on the object the
/// directory's section held for the name, never on what the name is by
/// the time that section is given up: the file held there has its size
/// set, and another put at the name as the section ends is left alone.
/// EXCLUSIVE answers the file held there by its verifier the same way.
#[tokio::test]
async fn a_taken_name_is_acted_on_as_the_section_held_it() {
    use crate::fsal::CreateHow::{Exclusive, Unchecked};
    let (tree, fs, dir) = with_a_directory(0o777).await;
    let path = tree.path().join("d");
    std::fs::write(path.join("taken"), b"held").unwrap();
    let id = identity(&path);
    let swapped = path.clone();
    let leaving_hook = sections::leaving::add(Arc::new(move |of| {
        if of == id {
            std::fs::rename(swapped.join("taken"), swapped.join("kept")).unwrap();
            std::fs::write(swapped.join("taken"), b"put there").unwrap();
        }
    }));
    let sized = SetAttributes {
        size: Some(1),
        ..SetAttributes::default()
    };
    let name = checked_entry("taken");
    let answer = fs
        .create_checked(&dir, making(), &name, Unchecked(sized))
        .await;
    drop(leaving_hook);
    let made = answer.unwrap().done.unwrap().into_inner();
    assert_eq!(std::fs::read(path.join("kept")).unwrap(), b"h");
    assert_eq!(std::fs::read(path.join("taken")).unwrap(), b"put there");
    assert_eq!(made.attrs.unwrap().fileid, identity(&path.join("kept")).ino);

    // EXCLUSIVE: the first made, then a retransmission whose name is
    // given to another file as the section ends.
    let excl = checked_entry("excl");
    let first = fs
        .create_checked(&dir, making(), &excl, Exclusive([5; 8]))
        .await;
    first.unwrap().done.unwrap();
    let swapped = path.clone();
    let leaving_hook = sections::leaving::add(Arc::new(move |of| {
        if of == id {
            std::fs::rename(swapped.join("excl"), swapped.join("excl-kept")).unwrap();
            std::fs::write(swapped.join("excl"), b"").unwrap();
        }
    }));
    let again = fs
        .create_checked(&dir, making(), &excl, Exclusive([5; 8]))
        .await;
    drop(leaving_hook);
    let found = again.unwrap().done.unwrap().into_inner();
    assert_eq!(
        found.attrs.unwrap().fileid,
        identity(&path.join("excl-kept")).ino
    );
}

/// The rest of what a creating call was sent is judged by `may_set` on
/// the new object before anything of it is set: a size too large for a
/// file, or a size on a directory, a link or a FIFO, is refused as such
/// (`Made::not_set`), the object stays as made, and the answer stands.
#[tokio::test]
async fn the_rest_is_judged_before_it_is_set() {
    for maker in MAKERS {
        if matches!(maker, Maker::Exclusive) {
            continue;
        }
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let size = match maker {
            Maker::Create => crate::limits::MAX_FILE_SIZE + 1,
            _ => 1,
        };
        let sent = SetAttributes {
            size: Some(size),
            ..SetAttributes::default()
        };
        let made = make(&fs, &dir, making(), "new", maker, sent).await;
        let made = made.unwrap().done.unwrap().into_inner();
        let refused = made.not_set.expect("refused");
        let refused = refused.downcast_ref::<Refused>().copied();
        match maker {
            Maker::Create => assert_eq!(refused, Some(Refused::TooLarge)),
            _ => assert!(
                matches!(refused, Some(Refused::Kind(..))),
                "{maker:?}: {refused:?}"
            ),
        }
        let new = std::fs::symlink_metadata(tree.path().join("d/new")).unwrap();
        assert_eq!(made.attrs.unwrap().fileid, new.ino(), "{maker:?}");
        assert!(!new.is_file() || new.len() == 0, "{maker:?}");
    }
}

/// A change of the rest that fails having set nothing (a time the kernel
/// refuses, EINVAL) leaves the object as made and says so
/// (`Made::not_set`), the answer standing; one that fails having set
/// something first (the size, then that time) is the request's error,
/// nothing of the change being known to be on stable storage.
#[tokio::test]
async fn the_rest_failing_part_way_is_an_error_and_failing_whole_is_not_set() {
    let (_tree, fs, dir) = with_a_directory(0o777).await;
    let refused_time = SetTime::ClientTime(crate::fsal::FileTime {
        seconds: 1,
        nseconds: 2_000_000_000,
    });
    let times = SetAttributes {
        mtime: refused_time,
        ..SetAttributes::default()
    };
    let made = make(&fs, &dir, making(), "times", Maker::Create, times).await;
    let made = made.unwrap().done.unwrap().into_inner();
    assert!(made.not_set.is_some(), "nothing set: the object stands");
    let sized = SetAttributes {
        size: Some(1),
        ..times
    };
    let failed = make(&fs, &dir, making(), "sized", Maker::Create, sized).await;
    let error = failed.unwrap().done.unwrap_err();
    assert!(
        crate::fsal::applied(&error).is_some_and(|set| set.size == Some(1)),
        "{error:#}"
    );
}

/// Whether this process may act as another uid (the creating calls are
/// made as the caller).
fn may_act_as_others() -> bool {
    if nix::unistd::geteuid().is_root() {
        return true;
    }
    eprintln!("skipping: needs root to act as another uid");
    false
}

/// A hook for the sections of the object at `path` alone: `then` done
/// inside each, on the thread that holds it, once that object exists and
/// is the section's.
fn on_the_section_of(
    path: std::path::PathBuf,
    then: impl Fn(&std::path::Path) + Send + Sync + 'static,
) -> sections::inside::Hook {
    Arc::new(move |of| {
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && (ObjectId {
                dev: meta.dev(),
                ino: meta.ino(),
            }) == of
        {
            then(&path);
        }
    })
}

/// The rest of what a creating call was sent is judged by `may_set` on
/// the new object as its own section reads it: given to another uid by
/// then (here, the moment that section has its stripe), the caller's
/// client times are refused as only the owner's to set
/// (`Refused::NotOwner`), and the object keeps the times of its making.
/// The change would be made by the server, which the kernel asks nothing
/// of: this judgment is the only one.
#[tokio::test]
async fn the_rest_is_judged_on_the_object_as_its_own_section_reads_it() {
    if !may_act_as_others() {
        return;
    }
    for maker in [Maker::Create, Maker::Mkdir] {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        let gate = strangers(&path);
        let inside_hook = sections::inside::add(on_the_section_of(path.join("new"), |new| {
            std::os::unix::fs::lchown(new, Some(5555), None).unwrap();
        }));
        let made = make(&fs, &dir, gate, "new", maker, client_times()).await;
        drop(inside_hook);
        let made = made.unwrap().done.unwrap().into_inner();
        let refused = made.not_set.expect("refused");
        assert_eq!(
            refused.downcast_ref::<Refused>(),
            Some(&Refused::NotOwner),
            "{maker:?}"
        );
        let meta = std::fs::symlink_metadata(path.join("new")).unwrap();
        assert_ne!(meta.mtime(), 1_000_000, "{maker:?}: the times were set");
        assert_eq!(meta.uid(), 5555, "{maker:?}");
    }
}

/// The mode a new object is made with is judged on the directory as its
/// section read it (`access::mode_for_new`), not as the open read it: a
/// set-gid directory whose bit is taken away between the open and the
/// section no longer takes the set-gid bit from a caller outside its
/// group, and the object keeps the mode it was sent (CREATE, and MKNOD
/// for the three others' shared section).
#[tokio::test]
async fn a_new_mode_is_judged_on_the_directory_as_its_section_reads_it() {
    if !may_act_as_others() {
        return;
    }
    for maker in [Maker::Create, Maker::Mknod] {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        std::os::unix::fs::chown(&path, None, Some(4242)).unwrap();
        chmod(&path, 0o2777);
        let gate = strangers(&path);
        let id = identity(&path);
        let changed = path.clone();
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id {
                chmod(&changed, 0o777);
            }
        }));
        let sent = SetAttributes {
            mode: Some(0o2755),
            ..SetAttributes::default()
        };
        let made = make(&fs, &dir, gate, "new", maker, sent).await;
        drop(inside_hook);
        made.unwrap().done.unwrap();
        assert_eq!(mode_of(&path.join("new")), 0o2755, "{maker:?}");
    }
}

/// CREATE UNCHECKED of a taken file with a size judges the file's gate
/// again in the file's own section: the file given to another uid, and
/// made unwritable for the caller, between the look and that section is
/// refused the truncate (`Refused::Denied`), and keeps its size.
#[tokio::test]
async fn a_taken_files_gate_is_judged_again_in_its_section() {
    if !may_act_as_others() {
        return;
    }
    let (tree, fs, dir) = with_a_directory(0o777).await;
    let path = tree.path().join("d");
    let gate = strangers(&path);
    let file = path.join("taken");
    std::fs::write(&file, b"held").unwrap();
    std::os::unix::fs::chown(&file, Some(gate.who.uid), None).unwrap();
    chmod(&file, 0o644);
    let inside_hook = sections::inside::add(on_the_section_of(file.clone(), |file| {
        std::os::unix::fs::chown(file, Some(5555), None).unwrap();
    }));
    let sized = SetAttributes {
        size: Some(0),
        ..SetAttributes::default()
    };
    let how = crate::fsal::CreateHow::Unchecked(sized);
    let answer = fs
        .create_checked(&dir, gate, &checked_entry("taken"), how)
        .await;
    drop(inside_hook);
    let error = answer.unwrap().done.unwrap_err();
    assert_eq!(
        error.downcast_ref::<Refused>(),
        Some(&Refused::Denied),
        "{error:#}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"held");
}

/// EXCLUSIVE tells its own file by all of the verifier's marks: a file
/// that is no longer empty, or whose atime no longer carries the
/// verifier (its mtime still does), is another file's, `AlreadyExists`.
/// In a read-only export the file that carries them is answered found,
/// as nfsd answers it, and nothing is made.
#[tokio::test]
async fn exclusive_finds_its_file_by_every_mark_of_the_verifier() {
    use crate::fsal::CreateHow::Exclusive;
    let (tree, fs, dir) = with_a_directory(0o777).await;
    let path = tree.path().join("d");
    let verifier = [6; 8];
    let exists =
        |answer: Result<crate::fsal::Changed<crate::fsal::Durable<crate::fsal::Made>>, Stopped>| {
            let error = answer.unwrap().done.unwrap_err();
            error
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .any(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
        };
    for name in ["written", "touched", "kept"] {
        let entry = checked_entry(name);
        let first = fs
            .create_checked(&dir, making(), &entry, Exclusive(verifier))
            .await;
        first.unwrap().done.unwrap();
    }
    std::fs::write(path.join("written"), b"x").unwrap();
    let touched = std::fs::File::options()
        .write(true)
        .open(path.join("touched"))
        .unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(12345);
    touched
        .set_times(std::fs::FileTimes::new().set_accessed(at))
        .unwrap();
    for name in ["written", "touched"] {
        let entry = checked_entry(name);
        let again = fs
            .create_checked(&dir, making(), &entry, Exclusive(verifier))
            .await;
        assert!(exists(again), "{name}");
    }
    let read_only = Gate {
        read_only: true,
        ..making()
    };
    let kept = checked_entry("kept");
    let found = fs
        .create_checked(&dir, read_only.clone(), &kept, Exclusive(verifier))
        .await;
    let found = found.unwrap();
    assert!(found.done.is_ok(), "read-only: its own file, found");
    assert!(found.around.before.is_none() && found.around.after.is_some());
    let other = fs
        .create_checked(&dir, read_only, &kept, Exclusive([7; 8]))
        .await;
    assert!(exists(other), "read-only: another verifier");
}

/// A verifier with the high bit of both words set makes a file whose
/// mtime and atime are below 2^31 seconds (what a filesystem whose times
/// end in 2038 can store), and the same request again finds that file and
/// is answered with it.
#[tokio::test]
async fn a_verifier_with_its_high_bits_set_is_stored_below_2038_and_found() {
    use crate::fsal::CreateHow::Exclusive;
    let (tree, fs, dir) = with_a_directory(0o777).await;
    let verifier = [0xc0, 1, 2, 3, 0x80, 4, 5, 6];
    let name = checked_entry("high");
    let first = fs
        .create_checked(&dir, making(), &name, Exclusive(verifier))
        .await;
    let first = first.unwrap().done.unwrap().into_inner();
    let meta = std::fs::metadata(tree.path().join("d/high")).unwrap();
    assert!(meta.mtime() < 1 << 31 && meta.atime() < 1 << 31);
    assert_eq!(meta.mtime(), 0x4001_0203);
    assert_eq!(meta.atime(), 0x0004_0506);
    let again = fs
        .create_checked(&dir, making(), &name, Exclusive(verifier))
        .await;
    let again = again.unwrap().done.unwrap().into_inner();
    assert_eq!(again.handle, first.handle);
}

/// What is put at the name behind the server's back (a process on the
/// host) after CREATE found it free, and before it makes the file, is
/// answered as a name taken: UNCHECKED answers the file there, never
/// EXIST; EXCLUSIVE answers a file that carries its verifier as found;
/// either with the directory after alone, nothing of it made by this
/// request.
#[tokio::test]
async fn what_is_put_at_the_name_before_the_making_is_a_name_taken() {
    use crate::fsal::CreateHow::{Exclusive, Unchecked};
    let verifier = [8; 8];
    for (how, put) in [
        (Unchecked(SetAttributes::default()), "behind"),
        (Exclusive(verifier), ""),
    ] {
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let path = tree.path().join("d");
        let id = identity(&path);
        let at = path.join("new");
        let making_hook = crate::fsal::local::before_making::add(Arc::new(move |of| {
            if of == id {
                std::fs::write(&at, put).unwrap();
                let (mtime, atime) = crate::fsal::verifier_times(verifier);
                let time = |s: u32| SystemTime::UNIX_EPOCH + Duration::from_secs(s.into());
                let file = std::fs::File::options().write(true).open(&at).unwrap();
                let times = std::fs::FileTimes::new()
                    .set_modified(time(mtime))
                    .set_accessed(time(atime));
                file.set_times(times).unwrap();
            }
        }));
        let answer = fs
            .create_checked(&dir, making(), &checked_entry("new"), how)
            .await;
        drop(making_hook);
        let changed = answer.unwrap();
        assert!(changed.done.is_ok(), "{how:?}: {:?}", changed.done.err());
        assert!(changed.around.before.is_none(), "{how:?}: vouched for");
        assert!(changed.around.after.is_some(), "{how:?}");
        assert_eq!(std::fs::read(path.join("new")).unwrap(), put.as_bytes());
    }
}

/// What a making answers of the new object is read from the descriptor
/// it is held by, after the last change made to it: the times the rest
/// set, for each creating call, and the handle of that object.
#[tokio::test]
async fn the_new_object_is_answered_after_the_rest_is_set() {
    for maker in MAKERS {
        if matches!(maker, Maker::Exclusive) {
            continue;
        }
        let (tree, fs, dir) = with_a_directory(0o777).await;
        let made = make(&fs, &dir, making(), "new", maker, client_times()).await;
        let made = made.unwrap().done.unwrap().into_inner();
        assert!(made.not_set.is_none(), "{maker:?}");
        let attrs = made.attrs.expect("attributes");
        assert_eq!(attrs.mtime.seconds, 1_000_000, "{maker:?}");
        let new = std::fs::symlink_metadata(tree.path().join("d/new")).unwrap();
        assert_eq!(
            (attrs.fileid, new.mtime()),
            (new.ino(), 1_000_000),
            "{maker:?}"
        );
        assert_eq!(fs.getattr(&made.handle).await.unwrap().fileid, new.ino());
    }
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// What CREATE has to see of a name fails closed: where it cannot look
/// for want of a descriptor (`EMFILE`), whether in the directory's
/// section or, its making gate refused, without one, or where it cannot
/// ask EXCLUSIVE's verifier of the file held, the request fails with that
/// error: neither "free" (a refusal, or a file made) nor "taken".
/// Alone in its process: it lowers the descriptor limit.
fn create_fails_closed_when_it_cannot_see_the_name(_alone) {
    use crate::fsal::CreateHow::{Exclusive, Guarded};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (tree, fs, dir) = with_a_directory(0o755).await;
        let path = tree.path().join("d");
        let none = SetAttributes::default();
        let name = checked_entry("new");
        // The directory's descriptor alone: the name cannot be held.
        for gate in [making(), strangers(&path)] {
            let was = super::descriptors_per_request::leave_free(1);
            let answer = fs.create_checked(&dir, gate, &name, Guarded(none)).await;
            super::descriptors_per_request::restore(was);
            let error = answer.unwrap().done.unwrap_err();
            assert!(error.downcast_ref::<Refused>().is_none(), "{error:#}");
            assert!(format!("{error:#}").contains("Could not see"), "{error:#}");
        }
        assert!(!path.join("new").exists());
        // A file there, held, whose verifier cannot be asked of it.
        std::fs::write(path.join("excl"), b"").unwrap();
        let excl = checked_entry("excl");
        let was = super::descriptors_per_request::leave_free(2);
        let answer = fs.create_checked(&dir, making(), &excl, Exclusive([9; 8])).await;
        super::descriptors_per_request::restore(was);
        let error = answer.unwrap().done.unwrap_err();
        assert!(format!("{error:#}").contains("Could not see"), "{error:#}");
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
