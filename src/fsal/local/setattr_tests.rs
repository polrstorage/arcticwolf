// SETATTR in one checked trip, held to what it promises
//
// `setattr_held` (`super`) says what it answers: the gate and the rules of
// a change of attributes judged on what the open read and again on what
// the object's section read, the change made there, the object's
// attributes before and after from the section, the sync outside it, and
// a refusal that carries the attributes judged and takes no stripe. These
// tests hold each through the backend's own calls, with the hooks of
// `handles::sections` where something has to happen inside a section.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;

use super::handles::sections::{self, Section};
use super::{LocalFilesystem, ObjectId, Pinned};
use crate::fsal::access::{Identity, Want};
use crate::fsal::name::{checked_entry, checked_lookup};
use crate::fsal::{
    Caller, Changed, Durable, FileHandle, FileTime, Filesystem, Gate, HandleKey, Refused, Requires,
    SetAttributes, SetTime, Stopped, WriteAt,
};

/// Longer than any of these requests takes, short enough to fail a test
/// that would wait for ever.
const DEADLINE: Duration = Duration::from_secs(20);

/// How long a request that waits is given to show that it waits.
const A_MOMENT: Duration = Duration::from_millis(300);

fn identity(path: &Path) -> ObjectId {
    let meta = std::fs::symlink_metadata(path).unwrap();
    ObjectId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn ctime_of(path: &Path) -> (i64, i64) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.ctime(), meta.ctime_nsec())
}

fn is_root() -> bool {
    if nix::unistd::geteuid().is_root() {
        return true;
    }
    eprintln!("skipping: needs root to act as another uid");
    false
}

/// The gate of SETATTR by `who`: a regular file when a size is set, any
/// object otherwise; no permission asked (the rules are `may_set`'s).
fn gate(who: Identity, wanted: &SetAttributes) -> Gate {
    let kind = if wanted.size.is_some() {
        Requires::RegularFile
    } else {
        Requires::Any
    };
    Gate {
        kind,
        read_only: false,
        who,
        want: Want::Nothing,
    }
}

fn root() -> Identity {
    Identity::new(0, 0, [])
}

/// What sets the mode `mode` and nothing else.
fn mode(mode: u32) -> SetAttributes {
    SetAttributes {
        mode: Some(mode),
        ..Default::default()
    }
}

/// What sets the size `size` and nothing else.
fn size(size: u64) -> SetAttributes {
    SetAttributes {
        size: Some(size),
        ..Default::default()
    }
}

/// `then` in each exclusive section of the object `id`, once its stripe
/// is had.
fn in_section_of(id: ObjectId, then: impl Fn() + Send + Sync + 'static) -> sections::inside::Hook {
    Arc::new(move |of| {
        if of == id {
            then();
        }
    })
}

/// An export whose root holds a file `file` (ten bytes, 0644), a
/// directory `d` and a FIFO `pipe`, and the handles of the three.
struct Tree {
    tree: TempDir,
    fs: Arc<LocalFilesystem>,
    file: FileHandle,
    dir: FileHandle,
    pipe: FileHandle,
}

impl Tree {
    async fn new() -> Self {
        let tree = TempDir::new().unwrap();
        std::fs::write(tree.path().join("file"), b"0123456789").unwrap();
        chmod(&tree.path().join("file"), 0o644);
        std::fs::create_dir(tree.path().join("d")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &tree.path().join("pipe"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let fs = Arc::new(LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap());
        let top = fs.root_file_handle();
        let handle = async |name: &str| fs.lookup(&top, &checked_lookup(name)).await.unwrap();
        let (file, dir, pipe) = (
            handle("file").await,
            handle("d").await,
            handle("pipe").await,
        );
        Tree {
            tree,
            fs,
            file,
            dir,
            pipe,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tree.path().join(name)
    }

    async fn set(
        &self,
        handle: &FileHandle,
        who: Identity,
        wanted: SetAttributes,
        guard: Option<FileTime>,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let gate = gate(who, &wanted);
        self.fs.setattr_checked(handle, gate, wanted, guard).await
    }
}

/// The ctime of `path` as a guard carries it.
fn guard_of(path: &Path) -> FileTime {
    let (seconds, nseconds) = ctime_of(path);
    FileTime {
        seconds,
        nseconds: nseconds as u32,
    }
}

/// What a refusal carries: the refusal and the attributes judged.
fn refusal(
    answer: Result<Changed<Durable<()>>, Stopped>,
) -> (Refused, crate::fsal::FileAttributes) {
    match answer {
        Err(Stopped::Refused {
            refused,
            seen: Some(seen),
        }) => (refused, seen),
        other => panic!("not a refusal with what was judged: {other:?}"),
    }
}

/// The attributes before are read once the object's stripe is had, and
/// those after before it goes: a chmod made the moment the stripe is had
/// shows in both (its ctime before, its mode after), and one made as the
/// section ends shows in neither; between them, the change asked for, in
/// the attributes after. Both sides are answered, and the object's own
/// stat agrees with them.
#[tokio::test]
async fn the_sides_are_read_once_the_stripe_is_had_and_before_it_goes() {
    let t = Tree::new().await;
    let path = t.path("file");
    let id = identity(&path);
    let opened_ctime = ctime_of(&path);
    let seen_inside = Arc::new(Mutex::new(None));
    let (inside, noted) = (path.clone(), Arc::clone(&seen_inside));
    let inside_hook = sections::inside::add(in_section_of(id, move || {
        std::thread::sleep(Duration::from_millis(20));
        chmod(&inside, 0o600);
        *noted.lock().unwrap() = Some(ctime_of(&inside));
    }));
    let leaving = path.clone();
    let leaving_hook = sections::leaving::add(in_section_of(id, move || chmod(&leaving, 0o611)));
    let stamp = SetAttributes {
        mtime: SetTime::ClientTime(FileTime {
            seconds: 1_000_000,
            nseconds: 7,
        }),
        ..Default::default()
    };
    let answer = t.set(&t.file, root(), stamp, None).await;
    drop(inside_hook);
    drop(leaving_hook);
    let changed = answer.unwrap();
    changed.done.unwrap();
    let inside_ctime = seen_inside.lock().unwrap().expect("the section was had");
    assert_ne!(
        inside_ctime, opened_ctime,
        "the chmod inside moved the ctime"
    );
    let before = changed.around.before.expect("both sides");
    assert_eq!(
        (before.ctime.seconds, i64::from(before.ctime.nseconds)),
        inside_ctime,
        "before: read once the stripe was had"
    );
    assert_eq!(before.size, 10);
    let after = changed.around.after.expect("both sides");
    assert_eq!(after.mode, 0o600, "after: read before the stripe went");
    assert_eq!((after.mtime.seconds, after.mtime.nseconds), (1_000_000, 7));
    assert_eq!(mode_of(&path), 0o611);
}

/// Every rule the change is judged by is judged again on what the
/// section read, and what decides is that: a change the open read let
/// through and the section's read does not is refused, with the
/// attributes the section read, and nothing is set; what is set is what
/// the section's read gives.
///
/// - the owner: the file the caller's at the open, another's in the
///   section; its mode is the owner's to change (NFS3ERR_PERM);
/// - write permission: the file writable by anyone at the open, by its
///   owner alone in the section; its size takes write permission
///   (NFS3ERR_ACCES);
/// - the group, for the set-gid bit: the caller in the file's group at
///   the open, not in the group it has in the section; its mode is set
///   without the bit;
/// - the ctime, for the guard: the guard the ctime at the open, another
///   ctime in the section (NFS3ERR_NOT_SYNC).
#[tokio::test]
async fn every_rule_is_judged_again_on_what_the_section_read() {
    if !is_root() {
        return;
    }
    let owner = Identity::new(1000, 1000, [4321]);
    let stranger = Identity::new(2000, 2000, []);
    let chown = |path: &Path, uid: Option<u32>, gid: Option<u32>| {
        std::os::unix::fs::chown(path, uid, gid).unwrap();
    };

    // The owner.
    let t = Tree::new().await;
    let path = t.path("file");
    chown(&path, Some(1000), Some(4321));
    let inside = path.clone();
    let inside_hook = sections::inside::add(in_section_of(identity(&path), move || {
        std::os::unix::fs::chown(&inside, Some(3000), None).unwrap();
    }));
    let answer = t.set(&t.file, owner.clone(), mode(0o600), None).await;
    drop(inside_hook);
    let (refused, seen) = refusal(answer);
    assert_eq!((refused, seen.uid), (Refused::NotOwner, 3000));
    assert_eq!(mode_of(&path), 0o644, "nothing set");

    // Write permission.
    let t = Tree::new().await;
    let path = t.path("file");
    chown(&path, Some(1000), None);
    chmod(&path, 0o666);
    let inside = path.clone();
    let inside_hook = sections::inside::add(in_section_of(identity(&path), move || {
        chmod(&inside, 0o644);
    }));
    let answer = t.set(&t.file, stranger.clone(), size(1), None).await;
    drop(inside_hook);
    let (refused, seen) = refusal(answer);
    assert_eq!((refused, seen.mode), (Refused::Denied, 0o644));
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789", "nothing set");

    // The group, for the set-gid bit.
    let t = Tree::new().await;
    let path = t.path("file");
    chown(&path, Some(1000), Some(4321));
    chmod(&path, 0o755);
    let inside = path.clone();
    let inside_hook = sections::inside::add(in_section_of(identity(&path), move || {
        std::os::unix::fs::chown(&inside, None, Some(5555)).unwrap();
    }));
    let answer = t.set(&t.file, owner.clone(), mode(0o2755), None).await;
    drop(inside_hook);
    answer.unwrap().done.unwrap();
    assert_eq!(
        mode_of(&path),
        0o755,
        "the bit of a group the caller is not in"
    );

    // The guard.
    let t = Tree::new().await;
    let path = t.path("file");
    let guard = guard_of(&path);
    let inside = path.clone();
    let inside_hook = sections::inside::add(in_section_of(identity(&path), move || {
        std::thread::sleep(Duration::from_millis(20));
        chmod(&inside, 0o640);
    }));
    let answer = t.set(&t.file, root(), size(1), Some(guard)).await;
    drop(inside_hook);
    let (refused, seen) = refusal(answer);
    assert_eq!((refused, seen.mode), (Refused::ChangedSince, 0o640));
    assert_ne!(
        (seen.ctime.seconds, seen.ctime.nseconds),
        (guard.seconds, guard.nseconds)
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789", "nothing set");
}

/// The object's stripe, held by a thread of its own until `release` is
/// dropped or sent to: what another request's section holds.
fn hold_stripe(path: PathBuf) -> std::sync::mpsc::Sender<()> {
    let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let object = Pinned::open_for_test(&path, Requires::Any).unwrap();
        let section = Section::of(&object).unwrap();
        held_tx.send(()).unwrap();
        let _ = released.recv_timeout(DEADLINE);
        drop(section.ended());
    });
    held_rx.recv_timeout(DEADLINE).expect("the stripe was had");
    release
}

/// A caller refused on what the open read takes no stripe: while another
/// thread holds the object's stripe, a refusal by each rule (the kind, a
/// read-only export, write permission, the guard, a size too large,
/// ownership) is answered without waiting for it, with the attributes
/// judged and nothing set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_caller_takes_no_stripe() {
    if !is_root() {
        return;
    }
    let t = Tree::new().await;
    let path = t.path("file");
    std::os::unix::fs::chown(&path, Some(1000), None).unwrap();
    let stranger = || Identity::new(2000, 2000, []);
    let stale = FileTime {
        seconds: 9,
        nseconds: 9,
    };
    let huge = size(crate::limits::MAX_FILE_SIZE + 1);
    let mut read_only = gate(root(), &mode(0o600));
    read_only.read_only = true;

    let release_dir = hold_stripe(t.path("d"));
    let release_file = hold_stripe(path.clone());
    async fn within<T>(answer: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .expect("answered while the stripe was held")
    }
    let cases = vec![
        (
            "kind",
            within(t.set(&t.dir, root(), size(0), None)).await,
            Refused::Kind(
                std::io::ErrorKind::IsADirectory,
                crate::fsal::FileType::Directory,
            ),
        ),
        (
            "read-only",
            within(t.fs.setattr_checked(&t.file, read_only, mode(0o600), None)).await,
            Refused::ReadOnly,
        ),
        (
            "write permission",
            within(t.set(&t.file, stranger(), size(0), None)).await,
            Refused::Denied,
        ),
        (
            "guard",
            within(t.set(&t.file, root(), mode(0o600), Some(stale))).await,
            Refused::ChangedSince,
        ),
        (
            "too large",
            within(t.set(&t.file, root(), huge, None)).await,
            Refused::TooLarge,
        ),
        (
            "ownership",
            within(t.set(&t.file, stranger(), mode(0o600), None)).await,
            Refused::NotOwner,
        ),
    ];
    drop((release_dir, release_file));
    for (what, answer, wanted) in cases {
        let (refused, seen) = refusal(answer);
        assert_eq!(refused, wanted, "{what}");
        assert!(seen.fileid != 0, "{what}: the attributes judged");
    }
    assert_eq!(mode_of(&path), 0o644, "nothing set");
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789", "nothing set");
}

/// A request held in its first exclusive section of `id`: what says it
/// came in, what lets it go on (sent to), and the hook it waits in, there
/// until it is dropped.
fn held_in_first_section(
    id: ObjectId,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<()>,
    std::sync::mpsc::Sender<()>,
    sections::hooks::Added,
) {
    let (inside, is_inside) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (go_on, gone_on) = std::sync::mpsc::channel::<()>();
    let gone_on = Mutex::new(gone_on);
    let first = AtomicBool::new(true);
    let hook = sections::inside::add(in_section_of(id, move || {
        if first.swap(false, Ordering::SeqCst) {
            inside.send(()).unwrap();
            let _ = gone_on.lock().unwrap().recv_timeout(DEADLINE);
        }
    }));
    (is_inside, go_on, hook)
}

/// A WRITE of the file, started while a SETATTR of it is inside its
/// section, has not completed when the SETATTR is let go from there, and
/// completes after: the WRITE takes the file's stripe shared, the SETATTR
/// exclusive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_started_inside_a_setattrs_section_waits_for_it() {
    let t = Tree::new().await;
    let (mut is_inside, go_on, inside_hook) = held_in_first_section(identity(&t.path("file")));
    let (fs, file) = (Arc::clone(&t.fs), t.file.clone());
    let setattr = tokio::spawn(async move {
        let wanted = mode(0o600);
        fs.setattr_checked(&file, gate(root(), &wanted), wanted, None)
            .await
            .map(|changed| changed.done.is_ok())
    });
    tokio::time::timeout(DEADLINE, is_inside.recv())
        .await
        .expect("the SETATTR came into its section");
    let (fs, file) = (Arc::clone(&t.fs), t.file.clone());
    let write = tokio::spawn(async move { fs.write(&file, WriteAt::new(0, b"W").unwrap()).await });
    tokio::time::sleep(A_MOMENT).await;
    let waited = !write.is_finished();
    go_on.send(()).unwrap();
    let set = tokio::time::timeout(DEADLINE, setattr).await;
    let written = tokio::time::timeout(DEADLINE, write).await;
    drop(inside_hook);
    assert!(waited, "the WRITE did not wait for the SETATTR");
    assert!(set.unwrap().unwrap().unwrap());
    assert!(written.unwrap().unwrap().is_ok());
    assert_eq!(std::fs::read(t.path("file")).unwrap(), b"W123456789");
}

/// A SETATTR of the file, started while a WRITE of it is inside its
/// shared section (at its `pwrite`), has not completed when the WRITE is
/// let go, and completes after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setattr_started_inside_a_writes_section_waits_for_it() {
    let t = Tree::new().await;
    let (inside, mut is_inside) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (go_on, gone_on) = std::sync::mpsc::channel::<()>();
    let gone_on = Mutex::new(gone_on);
    let first = AtomicBool::new(true);
    t.fs.export.before_each_write(move || {
        if first.swap(false, Ordering::SeqCst) {
            inside.send(()).unwrap();
            let _ = gone_on.lock().unwrap().recv_timeout(DEADLINE);
        }
    });
    let (fs, file) = (Arc::clone(&t.fs), t.file.clone());
    let write = tokio::spawn(async move { fs.write(&file, WriteAt::new(0, b"W").unwrap()).await });
    tokio::time::timeout(DEADLINE, is_inside.recv())
        .await
        .expect("the WRITE came into its section");
    let (fs, file) = (Arc::clone(&t.fs), t.file.clone());
    let setattr = tokio::spawn(async move {
        let wanted = size(3);
        fs.setattr_checked(&file, gate(root(), &wanted), wanted, None)
            .await
            .map(|changed| changed.done.is_ok())
    });
    tokio::time::sleep(A_MOMENT).await;
    let waited = !setattr.is_finished();
    go_on.send(()).unwrap();
    let written = tokio::time::timeout(DEADLINE, write).await;
    let set = tokio::time::timeout(DEADLINE, setattr).await;
    assert!(waited, "the SETATTR did not wait for the WRITE");
    assert!(written.unwrap().unwrap().is_ok());
    assert!(set.unwrap().unwrap().unwrap());
    assert_eq!(std::fs::read(t.path("file")).unwrap(), b"W12");
}

/// A SETATTR of a directory and a CREATE in it wait for each other: each
/// started while the other is inside the directory's section has not
/// completed when that one is let go, and completes after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setattr_of_a_directory_and_a_create_in_it_wait_for_each_other() {
    for setattr_first in [true, false] {
        let t = Tree::new().await;
        let (mut is_inside, go_on, inside_hook) = held_in_first_section(identity(&t.path("d")));
        let (fs, dir) = (Arc::clone(&t.fs), t.dir.clone());
        let setattr = async move {
            let wanted = mode(0o700);
            fs.setattr_checked(&dir, gate(root(), &wanted), wanted, None)
                .await
                .is_ok_and(|changed| changed.done.is_ok())
        };
        let (fs, dir) = (Arc::clone(&t.fs), t.dir.clone());
        let create = async move {
            fs.create(&dir, &checked_entry("new"), 0o644, &Caller::DAEMON)
                .await
                .is_ok()
        };
        let (first, second) = if setattr_first {
            (tokio::spawn(setattr), None)
        } else {
            (tokio::spawn(create), Some(setattr))
        };
        tokio::time::timeout(DEADLINE, is_inside.recv())
            .await
            .expect("the first came into the directory's section");
        let second = match second {
            Some(setattr) => tokio::spawn(setattr),
            None => {
                let (fs, dir) = (Arc::clone(&t.fs), t.dir.clone());
                tokio::spawn(async move {
                    fs.create(&dir, &checked_entry("new"), 0o644, &Caller::DAEMON)
                        .await
                        .is_ok()
                })
            }
        };
        tokio::time::sleep(A_MOMENT).await;
        let waited = !second.is_finished();
        go_on.send(()).unwrap();
        let first = tokio::time::timeout(DEADLINE, first).await;
        let second = tokio::time::timeout(DEADLINE, second).await;
        drop(inside_hook);
        assert!(
            waited,
            "setattr first: {setattr_first}: the second did not wait"
        );
        assert!(first.unwrap().unwrap(), "setattr first: {setattr_first}");
        assert!(second.unwrap().unwrap(), "setattr first: {setattr_first}");
        assert_eq!(mode_of(&t.path("d")), 0o700);
        assert!(t.path("d/new").exists());
    }
}

/// A change whose sync fails is answered with its sync's error and both
/// sides from the section, the change made in them: of a file, synced by
/// itself, and of a FIFO, synced with its filesystem through the export
/// root.
#[tokio::test]
async fn a_change_whose_sync_fails_is_answered_with_both_sides() {
    use crate::fsal::durable::record;
    let t = Tree::new().await;
    for (name, handle, failing) in [
        ("file", &t.file, t.path("file")),
        ("pipe", &t.pipe, t.tree.path().to_path_buf()),
    ] {
        let _failing = record::fail_syncs_of(record::at(&failing));
        let changed = t.set(handle, root(), mode(0o640), None).await.unwrap();
        let error = changed.done.unwrap_err();
        assert!(
            crate::fsal::not_synced(&error).is_some(),
            "{name}: {error:#}"
        );
        assert!(changed.around.before.is_some(), "{name}: before");
        let after = changed.around.after.expect("after");
        assert_eq!(after.mode, 0o640, "{name}: the change is made");
        assert_eq!(mode_of(&t.path(name)), 0o640);
    }
}

/// A handle whose object is gone before the open is the open's failure,
/// with nothing judged or set. One whose last name goes between the open
/// and the section changes the object held, which has no name left:
/// answered with both sides from the section, its link count after none.
#[tokio::test]
async fn a_handle_gone_before_the_open_or_after_it() {
    let t = Tree::new().await;
    std::fs::remove_file(t.path("file")).unwrap();
    match t.set(&t.file, root(), mode(0o600), None).await {
        Err(Stopped::Failed(error)) => assert_eq!(
            crate::fsal::HandleError::of(&error),
            Some(crate::fsal::Unusable::Gone),
            "{error:#}"
        ),
        other => panic!("{other:?}"),
    }

    let t = Tree::new().await;
    let gone = t.path("file");
    t.fs.once_held(move || std::fs::remove_file(&gone).unwrap());
    let changed = t.set(&t.file, root(), mode(0o600), None).await.unwrap();
    changed.done.unwrap();
    assert!(changed.around.before.is_some());
    let after = changed.around.after.expect("after");
    assert_eq!((after.mode, after.nlink), (0o600, 0));
}

/// The syncs that worked since `mark` of the objects at `paths`.
fn syncs_since(mark: usize, paths: &[PathBuf]) -> Vec<crate::fsal::durable::Event> {
    use crate::fsal::durable::{Event, record};
    let ids: Vec<_> = paths.iter().map(|path| record::at(path)).collect();
    record::since(mark, &ids)
        .into_iter()
        .map(|(_, event)| event)
        .filter(|event| matches!(event, Event::Synced(_)))
        .collect()
}

/// A checked SETATTR whose change comes to nothing (no attribute sent; a
/// mode alone on a symbolic link, which is dropped) sets nothing and syncs
/// nothing, on a regular file, a directory, a symbolic link and a FIFO:
/// no `fsync` of the object, no `syncfs` through the export root. It is
/// answered OK with both sides. A change of each that sets something, if
/// only to what it is (the mode it has; the owner it has, on the link),
/// moves the ctime and is synced as before: the object by itself, or its
/// filesystem through the export root.
#[tokio::test]
async fn a_checked_change_of_nothing_syncs_nothing() {
    use crate::fsal::durable::{Event, How};
    let t = Tree::new().await;
    std::os::unix::fs::symlink("file", t.path("link")).unwrap();
    let top = t.fs.root_file_handle();
    let link = t.fs.lookup(&top, &checked_lookup("link")).await.unwrap();
    let root_path = t.tree.path().to_path_buf();
    let own_uid = nix::unistd::geteuid().as_raw();
    for (name, handle, synced) in [
        ("file", &t.file, Event::Synced(How::Fsync)),
        ("d", &t.dir, Event::Synced(How::Fsync)),
        ("link", &link, Event::Synced(How::Syncfs)),
        ("pipe", &t.pipe, Event::Synced(How::Syncfs)),
    ] {
        let path = t.path(name);
        let watched = [path.clone(), root_path.clone()];
        let mut nothing = vec![("nothing", SetAttributes::default())];
        if name == "link" {
            nothing.push(("a mode alone", mode(0o600)));
        }
        for (what, wanted) in nothing {
            let ctime = ctime_of(&path);
            let mark = crate::fsal::durable::record::mark();
            let changed = t.set(handle, root(), wanted, None).await.unwrap();
            changed.done.unwrap();
            assert!(changed.around.before.is_some(), "{name}, {what}: before");
            assert!(changed.around.after.is_some(), "{name}, {what}: after");
            assert_eq!(syncs_since(mark, &watched), [], "{name}, {what}");
            assert_eq!(ctime_of(&path), ctime, "{name}, {what}: nothing set");
        }

        let something = if name == "link" {
            SetAttributes {
                uid: Some(own_uid),
                ..Default::default()
            }
        } else {
            mode(mode_of(&path))
        };
        let ctime = ctime_of(&path);
        std::thread::sleep(Duration::from_millis(20));
        let mark = crate::fsal::durable::record::mark();
        let changed = t.set(handle, root(), something, None).await.unwrap();
        changed.done.unwrap();
        assert_eq!(syncs_since(mark, &watched), [synced], "{name}: a change");
        assert_ne!(ctime_of(&path), ctime, "{name}: the ctime moved");
    }
}

/// Every attribute, each alone (`SetAttributes::each_alone`: the mode, the
/// owner, the group, the size of a regular file, each time as a client's
/// and as the server's), through the checked call, is synced before it is
/// answered: a regular file and a directory by themselves, a symbolic link
/// and a FIFO with their filesystem through the export root. None of them
/// is taken for a change of nothing.
#[tokio::test]
async fn every_attribute_alone_is_synced_before_it_is_answered() {
    use crate::fsal::FileType;
    use crate::fsal::durable::{Event, How};
    let t = Tree::new().await;
    std::os::unix::fs::symlink("file", t.path("link")).unwrap();
    let top = t.fs.root_file_handle();
    let link = t.fs.lookup(&top, &checked_lookup("link")).await.unwrap();
    let root_path = t.tree.path().to_path_buf();
    let (uid, gid) = (
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    for (name, handle, ftype, synced) in [
        (
            "file",
            &t.file,
            FileType::RegularFile,
            Event::Synced(How::Fsync),
        ),
        ("d", &t.dir, FileType::Directory, Event::Synced(How::Fsync)),
        (
            "link",
            &link,
            FileType::SymbolicLink,
            Event::Synced(How::Syncfs),
        ),
        (
            "pipe",
            &t.pipe,
            FileType::NamedPipe,
            Event::Synced(How::Syncfs),
        ),
    ] {
        let watched = [t.path(name), root_path.clone()];
        for (what, wanted) in SetAttributes::each_alone(ftype, uid, gid) {
            let mark = crate::fsal::durable::record::mark();
            let changed = t.set(handle, root(), wanted, None).await.unwrap();
            changed.done.unwrap();
            assert_eq!(syncs_since(mark, &watched), [synced], "{name}: {what}");
        }
    }
}

/// Data written UNSTABLE is left as it is by a checked SETATTR of nothing:
/// the file is not synced, and the write verifier does not change, so a
/// COMMIT after answers the verifier the WRITE answered.
#[tokio::test]
async fn a_checked_change_of_nothing_leaves_unstable_data_unsynced() {
    use crate::fsal::Stability;
    let t = Tree::new().await;
    let path = t.path("file");
    let at = WriteAt::new(0, b"W").unwrap().asking(Stability::Unstable);
    let written = t.fs.write(&t.file, at).await.unwrap();
    assert_eq!(written.committed(), Stability::Unstable);
    let mark = crate::fsal::durable::record::mark();
    let changed = t
        .set(&t.file, root(), SetAttributes::default(), None)
        .await
        .unwrap();
    changed.done.unwrap();
    let watched = [path.clone(), t.tree.path().to_path_buf()];
    assert_eq!(syncs_since(mark, &watched), [], "the file not synced");
    let committed = t.fs.commit(&t.file, 0, 0).await.unwrap().into_inner();
    assert_eq!(committed, written.verifier(), "the verifier unchanged");
}

/// A runtime for a test that runs alone in its process.
fn alone_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

crate::test_children::alone_test! {
crate::test_children::Setup::WithoutChown,
/// A change that fails makes no sync, whole (the owner alone, refused
/// EPERM by a daemon without CAP_CHOWN, nothing set) or part-way (the
/// mode set, then the owner refused): the client is answered an error,
/// not told the change is on stable storage. Counted as `sync_tests`
/// counts the syncs of an object. Alone in its process: it runs without
/// CAP_CHOWN.
fn a_change_that_fails_makes_no_sync(_alone) {
    use crate::fsal::durable::{Event, record};
    alone_runtime().block_on(async {
        let t = Tree::new().await;
        let path = t.path("file");
        let owner = SetAttributes {
            uid: Some(1234),
            ..Default::default()
        };
        let mode_and_owner = SetAttributes {
            mode: Some(0o600),
            ..owner
        };
        for (what, wanted, mode_after) in
            [("whole", owner, 0o644), ("part-way", mode_and_owner, 0o600)]
        {
            let mark = record::mark();
            let changed = t.set(&t.file, root(), wanted, None).await.unwrap();
            let error = changed.done.unwrap_err();
            assert!(crate::fsal::not_permitted(&error), "{what}: {error:#}");
            assert!(changed.around.before.is_some(), "{what}: both sides");
            assert_eq!(mode_of(&path), mode_after, "{what}");
            let synced = record::since(mark, &[record::at(&path)])
                .into_iter()
                .filter(|(_, event)| matches!(event, Event::Synced(_)))
                .count();
            assert_eq!(synced, 0, "{what}: a sync of a change that failed");
        }
    });
}
}

/// `fcntl(2)` of `file` with `command` and `arg`, for a lease: what it
/// answered, or the error.
fn lease_call(file: &std::fs::File, command: i32, arg: i32) -> std::io::Result<i32> {
    use std::os::fd::AsRawFd;
    // SAFETY: F_SETLEASE and F_GETLEASE on a descriptor `file` holds open;
    // neither takes a pointer.
    let answer = unsafe { libc::fcntl(file.as_raw_fd(), command, arg) };
    if answer == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(answer)
    }
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A change of size waits, at its open for writing, for a lease another
/// process holds on the file to be given up (`F_SETLEASE`, fcntl(2); up
/// to /proc/sys/fs/lease-break-time, 45 seconds by default), and holds no
/// section while it waits: another SETATTR of the same file is answered
/// meanwhile. The size is set once the lease is given up. The lease is
/// held here, its break signal (SIGIO, whose default ends the process)
/// ignored: alone in its process. It is released at the end whatever came
/// before, so nothing waits out the break time.
fn a_size_change_waiting_for_a_lease_holds_no_section(_alone) {
    alone_runtime().block_on(async {
        let t = Tree::new().await;
        let path = t.path("file");
        // SAFETY: SIG_IGN for SIGIO, in a process that runs this test alone.
        assert_ne!(unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) }, libc::SIG_ERR);
        let leased = std::fs::File::open(&path).unwrap();
        lease_call(&leased, libc::F_SETLEASE, libc::F_RDLCK).expect("a read lease on the file");

        let (fs, file) = (Arc::clone(&t.fs), t.file.clone());
        let sized = tokio::spawn(async move {
            let wanted = size(3);
            fs.setattr_checked(&file, gate(root(), &wanted), wanted, None)
                .await
                .map(|changed| changed.done.is_ok())
        });
        tokio::time::sleep(A_MOMENT).await;
        // While a break is under way, F_GETLEASE answers what the lease is
        // to become: nothing, for a writer.
        let breaking = lease_call(&leased, libc::F_GETLEASE, 0).unwrap() == libc::F_UNLCK;
        let waiting = !sized.is_finished();
        let wanted = mode(0o600);
        let other = tokio::time::timeout(
            Duration::from_secs(5),
            t.fs.setattr_checked(&t.file, gate(root(), &wanted), wanted, None),
        )
        .await;
        let still_waiting = !sized.is_finished();
        lease_call(&leased, libc::F_SETLEASE, libc::F_UNLCK).unwrap();
        let sized = tokio::time::timeout(DEADLINE, sized).await;

        assert!(breaking, "the open for writing broke the lease");
        assert!(waiting, "the change of size waited for the lease");
        let other = other.expect("another SETATTR answered while the size waited");
        other.unwrap().done.unwrap();
        assert!(still_waiting, "the size waited until the lease was given up");
        assert!(sized.unwrap().unwrap().unwrap(), "the size set");
        assert_eq!(std::fs::read(&path).unwrap(), b"012");
        assert_eq!(mode_of(&path), 0o600);
    });
}
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// The file is opened for a size before the section, and what the open
/// came to is answered where it was before it moved: only once the
/// section's judgment has let the size through. An open that fails (no
/// descriptor left once the file is held) of a change the section then
/// refuses (its guard, the file changed the moment its stripe is had) is
/// answered the refusal, with nothing set; of one it lets through, the
/// open's error, with both sides. Alone in its process: it lowers the
/// descriptor limit.
fn a_failed_open_for_a_size_is_answered_after_the_sections_judgment(_alone) {
    alone_runtime().block_on(async {
        let t = Tree::new().await;
        let path = t.path("file");
        let starved = async |guard: Option<FileTime>| {
            let was = Arc::new(Mutex::new(None));
            let kept = Arc::clone(&was);
            t.fs.once_held(move || *kept.lock().unwrap() = Some(no_descriptor_more()));
            let answer = t.set(&t.file, root(), size(1), guard).await;
            let limit = was.lock().unwrap().take().expect("the file was held");
            super::descriptors_per_request::restore(limit);
            answer
        };

        let inside = path.clone();
        let inside_hook = sections::inside::add(in_section_of(identity(&path), move || {
            std::thread::sleep(Duration::from_millis(20));
            chmod(&inside, 0o640);
        }));
        let answer = starved(Some(guard_of(&path))).await;
        drop(inside_hook);
        let (refused, seen) = refusal(answer);
        assert_eq!((refused, seen.mode), (Refused::ChangedSince, 0o640));
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789", "nothing set");

        let changed = starved(None).await.expect("let through by the section");
        let error = changed.done.unwrap_err();
        assert!(format!("{error:#}").contains("os error 24"), "{error:#}");
        assert!(changed.around.before.is_some() && changed.around.after.is_some());
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789", "nothing set");
    });
}
}

/// No descriptor more can be opened by this process from now on: the
/// limit lowered to the lowest number free; the limit as it was.
fn no_descriptor_more() -> libc::rlimit {
    // SAFETY: F_GETFD only asks whether a descriptor is open.
    let is_open = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
    let lowest_free = (0..).find(|fd| !is_open(*fd)).unwrap();
    let mut was = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `was` is a valid rlimit for getrlimit to fill in.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
    let lowered = libc::rlimit {
        rlim_cur: lowest_free as u64,
        rlim_max: was.rlim_max,
    };
    // SAFETY: a valid rlimit, for this process, which runs this test alone.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
    was
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// An object that cannot be opened to be synced (a FIFO) is synced with
/// its filesystem through the export root, which is opened before
/// anything is changed: when it cannot be (no descriptor left once the
/// FIFO is held), the call is `Stopped::Failed` with that error, and
/// nothing is set. Alone in its process: it lowers the descriptor limit.
fn an_export_root_that_cannot_be_opened_stops_the_change(_alone) {
    alone_runtime().block_on(async {
        let t = Tree::new().await;
        let was = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&was);
        t.fs.once_held(move || *kept.lock().unwrap() = Some(no_descriptor_more()));
        let answer = t.set(&t.pipe, root(), mode(0o640), None).await;
        let limit = was.lock().unwrap().take().expect("the FIFO was held");
        super::descriptors_per_request::restore(limit);
        match answer {
            // The open of the export root (a directory required; the
            // FIFO's asks for any kind), refused for want of a descriptor.
            Err(Stopped::Failed(error)) => {
                let said = format!("{error:#}");
                assert!(said.contains("where Directory is required"), "{said}");
                assert!(said.contains("os error 24"), "{said}");
            }
            other => panic!("not stopped: {other:?}"),
        }
        assert_eq!(mode_of(&t.path("pipe")), 0o600, "nothing set");
    });
}
}
