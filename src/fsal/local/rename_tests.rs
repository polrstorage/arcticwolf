// RENAME and LINK in one checked trip, held to what they promise
//
// `rename_held` and `link_held` (`super`) say what each answers: the
// gates judged on what the opens read and again on what the section read,
// the rules judged on the entries as the section holds them, both
// directories' attributes before and after from the section, the syncs
// outside it, and a stop that carries what nfsd's reply would. These tests
// hold each through the backend's own calls, with the hooks of
// `handles::sections` where something has to happen inside a section.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tempfile::TempDir;

use super::LocalFilesystem;
use super::handles::sections;
use crate::fsal::access::{EXEC, Identity, WRITE, Want};
use crate::fsal::name::{checked_entry, checked_lookup};
use crate::fsal::{
    Caller, FileHandle, Filesystem, Gate, HandleKey, Refused, RenameEnd, Requires, Stopped,
    StoppedAt, Which,
};

/// Longer than any of these requests takes, short enough to fail a test
/// that would wait for ever.
const DEADLINE: Duration = Duration::from_secs(20);

/// How long a request that waits is given to show that it waits.
const A_MOMENT: Duration = Duration::from_millis(300);

fn identity(path: &Path) -> super::ObjectId {
    let meta = std::fs::symlink_metadata(path).unwrap();
    super::ObjectId {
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

fn is_root() -> bool {
    if nix::unistd::geteuid().is_root() {
        return true;
    }
    eprintln!("skipping: needs root to act as another uid");
    false
}

/// The gate of this process on a directory: no permission asked, and the
/// rules judged as this process.
fn daemons() -> Gate {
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

/// The gate of `uid` changing a directory: write and search asked.
fn of(uid: u32) -> Gate {
    Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(uid, 65000, []),
        want: Want::Bits(WRITE | EXEC),
    }
}

/// The gate of LINK's file: any kind but a directory, no permission.
fn files() -> Gate {
    Gate::without_permission(Requires::NotDirectory, false)
}

/// An export whose root holds the directories `a` and `b` (0777, each with
/// a file `f`, `a` with a directory `sub` too), and their handles.
struct Tree {
    tree: TempDir,
    fs: Arc<LocalFilesystem>,
    a: FileHandle,
    b: FileHandle,
}

impl Tree {
    async fn new() -> Self {
        let tree = TempDir::new().unwrap();
        for dir in ["a", "b"] {
            std::fs::create_dir(tree.path().join(dir)).unwrap();
            chmod(&tree.path().join(dir), 0o777);
            std::fs::write(tree.path().join(dir).join("f"), b"f").unwrap();
        }
        std::fs::create_dir(tree.path().join("a/sub")).unwrap();
        let fs = Arc::new(LocalFilesystem::new(tree.path(), 1, HandleKey::for_test()).unwrap());
        let root = fs.root_file_handle();
        let a = fs.lookup(&root, &checked_lookup("a")).await.unwrap();
        let b = fs.lookup(&root, &checked_lookup("b")).await.unwrap();
        Tree { tree, fs, a, b }
    }

    fn path(&self, at: &str) -> PathBuf {
        self.tree.path().join(at)
    }

    async fn handle(&self, at: &str) -> FileHandle {
        let mut handle = self.fs.root_file_handle();
        for part in at.split('/') {
            handle = self
                .fs
                .lookup(&handle, &checked_lookup(part))
                .await
                .unwrap();
        }
        handle
    }

    /// RENAME of `from`'s `f` to `to`'s `t`, each directory by its gate.
    async fn rename(
        &self,
        (from, from_gate, f): (&FileHandle, Gate, &str),
        (to, to_gate, t): (&FileHandle, Gate, &str),
    ) -> Result<crate::fsal::Renamed<crate::fsal::Durable<()>>, StoppedAt> {
        let (f, t) = (checked_entry(f), checked_entry(t));
        let from = RenameEnd {
            dir: from,
            gate: from_gate,
            name: &f,
        };
        let to = RenameEnd {
            dir: to,
            gate: to_gate,
            name: &t,
        };
        self.fs.rename_checked(from, to).await
    }
}

/// A hook, for `sections::inside` or `sections::leaving`, that does `then`
/// in the section whose first object is `id` alone.
fn in_section_of(
    id: super::ObjectId,
    then: impl Fn() + Send + Sync + 'static,
) -> sections::inside::Hook {
    Arc::new(move |of| {
        if of == id {
            then();
        }
    })
}

/// What an answer's attributes after say of the size and the times, to
/// compare two sides by.
fn seen_after(around: &crate::fsal::Around) -> Option<(u64, i64, u32, i64, u32)> {
    around.after.as_ref().map(|after| {
        (
            after.size,
            after.mtime.seconds,
            after.mtime.nseconds,
            after.ctime.seconds,
            after.ctime.nseconds,
        )
    })
}

/// The ctime of `path`, as `(seconds, nanoseconds)`.
fn ctime_of(path: &Path) -> (i64, i64) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.ctime(), meta.ctime_nsec())
}

/// RENAME's attributes before are read once the section's stripes are
/// had, and those after before they are given up, for each directory of
/// its own: a chmod of both made the moment the stripes are had shows in
/// both (each directory's ctime before, its mode after), and one made as
/// the section ends shows in neither. The two directories are changed a
/// while apart, so that the target's attributes before answered from the
/// source's read would be seen. Within one directory both sides are the
/// one pair, and both carry their attributes before.
#[tokio::test]
async fn a_rename_reads_both_directories_once_had_and_before_they_go() {
    let t = Tree::new().await;
    let (a, b) = (t.path("a"), t.path("b"));
    let seen = Arc::new(std::sync::Mutex::new(None));
    let (noted, inside_a, inside_b) = (Arc::clone(&seen), a.clone(), b.clone());
    let inside_hook = sections::inside::add(in_section_of(identity(&a), move || {
        chmod(&inside_a, 0o775);
        std::thread::sleep(Duration::from_millis(20));
        chmod(&inside_b, 0o775);
        *noted.lock().unwrap() = Some((ctime_of(&inside_a), ctime_of(&inside_b)));
    }));
    let (leaving_a, leaving_b) = (a.clone(), b.clone());
    let leaving_hook = sections::leaving::add(in_section_of(identity(&a), move || {
        chmod(&leaving_a, 0o770);
        chmod(&leaving_b, 0o770);
    }));
    let renamed = t
        .rename((&t.a, daemons(), "f"), (&t.b, daemons(), "moved"))
        .await;
    drop(inside_hook);
    drop(leaving_hook);
    let renamed = renamed.unwrap();
    renamed.done.unwrap();
    let (a_ctime, b_ctime) = seen.lock().unwrap().expect("the hook ran");
    assert_ne!(a_ctime, b_ctime, "the two directories changed apart");
    let ctime = |around: &crate::fsal::Around| {
        let before = around.before.expect("before, from the section");
        (before.ctime.seconds, i64::from(before.ctime.nseconds))
    };
    assert_eq!(ctime(&renamed.from), a_ctime, "from: before, read once had");
    assert_eq!(ctime(&renamed.to), b_ctime, "to: before, read once had");
    for (side, around) in [("from", &renamed.from), ("to", &renamed.to)] {
        let after = around.after.as_ref().expect("after, from the section");
        assert_eq!(
            after.mode & 0o7777,
            0o775,
            "{side}: after, read before it goes"
        );
    }
    assert_eq!((mode_of(&a), mode_of(&b)), (0o770, 0o770));
    assert!(t.path("b/moved").exists() && !t.path("a/f").exists());

    // Within one directory: one pair, both sides of it.
    let within = t
        .rename((&t.b, daemons(), "moved"), (&t.b, daemons(), "back"))
        .await
        .unwrap();
    within.done.unwrap();
    assert!(within.from.before.is_some(), "one directory: before");
    assert_eq!(within.from.before, within.to.before);
    assert_eq!(seen_after(&within.from), seen_after(&within.to));
}

/// One directory reached by two ways (`a`, and `a/sub/..`) is one
/// directory: told by the objects held, as `Pair::of` tells it, so the
/// answer's two sides are one pair. (`Pair::of` itself, given two holds
/// of one directory, is held by `sections`' own tests; the syncs of a
/// rename within one directory, one, by `section_tests`.)
#[tokio::test]
async fn one_directory_by_two_ways_is_one_pair() {
    let t = Tree::new().await;
    let sub = t.handle("a/sub").await;
    let again = t.fs.lookup(&sub, &checked_lookup("..")).await.unwrap();
    let renamed = t
        .rename((&t.a, daemons(), "f"), (&again, daemons(), "g"))
        .await
        .unwrap();
    renamed.done.unwrap();
    assert!(renamed.from.before.is_some());
    assert_eq!(renamed.from.before, renamed.to.before);
    assert_eq!(seen_after(&renamed.from), seen_after(&renamed.to));
}

/// Each gate of a RENAME is judged again on the directory as the section
/// read it: write permission taken away from either directory between the
/// opens and the section stops the rename, as a stop at that directory,
/// with the attributes the section read and none before; a stop at the
/// target carries the source's attributes as judged, one at the source
/// nothing of the target. Nothing moves. Judged only on the opens, the
/// rename would go through.
#[tokio::test]
async fn each_gate_of_a_rename_is_judged_again_in_the_section() {
    for (shut, at) in [("a", Which::First), ("b", Which::Second)] {
        let t = Tree::new().await;
        let owner = std::fs::metadata(t.path("a")).unwrap().uid();
        let stranger = owner.wrapping_add(1).max(1);
        let (a, path) = (t.path("a"), t.path(shut));
        let inside_hook =
            sections::inside::add(in_section_of(identity(&a), move || chmod(&path, 0o755)));
        let answer = t
            .rename((&t.a, of(stranger), "f"), (&t.b, of(stranger), "moved"))
            .await;
        drop(inside_hook);
        match answer {
            Err(StoppedAt {
                at: stopped_at,
                stopped:
                    Stopped::Refused {
                        refused: Refused::Denied,
                        seen: Some(seen),
                    },
                other,
            }) => {
                assert_eq!(stopped_at, at, "{shut}");
                assert_eq!(seen.mode & 0o7777, 0o755, "{shut}: as the section read it");
                match at {
                    Which::First => assert!(other.is_none(), "{shut}: nothing of the target"),
                    Which::Second => {
                        let other = other.expect("the source, as judged");
                        assert_eq!(other.fileid, identity(&t.path("a")).ino, "{shut}");
                    }
                }
            }
            other => panic!("{shut}: {other:?}"),
        }
        assert!(
            t.path("a/f").exists() && !t.path("b/moved").exists(),
            "{shut}"
        );
    }
}

/// A stop carries what nfsd's reply carries: a stop at the first object
/// (refused by its gate, or not to be had) nothing of the second; a stop
/// at the second (refused, or not to be had) the first's attributes as
/// judged. Each row, for RENAME (the source, then the target) and for LINK
/// (the directory, then the file).
#[tokio::test]
async fn a_stop_carries_the_first_object_only_when_the_second_stopped_it() {
    let t = Tree::new().await;
    let owner = std::fs::metadata(t.path("a")).unwrap().uid();
    let stranger = owner.wrapping_add(1).max(1);
    std::fs::create_dir(t.path("gone")).unwrap();
    let gone = t.handle("gone").await;
    std::fs::remove_dir(t.path("gone")).unwrap();
    chmod(&t.path("b"), 0o755);
    let file = t.handle("a/f").await;
    let sub = t.handle("a/sub").await;
    let refused = |stopped: &Stopped| matches!(stopped, Stopped::Refused { seen: Some(_), .. });
    let failed = |stopped: &Stopped| matches!(stopped, Stopped::Failed(_));

    type Row<'a> = (&'a str, Result<(), StoppedAt>, Which, bool, bool);
    let renaming = |from: &FileHandle, gate_from: Gate, to: &FileHandle, gate_to: Gate| {
        let (from, to) = (from.clone(), to.clone());
        let t = &t;
        async move {
            t.rename((&from, gate_from, "f"), (&to, gate_to, "moved"))
                .await
                .map(drop)
        }
    };
    let linking = |file: &FileHandle, dir: &FileHandle, dir_gate: Gate| {
        let (file, dir) = (file.clone(), dir.clone());
        let fs = Arc::clone(&t.fs);
        async move {
            let name = checked_entry("second");
            fs.link_checked(&file, files(), &dir, dir_gate, &name)
                .await
                .map(drop)
        }
    };
    let rows: Vec<Row<'_>> = vec![
        (
            "RENAME, source refused",
            renaming(&t.b, of(stranger), &t.a, of(stranger)).await,
            Which::First,
            true,
            false,
        ),
        (
            "RENAME, source gone",
            renaming(&gone, daemons(), &t.a, daemons()).await,
            Which::First,
            false,
            false,
        ),
        (
            "RENAME, target refused",
            renaming(&t.a, of(stranger), &t.b, of(stranger)).await,
            Which::Second,
            true,
            true,
        ),
        (
            "RENAME, target gone",
            renaming(&t.a, daemons(), &gone, daemons()).await,
            Which::Second,
            false,
            true,
        ),
        (
            "LINK, directory refused",
            linking(&file, &t.b, of(stranger)).await,
            Which::First,
            true,
            false,
        ),
        (
            "LINK, directory gone",
            linking(&file, &gone, daemons()).await,
            Which::First,
            false,
            false,
        ),
        (
            "LINK, file a directory",
            linking(&sub, &t.a, daemons()).await,
            Which::Second,
            true,
            true,
        ),
        (
            "LINK, file gone",
            linking(&gone, &t.a, daemons()).await,
            Which::Second,
            false,
            true,
        ),
    ];
    for (row, answer, at, was_refused, carries_other) in rows {
        let stop = answer.expect_err(row);
        assert_eq!(stop.at, at, "{row}");
        if was_refused {
            assert!(refused(&stop.stopped), "{row}: {:?}", stop.stopped);
        } else {
            assert!(failed(&stop.stopped), "{row}: {:?}", stop.stopped);
        }
        assert_eq!(stop.other.is_some(), carries_other, "{row}");
    }
    assert!(t.path("a/f").exists() && t.path("b/f").exists());
    assert_eq!(std::fs::metadata(t.path("a/f")).unwrap().nlink(), 1);
}

/// One handle given twice is opened once, and judged by both gates all
/// the same (the trait lets the two differ), on what the open read: a
/// target gate that refuses is a stop at the second object, with the
/// first's attributes as judged, before any section is taken (a refused
/// caller takes no stripe), and nothing moves.
#[tokio::test]
async fn one_handle_given_twice_is_judged_by_both_gates() {
    let t = Tree::new().await;
    chmod(&t.path("b"), 0o755);
    let owner = std::fs::metadata(t.path("b")).unwrap().uid();
    let stranger = owner.wrapping_add(1).max(1);
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&entered);
    let inside_hook = sections::inside::add(in_section_of(identity(&t.path("b")), move || {
        counted.fetch_add(1, Ordering::SeqCst);
    }));
    let answer = t
        .rename((&t.b, daemons(), "f"), (&t.b, of(stranger), "g"))
        .await;
    drop(inside_hook);
    assert_eq!(entered.load(Ordering::SeqCst), 0, "a stripe taken");
    match answer {
        Err(StoppedAt {
            at: Which::Second,
            stopped:
                Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(seen),
                },
            other: Some(other),
        }) => {
            assert_eq!(seen.mode & 0o7777, 0o755);
            assert_eq!(other.fileid, identity(&t.path("b")).ino);
        }
        other => panic!("{other:?}"),
    }
    assert!(t.path("b/f").exists() && !t.path("b/g").exists());
}

/// RENAME's rules are judged on the entries the section holds by their
/// names, not on objects held before it: another object put at the name
/// of the entry moved, or of the entry replaced, the moment the stripes
/// are had (a stranger's file renamed over the caller's own, as a process
/// on the host could) is the one the sticky rule judges, and refuses
/// (`Refused::Sticky`), and nothing of the caller's moves. Holding the
/// entries before the section and judging them in it would let both
/// through.
#[tokio::test]
async fn the_rules_judge_what_is_at_the_names_in_the_section() {
    if !is_root() {
        return;
    }
    let (caller, other) = (4000u32, 5000u32);
    for (what, dir) in [("moved", "a"), ("replaced", "b")] {
        let t = Tree::new().await;
        chmod(&t.path("a"), 0o1777);
        chmod(&t.path("b"), 0o1777);
        for at in ["a/f", "b/f"] {
            std::os::unix::fs::lchown(t.path(at), Some(caller), Some(caller)).unwrap();
        }
        let spare = t.path(dir).join("spare");
        std::fs::write(&spare, b"theirs").unwrap();
        std::os::unix::fs::lchown(&spare, Some(other), Some(other)).unwrap();
        let name = t.path(dir).join("f");
        let inside_hook = sections::inside::add(in_section_of(identity(&t.path("a")), move || {
            std::fs::rename(&spare, &name).unwrap();
        }));
        let answer = t
            .rename((&t.a, of(caller), "f"), (&t.b, of(caller), "f"))
            .await;
        drop(inside_hook);
        let error = answer.unwrap().done.unwrap_err();
        assert_eq!(
            error.downcast_ref::<Refused>(),
            Some(&Refused::Sticky),
            "{what}"
        );
        assert_eq!(
            std::fs::read(t.path(dir).join("f")).unwrap(),
            b"theirs",
            "{what}"
        );
        assert!(t.path("a/f").exists() && t.path("b/f").exists(), "{what}");
    }
}

/// RENAME's rules are judged on the entries as the section holds them: a
/// change made the moment the stripes are had, to the entry moved or to
/// the entry replaced, is what the rule sees. In a sticky directory, an
/// entry of the caller's given to another uid then is refused
/// (`Refused::Sticky`), one of another's given to the caller then moves;
/// the same for the entry replaced; a directory of the caller's moved to
/// another parent, its write bit taken away then, is refused
/// (`Refused::Denied`). A refusal by a rule is the operation's error, with
/// both sides of both directories.
#[tokio::test]
async fn the_rules_judge_the_entries_as_the_section_holds_them() {
    if !is_root() {
        return;
    }
    let (caller, other) = (4000u32, 5000u32);
    // (what, the sticky directory or none, the entry changed, its owner
    // before, its owner in the section, a mode for it in the section, the
    // refusal)
    type Case = (
        &'static str,
        bool,
        &'static str,
        u32,
        u32,
        Option<u32>,
        Option<Refused>,
    );
    let cases: [Case; 5] = [
        (
            "moved, given away",
            true,
            "a/f",
            caller,
            other,
            None,
            Some(Refused::Sticky),
        ),
        (
            "moved, given to the caller",
            true,
            "a/f",
            other,
            caller,
            None,
            None,
        ),
        (
            "replaced, given away",
            true,
            "b/f",
            caller,
            other,
            None,
            Some(Refused::Sticky),
        ),
        (
            "replaced, given to the caller",
            true,
            "b/f",
            other,
            caller,
            None,
            None,
        ),
        (
            "a directory moved, made unwritable",
            false,
            "a/sub",
            caller,
            caller,
            Some(0o555),
            Some(Refused::Denied),
        ),
    ];
    for (what, sticky, entry, before, inside, mode, refusal) in cases {
        let t = Tree::new().await;
        if sticky {
            chmod(&t.path("a"), 0o1777);
            chmod(&t.path("b"), 0o1777);
        }
        let path = t.path(entry);
        std::os::unix::fs::lchown(&path, Some(before), Some(before)).unwrap();
        // The other entry is the caller's, so that only `entry` is judged.
        for at in ["a/f", "b/f", "a/sub"] {
            if at != entry {
                std::os::unix::fs::lchown(t.path(at), Some(caller), Some(caller)).unwrap();
            }
        }
        let changed = path.clone();
        let inside_hook = sections::inside::add(in_section_of(identity(&t.path("a")), move || {
            std::os::unix::fs::lchown(&changed, Some(inside), None).unwrap();
            if let Some(mode) = mode {
                chmod(&changed, mode);
            }
        }));
        let moved = if entry == "a/sub" { "sub" } else { "f" };
        let answer = t
            .rename((&t.a, of(caller), moved), (&t.b, of(caller), moved))
            .await;
        drop(inside_hook);
        let renamed = answer.unwrap();
        match refusal {
            Some(refusal) => {
                let error = renamed.done.unwrap_err();
                assert_eq!(error.downcast_ref::<Refused>(), Some(&refusal), "{what}");
                assert!(renamed.from.before.is_some(), "{what}: both sides");
                assert!(renamed.to.before.is_some(), "{what}: both sides");
                assert!(t.path("a").join(moved).exists(), "{what}: nothing moved");
            }
            None => {
                renamed.done.unwrap();
                assert!(!t.path("a").join(moved).exists(), "{what}: moved");
            }
        }
    }
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// A rule that has to see an entry and cannot, for any reason but its not
/// being there, fails closed: the rename is the operation's error (no
/// refusal: the OS error it met), nothing moves, and the answer carries
/// both sides. Here sticky directories, a stranger, and too few
/// descriptors to hold the entry moved (one: the one directory's), then
/// the entry replaced (two: both directories, the entry moved being let go). Only
/// an entry that is not there passes on to the rename's own answer
/// (NOENT). Alone in its process: it lowers the descriptor limit.
fn a_rule_that_cannot_see_its_entry_fails_closed(_alone) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let t = Tree::new().await;
            chmod(&t.path("a"), 0o1777);
            chmod(&t.path("b"), 0o1777);
            let owner = std::fs::metadata(t.path("a")).unwrap().uid();
            let stranger = owner.wrapping_add(1).max(1);
            // The entry replaced: the source's directory not sticky, so
            // that only the target's rule has to see its entry.
            for (free, to, which, mode) in [(1, &t.a, "moved", 0o1777), (2, &t.b, "replaced", 0o777)]
            {
                chmod(&t.path("a"), mode);
                let was = super::descriptors_per_request::leave_free(free);
                let answer = t
                    .rename((&t.a, of(stranger), "f"), (to, of(stranger), "f-2"))
                    .await;
                super::descriptors_per_request::restore(was);
                let renamed = answer.unwrap();
                let error = renamed.done.unwrap_err();
                assert!(error.downcast_ref::<Refused>().is_none(), "{which}: {error:#}");
                assert!(format!("{error:#}").contains(which), "{which}: {error:#}");
                assert!(renamed.from.before.is_some(), "{which}: both sides");
                assert!(t.path("a/f").exists(), "{which}: nothing moved");
            }
        });
}
}

/// RENAME is made with the caller's supplementary groups on: between two
/// directories only group 1111 may write (0770, root's), a caller whose
/// supplementary groups hold 1111 moves its entry, as the gate let it.
/// Made without them, the kernel would refuse it EACCES.
#[tokio::test]
async fn a_rename_is_made_with_the_callers_groups() {
    if !is_root() {
        return;
    }
    let t = Tree::new().await;
    for dir in ["a", "b"] {
        std::os::unix::fs::chown(t.path(dir), Some(0), Some(1111)).unwrap();
        chmod(&t.path(dir), 0o770);
    }
    let member = || Gate {
        kind: Requires::Directory,
        read_only: false,
        who: Identity::new(4000, 65000, [1111]),
        want: Want::Bits(WRITE | EXEC),
    };
    let renamed = t
        .rename((&t.a, member(), "f"), (&t.b, member(), "g"))
        .await
        .unwrap();
    renamed.done.unwrap();
    assert!(!t.path("a/f").exists() && t.path("b/g").exists());
}

/// A source that is not there is NOENT with both sides of both
/// directories, before equal to after, as nfsd answers it: it fills the
/// attributes before under `lock_rename`, before it looks the source up
/// (`nfsd_rename`, fs/nfsd/vfs.c v6.8, lines 1838, 1841 and 1850).
#[tokio::test]
async fn a_source_that_is_not_there_answers_both_sides() {
    let t = Tree::new().await;
    for to in [&t.a, &t.b] {
        let renamed = t
            .rename((&t.a, daemons(), "none"), (to, daemons(), "moved"))
            .await
            .unwrap();
        let error = renamed.done.unwrap_err();
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind);
        assert_eq!(kind, Some(std::io::ErrorKind::NotFound));
        for around in [&renamed.from, &renamed.to] {
            let (before, after) = (around.before.unwrap(), around.after.clone().unwrap());
            assert_eq!(before.ctime.seconds, after.ctime.seconds);
            assert_eq!(before.ctime.nseconds, after.ctime.nseconds);
            assert_eq!(before.size, after.size);
        }
    }
}

/// A change of either directory of a RENAME (a CREATE in the target, one
/// in the source), started while the rename is inside its section, has
/// not completed when the rename is let go from there, and completes
/// after.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_change_of_either_directory_waits_for_the_rename() {
    for changed in ["b", "a"] {
        let t = Tree::new().await;
        let id = identity(&t.path("a"));
        let (inside, mut is_inside) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (go_on, gone_on) = std::sync::mpsc::channel::<()>();
        let gone_on = std::sync::Mutex::new(gone_on);
        let first = Arc::new(AtomicBool::new(true));
        let inside_hook = sections::inside::add(Arc::new(move |of| {
            if of == id && first.swap(false, Ordering::SeqCst) {
                inside.send(()).unwrap();
                let _ = gone_on.lock().unwrap().recv_timeout(DEADLINE);
            }
        }));
        let (fs, a, b) = (Arc::clone(&t.fs), t.a.clone(), t.b.clone());
        let rename = tokio::spawn(async move {
            fs.rename(&a, &checked_entry("f"), &b, &checked_entry("moved"))
                .await
        });
        tokio::time::timeout(DEADLINE, is_inside.recv())
            .await
            .expect("the rename came into its section");
        let (fs, dir) = (Arc::clone(&t.fs), t.handle(changed).await);
        let create = tokio::spawn(async move {
            fs.create(&dir, &checked_entry("new"), 0o644, &Caller::DAEMON)
                .await
        });
        tokio::time::sleep(A_MOMENT).await;
        let waited = !create.is_finished();
        go_on.send(()).unwrap();
        let renamed = tokio::time::timeout(DEADLINE, rename).await;
        let created = tokio::time::timeout(DEADLINE, create).await;
        drop(inside_hook);
        assert!(waited, "{changed}: the CREATE did not wait for the rename");
        assert!(renamed.unwrap().unwrap().is_ok(), "{changed}");
        assert!(created.unwrap().unwrap().is_ok(), "{changed}");
        assert!(t.path(changed).join("new").exists(), "{changed}");
    }
}

/// LINK's directory attributes before are read once its stripe is had,
/// and those after before it is given up; its gate is judged again on
/// what the section read (write permission taken away then stops it, a
/// stop at the directory, nothing of the file); the file's attributes are
/// read after the link, one link more, and on a failure too (a name that
/// is taken: the directory's both sides, the file as it is).
#[tokio::test]
async fn a_link_reads_its_directory_in_the_section_and_its_file_after() {
    let t = Tree::new().await;
    let (a, file) = (t.path("a"), t.handle("b/f").await);
    let seen = Arc::new(std::sync::Mutex::new(None));
    let (noted, inside) = (Arc::clone(&seen), a.clone());
    let inside_hook = sections::inside::add(in_section_of(identity(&a), move || {
        chmod(&inside, 0o775);
        *noted.lock().unwrap() = Some(ctime_of(&inside));
    }));
    let leaving = a.clone();
    let leaving_hook = sections::leaving::add(in_section_of(identity(&a), move || {
        chmod(&leaving, 0o770);
    }));
    let name = checked_entry("second");
    let linked =
        t.fs.link_checked(&file, files(), &t.a, daemons(), &name)
            .await;
    drop(inside_hook);
    drop(leaving_hook);
    let linked = linked.unwrap();
    linked.done.unwrap();
    let before = linked.dir.before.expect("before, from the section");
    let ctime = seen.lock().unwrap().expect("the hook ran");
    assert_eq!(
        (before.ctime.seconds, i64::from(before.ctime.nseconds)),
        ctime
    );
    assert_eq!(linked.dir.after.unwrap().mode & 0o7777, 0o775);
    assert_eq!(mode_of(&a), 0o770);
    assert_eq!(
        linked.file.expect("the file after").nlink,
        2,
        "one link more"
    );

    // The name taken: both sides, the file as it is.
    chmod(&a, 0o777);
    let taken =
        t.fs.link_checked(&file, files(), &t.a, daemons(), &name)
            .await;
    let taken = taken.unwrap();
    assert!(taken.done.is_err());
    assert!(taken.dir.before.is_some() && taken.dir.after.is_some());
    assert_eq!(taken.file.expect("the file after").nlink, 2);

    // Judged again: write taken away in the section.
    let owner = std::fs::metadata(&a).unwrap().uid();
    let stranger = owner.wrapping_add(1).max(1);
    let shut = a.clone();
    let inside_hook =
        sections::inside::add(in_section_of(identity(&a), move || chmod(&shut, 0o755)));
    let third = checked_entry("third");
    let answer =
        t.fs.link_checked(&file, files(), &t.a, of(stranger), &third)
            .await;
    drop(inside_hook);
    match answer {
        Err(StoppedAt {
            at: Which::First,
            stopped:
                Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(seen),
                },
            other: None,
        }) => assert_eq!(seen.mode & 0o7777, 0o755),
        other => panic!("{other:?}"),
    }
    assert!(!t.path("a/third").exists());
}

/// What the rules judge an entry held by (`calls::links_of`): its kind as
/// its own `statx(2)` gives it, for each kind of object, its owner and
/// its mode. The rule on a directory moved tells a directory from what
/// is none by it (`access::Target`), and judges the write bit by its
/// mode.
#[test]
fn an_entry_held_is_seen_as_what_it_is() {
    use crate::fsal::FileType;
    let tree = TempDir::new().unwrap();
    let at = |name: &str| tree.path().join(name);
    std::fs::write(at("file"), b"f").unwrap();
    chmod(&at("file"), 0o640);
    std::fs::create_dir(at("dir")).unwrap();
    std::os::unix::fs::symlink("file", at("link")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(at("socket")).unwrap();
    let node = |name: &str, kind, dev| {
        let mode = rustix::fs::Mode::from_raw_mode(0o600);
        rustix::fs::mknodat(rustix::fs::CWD, &at(name), kind, mode, dev)
    };
    node("fifo", rustix::fs::FileType::Fifo, 0).unwrap();
    let mut kinds = vec![
        ("file", FileType::RegularFile),
        ("dir", FileType::Directory),
        ("link", FileType::SymbolicLink),
        ("socket", FileType::Socket),
        ("fifo", FileType::NamedPipe),
    ];
    if nix::unistd::geteuid().is_root() {
        let dev = rustix::fs::makedev(1, 3);
        node("chr", rustix::fs::FileType::CharacterDevice, dev).unwrap();
        node("blk", rustix::fs::FileType::BlockDevice, dev).unwrap();
        kinds.push(("chr", FileType::CharDevice));
        kinds.push(("blk", FileType::BlockDevice));
    }
    let dir = super::Pinned::open_for_test(tree.path(), Requires::Directory).unwrap();
    for (name, kind) in kinds {
        let held = super::handles::calls::hold(&dir, &checked_entry(name)).unwrap();
        let seen = super::handles::calls::links_of(&held).unwrap();
        let meta = std::fs::symlink_metadata(at(name)).unwrap();
        assert_eq!(seen.subject.ftype, kind, "{name}");
        assert_eq!(seen.subject.uid, meta.uid(), "{name}");
        assert_eq!(seen.subject.mode, meta.mode() & 0o7777, "{name}");
    }
}
