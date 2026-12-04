// A directory listed from the kernel's positions: what holds of it
//
// What `crate::fsal::listing` says of a listing, on the filesystem the
// tests run on (a tmpfs) and, for what is the filesystem's own to keep,
// on a real ext4, XFS and btrfs: an entry that is in the directory for the
// whole of a listing made in many calls is given exactly once, whatever
// is removed, added and renamed between the calls.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use tempfile::TempDir;

use super::{LocalFilesystem, calls, not_listed, not_looked};
use crate::fsal::listing::collect::{Collector, Seen, names, whole};
use crate::fsal::listing::{self, DirCookie, Ended, NotLooked, Which, cookie_refused};
use crate::fsal::name::checked_lookup;
use crate::fsal::{Boundary, FileHandle, FileType, Filesystem, HandleError, HandleKey, Unusable};
use crate::test_volumes::{Volume, volume_test};

fn export(path: &Path) -> LocalFilesystem {
    LocalFilesystem::new(path, 1, HandleKey::for_test()).unwrap()
}

fn touch(dir: &Path, name: &str) {
    std::fs::write(dir.join(name), b"").unwrap();
}

fn ino(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).unwrap().ino()
}

/// Up to `take` entries of `dir` after `from`, and how the listing ended.
async fn some(
    fs: &LocalFilesystem,
    dir: &FileHandle,
    from: DirCookie,
    take: usize,
) -> (Vec<Seen>, Ended) {
    let listing = listing::list(fs, dir, from, Collector::taking(take))
        .await
        .unwrap();
    (listing.sink.seen, listing.ended)
}

/// How often each name is among `seen`.
fn times(seen: &[Seen]) -> BTreeMap<String, usize> {
    let mut times = BTreeMap::new();
    for entry in seen {
        *times.entry(entry.name()).or_default() += 1;
    }
    times
}

/// A listing ends where the sink has no room, before the entry it did not
/// take, and one taken up at the position of any entry goes on with
/// exactly the entries that followed it. The directory has ended only once
/// its last entry was taken.
#[tokio::test]
async fn a_listing_ends_where_the_sink_has_no_room_and_is_taken_up_after_any_entry() {
    let tree = TempDir::new().unwrap();
    for name in ["a", "b", "c", "d", "e"] {
        touch(tree.path(), name);
    }
    let fs = export(tree.path());
    let root = fs.root_file_handle();
    let (all, ended) = some(&fs, &root, DirCookie::START, 100).await;
    assert_eq!(ended, Ended::EndOfDirectory);
    let mut sorted: Vec<String> = all.iter().map(Seen::name).collect();
    sorted.sort();
    assert_eq!(sorted, [".", "..", "a", "b", "c", "d", "e"]);
    let named = |seen: &[Seen]| seen.iter().map(Seen::name).collect::<Vec<_>>();

    for taken in 0..=all.len() {
        let (first, ended) = some(&fs, &root, DirCookie::START, taken).await;
        assert_eq!(named(&first), named(&all[..taken]), "{taken}");
        let whole = taken == all.len();
        let wanted = if whole {
            Ended::EndOfDirectory
        } else {
            Ended::NoRoom
        };
        assert_eq!(ended, wanted, "{taken}");
        let from = first.last().map_or(DirCookie::START, |last| last.next);
        let (rest, ended) = some(&fs, &root, from, 100).await;
        assert_eq!(named(&rest), named(&all[taken..]), "{taken}");
        assert_eq!(ended, Ended::EndOfDirectory, "{taken}");
    }
    // No entry's position is the start, and no two have one.
    let mut positions: Vec<u64> = all.iter().map(|entry| entry.next.to_wire()).collect();
    assert!(!positions.contains(&0));
    positions.sort_unstable();
    positions.dedup();
    assert_eq!(positions.len(), all.len());
}

/// `.` is listed with the directory's number and `..` with its parent's.
/// At the root of an export, which here is a directory of a larger
/// filesystem, `..` has the root's own number: the number of the
/// directory above it is not told.
#[tokio::test]
async fn the_directory_and_its_parent_are_listed_and_nothing_above_the_export_is_told() {
    let base = TempDir::new().unwrap();
    let at = base.path().join("export");
    std::fs::create_dir_all(at.join("sub/deeper")).unwrap();
    touch(&at, "file");
    let fs = export(&at);
    let root = fs.root_file_handle();
    let sub = fs.lookup(&root, &checked_lookup("sub")).await.unwrap();
    assert_ne!(ino(base.path()), ino(&at));

    let dots = |seen: &[Seen]| {
        let of = |which: Which| {
            let found: Vec<&Seen> = seen.iter().filter(|entry| entry.which == which).collect();
            assert_eq!(found.len(), 1, "{which:?}");
            (found[0].name(), found[0].fileid)
        };
        (of(Which::Itself), of(Which::Parent))
    };
    let listing = listing::list(&fs, &root, DirCookie::START, Collector::taking(100))
        .await
        .unwrap();
    assert_eq!(
        dots(&listing.sink.seen),
        ((".".to_string(), ino(&at)), ("..".to_string(), ino(&at)))
    );
    let entries: Vec<&Seen> = listing
        .sink
        .seen
        .iter()
        .filter(|entry| entry.which == Which::Entry)
        .collect();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry.fileid, ino(&at.join(entry.name())));
    }

    let listing = listing::list(&fs, &sub, DirCookie::START, Collector::taking(100))
        .await
        .unwrap();
    assert_eq!(
        dots(&listing.sink.seen),
        (
            (".".to_string(), ino(&at.join("sub"))),
            ("..".to_string(), ino(&at))
        )
    );
}

/// A look at an entry gives the handle LOOKUP gives for its name and the
/// attributes of the entry itself, a link as a link; at `.`, those of the
/// directory. `..` is not looked at.
#[tokio::test]
async fn a_look_gives_the_handle_and_the_attributes_of_the_entry_itself() {
    let tree = TempDir::new().unwrap();
    let t = tree.path();
    std::fs::write(t.join("file"), b"content").unwrap();
    std::fs::create_dir(t.join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", t.join("to-dir")).unwrap();
    std::os::unix::fs::symlink("nothing", t.join("dangling")).unwrap();
    let fs = export(t);
    let root = fs.root_file_handle();
    let listing = listing::list(&fs, &root, DirCookie::START, Collector::looking(100))
        .await
        .unwrap();
    assert_eq!(listing.sink.seen.len(), 6);
    for entry in listing.sink.seen {
        let name = entry.name();
        let looked = entry.looked.unwrap();
        match entry.which {
            Which::Parent => assert_eq!(looked.unwrap_err(), NotLooked::Parent),
            Which::Itself => {
                let looked = looked.unwrap();
                assert_eq!(looked.handle, root);
                assert_eq!(looked.attributes.fileid, ino(t));
                assert_eq!(looked.attributes.ftype, FileType::Directory);
            }
            Which::Entry => {
                let looked = looked.unwrap();
                let found = fs.lookup(&root, &checked_lookup(&name)).await.unwrap();
                assert_eq!(looked.handle, found, "{name}");
                let own = std::fs::symlink_metadata(t.join(&name)).unwrap();
                assert_eq!(looked.attributes.fileid, own.ino(), "{name}");
                assert_eq!(looked.attributes.fileid, entry.fileid, "{name}");
                assert_eq!(looked.attributes.size, own.len(), "{name}");
                let ftype = match name.as_str() {
                    "file" => FileType::RegularFile,
                    "dir" => FileType::Directory,
                    _ => FileType::SymbolicLink,
                };
                assert_eq!(looked.attributes.ftype, ftype, "{name}");
            }
        }
    }
}

/// An entry removed between the reading of the directory and the look at
/// it is gone; one whose name was given to another object meanwhile is
/// another, and gets neither that object's handle nor its attributes.
/// Both stay listed, by the number the directory had for them.
#[tokio::test]
async fn an_entry_gone_or_replaced_before_it_is_looked_at_is_told() {
    let tree = TempDir::new().unwrap();
    let t = tree.path().to_path_buf();
    for name in ["gone", "kept", "replaced"] {
        touch(&t, name);
    }
    let numbers: BTreeMap<&str, u64> = ["gone", "kept", "replaced"]
        .into_iter()
        .map(|name| (name, ino(&t.join(name))))
        .collect();
    let fs = export(&t);
    let root = fs.root_file_handle();
    let mut sink = Collector::looking(100);
    let at = t.clone();
    sink.before_look = Some(Box::new(move |entry| match entry.name {
        b"gone" => std::fs::remove_file(at.join("gone")).unwrap(),
        b"replaced" => {
            std::fs::remove_file(at.join("replaced")).unwrap();
            std::fs::create_dir(at.join("replaced")).unwrap();
        }
        _ => {}
    }));
    let listing = listing::list(&fs, &root, DirCookie::START, sink)
        .await
        .unwrap();
    assert_ne!(ino(&t.join("replaced")), numbers["replaced"]);
    let mut told = BTreeMap::new();
    for entry in &listing.sink.seen {
        if entry.which == Which::Entry {
            assert_eq!(entry.fileid, numbers[entry.name().as_str()]);
            let looked = entry
                .looked
                .clone()
                .unwrap()
                .map(|looked| looked.attributes.fileid);
            told.insert(entry.name(), looked);
        }
    }
    let wanted: BTreeMap<String, Result<u64, NotLooked>> = [
        ("gone".to_string(), Err(NotLooked::Gone)),
        ("kept".to_string(), Ok(numbers["kept"])),
        ("replaced".to_string(), Err(NotLooked::Another)),
    ]
    .into();
    assert_eq!(told, wanted);
}

/// Why a look that failed gave nothing, by its error: gone, across a
/// mount point, or failed, with the kind of the error.
#[test]
fn a_look_that_failed_says_why() {
    use std::io::{Error, ErrorKind};
    assert_eq!(
        not_looked(Error::from(ErrorKind::NotFound)),
        NotLooked::Gone
    );
    assert_eq!(
        not_looked(Error::new(
            ErrorKind::PermissionDenied,
            Boundary::OtherFilesystem
        )),
        NotLooked::Elsewhere
    );
    for other in [
        Error::from(ErrorKind::PermissionDenied),
        Error::new(ErrorKind::PermissionDenied, Boundary::OutsideExport),
        Error::other("something else"),
    ] {
        let kind = other.kind();
        assert_eq!(not_looked(other), NotLooked::Failed(kind));
    }
}

/// Why a directory was not listed, by how the reading of it failed: a
/// position refused, a directory gone, or the OS error it was, which says
/// nothing of the handle or of the position.
#[test]
fn a_listing_that_failed_says_why() {
    use std::io::{Error, ErrorKind};
    let from = DirCookie::from_wire(77);
    let refused = not_listed(calls::Unlisted::Position, from);
    assert!(cookie_refused(&refused));
    assert_eq!(HandleError::of(&refused), None);
    let gone = not_listed(calls::Unlisted::Os(Error::from(ErrorKind::NotFound)), from);
    assert_eq!(HandleError::of(&gone), Some(Unusable::Gone));
    assert!(!cookie_refused(&gone));
    for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
        let failed = not_listed(calls::Unlisted::Os(Error::from(kind)), from);
        assert_eq!(HandleError::of(&failed), None, "{kind:?}");
        assert!(!cookie_refused(&failed), "{kind:?}");
        let os = failed.downcast_ref::<Error>().map(Error::kind);
        assert_eq!(os, Some(kind));
    }
}

/// A name that is not UTF-8 is offered as the bytes it is, and looked at
/// like any other.
#[tokio::test]
async fn a_name_that_is_not_utf8_is_listed_as_its_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let tree = TempDir::new().unwrap();
    let odd: &[u8] = b"caf\xe9";
    let path = tree.path().join(std::ffi::OsStr::from_bytes(odd));
    std::fs::write(&path, b"").unwrap();
    let fs = export(tree.path());
    let root = fs.root_file_handle();
    let listing = listing::list(&fs, &root, DirCookie::START, Collector::looking(100))
        .await
        .unwrap();
    let found: Vec<&Seen> = listing
        .sink
        .seen
        .iter()
        .filter(|entry| entry.which == Which::Entry)
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, odd);
    let looked = found[0].looked.clone().unwrap().unwrap();
    assert_eq!(looked.attributes.fileid, ino(&path));
}

/// A position the kernel will not take is refused as that, and says
/// nothing of the handle; a directory removed once it is held is a handle
/// whose object is gone; and what is no directory is not listed.
#[tokio::test]
async fn what_cannot_be_listed_says_why() {
    let tree = TempDir::new().unwrap();
    std::fs::create_dir(tree.path().join("dir")).unwrap();
    touch(tree.path(), "file");
    let fs = export(tree.path());
    let root = fs.root_file_handle();
    let dir = fs.lookup(&root, &checked_lookup("dir")).await.unwrap();
    let file = fs.lookup(&root, &checked_lookup("file")).await.unwrap();

    for position in [u64::MAX, 1 << 63] {
        let from = DirCookie::from_wire(position);
        let refused = listing::list(&fs, &root, from, Collector::taking(100))
            .await
            .err()
            .unwrap();
        assert!(cookie_refused(&refused), "{refused:#}");
        assert_eq!(HandleError::of(&refused), None, "{refused:#}");
        assert!(
            format!("{refused:#}").contains(&format!("{position:#x}")),
            "{refused:#}"
        );
    }

    let not_a_directory = whole(&fs, &file, 100).await.err().unwrap();
    assert!(!cookie_refused(&not_a_directory));
    let kind = not_a_directory
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind);
    assert_eq!(kind, Some(std::io::ErrorKind::NotADirectory));

    let gone = tree.path().join("dir");
    fs.when_pinned(move |_| {
        let _ = std::fs::remove_dir(&gone);
    });
    let removed = whole(&fs, &dir, 100).await.err().unwrap();
    assert_eq!(
        HandleError::of(&removed),
        Some(Unusable::Gone),
        "{removed:#}"
    );
    assert!(!cookie_refused(&removed));
}

/// The directory is read as far ahead as the sink says it has room for,
/// and no further: a sink with room for everything has a large directory
/// in a few reads, one with little room is read little at a time.
#[tokio::test]
async fn the_directory_is_read_by_the_room_the_sink_says() {
    let tree = TempDir::new().unwrap();
    for at in 0..3000 {
        touch(tree.path(), &format!("entry-{at:04}"));
    }
    let fs = export(tree.path());
    let root = fs.root_file_handle();
    let reads = |room: usize, take: usize| {
        let sink = Collector {
            room,
            ..Collector::taking(take)
        };
        let (fs, root) = (&fs, &root);
        async move {
            let listing = listing::list(fs, root, DirCookie::START, sink).await;
            let listing = listing.unwrap();
            assert_eq!(listing.sink.seen.len(), take.min(3002));
            listing.reads
        }
    };
    // 64 KiB a read hold some 2000 entries: two reads, and the one that
    // finds the end.
    assert_eq!(reads(1 << 20, 4000).await, 3);
    assert_eq!(reads(1 << 20, 1).await, 1);
    // Room for nothing: the least a read asks, some thirty entries.
    let little = reads(0, 4000).await;
    assert!((60..=200).contains(&little), "{little}");
    assert_eq!(reads(0, 1).await, 1);
}

/// What is true of a listing whatever the filesystem keeps a position as,
/// in the export at `at`:
///
/// - a directory listed a few entries a call, while entries already given
///   and entries not yet given are removed, others are added, renamed in
///   place and moved in from another directory between the calls: every
///   entry there from the first call to the last is given exactly once,
///   and so are `.` and `..`; an entry removed or added is given at most
///   once;
/// - one pass of "list some, remove what was listed" leaves the directory
///   empty: nothing is skipped because what came before it is gone;
/// - a listing taken up at a position whose next entries have all been
///   removed goes on with the first that is left.
async fn present_throughout(at: &Path) {
    let fs = export(at);
    let root = fs.root_file_handle();
    let made = |dir: &str, kind: &str, count: usize| -> Vec<String> {
        let names: Vec<String> = (0..count).map(|n| format!("{kind}-{n:04}")).collect();
        for name in &names {
            touch(&at.join(dir), name);
        }
        names
    };

    // 1. Changed between the calls.
    std::fs::create_dir(at.join("busy")).unwrap();
    std::fs::create_dir(at.join("aside")).unwrap();
    let busy = fs.lookup(&root, &checked_lookup("busy")).await.unwrap();
    let kept = made("busy", "kept", 500);
    let doomed = made("busy", "doomed", 300);
    let movers = made("busy", "mover", 150);
    let incoming = made("aside", "incoming", 100);
    let (mut doomed, mut movers, mut incoming) =
        (doomed.into_iter(), movers.into_iter(), incoming.into_iter());
    let dir = at.join("busy");
    let mut seen: Vec<Seen> = Vec::new();
    let mut from = DirCookie::START;
    let mut calls = 0;
    loop {
        let (given, ended) = some(&fs, &busy, from, 16).await;
        calls += 1;
        if let Some(last) = given.last() {
            from = last.next;
        }
        // Of what this call gave: every doomed one goes.
        for entry in &given {
            if entry.name().starts_with("doomed") {
                let _ = std::fs::remove_file(dir.join(entry.name()));
            }
        }
        seen.extend(given);
        if ended == Ended::EndOfDirectory {
            break;
        }
        // And of what may still come: some go, some come, some change
        // their names, some come from elsewhere.
        for name in doomed.by_ref().take(3) {
            let _ = std::fs::remove_file(dir.join(name));
        }
        made("busy", &format!("added-{calls:04}"), 4);
        for name in movers.by_ref().take(2) {
            std::fs::rename(dir.join(&name), dir.join(format!("moved-{name}"))).unwrap();
        }
        for name in incoming.by_ref().take(1) {
            std::fs::rename(at.join("aside").join(&name), dir.join(&name)).unwrap();
        }
        assert!(calls < 10_000, "a listing that does not end");
    }
    assert!(calls > 40, "{calls}");
    let times = times(&seen);
    for name in kept.iter().map(String::as_str).chain([".", ".."]) {
        assert_eq!(times.get(name), Some(&1), "{name}");
    }
    for (name, times) in &times {
        let renamed = name.starts_with("mover") || name.starts_with("moved");
        assert!(*times == 1 || renamed, "{name} was given {times} times");
    }

    // 2. One pass of list and remove.
    std::fs::create_dir(at.join("emptied")).unwrap();
    let emptied = fs.lookup(&root, &checked_lookup("emptied")).await.unwrap();
    made("emptied", "entry", 700);
    let mut from = DirCookie::START;
    for calls in 0.. {
        assert!(calls < 10_000, "a listing that does not end");
        let (given, ended) = some(&fs, &emptied, from, 20).await;
        for entry in &given {
            if entry.which == Which::Entry {
                std::fs::remove_file(at.join("emptied").join(entry.name())).unwrap();
            }
        }
        if let Some(last) = given.last() {
            from = last.next;
        }
        if ended == Ended::EndOfDirectory {
            break;
        }
    }
    assert_eq!(names(&fs, &emptied).await.unwrap(), Vec::<String>::new());

    // 3. A position whose next entries are gone.
    std::fs::create_dir(at.join("holed")).unwrap();
    let holed = fs.lookup(&root, &checked_lookup("holed")).await.unwrap();
    made("holed", "entry", 300);
    let (first, _) = some(&fs, &holed, DirCookie::START, 50).await;
    let from = first.last().unwrap().next;
    let (rest, _) = some(&fs, &holed, from, 1000).await;
    for entry in &rest[..40] {
        if entry.which == Which::Entry {
            std::fs::remove_file(at.join("holed").join(entry.name())).unwrap();
        }
    }
    let left: Vec<String> = rest[40..].iter().map(Seen::name).collect();
    let (again, ended) = some(&fs, &holed, from, 1000).await;
    let again: Vec<String> = again
        .iter()
        .map(Seen::name)
        .filter(|name| left.contains(name))
        .collect();
    assert_eq!(again, left);
    assert_eq!(ended, Ended::EndOfDirectory);
}

/// [`present_throughout`] on the tmpfs the tests run on.
#[tokio::test]
async fn entries_present_throughout_a_listing_are_given_exactly_once() {
    let tree = TempDir::new().unwrap();
    present_throughout(tree.path()).await;
}

/// [`present_throughout`] on a volume of the filesystem `kind`.
fn present_throughout_on(kind: &'static str) {
    let base = TempDir::with_prefix("loop-volume-").unwrap();
    let volume = Volume::make(kind, base.path(), kind);
    let at = volume.at.join("export");
    std::fs::create_dir(&at).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(present_throughout(&at));
}

volume_test! {
/// On ext4, where a position is the hash of a name.
fn entries_present_throughout_a_listing_are_given_exactly_once_on_ext4() {
    present_throughout_on("ext4");
}
}

volume_test! {
/// On XFS, where a position is an entry's place in its block.
fn entries_present_throughout_a_listing_are_given_exactly_once_on_xfs() {
    present_throughout_on("xfs");
}
}

volume_test! {
/// On btrfs, where a position is the number an entry was given when made.
fn entries_present_throughout_a_listing_are_given_exactly_once_on_btrfs() {
    present_throughout_on("btrfs");
}
}
