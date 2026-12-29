// Which objects each operation syncs, in which order, before it answers
//
// Every operation of the backend, by a match with no catch-all arm over
// `faulty::Op`, so that an operation added to the backend does not compile
// here until it says what it syncs. Each runs on a fresh export, and what
// it did by the time it answered is read from the record of the changes
// and of the syncs that worked (`crate::fsal::durable::record`; the calls
// that change an object say so, `handles::calls`), by the identity of the
// objects of the export: the objects named, synced in the order named, and
// no other; every sync after every change (a sync made before the change
// it is for syncs nothing of it); and a change at all, but where nothing
// is to change. Which objects those have to be is nfsd's choice
// (`commit_metadata` in fs/nfsd/vfs.c, v6.12), but where an object cannot
// be synced by itself (`handles::calls::Sync`); that they are enough is
// `crash_tests`'.
//
// And a sync that fails: the operation answers the error, and its change
// stays made, as nfsd leaves it.

use std::path::PathBuf;

use tempfile::TempDir;

use crate::fsal::durable::Event;
use crate::fsal::durable::How::{self, Fsync, Syncfs};
use crate::fsal::durable::record::{self, Identity};
use crate::fsal::faulty::{Op, operation_after};
use crate::fsal::listing::collect;
use crate::fsal::name::{checked_entry, checked_lookup};
use crate::fsal::{
    FileHandle, FileTime, FileType, Filesystem, HandleKey, LocalFilesystem, ReadRange,
    SetAttributes, SetTime, WriteAt, any_file, unchecked,
};

/// A gate on a directory that asks no permission: it refuses another kind
/// of object, and its caller is nobody (uid `u32::MAX`), whom the sticky
/// rule would refuse; no directory here is sticky.
fn directory() -> crate::fsal::Gate {
    crate::fsal::Gate::without_permission(crate::fsal::Requires::Directory, false)
}

/// The objects an export starts with, by their names (the root is "").
const THERE: [&str; 8] = [
    "", "sub", "gone-dir", "file", "gone", "link", "fifo", "other",
];

/// The names the operations give new objects.
const MADE: [&str; 6] = [
    "new",
    "new-dir",
    "new-link",
    "new-fifo",
    "sub/moved",
    "sub/second",
];

/// A fresh export with the objects of [`THERE`]: directories `sub` and
/// `gone-dir`, files `file`, `gone` and `other`, a link `link`, a FIFO
/// `fifo`.
struct Stage {
    _dir: TempDir,
    root: PathBuf,
    fs: LocalFilesystem,
}

impl Stage {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        for name in ["sub", "gone-dir"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        for name in ["file", "gone", "other"] {
            std::fs::write(root.join(name), b"content").unwrap();
        }
        std::os::unix::fs::symlink("file", root.join("link")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &root.join("fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let fs = LocalFilesystem::new(&root, 1, HandleKey::for_test()).unwrap();
        Self {
            _dir: dir,
            root,
            fs,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        if name.is_empty() {
            self.root.clone()
        } else {
            self.root.join(name)
        }
    }

    /// The handle of the object at `name`, looked up a part at a time.
    async fn handle(&self, name: &str) -> FileHandle {
        let mut at = self.fs.root_file_handle();
        for part in name.split('/').filter(|part| !part.is_empty()) {
            at = self.fs.lookup(&at, &checked_lookup(part)).await.unwrap();
        }
        at
    }

    /// The identity of every object of the export there is now, by name.
    fn objects(&self) -> Vec<(String, Identity)> {
        THERE
            .iter()
            .chain(MADE.iter())
            .filter(|name| std::fs::symlink_metadata(self.path(name)).is_ok())
            .map(|name| (name.to_string(), record::at(&self.path(name))))
            .collect()
    }
}

/// What was done since `mark` to the objects `before` (taken before the
/// operation) and those of `stage` now, by name.
fn done(stage: &Stage, mark: usize, before: &[(String, Identity)]) -> Vec<(String, Event)> {
    let mut known = before.to_vec();
    known.extend(stage.objects());
    let ids: Vec<Identity> = known.iter().map(|(_, id)| *id).collect();
    record::since(mark, &ids)
        .into_iter()
        .map(|(id, event)| {
            let name = known.iter().find(|(_, each)| *each == id).unwrap();
            (name.0.clone(), event)
        })
        .collect()
}

/// Whether an operation is to change anything.
#[derive(Clone, Copy, PartialEq)]
enum Changes {
    Something,
    Nothing,
}

/// `run` on `stage` synced `want` (names and how, in order) by the time it
/// answered, and nothing else of the export, every sync after every change;
/// and changed something, or nothing, as `changes` says.
async fn holds_as<T>(
    stage: &Stage,
    what: &str,
    changes: Changes,
    want: &[(&str, How)],
    run: impl Future<Output = T>,
) {
    let before = stage.objects();
    let mark = record::mark();
    run.await;
    let events = done(stage, mark, &before);
    let synced: Vec<(String, How)> = events
        .iter()
        .filter_map(|(name, event)| match event {
            Event::Synced(how) => Some((name.clone(), *how)),
            Event::Changed => None,
        })
        .collect();
    let want: Vec<(String, How)> = want.iter().map(|(n, h)| (n.to_string(), *h)).collect();
    assert_eq!(synced, want, "{what}: {events:?}");
    let last_change = events
        .iter()
        .rposition(|(_, event)| *event == Event::Changed);
    let first_sync = events
        .iter()
        .position(|(_, event)| matches!(event, Event::Synced(_)));
    if let (Some(change), Some(sync)) = (last_change, first_sync) {
        assert!(change < sync, "{what}: a sync before a change: {events:?}");
    }
    assert_eq!(
        last_change.is_some(),
        changes == Changes::Something,
        "{what}: changed what it should not, or nothing: {events:?}"
    );
}

/// `run` on `stage` made a change, synced `first`, made another change,
/// and synced `second` (names and how, in order), and nothing else of the
/// export: a creating call that sets the rest of what it was sent on the
/// object it made, once the making is synced, and syncs the object again
/// (`Rest::set`), as the CREATE handler's two calls did before it.
async fn holds_in_two_turns<T>(
    stage: &Stage,
    what: &str,
    first: &[(&str, How)],
    second: &[(&str, How)],
    run: impl Future<Output = T>,
) {
    let before = stage.objects();
    let mark = record::mark();
    run.await;
    let events = done(stage, mark, &before);
    let synced: Vec<(usize, (String, How))> = events
        .iter()
        .enumerate()
        .filter_map(|(at, (name, event))| match event {
            Event::Synced(how) => Some((at, (name.clone(), *how))),
            Event::Changed => None,
        })
        .collect();
    let want: Vec<(String, How)> = first
        .iter()
        .chain(second)
        .map(|(n, h)| (n.to_string(), *h))
        .collect();
    let names: Vec<(String, How)> = synced.iter().map(|(_, sync)| sync.clone()).collect();
    assert_eq!(names, want, "{what}: {events:?}");
    let changes: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, (_, event))| *event == Event::Changed)
        .map(|(at, _)| at)
        .collect();
    let (first_sync, second_sync) = (synced[0].0, synced[first.len()].0);
    let last_of_first = synced[first.len() - 1].0;
    assert!(changes.first() < Some(&first_sync), "{what}: {events:?}");
    assert!(
        changes
            .iter()
            .any(|at| *at > last_of_first && *at < second_sync),
        "{what}: no change between the two turns: {events:?}"
    );
    assert!(changes.last() < Some(&second_sync), "{what}: {events:?}");
}

/// The gate of the daemon itself making an entry: the caller is this
/// process, as the unchecked calls make what they make as
/// `Caller::DAEMON`, and no permission is asked but search.
fn making() -> crate::fsal::Gate {
    crate::fsal::Gate {
        kind: crate::fsal::Requires::Directory,
        read_only: false,
        who: crate::fsal::Identity::new(
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
            [],
        ),
        want: crate::fsal::Want::Nothing,
    }
}

/// What a creating checked call came to: its answer once made, or the
/// error.
fn made_of(
    answer: Result<
        crate::fsal::Changed<crate::fsal::Durable<crate::fsal::Made>>,
        crate::fsal::Stopped,
    >,
) -> anyhow::Result<crate::fsal::Durable<crate::fsal::Made>> {
    unchecked(answer.map(|changed| changed.done))
}

/// Times a client sets, and nothing else: what the rest of a creating
/// procedure sets on what it made (the mode it was made with; the owner
/// is the caller's).
fn times() -> SetAttributes {
    let time = SetTime::ClientTime(FileTime {
        seconds: 1_000,
        nseconds: 1,
    });
    SetAttributes {
        atime: time,
        mtime: time,
        ..SetAttributes::default()
    }
}

/// [`holds_as`] an operation that changes something when it syncs
/// anything, and nothing when it syncs nothing.
async fn holds<T>(stage: &Stage, what: &str, want: &[(&str, How)], run: impl Future<Output = T>) {
    let changes = if want.is_empty() {
        Changes::Nothing
    } else {
        Changes::Something
    };
    holds_as(stage, what, changes, want, run).await;
}

/// A SETATTR of every attribute that applies to an object of `ftype`.
fn every_attribute(ftype: FileType) -> SetAttributes {
    let time = SetTime::ClientTime(FileTime {
        seconds: 1_000,
        nseconds: 1,
    });
    SetAttributes {
        mode: Some(0o640),
        uid: Some(0),
        gid: Some(0),
        size: (ftype == FileType::RegularFile).then_some(1),
        atime: time,
        mtime: time,
    }
    .for_object(ftype)
}

/// Every operation of the backend syncs, before it answers, the objects
/// nfsd commits, in nfsd's order: a new object then its directory; both
/// directories of a RENAME, the one the name went to first; the directory
/// of a LINK then the object; the object of a SETATTR, WRITE and COMMIT.
/// A new link or FIFO, which cannot be opened to be synced, is synced
/// through its directory alone, and no filesystem is synced for it: it
/// is made as its caller, and nothing of it changes after. Where a change
/// is made to one that was there before (SETATTR, LINK), its filesystem
/// is synced instead, once, through a directory of it, which takes the
/// directory's change too; READ, LOOKUP and the other operations that
/// change nothing sync nothing.
#[tokio::test]
async fn every_change_is_synced_before_it_is_answered() {
    let [
        new,
        new_dir,
        new_link,
        new_fifo,
        gone,
        gone_dir,
        file_name,
        moved,
        other,
        second,
    ] = [
        "new", "new-dir", "new-link", "new-fifo", "gone", "gone-dir", "file", "moved", "other",
        "second",
    ]
    .map(checked_entry);
    let mut next = operation_after(None);
    while let Some(op) = next {
        let s = &Stage::new();
        let fs = &s.fs;
        let root = &s.handle("").await;
        let (file, sub) = (&s.handle("file").await, &s.handle("sub").await);
        match op {
            Op::Lookup => holds(s, "LOOKUP", &[], fs.lookup(root, &checked_lookup("file"))).await,
            Op::Getattr => holds(s, "GETATTR", &[], fs.getattr(file)).await,
            Op::Look => {
                let gate = crate::fsal::Gate::without_permission(crate::fsal::Requires::Any, false);
                holds(s, "LOOK", &[], fs.look(file, &gate)).await
            }
            Op::Read => {
                holds(
                    s,
                    "READ",
                    &[],
                    fs.read(file, ReadRange::clamped(0, 10), Vec::new()),
                )
                .await
            }
            Op::Readdir => holds(s, "READDIR", &[], collect::whole(fs, root, 10)).await,
            Op::Readlink => {
                let link = s.handle("link").await;
                holds(s, "READLINK", &[], crate::fsal::text_of(fs, &link)).await
            }
            Op::FsStats => holds(s, "FSSTAT", &[], fs.fs_stats(root)).await,
            Op::Write => {
                holds(
                    s,
                    "WRITE",
                    &[("file", Fsync)],
                    fs.write(file, WriteAt::new(0, b"x").unwrap()),
                )
                .await;
            }
            Op::Commit => {
                let committed = fs.commit(file, 0, 0);
                holds_as(s, "COMMIT", Changes::Nothing, &[("file", Fsync)], committed).await;
            }
            Op::LookupChecked => {
                let directory = crate::fsal::Requires::Directory;
                let gate = crate::fsal::Gate::without_permission(directory, false);
                let name = checked_lookup("file");
                let looked = fs.lookup_checked(root, gate, &name);
                let looked = async { unchecked(looked.await.map(|checked| checked.done)) };
                holds(s, "LOOKUP, checked", &[], looked).await
            }
            Op::ReadChecked => {
                let read = fs.read_checked(file, any_file(), ReadRange::clamped(0, 10), Vec::new());
                holds(s, "READ, checked", &[], async { unchecked(read.await) }).await
            }
            Op::WriteChecked => {
                let written = fs.write_checked(file, any_file(), WriteAt::new(0, b"x").unwrap());
                let written = async { unchecked(written.await) };
                holds(s, "WRITE, checked", &[("file", Fsync)], written).await;
            }
            Op::CommitChecked => {
                let committed = fs.commit_checked(file, any_file(), 0, 0);
                let committed = async { unchecked(committed.await.map(|checked| checked.done)) };
                let changes = Changes::Nothing;
                holds_as(s, "COMMIT, checked", changes, &[("file", Fsync)], committed).await;
            }
            Op::Setattr | Op::SetattrChecked => {
                for (name, ftype, want) in [
                    ("file", FileType::RegularFile, ("file", Fsync)),
                    ("sub", FileType::Directory, ("sub", Fsync)),
                    ("link", FileType::SymbolicLink, ("", Syncfs)),
                    ("fifo", FileType::NamedPipe, ("", Syncfs)),
                ] {
                    let object = &s.handle(name).await;
                    let attrs = every_attribute(ftype);
                    let what = format!("SETATTR of {name}");
                    holds(
                        s,
                        &what,
                        &[want],
                        crate::fsal::faulty::setattr_as(op, fs, object, &attrs),
                    )
                    .await;
                    // A SETATTR of nothing changes nothing. The unchecked
                    // call syncs the object: what CREATE by parts answers a
                    // file it found from. A client's, checked, owes nothing
                    // and syncs nothing (`Filesystem::setattr_checked`).
                    let what = format!("SETATTR of nothing on {name}");
                    let nothing = SetAttributes::default();
                    let unchanged = crate::fsal::faulty::setattr_as(op, fs, object, &nothing);
                    let synced: &[(&str, How)] = if op == Op::Setattr { &[want] } else { &[] };
                    holds_as(s, &what, Changes::Nothing, synced, unchanged).await;
                }
            }
            Op::Create => {
                let made = fs.create(root, &new, 0o644, &crate::fsal::Caller::DAEMON);
                holds(s, "CREATE", &[("new", Fsync), ("", Fsync)], made).await;
            }
            Op::CreateExclusive => {
                let verifier = [1, 2, 3, 4, 5, 6, 7, 8];
                let want = [("new", Fsync), ("", Fsync)];
                let made = fs.create_exclusive(root, &new, &crate::fsal::Caller::DAEMON, verifier);
                holds(s, "CREATE EXCLUSIVE", &want, made).await;
                // A retransmit, which finds the file, syncs it again: the
                // first request's sync may have failed.
                let again = fs.create_exclusive(root, &new, &crate::fsal::Caller::DAEMON, verifier);
                let what = "CREATE EXCLUSIVE, again";
                holds_as(s, what, Changes::Nothing, &want, again).await;
            }
            Op::Mkdir => {
                let made = fs.mkdir(root, &new_dir, 0o755, &crate::fsal::Caller::DAEMON);
                holds(s, "MKDIR", &[("new-dir", Fsync), ("", Fsync)], made).await;
            }
            Op::Symlink => {
                let text = crate::fsal::name::checked_text("file");
                let made = fs.symlink(root, &new_link, &text, &crate::fsal::Caller::DAEMON);
                holds(s, "SYMLINK", &[("", Fsync)], made).await;
            }
            Op::Mknod => {
                let fifo = FileType::NamedPipe;
                let made = fs.mknod(
                    root,
                    &new_fifo,
                    fifo,
                    0o600,
                    (0, 0),
                    &crate::fsal::Caller::DAEMON,
                );
                holds(s, "MKNOD", &[("", Fsync)], made).await;
                // A socket is made as a FIFO is, and synced the same way.
                let (socket, new_socket) = (FileType::Socket, checked_entry("new-socket"));
                let made = fs.mknod(
                    root,
                    &new_socket,
                    socket,
                    0o600,
                    (0, 0),
                    &crate::fsal::Caller::DAEMON,
                );
                holds(s, "MKNOD of a socket", &[("", Fsync)], made).await;
            }
            Op::Remove => holds(s, "REMOVE", &[("", Fsync)], fs.remove(root, &gone)).await,
            Op::Rmdir => {
                holds(s, "RMDIR", &[("", Fsync)], fs.rmdir(root, &gone_dir)).await;
            }
            Op::RemoveChecked => {
                let removed = fs.remove_checked(root, directory(), &gone);
                let removed = async { unchecked(removed.await.map(|changed| changed.done)) };
                holds(s, "REMOVE, checked", &[("", Fsync)], removed).await;
            }
            Op::RmdirChecked => {
                let removed = fs.rmdir_checked(root, directory(), &gone_dir);
                let removed = async { unchecked(removed.await.map(|changed| changed.done)) };
                holds(s, "RMDIR, checked", &[("", Fsync)], removed).await;
            }
            Op::CreateChecked => {
                use crate::fsal::CreateHow::{Exclusive, Guarded, Unchecked};
                let want = [("new", Fsync), ("", Fsync)];
                let none = SetAttributes::default();
                let made = fs.create_checked(root, making(), &new, Guarded(none));
                holds(s, "CREATE GUARDED, checked", &want, async {
                    made_of(made.await)
                })
                .await;
                // A size of 0 sent: a new file has it, so nothing more is
                // set, and the file is not synced a third time.
                let zero = SetAttributes {
                    size: Some(0),
                    ..SetAttributes::default()
                };
                let fifo_name = checked_entry("new-fifo");
                let want_zero = [("new-fifo", Fsync), ("", Fsync)];
                let made = fs.create_checked(root, making(), &fifo_name, Guarded(zero));
                let what = "CREATE GUARDED of size 0, checked";
                holds(s, what, &want_zero, async { made_of(made.await) }).await;
                // EXCLUSIVE, and its retransmission, which finds the file
                // and syncs it again.
                let verifier = [1, 2, 3, 4, 5, 6, 7, 8];
                let other = checked_entry("new-dir");
                let want = [("new-dir", Fsync), ("", Fsync)];
                let made = fs.create_checked(root, making(), &other, Exclusive(verifier));
                holds(s, "CREATE EXCLUSIVE, checked", &want, async {
                    made_of(made.await)
                })
                .await;
                let again = fs.create_checked(root, making(), &other, Exclusive(verifier));
                let what = "CREATE EXCLUSIVE, checked, again";
                holds_as(s, what, Changes::Nothing, &want, async {
                    made_of(again.await)
                })
                .await;
                // A size and times sent: the file and its directory, then
                // the file again once the rest is set on it.
                let sent = SetAttributes {
                    size: Some(1),
                    ..times()
                };
                let made = fs.create_checked(root, making(), &new_link, Unchecked(sent));
                let (first, second) = ([("new-link", Fsync), ("", Fsync)], [("new-link", Fsync)]);
                let what = "CREATE UNCHECKED with a size and times, checked";
                holds_in_two_turns(s, what, &first, &second, async { made_of(made.await) }).await;
                // UNCHECKED on a name taken by a regular file: the file,
                // then its directory, in two syncs, set or not; by what is
                // no regular file: nothing.
                let sized = SetAttributes {
                    size: Some(0),
                    ..SetAttributes::default()
                };
                let want = [("file", Fsync), ("", Fsync)];
                let kept = fs.create_checked(root, making(), &file_name, Unchecked(sized));
                let what = "CREATE UNCHECKED of a file there, a size sent, checked";
                holds(s, what, &want, async { made_of(kept.await) }).await;
                let kept = fs.create_checked(root, making(), &file_name, Unchecked(none));
                let what = "CREATE UNCHECKED of a file there, checked";
                holds_as(s, what, Changes::Nothing, &want, async {
                    made_of(kept.await)
                })
                .await;
                let fifo = checked_entry("fifo");
                let kept = fs.create_checked(root, making(), &fifo, Unchecked(sized));
                let what = "CREATE UNCHECKED of a FIFO there, checked";
                holds(s, what, &[], async { made_of(kept.await) }).await;
            }
            Op::MkdirChecked => {
                let none = SetAttributes::default();
                let made = fs.mkdir_checked(root, making(), &new_dir, none);
                let want = [("new-dir", Fsync), ("", Fsync)];
                holds(s, "MKDIR, checked", &want, async { made_of(made.await) }).await;
                let made = fs.mkdir_checked(root, making(), &new, times());
                let (first, second) = ([("new", Fsync), ("", Fsync)], [("new", Fsync)]);
                let what = "MKDIR with times, checked";
                holds_in_two_turns(s, what, &first, &second, async { made_of(made.await) }).await;
            }
            Op::SymlinkChecked => {
                let none = SetAttributes::default();
                let text = crate::fsal::name::checked_text("file");
                let made = fs.symlink_checked(root, making(), &new_link, &text, none);
                holds(s, "SYMLINK, checked", &[("", Fsync)], async {
                    made_of(made.await)
                })
                .await;
                // The rest set on a link: its filesystem synced, as a
                // SETATTR of a link syncs it.
                let made = fs.symlink_checked(root, making(), &new, &text, times());
                let (first, second) = ([("", Fsync)], [("", Syncfs)]);
                let what = "SYMLINK with times, checked";
                holds_in_two_turns(s, what, &first, &second, async { made_of(made.await) }).await;
            }
            Op::MknodChecked => {
                let node = (FileType::NamedPipe, (0, 0));
                let none = SetAttributes::default();
                let made = fs.mknod_checked(root, making(), &new_fifo, node, none);
                holds(s, "MKNOD, checked", &[("", Fsync)], async {
                    made_of(made.await)
                })
                .await;
                let socket = (FileType::Socket, (0, 0));
                let made = fs.mknod_checked(root, making(), &new_dir, socket, none);
                let what = "MKNOD of a socket, checked";
                holds(s, what, &[("", Fsync)], async { made_of(made.await) }).await;
                let made = fs.mknod_checked(root, making(), &new, node, times());
                let (first, second) = ([("", Fsync)], [("", Syncfs)]);
                let what = "MKNOD with times, checked";
                holds_in_two_turns(s, what, &first, &second, async { made_of(made.await) }).await;
            }
            Op::Rename | Op::RenameChecked => {
                let moved =
                    crate::fsal::faulty::rename_as(op, fs, (root, &file_name), (sub, &moved));
                holds(s, "RENAME", &[("sub", Fsync), ("", Fsync)], moved).await;
                let within = crate::fsal::faulty::rename_as(op, fs, (root, &other), (root, &new));
                holds(s, "RENAME within", &[("", Fsync)], within).await;
            }
            Op::Link | Op::LinkChecked => {
                let linked = crate::fsal::faulty::link_as(op, fs, file, sub, &second);
                holds(s, "LINK", &[("sub", Fsync), ("file", Fsync)], linked).await;
                // A link cannot be synced by itself: its filesystem is,
                // which takes the directory too.
                let link = &s.handle("link").await;
                let linked = crate::fsal::faulty::link_as(op, fs, link, root, &new_link);
                holds(s, "LINK of a link", &[("", Syncfs)], linked).await;
            }
        }
        next = operation_after(Some(op));
    }
}

/// Where a sync fails, after the change was made: the operation answers
/// the error, `EIO` as the sync gave it, and the change stays as it is
/// (nfsd answers `nfserrno` of its commit and undoes nothing).
#[tokio::test]
async fn a_change_whose_sync_fails_is_an_error_and_stays_made() {
    let [
        new,
        new_dir,
        new_link,
        new_fifo,
        gone,
        gone_dir,
        file_name,
        moved,
        _other,
        second,
    ] = [
        "new", "new-dir", "new-link", "new-fifo", "gone", "gone-dir", "file", "moved", "other",
        "second",
    ]
    .map(checked_entry);
    let eio = |error: anyhow::Error| {
        let os = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .and_then(std::io::Error::raw_os_error);
        assert_eq!(os, Some(libc::EIO), "{error:#}");
        // It says so, for the log: the change is made, not synced.
        assert!(
            format!("{error:#}").contains("is made, but could not be synced"),
            "{error:#}"
        );
    };
    let mut next = operation_after(None);
    while let Some(op) = next {
        let s = &Stage::new();
        let fs = &s.fs;
        let root = &s.handle("").await;
        let (file, sub) = (&s.handle("file").await, &s.handle("sub").await);
        let failing = |name: &str| record::fail_syncs_of(record::at(&s.path(name)));
        let there = |name: &str| std::fs::symlink_metadata(s.path(name)).is_ok();
        let mode = |name: &str| {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(s.path(name)).unwrap().mode() & 0o7777
        };
        match op {
            Op::Lookup
            | Op::Getattr
            | Op::Look
            | Op::Read
            | Op::Readdir
            | Op::Readlink
            | Op::FsStats
            | Op::ReadChecked
            | Op::LookupChecked => {}
            Op::Write => {
                let _failing = failing("file");
                eio(fs
                    .write(file, WriteAt::new(0, b"X").unwrap())
                    .await
                    .unwrap_err());
                assert_eq!(std::fs::read(s.path("file")).unwrap(), b"Xontent");
            }
            Op::Commit => {
                let _failing = failing("file");
                eio(fs.commit(file, 0, 0).await.unwrap_err());
            }
            Op::WriteChecked => {
                let _failing = failing("file");
                let at = WriteAt::new(0, b"X").unwrap();
                let written = fs.write_checked(file, any_file(), at).await;
                eio(unchecked(written).unwrap_err());
                assert_eq!(std::fs::read(s.path("file")).unwrap(), b"Xontent");
            }
            Op::CommitChecked => {
                let _failing = failing("file");
                let committed = fs.commit_checked(file, any_file(), 0, 0).await;
                eio(committed.unwrap().done.unwrap_err());
            }
            Op::Setattr | Op::SetattrChecked => {
                let _failing = failing("file");
                let attrs = SetAttributes {
                    mode: Some(0o604),
                    ..Default::default()
                };
                eio(crate::fsal::faulty::setattr_as(op, fs, file, &attrs)
                    .await
                    .unwrap_err());
                assert_eq!(mode("file"), 0o604);
                let _failing = failing("");
                let link = &s.handle("link").await;
                let attrs = every_attribute(FileType::SymbolicLink);
                eio(crate::fsal::faulty::setattr_as(op, fs, link, &attrs)
                    .await
                    .unwrap_err());
            }
            Op::Create => {
                let _failing = failing("");
                eio(fs
                    .create(root, &new, 0o644, &crate::fsal::Caller::DAEMON)
                    .await
                    .unwrap_err());
                assert!(there("new"));
            }
            Op::CreateExclusive => {
                let _failing = failing("");
                let verifier = [1, 2, 3, 4, 5, 6, 7, 8];
                let made = fs.create_exclusive(root, &new, &crate::fsal::Caller::DAEMON, verifier);
                eio(made.await.unwrap_err());
                assert!(there("new"));
                // The retransmit finds what the first made, and fails its
                // sync again while the device does.
                let again = fs.create_exclusive(root, &new, &crate::fsal::Caller::DAEMON, verifier);
                eio(again.await.unwrap_err());
            }
            Op::Mkdir => {
                let _failing = failing("");
                eio(fs
                    .mkdir(root, &new_dir, 0o755, &crate::fsal::Caller::DAEMON)
                    .await
                    .unwrap_err());
                assert!(there("new-dir"));
            }
            Op::Symlink => {
                let _failing = failing("");
                let text = crate::fsal::name::checked_text("file");
                let made = fs.symlink(root, &new_link, &text, &crate::fsal::Caller::DAEMON);
                eio(made.await.unwrap_err());
                assert!(there("new-link"));
            }
            Op::Mknod => {
                let _failing = failing("");
                let fifo = FileType::NamedPipe;
                let made = fs.mknod(
                    root,
                    &new_fifo,
                    fifo,
                    0o600,
                    (0, 0),
                    &crate::fsal::Caller::DAEMON,
                );
                eio(made.await.unwrap_err());
                assert!(there("new-fifo"));
                let (socket, new_socket) = (FileType::Socket, checked_entry("new-socket"));
                let made = fs.mknod(
                    root,
                    &new_socket,
                    socket,
                    0o600,
                    (0, 0),
                    &crate::fsal::Caller::DAEMON,
                );
                eio(made.await.unwrap_err());
                assert!(there("new-socket"));
            }
            Op::Remove => {
                let _failing = failing("");
                eio(fs.remove(root, &gone).await.unwrap_err());
                assert!(!there("gone"));
            }
            Op::Rmdir => {
                let _failing = failing("");
                eio(fs.rmdir(root, &gone_dir).await.unwrap_err());
                assert!(!there("gone-dir"));
            }
            Op::RemoveChecked => {
                let _failing = failing("");
                let removed = fs.remove_checked(root, directory(), &gone).await.unwrap();
                eio(removed.done.unwrap_err());
                // Both sides, from the section: the sync failed after it.
                assert!(removed.around.before.is_some() && removed.around.after.is_some());
                assert!(!there("gone"));
            }
            Op::RmdirChecked => {
                let _failing = failing("");
                let removed = fs
                    .rmdir_checked(root, directory(), &gone_dir)
                    .await
                    .unwrap();
                eio(removed.done.unwrap_err());
                assert!(removed.around.before.is_some() && removed.around.after.is_some());
                assert!(!there("gone-dir"));
            }
            Op::CreateChecked | Op::MkdirChecked | Op::SymlinkChecked | Op::MknodChecked => {
                let _failing = failing("");
                let none = SetAttributes::default();
                let (name, made) = match op {
                    Op::CreateChecked => {
                        let how = crate::fsal::CreateHow::Guarded(none);
                        ("new", fs.create_checked(root, making(), &new, how).await)
                    }
                    Op::MkdirChecked => (
                        "new-dir",
                        fs.mkdir_checked(root, making(), &new_dir, none).await,
                    ),
                    Op::SymlinkChecked => (
                        "new-link",
                        fs.symlink_checked(
                            root,
                            making(),
                            &new_link,
                            &crate::fsal::name::checked_text("file"),
                            none,
                        )
                        .await,
                    ),
                    _ => {
                        let node = (FileType::NamedPipe, (0, 0));
                        (
                            "new-fifo",
                            fs.mknod_checked(root, making(), &new_fifo, node, none)
                                .await,
                        )
                    }
                };
                let made = made.unwrap();
                eio(made.done.unwrap_err());
                // Both sides, from the section: the sync failed after it.
                assert!(made.around.before.is_some() && made.around.after.is_some());
                assert!(there(name));
            }
            Op::Rename => {
                // The second of the two syncs fails: the first is made.
                let _failing = failing("");
                let moved =
                    crate::fsal::faulty::rename_as(op, fs, (root, &file_name), (sub, &moved));
                eio(moved.await.unwrap_err());
                assert!(there("sub/moved") && !there("file"));
            }
            Op::RenameChecked => {
                let _failing = failing("");
                let from = crate::fsal::RenameEnd {
                    dir: root,
                    gate: making(),
                    name: &file_name,
                };
                let to = crate::fsal::RenameEnd {
                    dir: sub,
                    gate: making(),
                    name: &moved,
                };
                let renamed = fs.rename_checked(from, to).await.unwrap();
                eio(renamed.done.unwrap_err());
                // Both sides of both directories, from the section: the
                // sync failed after it.
                for around in [&renamed.from, &renamed.to] {
                    assert!(around.before.is_some() && around.after.is_some());
                }
                assert!(there("sub/moved") && !there("file"));
            }
            Op::Link => {
                let _failing = failing("sub");
                eio(crate::fsal::faulty::link_as(op, fs, file, sub, &second)
                    .await
                    .unwrap_err());
                assert!(there("sub/second"));
            }
            Op::LinkChecked => {
                let _failing = failing("sub");
                let files = crate::fsal::Gate::without_permission(
                    crate::fsal::Requires::NotDirectory,
                    false,
                );
                let linked = fs
                    .link_checked(file, files, sub, making(), &second)
                    .await
                    .unwrap();
                eio(linked.done.unwrap_err());
                // The directory's both sides, from the section, and the
                // file after, one link more.
                assert!(linked.dir.before.is_some() && linked.dir.after.is_some());
                assert_eq!(linked.file.map(|file| file.nlink), Some(2));
                assert!(there("sub/second"));
            }
        }
        next = operation_after(Some(op));
    }
}
