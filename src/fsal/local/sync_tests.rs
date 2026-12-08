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
            Op::Readlink => holds(s, "READLINK", &[], fs.readlink(&s.handle("link").await)).await,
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
            Op::Setattr => {
                for (name, ftype, want) in [
                    ("file", FileType::RegularFile, ("file", Fsync)),
                    ("sub", FileType::Directory, ("sub", Fsync)),
                    ("link", FileType::SymbolicLink, ("", Syncfs)),
                    ("fifo", FileType::NamedPipe, ("", Syncfs)),
                ] {
                    let object = &s.handle(name).await;
                    let attrs = every_attribute(ftype);
                    let what = format!("SETATTR of {name}");
                    holds(s, &what, &[want], fs.setattr(object, &attrs)).await;
                    // A SETATTR of nothing changes nothing, and syncs the
                    // object: what CREATE answers a file it found from.
                    let what = format!("SETATTR of nothing on {name}");
                    let nothing = SetAttributes::default();
                    let unchanged = fs.setattr(object, &nothing);
                    holds_as(s, &what, Changes::Nothing, &[want], unchanged).await;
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
                let made = fs.symlink(root, &new_link, "file", &crate::fsal::Caller::DAEMON);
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
            Op::Rename => {
                let moved = fs.rename(root, &file_name, sub, &moved);
                holds(s, "RENAME", &[("sub", Fsync), ("", Fsync)], moved).await;
                let within = fs.rename(root, &other, root, &new);
                holds(s, "RENAME within", &[("", Fsync)], within).await;
            }
            Op::Link => {
                let linked = fs.link(file, sub, &second);
                holds(s, "LINK", &[("sub", Fsync), ("file", Fsync)], linked).await;
                // A link cannot be synced by itself: its filesystem is,
                // which takes the directory too.
                let link = &s.handle("link").await;
                let linked = fs.link(link, root, &new_link);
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
            Op::Setattr => {
                let _failing = failing("file");
                let attrs = SetAttributes {
                    mode: Some(0o604),
                    ..Default::default()
                };
                eio(fs.setattr(file, &attrs).await.unwrap_err());
                assert_eq!(mode("file"), 0o604);
                let _failing = failing("");
                let link = &s.handle("link").await;
                let attrs = every_attribute(FileType::SymbolicLink);
                eio(fs.setattr(link, &attrs).await.unwrap_err());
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
                let made = fs.symlink(root, &new_link, "file", &crate::fsal::Caller::DAEMON);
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
            Op::Rename => {
                // The second of the two syncs fails: the first is made.
                let _failing = failing("");
                let moved = fs.rename(root, &file_name, sub, &moved);
                eio(moved.await.unwrap_err());
                assert!(there("sub/moved") && !there("file"));
            }
            Op::Link => {
                let _failing = failing("sub");
                eio(fs.link(file, sub, &second).await.unwrap_err());
                assert!(there("sub/second"));
            }
        }
        next = operation_after(Some(op));
    }
}
