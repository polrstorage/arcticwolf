// What survives a power cut
//
// Every modifying operation of the backend is made on a real filesystem
// (ext4, XFS and btrfs, each on a loop device of its own, under a
// device-mapper `flakey` target: `crate::test_volumes::Flakey`), and then
// the power is cut: from that moment the device drops every write, the
// filesystem is unmounted and mounted again, replaying its journal as it
// would after a crash. Everything a client was told is then checked: the
// names it was told exist and those it was told are gone, and for every
// object the attributes its reply carried (type, mode, owner, group,
// size, link count, device numbers, the three times, its file id), the
// text of a link, the data written, and that a retransmitted exclusive
// create finds its file. An operation that answered before its change
// reached the device shows here as a name gone, an owner that is the
// daemon's, a size or a time put back.
//
// And again with the device failing every write from before the
// operation (`Cut::DeviceDead`), and with another writer's change and a
// sync of the filesystem failing first, between every change and its
// first sync (`Cut::DeviceDeadBetween`): the operation is to fail, or what
// it answered is to be there after the cut. There btrfs, gone read-only,
// answered a `syncfs` with 0, and ext4 a directory's fsync, for changes
// then lost: what stops that is `crate::fsal::durable::Canary`, which each
// operation's export makes as it is made, the device already dead. A full
// filesystem, where it is made later or the witness answers:
// `full_and_served`.
//
// One operation at a time, the power cut after each: a sync of one
// operation would otherwise put an earlier one's change on the device
// with its own (on ext4 an fsync of a directory commits the whole
// journal; a `syncfs` writes everything), and hide that the earlier one
// did not sync. Before each, everything is written out, so that what the
// cut takes is the operation's alone.
//
// It is the one test of the syncs themselves: a sync left out, or made on
// the wrong object, is invisible to a test that does not cut the power.
// `sync_tests` pins which objects each operation syncs, in which order;
// this shows that those are enough, on each filesystem the backend is
// meant for. Without the syncs (before they were made), every filesystem
// lost names that CREATE, MKDIR, SYMLINK, MKNOD, RENAME and LINK had
// answered made, kept names REMOVE and RMDIR had answered gone, and put
// back every attribute SETATTR had answered set.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::Path;

use crate::fsal::faulty::{Op, operation_after};
use crate::fsal::name::{checked_entry, checked_lookup};
use crate::fsal::{
    Caller, FileAttributes, FileHandle, FileTime, FileType, Filesystem, HandleKey, LocalFilesystem,
    SetAttributes, SetTime, Stability, WriteAt,
};
use crate::test_volumes::{Flakey, Healed, quiet_journal, volume_test};

use super::handles::calls::between;

/// Whose the objects made are, and the owner SETATTR gives: a uid and a
/// gid.
const OWNER: (u32, u32) = (4321, 8765);

/// The client the objects are made as.
fn caller() -> Caller {
    Caller::client(OWNER.0, OWNER.1, Vec::new())
}

/// The gate of making an entry, for the client the objects are made as:
/// one that asks no permission, of a directory.
fn making() -> crate::fsal::Gate {
    crate::fsal::Gate {
        kind: crate::fsal::Requires::Directory,
        read_only: false,
        who: crate::fsal::Identity::new(OWNER.0, OWNER.1, []),
        want: crate::fsal::Want::Nothing,
    }
}

/// What a creating procedure is sent: the mode `mode` alone.
fn mode(mode: u32) -> SetAttributes {
    SetAttributes {
        mode: Some(mode),
        ..Default::default()
    }
}

/// What a creating checked call came to, as an error when it made
/// nothing or set less than it was sent.
fn made_checked(
    made: Result<
        crate::fsal::Changed<crate::fsal::Durable<crate::fsal::Made>>,
        crate::fsal::Stopped,
    >,
) -> anyhow::Result<()> {
    let made = crate::fsal::unchecked(made.map(|changed| changed.done))?;
    if let Some(not_set) = &made.not_set {
        anyhow::bail!("not set: {not_set:#}");
    }
    Ok(())
}

/// The superuser, in the client's group: who alone may make a device.
fn superuser() -> Caller {
    Caller::client(0, OWNER.1, Vec::new())
}

/// The text of a link too long for the link's inode: 900 bytes, more than
/// ext4 stores in an inode (60) or XFS in its literal area, so each gives
/// it a block of its own; btrfs keeps it in its tree.
fn long_text() -> String {
    "a/long/target/".repeat(64) + "ends"
}

/// The verifier of the exclusive create.
const VERIFIER: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// A time a client sets.
fn at(seconds: i64, nseconds: u32) -> SetTime {
    SetTime::ClientTime(FileTime { seconds, nseconds })
}

/// A SETATTR of every attribute, the mode and the size as given.
fn every(mode: Option<u32>, size: Option<u64>, seconds: i64) -> SetAttributes {
    SetAttributes {
        mode,
        uid: Some(OWNER.0),
        gid: Some(OWNER.1),
        size,
        atime: at(seconds, 100),
        mtime: at(seconds + 1, 200),
    }
}

/// One operation, cut off by the power after it answered.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Create,
    /// CREATE sent attributes: the create, then a SETATTR of the rest, as
    /// the CREATE handler did before its checked call (`CreateChecked` does it in one call).
    CreateWithAttributes,
    CreateExclusive,
    Write,
    Commit,
    /// WRITE and COMMIT as their checked calls make them
    /// (`Filesystem::write_checked`, `commit_checked`), on files of their
    /// own.
    WriteChecked,
    CommitChecked,
    Mkdir,
    Symlink,
    /// SYMLINK of a text too long to be stored in the link's inode
    /// ([`long_text`]): it takes a block of its own on ext4 and XFS, which
    /// the sync of the link's directory has to put on the device with it.
    SymlinkLong,
    MknodFifo,
    /// MKNOD of a socket: a name, made as the client as a FIFO is.
    MknodSocket,
    MknodDevice,
    Remove,
    /// REMOVE of one of two names.
    RemoveOneName,
    Rmdir,
    /// REMOVE and RMDIR as their checked calls make them
    /// (`Filesystem::remove_checked`, `rmdir_checked`), on entries of
    /// their own.
    RemoveChecked,
    RmdirChecked,
    /// CREATE, MKDIR, SYMLINK and MKNOD as their checked calls make them
    /// (`Filesystem::create_checked` and the others), on names of their
    /// own: CREATE sent a size and times, set on the file in the same
    /// call; EXCLUSIVE; a directory; a link; a FIFO.
    CreateChecked,
    CreateExclusiveChecked,
    MkdirChecked,
    SymlinkChecked,
    MknodChecked,
    /// RENAME from one directory to another.
    Rename,
    RenameWithin,
    /// RENAME and LINK as their checked calls make them
    /// (`Filesystem::rename_checked`, `link_checked`), on entries of
    /// their own: across two directories, within one, a file linked.
    RenameChecked,
    RenameWithinChecked,
    LinkChecked,
    LinkFile,
    LinkSymlink,
    LinkFifo,
    SetattrFile,
    /// SETATTR as its checked call makes it
    /// (`Filesystem::setattr_checked`), on objects of their own: a file,
    /// synced by itself, and a FIFO, synced with its filesystem.
    SetattrFileChecked,
    SetattrFifoChecked,
    SetattrDirectory,
    SetattrSymlink,
    SetattrFifo,
    SetattrDevice,
    /// SETATTR of nothing on a directory, and on the export root: nothing
    /// to change, and still nothing to answer a success from once the
    /// filesystem can no longer commit.
    SetattrNothingDirectory,
    SetattrNothingRoot,
}

/// The steps that cut the power after each modifying operation: a match
/// with no catch-all arm, so that an operation added to the backend does
/// not compile here until it says how a power cut tests it.
fn steps_of(op: Op) -> &'static [Step] {
    match op {
        Op::Lookup
        | Op::Getattr
        | Op::Look
        | Op::Read
        | Op::Readdir
        | Op::Readlink
        | Op::FsStats
        | Op::ReadChecked
        | Op::LookupChecked => &[],
        Op::Create => &[Step::Create, Step::CreateWithAttributes],
        Op::CreateExclusive => &[Step::CreateExclusive],
        Op::Write => &[Step::Write],
        Op::Commit => &[Step::Commit],
        Op::WriteChecked => &[Step::WriteChecked],
        Op::CommitChecked => &[Step::CommitChecked],
        Op::Mkdir => &[Step::Mkdir],
        Op::Symlink => &[Step::Symlink, Step::SymlinkLong],
        Op::Mknod => &[Step::MknodFifo, Step::MknodSocket, Step::MknodDevice],
        Op::Remove => &[Step::Remove, Step::RemoveOneName],
        Op::Rmdir => &[Step::Rmdir],
        Op::RemoveChecked => &[Step::RemoveChecked],
        Op::RmdirChecked => &[Step::RmdirChecked],
        Op::CreateChecked => &[Step::CreateChecked, Step::CreateExclusiveChecked],
        Op::MkdirChecked => &[Step::MkdirChecked],
        Op::SymlinkChecked => &[Step::SymlinkChecked],
        Op::MknodChecked => &[Step::MknodChecked],
        Op::RenameChecked => &[Step::RenameChecked, Step::RenameWithinChecked],
        Op::LinkChecked => &[Step::LinkChecked],
        Op::SetattrChecked => &[Step::SetattrFileChecked, Step::SetattrFifoChecked],
        Op::Rename => &[Step::Rename, Step::RenameWithin],
        Op::Link => &[Step::LinkFile, Step::LinkSymlink, Step::LinkFifo],
        Op::Setattr => &[
            Step::SetattrFile,
            Step::SetattrDirectory,
            Step::SetattrSymlink,
            Step::SetattrFifo,
            Step::SetattrDevice,
            Step::SetattrNothingDirectory,
            Step::SetattrNothingRoot,
        ],
    }
}

/// The objects that are there before the operations, written out.
fn set_up(export: &Path) {
    for dir in ["from", "to", "sd", "gone-dir", "gone-dir-checked"] {
        fs::create_dir(export.join(dir)).unwrap();
    }
    for file in [
        "f",
        "f-checked",
        "w",
        "c",
        "w-checked",
        "c-checked",
        "gone",
        "gone-checked",
        "from/moving",
        "from/within",
        "from/moving-checked",
        "from/within-checked",
        "linked-checked",
        "linked",
        "two-names",
    ] {
        fs::write(export.join(file), b"there before").unwrap();
    }
    fs::hard_link(export.join("two-names"), export.join("two-names-2")).unwrap();
    std::os::unix::fs::symlink("anywhere", export.join("sl")).unwrap();
    std::os::unix::fs::symlink("elsewhere", export.join("linked-sl")).unwrap();
    for (name, kind, dev) in [
        ("pipe", rustix::fs::FileType::Fifo, 0),
        ("pipe-checked", rustix::fs::FileType::Fifo, 0),
        ("linked-pipe", rustix::fs::FileType::Fifo, 0),
        (
            "chr",
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::makedev(1, 3),
        ),
    ] {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &export.join(name),
            kind,
            rustix::fs::Mode::from_raw_mode(0o600),
            dev,
        )
        .unwrap();
    }
}

/// The handle of the object at `name` (the root is ""), looked up a part
/// at a time. On a device that fails writes a lookup may fail, and that
/// is the kernel's answer: btrfs marks a tree block whose write failed no
/// longer up to date, and a read of it is EIO
/// (`read_extent_buffer_pages_nowait`, fs/btrfs/extent_io.c, Linux 7.0).
async fn handle(fs: &LocalFilesystem, name: &str) -> anyhow::Result<FileHandle> {
    let mut at = fs.root_file_handle();
    for part in name.split('/').filter(|part| !part.is_empty()) {
        at = fs.lookup(&at, &checked_lookup(part)).await?;
    }
    Ok(at)
}

impl Step {
    /// The names whose attributes a client was told by the step, and the
    /// names it was told are gone.
    fn told(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            Step::Create => (&["", "created"], &[]),
            Step::CreateWithAttributes => (&["", "created-with"], &[]),
            Step::CreateExclusive => (&["", "exclusive"], &[]),
            Step::Write => (&["w"], &[]),
            Step::Commit => (&["c"], &[]),
            Step::WriteChecked => (&["w-checked"], &[]),
            Step::CommitChecked => (&["c-checked"], &[]),
            Step::Mkdir => (&["", "made-dir"], &[]),
            Step::Symlink => (&["", "made-link"], &[]),
            Step::SymlinkLong => (&["", "made-long-link"], &[]),
            Step::MknodFifo => (&["", "made-fifo"], &[]),
            Step::MknodSocket => (&["", "made-socket"], &[]),
            Step::MknodDevice => (&["", "made-chr"], &[]),
            Step::Remove => (&[""], &["gone"]),
            Step::RemoveOneName => (&["", "two-names-2"], &["two-names"]),
            Step::Rmdir => (&[""], &["gone-dir"]),
            Step::RemoveChecked => (&[""], &["gone-checked"]),
            Step::RmdirChecked => (&[""], &["gone-dir-checked"]),
            Step::CreateChecked => (&["", "created-checked"], &[]),
            Step::CreateExclusiveChecked => (&["", "exclusive-checked"], &[]),
            Step::MkdirChecked => (&["", "made-dir-checked"], &[]),
            Step::SymlinkChecked => (&["", "made-link-checked"], &[]),
            Step::MknodChecked => (&["", "made-fifo-checked"], &[]),
            Step::Rename => (&["from", "to", "to/moved"], &["from/moving"]),
            Step::RenameWithin => (&["from", "from/within-2"], &["from/within"]),
            Step::RenameChecked => (
                &["from", "to", "to/moved-checked"],
                &["from/moving-checked"],
            ),
            Step::RenameWithinChecked => {
                (&["from", "from/within-checked-2"], &["from/within-checked"])
            }
            Step::LinkChecked => (&["to", "linked-checked", "to/linked-checked-2"], &[]),
            Step::LinkFile => (&["to", "linked", "to/linked-2"], &[]),
            Step::LinkSymlink => (&["to", "linked-sl", "to/linked-sl-2"], &[]),
            Step::LinkFifo => (&["to", "linked-pipe", "to/linked-pipe-2"], &[]),
            Step::SetattrFile => (&["f"], &[]),
            Step::SetattrFileChecked => (&["f-checked"], &[]),
            Step::SetattrFifoChecked => (&["pipe-checked"], &[]),
            Step::SetattrDirectory => (&["sd"], &[]),
            Step::SetattrSymlink => (&["sl"], &[]),
            Step::SetattrFifo => (&["pipe"], &[]),
            Step::SetattrDevice => (&["chr"], &[]),
            Step::SetattrNothingDirectory => (&["sd"], &[]),
            Step::SetattrNothingRoot => (&[""], &[]),
        }
    }

    /// Make the step's change through `fs`; what failed, if it did.
    async fn run(self, fs: &LocalFilesystem) -> anyhow::Result<()> {
        let root = &fs.root_file_handle();
        let entry = checked_entry;
        let (caller, superuser) = (caller(), superuser());
        let owner = &caller;
        let to = &handle(fs, "to").await?;
        let from = &handle(fs, "from").await?;
        let fifo = FileType::NamedPipe;
        match self {
            Step::Create => {
                fs.create(root, &entry("created"), 0o640, owner).await?;
            }
            Step::CreateWithAttributes => {
                let with = fs
                    .create(root, &entry("created-with"), 0o600, owner)
                    .await?;
                let rest = SetAttributes {
                    size: Some(5),
                    atime: at(1_000_000, 1),
                    mtime: at(2_000_000, 2),
                    ..Default::default()
                };
                fs.setattr(&with, &rest).await?;
            }
            Step::CreateExclusive => {
                fs.create_exclusive(root, &entry("exclusive"), owner, VERIFIER)
                    .await?;
            }
            Step::Write => {
                fs.write(
                    &handle(fs, "w").await?,
                    WriteAt::new(3, b"written").unwrap(),
                )
                .await?;
            }
            Step::Commit => {
                // What a client does that writes UNSTABLE: the write is
                // answered unsynced, and the COMMIT is what puts it on
                // stable storage.
                let c = &handle(fs, "c").await?;
                let unsynced = WriteAt::new(0, b"committed")
                    .unwrap()
                    .asking(Stability::Unstable);
                let written = fs.write(c, unsynced).await?;
                anyhow::ensure!(written.committed() == Stability::Unstable);
                let committed = fs.commit(c, 0, 0).await?;
                anyhow::ensure!(*committed == written.verifier(), "another verifier");
            }
            Step::WriteChecked => {
                let w = &handle(fs, "w-checked").await?;
                let at = WriteAt::new(3, b"written").unwrap();
                crate::fsal::unchecked(fs.write_checked(w, crate::fsal::any_file(), at).await)?;
            }
            Step::CommitChecked => {
                let c = &handle(fs, "c-checked").await?;
                let unsynced = WriteAt::new(0, b"committed")
                    .unwrap()
                    .asking(Stability::Unstable);
                let gate = crate::fsal::any_file;
                let written = crate::fsal::unchecked(fs.write_checked(c, gate(), unsynced).await)?;
                anyhow::ensure!(written.committed() == Stability::Unstable);
                let (committed, _) = fs.commit_checked(c, gate(), 0, 0).await?.done?;
                anyhow::ensure!(*committed == written.verifier(), "another verifier");
            }
            Step::Mkdir => {
                fs.mkdir(root, &entry("made-dir"), 0o750, owner).await?;
            }
            Step::Symlink => {
                fs.symlink(
                    root,
                    &entry("made-link"),
                    &crate::fsal::name::checked_text("some/target"),
                    owner,
                )
                .await?;
            }
            Step::SymlinkLong => {
                fs.symlink(
                    root,
                    &entry("made-long-link"),
                    &crate::fsal::name::checked_text(long_text()),
                    owner,
                )
                .await?;
            }
            Step::MknodFifo => {
                fs.mknod(root, &entry("made-fifo"), fifo, 0o604, (0, 0), owner)
                    .await?;
            }
            Step::MknodSocket => {
                let socket = FileType::Socket;
                fs.mknod(root, &entry("made-socket"), socket, 0o614, (0, 0), owner)
                    .await?;
            }
            Step::MknodDevice => {
                let device = FileType::CharDevice;
                fs.mknod(root, &entry("made-chr"), device, 0o620, (1, 3), &superuser)
                    .await?;
            }
            Step::Remove => {
                fs.remove(root, &entry("gone")).await?;
            }
            Step::RemoveOneName => {
                fs.remove(root, &entry("two-names")).await?;
            }
            Step::Rmdir => {
                fs.rmdir(root, &entry("gone-dir")).await?;
            }
            Step::RemoveChecked => {
                let gate =
                    crate::fsal::Gate::without_permission(crate::fsal::Requires::Directory, false);
                let removed = fs.remove_checked(root, gate, &entry("gone-checked")).await;
                crate::fsal::unchecked(removed.map(|changed| changed.done))?;
            }
            Step::RmdirChecked => {
                let gate =
                    crate::fsal::Gate::without_permission(crate::fsal::Requires::Directory, false);
                let removed = fs
                    .rmdir_checked(root, gate, &entry("gone-dir-checked"))
                    .await;
                crate::fsal::unchecked(removed.map(|changed| changed.done))?;
            }
            Step::CreateChecked => {
                let sent = SetAttributes {
                    mode: Some(0o600),
                    size: Some(5),
                    atime: at(1_000_000, 1),
                    mtime: at(2_000_000, 2),
                    ..Default::default()
                };
                let how = crate::fsal::CreateHow::Guarded(sent);
                let made = fs
                    .create_checked(root, making(), &entry("created-checked"), how)
                    .await;
                made_checked(made)?;
            }
            Step::CreateExclusiveChecked => {
                let how = crate::fsal::CreateHow::Exclusive(VERIFIER);
                let made = fs
                    .create_checked(root, making(), &entry("exclusive-checked"), how)
                    .await;
                made_checked(made)?;
            }
            Step::MkdirChecked => {
                let made = fs
                    .mkdir_checked(root, making(), &entry("made-dir-checked"), mode(0o750))
                    .await;
                made_checked(made)?;
            }
            Step::SymlinkChecked => {
                let name = entry("made-link-checked");
                let made = fs
                    .symlink_checked(
                        root,
                        making(),
                        &name,
                        &crate::fsal::name::checked_text("some/target"),
                        mode(0o777),
                    )
                    .await;
                made_checked(made)?;
            }
            Step::MknodChecked => {
                let (name, node) = (entry("made-fifo-checked"), (fifo, (0, 0)));
                let made = fs
                    .mknod_checked(root, making(), &name, node, mode(0o604))
                    .await;
                made_checked(made)?;
            }
            Step::Rename => {
                fs.rename(from, &entry("moving"), to, &entry("moved"))
                    .await?;
            }
            Step::RenameWithin => {
                fs.rename(from, &entry("within"), from, &entry("within-2"))
                    .await?;
            }
            Step::RenameChecked => {
                let op = crate::fsal::faulty::Op::RenameChecked;
                let (moving, moved) = (entry("moving-checked"), entry("moved-checked"));
                crate::fsal::faulty::rename_as(op, fs, (from, &moving), (to, &moved)).await?;
            }
            Step::RenameWithinChecked => {
                let op = crate::fsal::faulty::Op::RenameChecked;
                let (within, renamed) = (entry("within-checked"), entry("within-checked-2"));
                crate::fsal::faulty::rename_as(op, fs, (from, &within), (from, &renamed)).await?;
            }
            Step::LinkChecked => {
                let op = crate::fsal::faulty::Op::LinkChecked;
                let file = handle(fs, "linked-checked").await?;
                crate::fsal::faulty::link_as(op, fs, &file, to, &entry("linked-checked-2")).await?;
            }
            Step::LinkFile | Step::LinkSymlink | Step::LinkFifo => {
                let (object, name) = match self {
                    Step::LinkFile => ("linked", "linked-2"),
                    Step::LinkSymlink => ("linked-sl", "linked-sl-2"),
                    _ => ("linked-pipe", "linked-pipe-2"),
                };
                fs.link(&handle(fs, object).await?, to, &entry(name))
                    .await?;
            }
            Step::SetattrFileChecked | Step::SetattrFifoChecked => {
                let op = crate::fsal::faulty::Op::SetattrChecked;
                let (name, attrs) = match self {
                    Step::SetattrFileChecked => {
                        ("f-checked", every(Some(0o604), Some(3), 8_000_000))
                    }
                    _ => ("pipe-checked", every(Some(0o640), None, 9_000_000)),
                };
                let object = handle(fs, name).await?;
                crate::fsal::faulty::setattr_as(op, fs, &object, &attrs).await?;
            }
            Step::SetattrNothingDirectory | Step::SetattrNothingRoot => {
                let name = if self == Step::SetattrNothingRoot {
                    ""
                } else {
                    "sd"
                };
                fs.setattr(&handle(fs, name).await?, &SetAttributes::default())
                    .await?;
            }
            Step::SetattrFile
            | Step::SetattrDirectory
            | Step::SetattrSymlink
            | Step::SetattrFifo
            | Step::SetattrDevice => {
                let (name, attrs) = match self {
                    Step::SetattrFile => ("f", every(Some(0o604), Some(3), 3_000_000)),
                    Step::SetattrDirectory => ("sd", every(Some(0o711), None, 4_000_000)),
                    Step::SetattrSymlink => ("sl", every(None, None, 5_000_000)),
                    Step::SetattrFifo => ("pipe", every(Some(0o640), None, 6_000_000)),
                    _ => ("chr", every(Some(0o660), None, 7_000_000)),
                };
                fs.setattr(&handle(fs, name).await?, &attrs).await?;
            }
        }
        Ok(())
    }
}

/// What a client was told of each name, relative to the export root:
/// its attributes, or that it is gone.
type Told = BTreeMap<String, Option<FileAttributes>>;

/// `step`, on the export at `export`; what a client was told, or `None`
/// when the step failed. The export is gone when this returns: nothing
/// holds the filesystem.
async fn operate(export: &Path, step: Step) -> Option<Told> {
    let fs = LocalFilesystem::new(export, 1, HandleKey::for_test()).unwrap();
    step.run(&fs).await.ok()?;
    // What the replies carried: the attributes of every object the step
    // changed, as they are after it, read through the backend, which
    // changes nothing by reading them.
    let (there, gone) = step.told();
    let mut told = Told::new();
    for name in there {
        let object = handle(&fs, name).await.unwrap();
        told.insert(name.to_string(), Some(fs.getattr(&object).await.unwrap()));
    }
    for name in gone {
        told.insert(name.to_string(), None);
    }
    Some(told)
}

/// How `name` differs from what the client was told, after the crash.
fn differences(export: &Path, name: &str, told: &Option<FileAttributes>) -> Vec<String> {
    let found = fs::symlink_metadata(export.join(name));
    let (told, found) = match (told, found) {
        (None, Err(_)) => return Vec::new(),
        (None, Ok(_)) => return vec![format!("{name:?}: told it is gone, it is there")],
        (Some(_), Err(e)) => return vec![format!("{name:?}: told it is there, it is gone ({e})")],
        (Some(told), Ok(found)) => (told, found),
    };
    let kind = found.file_type();
    let ftype = if kind.is_dir() {
        FileType::Directory
    } else if kind.is_symlink() {
        FileType::SymbolicLink
    } else if kind.is_fifo() {
        FileType::NamedPipe
    } else if kind.is_socket() {
        FileType::Socket
    } else if kind.is_char_device() {
        FileType::CharDevice
    } else {
        FileType::RegularFile
    };
    let time = |seconds: i64, nseconds: i64| FileTime {
        seconds,
        nseconds: nseconds as u32,
    };
    let device = (
        rustix::fs::major(found.rdev()),
        rustix::fs::minor(found.rdev()),
    );
    let mut wrong = Vec::new();
    // The ctime is to be no earlier than told: a change of it lost puts it
    // back. Later it may be: btrfs replays a change of names from its log
    // (REMOVE of one of two names, RENAME) through its own unlink, which
    // stamps the object's ctime with the time of the replay. A client
    // takes a later ctime for a change, never for one lost.
    let ctime = time(found.ctime(), found.ctime_nsec());
    if (ctime.seconds, ctime.nseconds) < (told.ctime.seconds, told.ctime.nseconds) {
        wrong.push(format!(
            "{name:?}: ctime {ctime:?}, earlier than told {:?}",
            told.ctime
        ));
    }
    let compare: [(&str, String, String); 10] = [
        ("type", format!("{:?}", told.ftype), format!("{ftype:?}")),
        (
            "mode",
            format!("{:o}", told.mode),
            format!("{:o}", found.mode() & 0o7777),
        ),
        ("owner", told.uid.to_string(), found.uid().to_string()),
        ("group", told.gid.to_string(), found.gid().to_string()),
        ("size", told.size.to_string(), found.len().to_string()),
        ("links", told.nlink.to_string(), found.nlink().to_string()),
        ("file id", told.fileid.to_string(), found.ino().to_string()),
        ("device", format!("{:?}", told.rdev), format!("{device:?}")),
        (
            "atime",
            format!("{:?}", told.atime),
            format!("{:?}", time(found.atime(), found.atime_nsec())),
        ),
        (
            "mtime",
            format!("{:?}", told.mtime),
            format!("{:?}", time(found.mtime(), found.mtime_nsec())),
        ),
    ];
    wrong.extend(
        compare
            .into_iter()
            .filter(|(_, told, found)| told != found)
            .map(|(what, told, found)| format!("{name:?}: {what} {found}, told {told}")),
    );
    wrong
}

/// What else the step told a client, after the crash: the data written,
/// the text of the link made, the verifier stored. Read after the
/// attributes, a read changing an access time.
fn contents(runtime: &tokio::runtime::Runtime, export: &Path, step: Step) -> Vec<String> {
    let mut wrong = Vec::new();
    // The file as set up, with `data` written at `at`.
    let written = |at: usize, data: &[u8]| {
        let mut file = b"there before".to_vec();
        file[at..at + data.len()].copy_from_slice(data);
        file
    };
    match step {
        Step::Write => {
            if fs::read(export.join("w")).ok() != Some(written(3, b"written")) {
                wrong.push("\"w\": the data written is not there".to_string());
            }
        }
        Step::Commit => {
            if fs::read(export.join("c")).ok() != Some(written(0, b"committed")) {
                wrong.push("\"c\": the data committed is not there".to_string());
            }
        }
        Step::WriteChecked => {
            if fs::read(export.join("w-checked")).ok() != Some(written(3, b"written")) {
                wrong.push("\"w-checked\": the data written is not there".to_string());
            }
        }
        Step::CommitChecked => {
            if fs::read(export.join("c-checked")).ok() != Some(written(0, b"committed")) {
                wrong.push("\"c-checked\": the data committed is not there".to_string());
            }
        }
        Step::Symlink => {
            if fs::read_link(export.join("made-link")).ok() != Some("some/target".into()) {
                wrong.push("\"made-link\": the link's text is not there".to_string());
            }
        }
        Step::SymlinkChecked => {
            let text = fs::read_link(export.join("made-link-checked")).ok();
            if text != Some("some/target".into()) {
                wrong.push("\"made-link-checked\": the link's text is not there".to_string());
            }
        }
        Step::SymlinkLong => {
            let text = fs::read_link(export.join("made-long-link")).ok();
            if text != Some(long_text().into()) {
                wrong.push("\"made-long-link\": the link's text is not there".to_string());
            }
        }
        Step::CreateExclusive => {
            // A retransmit finds the file: the verifier was stored.
            let retransmit = runtime.block_on(async {
                let fs = LocalFilesystem::new(export, 1, HandleKey::for_test()).unwrap();
                let root = fs.root_file_handle();
                fs.create_exclusive(&root, &checked_entry("exclusive"), &caller(), VERIFIER)
                    .await
                    .map(|_| ())
            });
            if let Err(error) = retransmit {
                wrong.push(format!(
                    "\"exclusive\": a retransmit after the crash fails: {error:#}"
                ));
            }
        }
        _ => {}
    }
    wrong
}

/// How the power is cut.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// After the operation answered.
    After,
    /// After the operation answered, another writer's change having been
    /// synced with the filesystem ([`another_writer`], which works: the
    /// device is alive) the moment each new object existed and between
    /// every step's change and its first sync. A new object's owner,
    /// group and mode are in the transaction that makes it, and that sync
    /// puts the transaction on the device before the step's own: what the
    /// step then syncs has to be enough all the same. (Made as the daemon
    /// and given to its owner after, a new link or FIFO lost its owner
    /// here, on XFS and btrfs, unless its whole filesystem was synced.)
    AfterAnotherSync,
    /// The device fails every write from before the operation
    /// (`Flakey::fail_writes`) to the cut: the operation is to fail, or
    /// what it answered is to be there after the cut.
    DeviceDead,
    /// As `DeviceDead`, and another writer's change synced with the
    /// filesystem, which fails ([`another_writer`]), the moment each new
    /// object exists and
    /// between every step's change and its first sync (as another request's
    /// sync would), so that the step's own syncs find the failure taken:
    /// btrfs goes read-only there, and its `syncfs` answers 0 after; ext4's
    /// fsync of a directory answers 0 once the failed commit is behind it.
    DeviceDeadBetween,
}

/// Each modifying operation, the power cut after it as `cut` says, and
/// what is left checked against what the client was told, on a `kind`
/// filesystem. What is not so.
fn survives(kind: &'static str, cut: Cut) -> Vec<String> {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    // The client makes its objects here, as itself.
    fs::set_permissions(&export, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
    set_up(&export);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let mut next = operation_after(None);
    while let Some(op) = next {
        for step in steps_of(op) {
            volume.settle();
            if matches!(cut, Cut::DeviceDead | Cut::DeviceDeadBetween) {
                volume.fail_writes();
            }
            if matches!(cut, Cut::AfterAnotherSync | Cut::DeviceDeadBetween) {
                between::set(Some(another_writer(&volume.at)));
            }
            let told = runtime.block_on(operate(&export, *step));
            between::set(None);
            volume.crash();
            match told {
                Some(told) => {
                    // What changes nothing leaves nothing to find after the
                    // cut: once the filesystem has failed a commit (another
                    // sync took the failure first), it is to fail, its
                    // success having no sync that worked behind it. On a
                    // device that died with nothing written since, nothing
                    // has failed yet, and what it answered is so.
                    let nothing = matches!(
                        step,
                        Step::SetattrNothingDirectory | Step::SetattrNothingRoot
                    );
                    if nothing && cut == Cut::DeviceDeadBetween {
                        wrong.push(format!("{step:?}: answered a success"));
                    }
                    for (name, told) in &told {
                        for difference in differences(&export, name, told) {
                            wrong.push(format!("{step:?}: {difference}"));
                        }
                    }
                    for missing in contents(&runtime, &export, *step) {
                        wrong.push(format!("{step:?}: {missing}"));
                    }
                }
                None if matches!(cut, Cut::After | Cut::AfterAnotherSync) => {
                    wrong.push(format!("{step:?}: failed"))
                }
                None => {}
            }
        }
        next = operation_after(Some(op));
    }
    wrong
}

/// What [`Cut::AfterAnotherSync`] and [`Cut::DeviceDeadBetween`] do the
/// moment a new object exists and between a change and its first sync:
/// another writer's change, to a file `elsewhere` in `at` (outside the
/// export), and a sync of the filesystem. On a live device that writes
/// out what the step has done so far. On a dead one it takes the failure:
/// the filesystem has failed a commit before the change's own sync, which
/// may then find nothing left to write.
fn another_writer(at: &Path) -> Box<dyn FnMut() + Send> {
    let at = at.to_path_buf();
    Box::new(move || {
        let _written = fs::write(at.join("elsewhere"), b"another writer");
        let held = crate::test_volumes::held_as_a_root(&at);
        let _failed = rustix::fs::syncfs(&held);
    })
}

/// [`survives`] each way of cutting the power, on a `kind` filesystem.
fn survives_a_crash(kind: &'static str) {
    let mut wrong = Vec::new();
    for cut in [
        Cut::After,
        Cut::AfterAnotherSync,
        Cut::DeviceDead,
        Cut::DeviceDeadBetween,
    ] {
        for what in survives(kind, cut) {
            wrong.push(format!("{cut:?}, {what}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{kind}: what a client was told and is not so after a power cut:\n{}",
        wrong.join("\n")
    );
}

volume_test! {
/// ext4 (`data=ordered`, its default): see the top of this file.
fn every_change_a_client_is_told_of_survives_a_crash_on_ext4() {
    survives_a_crash("ext4");
}
}

volume_test! {
/// XFS: see the top of this file.
fn every_change_a_client_is_told_of_survives_a_crash_on_xfs() {
    survives_a_crash("xfs");
}
}

volume_test! {
/// btrfs: see the top of this file.
fn every_change_a_client_is_told_of_survives_a_crash_on_btrfs() {
    survives_a_crash("btrfs");
}
}

/// No room left on the filesystem of `export`: its inodes taken by empty
/// files in `many/{name}-{n}`, up to `files` of them (until it answers
/// ENOSPC), then its blocks by a file of `name`.
fn take_the_room(export: &Path, name: &str, files: usize) {
    let big = match fs::File::create(export.join(name)) {
        Ok(big) => big,
        Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => return,
        Err(e) => panic!("{name}: {e}"),
    };
    for n in 0..files {
        match fs::File::create(export.join(format!("many/{name}-{n}"))) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => break,
            Err(e) => panic!("many/{name}-{n}: {e}"),
        }
    }
    let (mut at, mut chunk) = (0u64, 64u64 << 20);
    while chunk >= 4096 {
        match rustix::fs::fallocate(&big, rustix::fs::FallocateFlags::empty(), at, chunk) {
            Ok(()) => at += chunk,
            Err(_) => chunk /= 2,
        }
    }
}

/// On a full `kind` filesystem, the export root its root (where the
/// canary would be made): the export is served; a REMOVE that frees
/// nothing is answered, the canary not made for want of room (no inode on
/// ext4, no block on XFS: the witness answers); and a CREATE, once REMOVEs
/// have made room. Then, full again and the device dead, another sync
/// having taken its failure, the same REMOVE fails. What is not so.
fn full_and_served(kind: &'static str) -> Vec<String> {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    // ext4 is made with few inodes, which run out before its blocks do;
    // XFS and btrfs make inodes out of their blocks as they need them.
    let (mkfs, files): (&[&str], usize) = match kind {
        "ext4" => (&["-N", "64"], 100_000),
        _ => (&[], 2_000),
    };
    let mut volume = Flakey::make_with(kind, base.path(), kind, mkfs);
    let export = volume.at.clone();
    fs::create_dir(export.join("many")).unwrap();
    for linked in ["kept", "kept-dead"] {
        fs::write(export.join(format!("many/{linked}")), b"").unwrap();
        fs::hard_link(
            export.join(format!("many/{linked}")),
            export.join(format!("many/{linked}-too")),
        )
        .unwrap();
    }
    take_the_room(&export, "big", files);
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remove = |dir: &'static str, name: &'static str| {
        let export = export.clone();
        async move {
            let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test())
                .map_err(|e| format!("not served: {e:#}"))?;
            let dir = handle(&fs, dir).await.unwrap();
            let removed = fs.remove(&dir, &checked_entry(name)).await;
            removed.map(drop).map_err(|e| format!("{e:#}"))
        }
    };
    let mut wrong = Vec::new();
    runtime.block_on(async {
        if let Err(e) = remove("many", "kept").await {
            wrong.push(format!("REMOVE of a linked file: {e}"));
        }
        // Room: the blocks of `big`, the inodes of three files (one for
        // the canary, which the first change that finds room makes).
        let made = ["big-0", "big-1", "big-2"]
            .into_iter()
            .filter(|name| export.join("many").join(name).exists())
            .map(|name| ("many", name));
        for (dir, name) in [("", "big")].into_iter().chain(made) {
            if let Err(e) = remove(dir, name).await {
                wrong.push(format!("REMOVE of {name}: {e}"));
            }
        }
        match LocalFilesystem::new(&export, 1, HandleKey::for_test()) {
            Ok(fs) => {
                let root = fs.root_file_handle();
                let made = fs
                    .create(
                        &root,
                        &checked_entry("new"),
                        0o644,
                        &crate::fsal::Caller::DAEMON,
                    )
                    .await;
                if let Err(e) = made {
                    wrong.push(format!("CREATE: {e:#}"));
                }
            }
            Err(e) => wrong.push(format!("CREATE: not served: {e:#}")),
        }
    });
    volume.crash();
    for (name, there) in [("many/kept", false), ("big", false), ("new", true)] {
        if export.join(name).exists() != there {
            wrong.push(format!("after the crash, {name} there: {}", !there));
        }
    }
    take_the_room(&export, "again", files);
    volume.settle();
    volume.fail_writes();
    between::set(Some(another_writer(&export)));
    let answered = runtime.block_on(remove("many", "kept-dead"));
    between::set(None);
    if answered.is_ok() {
        wrong.push("dead: REMOVE answered a success".to_string());
    }
    volume.crash();
    wrong
}

volume_test! {
/// [`full_and_served`], on ext4, XFS and btrfs.
fn a_full_filesystem_is_served_and_its_changes_answered() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for what in full_and_served(kind) {
            wrong.push(format!("{kind}: {what}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// An export that made its canary while the device was alive, the device
/// dead since and another writer's sync having taken the failure: a
/// REMOVE then fails, the canary's size change refused. What is not so.
fn made_before_the_device_died(kind: &'static str) -> Vec<String> {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    for name in ["alive", "dead"] {
        fs::write(export.join(name), b"").unwrap();
    }
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    runtime.block_on(async {
        let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let root = fs.root_file_handle();
        if let Err(e) = fs.remove(&root, &checked_entry("alive")).await {
            wrong.push(format!("REMOVE, alive: {e:#}"));
        }
        volume.settle();
        volume.fail_writes();
        between::set(Some(another_writer(&volume.at)));
        if fs.remove(&root, &checked_entry("dead")).await.is_ok() {
            wrong.push("REMOVE, dead: answered a success".to_string());
        }
        between::set(None);
    });
    volume.crash();
    wrong
}

/// What another client asks for once the device has died, which meets
/// the failure before the writer's COMMIT does.
#[derive(Clone, Copy, Debug)]
enum Other {
    /// A SETATTR of a symbolic link, which is synced with its whole
    /// filesystem (`syncfs`): that writes out everybody's unsynced data.
    SyncOfTheFilesystem,
    /// A CREATE in another directory, which syncs the new file and its
    /// directory.
    CreateElsewhere,
}

/// A client writes UNSTABLE; the device starts failing every write;
/// another client's request, `other`, meets the failure. The other
/// request fails, the write verifier is from then on another than the
/// WRITE answered, and the writer's COMMIT answers an error or that other
/// verifier: it is never told its data is committed. What is not so.
///
/// The handles are taken, and what the export wrote as it was made is
/// written out, while the device works: a filesystem whose device fails
/// may give up by itself at any moment (XFS answers EIO to everything
/// once a write of its log has failed; a LOOKUP made here after the
/// device failed was answered EIO once, in some ten runs in the Linux 6.8
/// VM). Then the other request fails before it changes anything, no sync
/// is made that could fail, and the verifier stays: what holds there is
/// that the COMMIT fails.
fn a_failure_another_meets_reaches_the_writer(kind: &'static str, other: Other) -> Vec<String> {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("a"), b"there before").unwrap();
    fs::create_dir(export.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("a", export.join("sl")).unwrap();
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let fs = runtime.block_on(async {
        let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let a = handle(&fs, "a").await.unwrap();
        let (sl, elsewhere) = (
            handle(&fs, "sl").await.unwrap(),
            handle(&fs, "elsewhere").await.unwrap(),
        );
        volume.settle();
        let data = vec![b'u'; 1 << 20];
        let unsynced = WriteAt::new(0, &data).unwrap().asking(Stability::Unstable);
        let written = fs.write(&a, unsynced).await.unwrap();
        if written.committed() != Stability::Unstable {
            wrong.push(format!("the WRITE was answered {:?}", written.committed()));
        }
        volume.fail_writes();
        let failed = match other {
            Other::SyncOfTheFilesystem => {
                let owner = SetAttributes {
                    uid: Some(OWNER.0),
                    gid: Some(OWNER.1),
                    ..Default::default()
                };
                fs.setattr(&sl, &owner).await.err()
            }
            Other::CreateElsewhere => fs
                .create(&elsewhere, &checked_entry("new"), 0o644, &Caller::DAEMON)
                .await
                .err(),
        };
        // Whether the other request made its change, and its sync failed.
        let sync_failed = match &failed {
            Some(error) => crate::fsal::not_synced(error).is_some(),
            None => {
                wrong.push("the other request was answered a success".to_string());
                false
            }
        };
        if sync_failed && fs.canary.verifier_now() == written.verifier() {
            wrong.push("the verifier is still the one the WRITE answered".to_string());
        }
        match fs.commit(&a, 0, 0).await {
            Ok(committed) if *committed == written.verifier() => {
                wrong.push("the COMMIT answered the verifier of the WRITE".to_string());
            }
            Ok(_) if !sync_failed => {
                wrong.push("no sync failed, and the COMMIT worked".to_string());
            }
            Ok(_) | Err(_) => {}
        }
        fs
    });
    // The export gone, where it may wait for the device, before the
    // filesystem is unmounted.
    crate::fsal::durable::waiting(|| drop(fs));
    volume.crash();
    wrong
}

volume_test! {
/// [`a_failure_another_meets_reaches_the_writer`], both ways, on ext4, XFS
/// and btrfs.
fn a_sync_failure_another_request_meets_changes_what_the_writer_is_answered() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for other in [Other::SyncOfTheFilesystem, Other::CreateElsewhere] {
            for what in a_failure_another_meets_reaches_the_writer(kind, other) {
                wrong.push(format!("{kind}, {other:?}: {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// A client writes UNSTABLE and does not commit; the power is cut; the
/// server starts again. The verifier a COMMIT answers then is another
/// than the WRITE answered, so the client writes its data again, whether
/// or not the data was lost. What is not so.
fn unsynced_data_meets_another_verifier_after_a_restart(kind: &'static str) -> Vec<String> {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("u"), b"there before").unwrap();
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let (fs, written) = runtime.block_on(async {
        let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let unsynced = WriteAt::new(0, b"unsynced")
            .unwrap()
            .asking(Stability::Unstable);
        let written = fs
            .write(&handle(&fs, "u").await.unwrap(), unsynced)
            .await
            .unwrap();
        (fs, written)
    });
    if written.committed() != Stability::Unstable {
        wrong.push(format!("the WRITE was answered {:?}", written.committed()));
    }
    // The cut: nothing reaches the device any more, and the server is
    // gone.
    volume.fail_writes();
    crate::fsal::durable::waiting(|| drop(fs));
    volume.crash();
    let committed = runtime.block_on(async {
        let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let committed = fs.commit(&handle(&fs, "u").await.unwrap(), 0, 0).await;
        committed.map(|verifier| *verifier)
    });
    match committed {
        Ok(verifier) if verifier == written.verifier() => {
            wrong.push("the verifier is the one from before the restart".to_string());
        }
        Ok(_) => {}
        Err(error) => wrong.push(format!("the COMMIT after the restart failed: {error:#}")),
    }
    wrong
}

volume_test! {
/// [`unsynced_data_meets_another_verifier_after_a_restart`], on ext4, XFS
/// and btrfs.
fn a_restart_answers_another_verifier_than_an_uncommitted_write_was() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for what in unsynced_data_meets_another_verifier_after_a_restart(kind) {
            wrong.push(format!("{kind}: {what}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// Have the kernel write out the data of the file at `path` now, and wait
/// for it: `sync_file_range(2)`, which writes the file's pages and nothing
/// else (no commit of a journal), and answers what became of them. What
/// the kernel does by itself some seconds after a write, or sooner when
/// much is waiting to be written, at a moment of the test's choosing.
///
/// The tests of a failed writeback have the device fail from before the
/// data goes in until this has answered, so that the data cannot reach
/// the device whenever the kernel writes it out, and with nothing else
/// waiting to be written (`Flakey::settle` first). That keeps no commit
/// of the journal out of the failure: a timer or anyone's `sync(2)` may
/// write it then; an attempt in which it did is not counted
/// (`crate::test_volumes::quiet_journal`).
fn write_out(path: &Path) -> io::Result<()> {
    let outside = fs::File::open(path)?;
    let how = libc::SYNC_FILE_RANGE_WRITE | libc::SYNC_FILE_RANGE_WAIT_AFTER;
    // SAFETY: a call on a descriptor that is open, which takes no pointer.
    match unsafe { libc::sync_file_range(outside.as_raw_fd(), 0, 0, how) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// How many bytes of the file at `path` are `byte`.
fn bytes_of(path: &Path, byte: u8) -> usize {
    let on_disk = fs::read(path).unwrap();
    on_disk.iter().filter(|found| **found == byte).count()
}

/// The megabyte the tests of a failed writeback write.
const MEGABYTE: usize = 1 << 20;

/// What the kernel tells of a writeback that failed, which the files kept
/// open are built on (`crate::fsal::durable`, "the first line";
/// `handles::open_files`): the device fails the writeback of a file's
/// data and then works again, its filesystem still able to commit. Each
/// descriptor that was open then is told once, at its own next `fsync`,
/// and answered 0 by the one after; a descriptor opened once the failure
/// has been told to someone is told nothing, twice; and the data is not on
/// the device. What is not so, and the window the device failed in.
fn told_of_a_failed_writeback(kind: &'static str) -> (Vec<String>, Option<Healed>) {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let path = volume.at.join("file");
    fs::write(&path, vec![b'o'; MEGABYTE]).unwrap();
    volume.settle();
    let mut wrong = Vec::new();
    let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let reader = fs::File::open(&path).unwrap();
    volume.fail_writes();
    let written = writer.write_all_at(&vec![b'n'; MEGABYTE], 0);
    let written_out = write_out(&path);
    volume.heal();
    if let Err(error) = written {
        wrong.push(format!("the write: {error}"));
    }
    if written_out.is_ok() {
        wrong.push("the writeback did not fail".to_string());
    }
    let errno = |synced: io::Result<()>| synced.err().and_then(|error| error.raw_os_error());
    for (name, open_then) in [("the writer's", &writer), ("another", &reader)] {
        let told = (errno(open_then.sync_all()), errno(open_then.sync_all()));
        if told != (Some(libc::EIO), None) {
            wrong.push(format!("{name} descriptor, open at the failure: {told:?}"));
        }
    }
    // Not unwrapped: a filesystem shut down answers the open itself EIO,
    // and the attempt is then for the guard to judge.
    let late = fs::File::open(&path);
    match &late {
        Ok(late) => {
            let told = (errno(late.sync_all()), errno(late.sync_all()));
            if told != (None, None) {
                wrong.push(format!("a descriptor opened after it was told: {told:?}"));
            }
        }
        Err(error) => wrong.push(format!("a descriptor opened after it was told: {error}")),
    }
    // The filesystem can still commit.
    let after = fs::write(volume.at.join("after"), b"after").and_then(|()| {
        let dir = fs::File::open(&volume.at)?;
        dir.sync_all()
    });
    if let Err(error) = after {
        wrong.push(format!("a file made after: {error}"));
    }
    drop((writer, reader, late));
    let healed = volume.healed();
    volume.crash();
    let there = bytes_of(&path, b'n');
    if there == MEGABYTE {
        wrong.push("the data whose writeback failed is on the device".to_string());
    }
    (wrong, healed)
}

volume_test! {
/// [`told_of_a_failed_writeback`], on ext4, XFS and btrfs, in a window
/// the journal did not write in ([`quiet_journal`]).
fn a_failed_writeback_is_told_once_to_each_descriptor_open_at_it() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for what in quiet_journal(|| told_of_a_failed_writeback(kind)) {
            wrong.push(format!("{kind}: {what}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// A WRITE asked to be stable has put its data in the file; the device
/// fails the writeback of that data, and works again; another request's
/// sync of the file, through the descriptor kept for it, is told of the
/// failure. The WRITE's own `fsync` then answers 0, and the filesystem
/// can commit: the WRITE is still not answered as on stable storage, for
/// data that is not there after a power cut. What is not so.
fn a_stable_write_another_sync_was_told_of(kind: &'static str) -> (Vec<String>, Option<Healed>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let volume = Arc::new(Mutex::new(Flakey::make(kind, base.path(), kind)));
    let export = volume.lock().unwrap().at.join("export");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("a"), vec![b'o'; MEGABYTE]).unwrap();
    volume.lock().unwrap().settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let fs = runtime.block_on(async {
        let fs = LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap();
        let a = handle(&fs, "a").await.unwrap();
        let (files, of, device, path) = (
            Arc::clone(&fs.open_files),
            Arc::clone(&fs.export),
            Arc::clone(&volume),
            export.join("a"),
        );
        let (once, told) = (AtomicBool::new(true), Arc::new(Mutex::new(None)));
        let telling = Arc::clone(&told);
        fs.export.after_each_write(move || {
            if once.swap(false, Ordering::SeqCst) {
                let device = device.lock().unwrap();
                let written_out = write_out(&path);
                device.heal();
                // Another request's sync of the file, through the
                // descriptor kept for it: a COMMIT, a second WRITE.
                let regular = crate::fsal::Requires::RegularFile;
                let synced = super::handles::Pinned::open_for_test(&path, regular)
                    .and_then(|held| files.open(&held, super::Access::Write, &of))
                    .and_then(|file| file.sync());
                *telling.lock().unwrap() = Some((written_out.is_err(), synced.is_err()));
            }
        });
        let data = vec![b's'; MEGABYTE];
        {
            let device = volume.lock().unwrap();
            device.settle();
            device.fail_writes();
        }
        let written = fs.write(&a, WriteAt::new(0, &data).unwrap()).await;
        fs.export.after_each_write(|| {});
        // The hook healed the device, unless the WRITE failed before its
        // data went in (its filesystem shut down by a journal that wrote
        // while the device failed): healed now, for the guard to judge.
        volume.lock().unwrap().heal();
        let told = told.lock().unwrap().take();
        if told != Some((true, true)) {
            wrong.push(format!(
                "the writeback failed, and the other request's sync failed: {told:?}"
            ));
        }
        match written {
            Ok(written) => wrong.push(format!(
                "the WRITE was answered a success, {} bytes",
                written.count()
            )),
            Err(error) if crate::fsal::not_synced(&error).is_none() => {
                wrong.push(format!("the WRITE failed otherwise: {error:#}"));
            }
            Err(_) => {}
        }
        // The filesystem can still commit: it is not the canary that
        // refused the WRITE.
        let root = fs.root_file_handle();
        if let Err(error) = fs
            .create(&root, &checked_entry("after"), 0o644, &Caller::DAEMON)
            .await
        {
            wrong.push(format!("a CREATE after: {error:#}"));
        }
        fs
    });
    crate::fsal::durable::waiting(|| drop(fs));
    let mut volume = Arc::try_unwrap(volume).ok().unwrap().into_inner().unwrap();
    let healed = volume.healed();
    volume.crash();
    let there = bytes_of(&export.join("a"), b's');
    if there == MEGABYTE {
        wrong.push("the data of the WRITE is on the device".to_string());
    }
    (wrong, healed)
}

volume_test! {
/// [`a_stable_write_another_sync_was_told_of`], on ext4, XFS and btrfs, in
/// a window the journal did not write in ([`quiet_journal`]).
fn a_stable_write_is_not_answered_from_a_sync_another_was_told_the_failure_of() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for what in quiet_journal(|| a_stable_write_another_sync_was_told_of(kind)) {
            wrong.push(format!("{kind}: {what}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// The device under the WRITEs that one sync covers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Device {
    /// Alive until they are answered; then the power is cut.
    Alive,
    /// Failing every write from when their data is in the file, before
    /// the sync that covers them starts.
    DeadBeforeTheirSync,
}

/// `found`, asked again and again until it is something, the requests
/// going on meanwhile; not for ever.
async fn before_long<T>(mut found: impl FnMut() -> Option<T>) -> T {
    let waited = std::time::Instant::now();
    loop {
        if let Some(found) = found() {
            return found;
        }
        assert!(waited.elapsed() < std::time::Duration::from_secs(20));
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

/// Three WRITEs of a megabyte each to one file, each asked to be stable.
/// The sync of the first is being made when the data of the two others
/// goes in, so they wait for it to end, and one sync, which the request of
/// one of them makes, covers both (`handles::open_files`, "One sync for
/// those who wait"): two syncs for three WRITEs. Then the power is cut.
/// The megabyte of every WRITE answered FILE_SYNC is there after the cut,
/// that of the request that made the sync and that of the one that only
/// waited for it. With the device dead from before that sync, each WRITE
/// is to fail, or its data to be there. What is not so.
fn covered_by_a_sync_another_started(kind: &'static str, device: Device) -> Vec<String> {
    use crate::fsal::durable::record;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    let path = export.join("a");
    fs::write(&path, vec![b'o'; 3 * MEGABYTE]).unwrap();
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let (fs, answers, syncs) = runtime.block_on(async {
        let fs = Arc::new(LocalFilesystem::new(&export, 1, HandleKey::for_test()).unwrap());
        let a = handle(&fs, "a").await.unwrap();
        let regular = crate::fsal::Requires::RegularFile;
        let held = super::handles::Pinned::open_for_test(&path, regular).unwrap();
        let (object, id) = (held.id(), record::at(&path));
        drop(held);
        volume.settle();
        let mark = record::mark();
        // The first sync of the file is held inside, its `fsync` answered
        // and nobody answered yet, until it is let go on.
        let (is_inside, inside) = mpsc::channel::<()>();
        let (go_on, gone_on) = mpsc::channel::<()>();
        let (gone_on, first_sync) = (Mutex::new(gone_on), AtomicBool::new(true));
        fs.export.in_each_sync(move || {
            if first_sync.swap(false, Ordering::SeqCst) {
                let _ = is_inside.send(());
                let _ = gone_on
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(60));
            }
        });
        let write = |byte: u8, megabyte: usize| {
            let (fs, a) = (Arc::clone(&fs), a.clone());
            tokio::spawn(async move {
                let data = vec![byte; MEGABYTE];
                let at = WriteAt::new((megabyte * MEGABYTE) as u64, &data).unwrap();
                fs.write(&a, at).await
            })
        };
        // What the test waits on is that the data of all three is in the
        // file, which says nothing of who covers whom. The two are then
        // given a moment to be waiting for the next sync, which is the
        // schedule this test is for (two syncs for three WRITEs, looked
        // at below). If they are not by then, because a sync answers
        // whom it should not, the test goes on to the power cut all the
        // same, and to what the cut leaves of what was answered.
        let gone_in = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&gone_in);
        fs.export.after_each_write(move || {
            counting.fetch_add(1, Ordering::SeqCst);
        });
        let first = write(b'1', 0);
        // Inside its sync; or, not to wait in vain, ended without one (a
        // sync or a section refused, as a mutant of
        // `durable::refused_on_a_worker` refuses every one: then told at
        // once, below, not after `before_long`'s deadline, which would
        // outlast cargo-mutants' limit).
        before_long(|| {
            let ended = first.is_finished().then_some(());
            inside.try_recv().ok().or(ended)
        })
        .await;
        let others = [write(b'2', 1), write(b'3', 2)];
        before_long(|| {
            let ended = first.is_finished() && others.iter().all(|other| other.is_finished());
            (gone_in.load(Ordering::SeqCst) == 3 || ended).then_some(())
        })
        .await;
        let a_moment = std::time::Instant::now();
        while fs.open_files.waiting_for_the_next_sync(object) != Some(2)
            && a_moment.elapsed() < std::time::Duration::from_secs(5)
        {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        fs.export.after_each_write(|| {});
        if device == Device::DeadBeforeTheirSync {
            volume.fail_writes();
        }
        go_on.send(()).unwrap();
        let mut answers = Vec::new();
        for request in [first].into_iter().chain(others) {
            answers.push(request.await.unwrap());
        }
        fs.export.in_each_sync(|| {});
        (fs, answers, record::synced_on(mark, &[id]).len())
    });
    // The cut: nothing reaches the device any more, and the server is
    // gone.
    volume.fail_writes();
    let fs = Arc::try_unwrap(fs).ok().expect("no request is left");
    crate::fsal::durable::waiting(|| drop(fs));
    volume.crash();
    let after = fs::read(&path).unwrap();
    for (megabyte, answered) in answers.iter().enumerate() {
        let (number, byte) = (megabyte + 1, b'1' + megabyte as u8);
        let its_own = &after[megabyte * MEGABYTE..(megabyte + 1) * MEGABYTE];
        let there = its_own.iter().all(|found| *found == byte);
        match answered {
            Ok(written) if written.committed() != Stability::FileSync => {
                wrong.push(format!(
                    "WRITE {number} was answered {:?}",
                    written.committed()
                ));
            }
            Ok(_) if !there => wrong.push(format!(
                "WRITE {number} was answered FILE_SYNC, and its data is not there after the cut"
            )),
            Err(error) if device == Device::Alive => {
                wrong.push(format!("WRITE {number} failed: {error:#}"));
            }
            // On a dead device any of the three may fail: the two for
            // their sync, and the first, whose sync had worked, for the
            // attributes its answer carries (XFS, once shut down, answers
            // EIO to `fstat`).
            Ok(_) | Err(_) => {}
        }
    }
    // The first's, and one for the two others: one of them was answered
    // by a sync it did not make. On a dead device that one cannot work.
    let expected = if device == Device::Alive { 2 } else { 1 };
    if syncs != expected {
        wrong.push(format!(
            "{syncs} syncs of the file worked, where {expected} were to"
        ));
    }
    wrong
}

volume_test! {
/// [`covered_by_a_sync_another_started`], the device alive and dead, on
/// ext4, XFS and btrfs.
fn data_answered_stable_by_a_sync_another_request_started_survives_a_crash() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for device in [Device::Alive, Device::DeadBeforeTheirSync] {
            for what in covered_by_a_sync_another_started(kind, device) {
                wrong.push(format!("{kind}, {device:?}: {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

/// How the file whose writeback failed is next synced.
#[derive(Clone, Copy, Debug)]
enum Next {
    /// Another file wants its place in the table: it is synced where it
    /// is, and gives its place.
    GivesItsPlace,
    /// A COMMIT of it, through the descriptor kept.
    Commit,
}

/// A client writes UNSTABLE; the device fails the writeback of the data,
/// and works again, its filesystem still able to commit; a descriptor
/// opened from outside the server after that is told nothing by its
/// `fsync`. The descriptor the data went in through is kept, and is told:
/// when the file gives its place the write verifier changes, and the
/// COMMIT that follows, through a new descriptor, answers another
/// verifier than the WRITE did; a COMMIT through the descriptor kept
/// fails. The client is never told its data is committed. What is not so.
fn a_passing_failure_reaches_the_writer(
    kind: &'static str,
    next: Next,
) -> (Vec<String>, Option<Healed>) {
    let base = tempfile::TempDir::with_prefix("crash-").unwrap();
    let mut volume = Flakey::make(kind, base.path(), kind);
    let export = volume.at.join("export");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("a"), vec![b'o'; MEGABYTE]).unwrap();
    fs::write(export.join("b"), b"there before").unwrap();
    volume.settle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut wrong = Vec::new();
    let shared = super::Shared::keeping(1);
    let fs = runtime.block_on(async {
        let fs = LocalFilesystem::sharing(&export, 1, HandleKey::for_test(), &shared).unwrap();
        let (a, b) = (
            handle(&fs, "a").await.unwrap(),
            handle(&fs, "b").await.unwrap(),
        );
        let data = vec![b'u'; MEGABYTE];
        let unsynced = WriteAt::new(0, &data).unwrap().asking(Stability::Unstable);
        volume.settle();
        volume.fail_writes();
        let written = fs.write(&a, unsynced).await;
        let written_out = write_out(&export.join("a"));
        volume.heal();
        // Not unwrapped: a journal that wrote while the device failed
        // fails the WRITE too, and the attempt is then the guard's to judge.
        let written = match written {
            Ok(written) => written,
            Err(error) => {
                wrong.push(format!("the WRITE failed: {error:#}"));
                return fs;
            }
        };
        if written.committed() != Stability::Unstable {
            wrong.push(format!("the WRITE was answered {:?}", written.committed()));
        }
        if written_out.is_ok() {
            wrong.push("the writeback did not fail".to_string());
        }
        // What a descriptor of a request's own would be told, were the
        // file opened anew for each: nothing.
        match fs::File::open(export.join("a")) {
            Ok(late) => {
                let told = (late.sync_all().is_err(), late.sync_all().is_err());
                if told != (false, false) {
                    wrong.push(format!("a descriptor opened after the failure: {told:?}"));
                }
            }
            Err(error) => wrong.push(format!("a descriptor opened after the failure: {error}")),
        }
        let root = fs.root_file_handle();
        if let Err(error) = fs
            .create(&root, &checked_entry("after"), 0o644, &Caller::DAEMON)
            .await
        {
            wrong.push(format!("a CREATE after: {error:#}"));
        }
        if fs.canary.verifier_now() != written.verifier() {
            wrong.push("the verifier changed before the file was synced".to_string());
        }
        if let Next::GivesItsPlace = next {
            let one = WriteAt::new(0, b"x").unwrap().asking(Stability::Unstable);
            if let Err(error) = fs.write(&b, one).await {
                wrong.push(format!("the WRITE of the other file: {error:#}"));
            }
            if fs.canary.verifier_now() == written.verifier() {
                wrong.push("the file gave its place, and the verifier is the same".to_string());
            }
        }
        let committed = fs.commit(&a, 0, 0).await;
        match (next, committed) {
            (_, Ok(committed)) if *committed == written.verifier() => {
                wrong.push("the COMMIT answered the verifier of the WRITE".to_string());
            }
            (Next::Commit, Ok(_)) => {
                wrong.push("the COMMIT through the descriptor kept worked".to_string());
            }
            (Next::Commit, Err(error)) if crate::fsal::not_synced(&error).is_none() => {
                wrong.push(format!("the COMMIT failed otherwise: {error:#}"));
            }
            (Next::GivesItsPlace, Err(error)) => {
                wrong.push(format!("the COMMIT through a new descriptor: {error:#}"));
            }
            _ => {}
        }
        if fs.canary.verifier_now() == written.verifier() {
            wrong.push("the verifier is still the one the WRITE answered".to_string());
        }
        fs
    });
    crate::fsal::durable::waiting(|| drop((fs, shared)));
    let healed = volume.healed();
    volume.crash();
    let there = bytes_of(&export.join("a"), b'u');
    if there == MEGABYTE {
        wrong.push("the data whose writeback failed is on the device".to_string());
    }
    (wrong, healed)
}

volume_test! {
/// [`a_passing_failure_reaches_the_writer`], both ways, on ext4, XFS and
/// btrfs, in a window the journal did not write in ([`quiet_journal`]).
fn a_failed_writeback_that_passed_changes_what_the_writer_is_answered() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for next in [Next::GivesItsPlace, Next::Commit] {
            for what in quiet_journal(|| a_passing_failure_reaches_the_writer(kind, next)) {
                wrong.push(format!("{kind}, {next:?}: {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}

volume_test! {
/// [`made_before_the_device_died`], on ext4, XFS and btrfs.
fn a_canary_made_before_the_device_died_refuses_after() {
    let mut wrong = Vec::new();
    for kind in ["ext4", "xfs", "btrfs"] {
        for what in made_before_the_device_died(kind) {
            wrong.push(format!("{kind}: {what}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
}
