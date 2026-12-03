// An ext4 export has a journal, or it is not served
//
// The server answers a change once it has synced it
// (`crate::fsal::durable`), and syncs the objects nfsd commits. That is
// enough where the filesystem commits a change as one transaction, which
// the sync of any object in it puts on stable storage: ext4 with a
// journal, XFS, btrfs. ext4 without a journal (`mkfs.ext4 -O
// ^has_journal`, or ext2 mounted by the ext4 driver) has no transaction:
// its fsync of a directory writes that directory's blocks
// (`ext4_fsync_nojournal`, fs/ext4/fsync.c) and not the inode of an entry
// made in it, and its fsync of a file does not write the directory. After
// a power cut there (measured in review, the power cut of
// `crate::fsal::local::crash_tests` on `mkfs.ext4 -O ^has_journal`): a
// symbolic link, a FIFO and a device answered made were gone or
// unreadable, and the link count a REMOVE answered, the ctime a RENAME
// answered and the attributes a CREATE was sent were not those answered.
// Nor can the canary tell there that the filesystem has stopped taking
// changes (`crate::fsal::durable::Canary`: a transaction cannot fail to
// start).
//
// So an export on such a filesystem is refused when it is made, at
// startup or when added, saying why ([`required`], the one place).
//
// How it is told, from inside a container that may see neither the
// device's node nor its superblock: the kernel says it of every mounted
// ext4, in `/sys/fs/ext4/<device>/journal_task` (fs/ext4/sysfs.c,
// `journal_task_show`): the pid of the journal's thread, or `<none>`
// where the filesystem has no journal. `<device>` is the name of the
// block device the filesystem is on, which sysfs gives for its number
// (`st_dev` of the export root): `/sys/dev/block/<major>:<minor>` is a
// link to it. Run on Linux 7.0 and 6.8, on three filesystems: one made
// with `mkfs.ext4`, a pid; one made with `-O ^has_journal`, `<none>`; one
// with its journal on another device (`-J device=`), a pid. (What else
// was looked at: `/proc/fs/jbd2` names an internal journal by the
// filesystem's device and an external one by the journal's, so it cannot
// be asked by the filesystem's device alone; the superblock's feature
// flags need the device node.)
//
// Where sysfs does not say (no `/sys`, or none of ext4's there), the
// server cannot tell: it serves the export and warns, on standard error
// and in the reply of the admin command, that the check was not made, as
// it does of a btrfs identity it could not check (`volume`).
//
// NFSv4 changes nothing here: its changes are as durable as NFSv3's, by
// the same syncs.

use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::Path;

/// What sysfs says of the journal of a mounted ext4.
#[derive(Debug, PartialEq, Eq)]
enum Journal {
    /// It has one: a thread runs it.
    Has,
    /// It has none; the file that says so.
    None(String),
    /// Sysfs does not say, and why.
    Unknown(String),
}

/// What `sys`, where sysfs is mounted, says of the journal of the ext4 on
/// the block device `major`:`minor`.
fn told(sys: &Path, major: u32, minor: u32) -> Journal {
    let link = sys.join(format!("dev/block/{major}:{minor}"));
    let device = match fs::read_link(&link) {
        Ok(device) => device,
        Err(error) => return Journal::Unknown(format!("{}: {error}", link.display())),
    };
    let Some(name) = device.file_name() else {
        return Journal::Unknown(format!("{} leads to no device", link.display()));
    };
    let task = sys.join("fs/ext4").join(name).join("journal_task");
    match fs::read_to_string(&task) {
        Ok(said) => match said.trim() {
            "<none>" => Journal::None(task.display().to_string()),
            pid if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) => Journal::Has,
            other => Journal::Unknown(format!("{} reads {other:?}", task.display())),
        },
        Err(error) => Journal::Unknown(format!("{}: {error}", task.display())),
    }
}

/// Make sure the filesystem the export root `held` is on, a `filesystem`
/// by its name (`startup::filesystem_of`), has a journal if it is an
/// ext4. `Err`, in words, for an ext4 without one: the export is refused.
/// `Ok` with a warning where the server could not tell. The one place
/// that decides what becomes of such an export: see the top of this file.
pub(in crate::fsal::local) fn required(
    held: BorrowedFd<'_>,
    filesystem: &str,
) -> Result<Option<String>, String> {
    if filesystem != "ext4" {
        return Ok(None);
    }
    let said = match rustix::fs::fstat(held) {
        Ok(stat) => told(
            Path::new("/sys"),
            rustix::fs::major(stat.st_dev),
            rustix::fs::minor(stat.st_dev),
        ),
        Err(error) => Journal::Unknown(format!("fstat: {}", io::Error::from(error))),
    };
    decided(said)
}

/// What becomes of an ext4 export whose journal is as `said`.
fn decided(said: Journal) -> Result<Option<String>, String> {
    match said {
        Journal::Has => Ok(None),
        Journal::None(task) => Err(format!(
            "its filesystem is an ext4 without a journal ({task} reads <none>). The server \
             answers a change once it has synced it, and without a journal what it syncs \
             does not hold all it answered: after a power cut there, a new link, FIFO or \
             device answered made was gone, and link counts and times were not those \
             answered. Give the filesystem a journal (`tune2fs -O has_journal` on it, \
             unmounted) or export another"
        )),
        Journal::Unknown(why) => Ok(Some(format!(
            "it could not be checked that its ext4 filesystem has a journal ({why}). \
             Without one, changes the server answers can be lost in a power cut: make \
             sure the filesystem has one (`dumpe2fs -h` shows has_journal among its \
             features), and mount /sys where the server runs for it to check"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::process::Command;

    use super::*;
    use crate::fsal::{HandleKey, LocalFilesystem};
    use crate::test_volumes::{Loop, Volume, volume_test};

    /// A tree as sysfs has it for the device 7:1, `loop1`, whose
    /// `journal_task` reads `task` when it has one.
    fn sysfs(task: Option<&str>) -> tempfile::TempDir {
        let sys = tempfile::TempDir::new().unwrap();
        let at = sys.path();
        fs::create_dir_all(at.join("dev/block")).unwrap();
        fs::create_dir_all(at.join("devices/virtual/block/loop1")).unwrap();
        let device = "../../devices/virtual/block/loop1";
        std::os::unix::fs::symlink(device, at.join("dev/block/7:1")).unwrap();
        if let Some(task) = task {
            fs::create_dir_all(at.join("fs/ext4/loop1")).unwrap();
            fs::write(at.join("fs/ext4/loop1/journal_task"), task).unwrap();
        }
        sys
    }

    /// The journal's thread is a journal, `<none>` is none, and anything
    /// else, or nothing to read, is not known: never taken for either.
    #[test]
    fn sysfs_says_whether_an_ext4_has_a_journal() {
        assert_eq!(told(sysfs(Some("1487636\n")).path(), 7, 1), Journal::Has);
        let none = sysfs(Some("<none>\n"));
        let task = none.path().join("fs/ext4/loop1/journal_task");
        assert_eq!(
            told(none.path(), 7, 1),
            Journal::None(task.display().to_string())
        );
        for unknown in [Some(""), Some("\n"), Some("12a\n"), Some("none\n"), None] {
            let sys = sysfs(unknown);
            let said = told(sys.path(), 7, 1);
            assert!(matches!(said, Journal::Unknown(_)), "{unknown:?}: {said:?}");
        }
        // Another device than the one sysfs knows.
        let said = told(sysfs(Some("1\n")).path(), 7, 2);
        let Journal::Unknown(why) = said else {
            panic!("{said:?}");
        };
        assert!(why.contains("dev/block/7:2"), "{why}");
    }

    /// An ext4 with a journal is served and nothing said; one without is
    /// refused, saying where it read so and what to do; one sysfs does
    /// not tell of is served, with a warning that says what was not read.
    #[test]
    fn an_ext4_without_a_journal_is_refused_and_one_not_known_warned_of() {
        assert_eq!(decided(Journal::Has), Ok(None));
        let refused = decided(Journal::None("/sys/fs/ext4/loop1/journal_task".into()));
        let why = refused.unwrap_err();
        assert!(
            why.contains("ext4 without a journal (/sys/fs/ext4/loop1/journal_task reads <none>)")
                && why.contains("tune2fs -O has_journal"),
            "{why}"
        );
        let warned = decided(Journal::Unknown("/sys/dev/block/7:1: gone".into()));
        let warning = warned.unwrap().unwrap();
        assert!(
            warning.contains("could not be checked") && warning.contains("/sys/dev/block/7:1"),
            "{warning}"
        );
        // Any other filesystem is not asked.
        let anywhere = fs::File::open("/").unwrap();
        for filesystem in ["xfs", "btrfs", "tmpfs"] {
            assert_eq!(required(anywhere.as_fd(), filesystem), Ok(None));
        }
    }

    volume_test! {
    /// On real volumes: an export on an ext4 made without a journal is
    /// refused, saying so; on one with a journal, and on one whose
    /// journal is on another device, it is served, with nothing to warn
    /// of.
    fn an_export_on_ext4_is_served_only_with_a_journal() {
        let base = tempfile::TempDir::with_prefix("journal-").unwrap();
        let serve = |volume: &Volume| LocalFilesystem::new(&volume.at, 1, HandleKey::for_test());

        let without = Volume::make_with("ext4", base.path(), "without", &["-O", "^has_journal"]);
        let refused = serve(&without).err().expect("served without a journal");
        let said = format!("{refused:#}");
        assert!(
            said.contains("cannot be served")
                && said.contains("ext4 without a journal")
                && said.contains("journal_task reads <none>"),
            "{said}"
        );
        drop(without);

        let with = Volume::make_with("ext4", base.path(), "with", &[]);
        let served = serve(&with).unwrap();
        assert_eq!(served.volume_warning(), None);
        drop((served, with));

        // A journal on a device of its own.
        let image = base.path().join("journal.img");
        fs::File::create(&image).unwrap().set_len(32 << 20).unwrap();
        let journal = Loop::attach(&image);
        let made = Command::new("mke2fs")
            .args(["-q", "-F", "-O", "journal_dev", "-b", "4096"])
            .arg(&journal.node)
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let device = format!("device={}", journal.node.display());
        let external = Volume::make_with(
            "ext4",
            base.path(),
            "external",
            &["-b", "4096", "-J", &device],
        );
        let served = serve(&external).unwrap();
        assert_eq!(served.volume_warning(), None);
    }
    }
}
