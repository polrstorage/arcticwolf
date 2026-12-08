// The checked calls, made of the unchecked ones
//
// The default bodies of `Filesystem`'s checked calls (`read_checked` and
// the others): the object's attributes had (GETATTR), the request's gate
// judged on them (`access::Gate::judge`), the operation, and the
// attributes read again where the answer carries them. Each is a trip of
// its own, so the gate is judged on what may have changed by the time
// the operation acts, and no attributes before a change are vouched for
// (`Around::before` is `None`): correct, and no more. A backend that can
// hold the object across all of it (the local one) overrides each.
//
// Free functions, so that a backend that overrides a call can still
// answer by parts where it has to (`faulty::FaultyBackend`, for a failure
// a test injects into the operation).

use super::access::{self, Subject};
use super::name::{EntryName, LookupName};
use super::{
    Around, Changed, Checked, Durable, FileAttributes, FileHandle, Filesystem, Gate, ReadRange,
    Stopped, Verifier, WriteAt, Written,
};
use anyhow::Result;

/// The attributes of the object `handle` names, once `gate` lets the
/// request through on them; a refusal carries them when `seen` says the
/// call answers with them on a refusal.
async fn judged<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: &Gate,
    seen: bool,
) -> Result<FileAttributes, Stopped> {
    let attrs = fs.getattr(handle).await.map_err(Stopped::Failed)?;
    match gate.judge(&Subject::from(&attrs)) {
        Ok(()) => Ok(attrs),
        Err(refused) => Err(Stopped::Refused {
            refused,
            seen: seen.then_some(attrs),
        }),
    }
}

/// [`Filesystem::read_checked`], by parts.
pub async fn read<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    range: ReadRange,
    into: Vec<u8>,
) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
    judged(fs, handle, &gate, false).await?;
    Ok(fs.read(handle, range, into).await)
}

/// [`Filesystem::write_checked`], by parts.
pub async fn write<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    at: WriteAt,
) -> Result<Result<Written>, Stopped> {
    judged(fs, handle, &gate, false).await?;
    Ok(fs.write(handle, at).await)
}

/// [`Filesystem::commit_checked`], by parts: the attributes after, read
/// once the commit answered.
pub async fn commit<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    offset: u64,
    count: u32,
) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
    let attrs = judged(fs, handle, &gate, false).await?;
    let done = match fs.commit(handle, offset, count).await {
        Ok(committed) => Ok((committed, fs.getattr(handle).await.ok())),
        Err(error) => Err(error),
    };
    Ok(Checked { attrs, done })
}

/// [`Filesystem::lookup_checked`], by parts: the object reached and its
/// attributes, and the directory's after.
pub async fn lookup<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &LookupName,
) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
    let attrs = judged(fs, dir, &gate, false).await?;
    let done = async {
        let handle = fs.lookup(dir, name).await?;
        let object = fs.getattr(&handle).await?;
        Ok((handle, object, fs.getattr(dir).await.ok()))
    }
    .await;
    Ok(Checked { attrs, done })
}

/// What [`take_away`] takes away: a name of anything but a directory
/// (REMOVE), or a directory (RMDIR).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unnamed {
    File,
    Directory,
}

/// Whether `error` says that what was looked for is not there: an OS
/// error of the kind `NotFound` somewhere in its chain.
fn not_there(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == std::io::ErrorKind::NotFound)
}

/// [`Filesystem::remove_checked`] and [`Filesystem::rmdir_checked`], by
/// parts: the directory's attributes judged by the gate, the sticky rule
/// on the entry looked up (`access::may_unname`), the removal, and the
/// directory's attributes after. A refusal by the gate carries the
/// directory's attributes as the gate read them; one by the sticky rule is
/// the operation's error, with those attributes after, as the local
/// backend answers it. The sticky rule fails closed, as the local
/// backend's: an entry that is not there passes on to the removal, which
/// answers for it; any other failure to see it is the operation's error,
/// and nothing is removed. Nothing before is vouched for.
pub async fn take_away<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &EntryName,
    what: Unnamed,
) -> Result<Changed<Durable<()>>, Stopped> {
    let attrs = judged(fs, dir, &gate, true).await?;
    let on = Subject::from(&attrs);
    if access::sticky_asks_owner(&on, &gate.who) {
        let entry = LookupName::Entry(name.clone());
        let seen = match fs.lookup(dir, &entry).await {
            Ok(handle) => fs.getattr(&handle).await,
            Err(error) => Err(error),
        };
        let judged = match seen {
            Ok(entry) => access::may_unname(&on, entry.uid, &gate.who).map_err(anyhow::Error::new),
            Err(error) if not_there(&error) => Ok(()),
            Err(error) => Err(error.context("Could not see the entry the sticky rule judges")),
        };
        if let Err(error) = judged {
            let around = Around {
                before: None,
                after: Some(attrs),
            };
            return Ok(Changed {
                around,
                done: Err(error),
            });
        }
    }
    let done = match what {
        Unnamed::File => fs.remove(dir, name).await,
        Unnamed::Directory => fs.rmdir(dir, name).await,
    };
    let around = Around {
        before: None,
        after: fs.getattr(dir).await.ok(),
    };
    Ok(Changed { around, done })
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use tempfile::TempDir;

    use super::*;
    use crate::fsal::access::{EXEC, Identity, WRITE, Want};
    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::name::checked_entry;
    use crate::fsal::{HandleKey, LocalFilesystem, Refused, Requires};

    /// An export whose root holds a file `entry` and a directory `sub`,
    /// the root of mode `mode`; behind a backend that fails what a test
    /// tells it to.
    fn export(mode: u32) -> (TempDir, FaultyBackend<LocalFilesystem>) {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("entry"), b"e").unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        let fs = LocalFilesystem::new(root.path(), 1, HandleKey::for_test()).unwrap();
        (root, FaultyBackend::new(fs))
    }

    /// The gate of a REMOVE by the caller `uid`: write and search on a
    /// directory.
    fn removing(uid: u32) -> Gate {
        Gate {
            kind: Requires::Directory,
            read_only: false,
            who: Identity::new(uid, 65000, []),
            want: Want::Bits(WRITE | EXEC),
        }
    }

    fn owner_of(root: &TempDir) -> u32 {
        std::fs::metadata(root.path()).unwrap().uid()
    }

    /// By parts, REMOVE and RMDIR vouch for nothing: a removal that
    /// worked answers the directory after, and nothing before.
    #[tokio::test]
    async fn a_removal_by_parts_answers_nothing_before() {
        let (root, fs) = export(0o755);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        for (name, what) in [("entry", Unnamed::File), ("sub", Unnamed::Directory)] {
            let entry = checked_entry(name);
            let changed = take_away(&fs, &top, removing(owner), &entry, what)
                .await
                .unwrap();
            assert!(changed.done.is_ok(), "{name}");
            assert!(changed.around.before.is_none(), "{name}");
            assert!(changed.around.after.is_some(), "{name}");
            assert!(!root.path().join(name).exists(), "{name}");
        }
    }

    /// The default bodies judge the gate: a caller without write
    /// permission is refused before anything is done, with the
    /// directory's attributes as the gate read them. Through the
    /// default bodies as `FaultyBackend` takes them, when the operation is
    /// told to fail: the refusal comes first.
    #[tokio::test]
    async fn a_removal_by_parts_is_refused_without_permission() {
        let (root, fs) = export(0o755);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        fs.fail(Op::Remove, ErrorKind::Other);
        fs.fail(Op::Rmdir, ErrorKind::Other);
        let entry = checked_entry("entry");
        let removed = fs.remove_checked(&top, removing(stranger), &entry).await;
        let sub = checked_entry("sub");
        let gone = fs.rmdir_checked(&top, removing(stranger), &sub).await;
        for answer in [removed, gone] {
            match answer {
                Err(Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(seen),
                }) => assert_eq!(seen.mode, 0o755),
                other => panic!("{other:?}"),
            }
        }
        assert!(root.path().join("entry").exists() && root.path().join("sub").exists());
    }

    /// The default bodies judge the sticky rule: a stranger's removal of
    /// an entry not its own in a sticky directory is PERM, the
    /// operation's error, with the directory's attributes after and
    /// nothing before; and nothing is removed.
    #[tokio::test]
    async fn a_removal_by_parts_keeps_the_sticky_rule() {
        let (root, fs) = export(0o1777);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        fs.fail(Op::Remove, ErrorKind::Other);
        let entry = checked_entry("entry");
        let changed = fs
            .remove_checked(&top, removing(stranger), &entry)
            .await
            .unwrap();
        let error = changed.done.unwrap_err();
        assert_eq!(error.downcast_ref::<Refused>(), Some(&Refused::Sticky));
        assert!(changed.around.before.is_none() && changed.around.after.is_some());
        assert!(root.path().join("entry").exists());
    }

    /// Where the sticky rule has to see the entry and finds it is not
    /// there, the default bodies pass that on to the removal, which
    /// answers it: not there (NOENT), not a failure to see it.
    #[tokio::test]
    async fn a_missing_entry_by_parts_passes_the_sticky_rule_to_the_removal() {
        let (root, fs) = export(0o1777);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        let missing = checked_entry("missing");
        let changed = take_away(&fs, &top, removing(stranger), &missing, Unnamed::File)
            .await
            .unwrap();
        let error = changed.done.unwrap_err();
        assert!(!format!("{error:#}").contains("sticky rule"), "{error:#}");
        assert!(not_there(&error), "{error:#}");
    }

    /// The default bodies' sticky rule fails closed: where it cannot see
    /// the entry for anything but its not being there, the removal is
    /// that error and nothing is removed.
    #[tokio::test]
    async fn the_sticky_rule_by_parts_fails_closed() {
        let (root, fs) = export(0o1777);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        fs.fail(Op::Lookup, ErrorKind::OutOfMemory);
        let entry = checked_entry("entry");
        let changed = take_away(&fs, &top, removing(stranger), &entry, Unnamed::File)
            .await
            .unwrap();
        let error = changed.done.unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_none(), "{error:#}");
        assert!(format!("{error:#}").contains("sticky rule"), "{error:#}");
        assert!(root.path().join("entry").exists());
    }
}
