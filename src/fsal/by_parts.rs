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
    Around, Caller, Changed, Checked, CreateHow, Durable, FileAttributes, FileHandle, FileType,
    Filesystem, Gate, Made, ReadRange, SetAttributes, Stopped, Verifier, WriteAt, Written,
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

/// The directory's attributes after, read now, and none before: what a
/// creating call by parts answers with, whatever it came to.
async fn after<F: Filesystem + ?Sized>(fs: &F, dir: &FileHandle) -> Around {
    Around {
        before: None,
        after: fs.getattr(dir).await.ok(),
    }
}

/// Whether `error` says that a name is taken: an OS error of the kind
/// `AlreadyExists` somewhere in its chain.
fn taken(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
}

/// The error of a name that is taken (GUARDED, an EXCLUSIVE that finds no
/// file of its own there).
fn exists(name: &EntryName) -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
        .context(format!("{:?} exists", name.as_str()))
}

/// The object `made` names, just made by `who`, with the rest of `sent`
/// set on it ([`access::rest_on_new`], judged by [`access::may_set`] on
/// its attributes), and its attributes after: what each creating call
/// answers once its object is made. `made` is the making's answer; the
/// answer is the last change's ([`Durable::after`]), or `made` itself
/// when nothing is set, refused or not ([`Made::not_set`]).
async fn set_rest<F: Filesystem + ?Sized>(
    fs: &F,
    made: Durable<FileHandle>,
    who: &access::Identity,
    sent: &SetAttributes,
) -> Result<Durable<Made>> {
    let new: FileHandle = (*made).clone();
    let rest = access::rest_on_new(who, sent);
    let (answer, not_set) = if rest.is_empty() {
        (made, None)
    } else {
        match fs.getattr(&new).await {
            Err(error) => (made, Some(error)),
            Ok(attrs) => match access::may_set(&attrs, who, &rest, None) {
                Err(refused) => (made, Some(anyhow::Error::new(refused))),
                Ok(rest) => match fs.setattr(&new, &rest).await {
                    Ok(set) => (made.after(set), None),
                    Err(error) => {
                        let set_something =
                            super::applied(&error).is_some_and(|set| !set.is_empty());
                        if super::not_synced(&error).is_some() || set_something {
                            return Err(error);
                        }
                        (made, Some(error))
                    }
                },
            },
        }
    };
    let attrs = fs.getattr(&new).await.ok();
    Ok(answer.map(|handle| Made {
        handle,
        attrs,
        not_set,
    }))
}

/// [`Filesystem::create_checked`], by parts: the directory judged by the
/// search half of the gate ([`Gate::searching`]), then by the whole of it
/// where the name is free; what is at the name, or what is made there; the
/// rest of what was sent; the directory's attributes after. Nothing
/// before is vouched for.
///
/// Where the whole gate refuses, the name is looked up: one that is not
/// there is the refusal ([`Stopped::Refused`]); one that is taken is
/// answered by the mode, as a free name that the backend found taken is
/// ([`taken_by`]: EXCLUSIVE's verifier asked of the file found, nothing
/// made, in a read-only export too, as nfsd asks it of a positive dentry);
/// any other failure to look is the request's error, and nothing is done.
pub async fn create<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &EntryName,
    how: CreateHow,
) -> Result<Changed<Durable<Made>>, Stopped> {
    let attrs = judged(fs, dir, &gate.searching(), true).await?;
    let who = &gate.who;
    if let Err(refused) = gate.judge(&Subject::from(&attrs)) {
        let found = LookupName::Entry(name.clone());
        let existing = match fs.lookup(dir, &found).await {
            Ok(existing) => existing,
            Err(error) if not_there(&error) => {
                return Err(Stopped::Refused {
                    refused,
                    seen: Some(attrs),
                });
            }
            Err(error) => {
                return Ok(Changed {
                    around: after(fs, dir).await,
                    done: Err(error.context("Could not see the entry CREATE would make")),
                });
            }
        };
        let done = taken_by(fs, dir, &gate, name, how, existing).await;
        return Ok(Changed {
            around: after(fs, dir).await,
            done,
        });
    }
    let made_as = Caller::of(who);
    let created = match how {
        CreateHow::Unchecked(sent) | CreateHow::Guarded(sent) => {
            let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Subject::from(&attrs));
            fs.create(dir, name, mode, &made_as).await
        }
        CreateHow::Exclusive(verifier) => fs.create_exclusive(dir, name, &made_as, verifier).await,
    };
    let done = match (created, how) {
        // "A newly created file already has a file size of zero"
        // (`nfsd3_create_file`, fs/nfsd/nfs3proc.c): a size of 0 is not
        // set again. EXCLUSIVE was sent nothing; its times hold the
        // verifier.
        (Ok(made), CreateHow::Unchecked(sent) | CreateHow::Guarded(sent)) => {
            let sent = SetAttributes {
                size: sent.size.filter(|size| *size != 0),
                ..sent
            };
            set_rest(fs, made, who, &sent).await
        }
        (Ok(made), CreateHow::Exclusive(_)) => {
            set_rest(fs, made, who, &SetAttributes::default()).await
        }
        (Err(error), CreateHow::Unchecked(_)) if taken(&error) => {
            let found = LookupName::Entry(name.clone());
            match fs.lookup(dir, &found).await {
                Ok(existing) => taken_by(fs, dir, &gate, name, how, existing).await,
                Err(lost) => Err(lost.context("The name taken could not be seen again")),
            }
        }
        (Err(error), _) => Err(error),
    };
    Ok(Changed {
        around: after(fs, dir).await,
        done,
    })
}

/// What CREATE UNCHECKED answers of `handle`, found at its name and no
/// regular file, its attributes `attrs`: the object as it is, which nfsd
/// leaves alone and does not commit (`nfsd3_create_file`, fs/nfsd/
/// nfs3proc.c: `if (!d_is_reg(child)) break;`), so an answer that no sync
/// made ([`Durable::unchanged`], made here and nowhere else:
/// `tests/test_architecture.rs`).
pub(in crate::fsal) fn left_as_found(
    handle: FileHandle,
    attrs: Option<FileAttributes>,
) -> Durable<Made> {
    Durable::unchanged(Made {
        handle,
        attrs,
        not_set: None,
    })
}

/// CREATE of `name` in `dir`, found taken by `existing`, by the mode
/// `how` (RFC 1813 3.3.8, as nfsd decides it in `nfsd3_create_file`):
///
/// - UNCHECKED answers what is there as it is: what is no regular file is
///   left alone and synced not at all; a regular file has the size it was
///   sent set, as a change of the file, judged by its own gate
///   ([`Gate::writing`]), and is synced, then the directory, whether or
///   not anything was set (nfsd's `nfsd_create_setattr`: "Callers expect
///   new file metadata to be committed even if the attributes have not
///   changed");
/// - GUARDED is `AlreadyExists`;
/// - EXCLUSIVE answers the file found when it carries the request's
///   verifier ([`crate::fsal::carries_verifier`], on its attributes; a
///   retransmission), synced, then the directory, and nothing is made;
///   anything else at the name is `AlreadyExists`.
async fn taken_by<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: &Gate,
    name: &EntryName,
    how: CreateHow,
    existing: FileHandle,
) -> Result<Durable<Made>> {
    let sent = match how {
        CreateHow::Unchecked(sent) => sent,
        CreateHow::Guarded(_) => return Err(exists(name)),
        CreateHow::Exclusive(verifier) => {
            let attrs = fs.getattr(&existing).await?;
            let times = (attrs.mtime.seconds, attrs.atime.seconds);
            if !crate::fsal::carries_verifier(verifier, attrs.ftype, attrs.size, times) {
                return Err(exists(name));
            }
            let file = fs.setattr(&existing, &SetAttributes::default()).await?;
            let directory = fs.setattr(dir, &SetAttributes::default()).await?;
            return Ok(file.after(directory).carrying(Made {
                handle: existing,
                attrs: Some(attrs),
                not_set: None,
            }));
        }
    };
    let attrs = fs.getattr(&existing).await?;
    if attrs.ftype != FileType::RegularFile {
        return Ok(left_as_found(existing, Some(attrs)));
    }
    let change = SetAttributes {
        size: sent.size,
        ..SetAttributes::default()
    };
    if change.size.is_some() {
        gate.writing()
            .judge(&Subject::from(&attrs))
            .map_err(anyhow::Error::new)?;
    }
    let file = fs.setattr(&existing, &change).await?;
    let directory = fs.setattr(dir, &SetAttributes::default()).await?;
    let attrs = fs.getattr(&existing).await.ok();
    Ok(file.after(directory).carrying(Made {
        handle: existing,
        attrs,
        not_set: None,
    }))
}

/// [`Filesystem::mkdir_checked`], by parts: the directory judged, the new
/// directory made as the caller with the mode it was sent, the rest set,
/// the directory's attributes after.
pub async fn mkdir<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &EntryName,
    sent: SetAttributes,
) -> Result<Changed<Durable<Made>>, Stopped> {
    let attrs = judged(fs, dir, &gate, true).await?;
    let who = &gate.who;
    let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Subject::from(&attrs));
    let done = match fs.mkdir(dir, name, mode, &Caller::of(who)).await {
        Ok(made) => set_rest(fs, made, who, &sent).await,
        Err(error) => Err(error),
    };
    Ok(Changed {
        around: after(fs, dir).await,
        done,
    })
}

/// [`Filesystem::symlink_checked`], by parts, as [`mkdir`].
pub async fn symlink<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &EntryName,
    target: &str,
    sent: SetAttributes,
) -> Result<Changed<Durable<Made>>, Stopped> {
    judged(fs, dir, &gate, true).await?;
    let who = &gate.who;
    let done = match fs.symlink(dir, name, target, &Caller::of(who)).await {
        Ok(made) => set_rest(fs, made, who, &sent).await,
        Err(error) => Err(error),
    };
    Ok(Changed {
        around: after(fs, dir).await,
        done,
    })
}

/// [`Filesystem::mknod_checked`], by parts, as [`mkdir`].
pub async fn mknod<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &EntryName,
    (kind, rdev): (FileType, (u32, u32)),
    sent: SetAttributes,
) -> Result<Changed<Durable<Made>>, Stopped> {
    let attrs = judged(fs, dir, &gate, true).await?;
    let who = &gate.who;
    let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Subject::from(&attrs));
    let done = match fs
        .mknod(dir, name, kind, mode, rdev, &Caller::of(who))
        .await
    {
        Ok(made) => set_rest(fs, made, who, &sent).await,
        Err(error) => Err(error),
    };
    Ok(Changed {
        around: after(fs, dir).await,
        done,
    })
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

    /// The gate of making an entry by the caller `uid`: write and search
    /// on a directory.
    fn making(uid: u32) -> Gate {
        removing(uid)
    }

    /// What CREATE UNCHECKED is sent: the mode 0o640 and `size`, if any.
    fn unchecked(size: Option<u64>) -> CreateHow {
        CreateHow::Unchecked(SetAttributes {
            mode: Some(0o640),
            size,
            ..SetAttributes::default()
        })
    }

    /// What a creating call by parts made: its answer, or the error.
    fn made(changed: Changed<Durable<Made>>) -> (Around, Made) {
        let Changed { around, done } = changed;
        (around, done.unwrap().into_inner())
    }

    /// By parts, the four creating calls vouch for nothing: what was made
    /// is answered with its handle and attributes, the directory's
    /// attributes after, and nothing before.
    #[tokio::test]
    async fn a_making_by_parts_answers_nothing_before() {
        let (root, fs) = export(0o755);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let sent = SetAttributes {
            mode: Some(0o750),
            ..SetAttributes::default()
        };
        let answers = [
            create(
                &fs,
                &top,
                making(owner),
                &checked_entry("f"),
                unchecked(None),
            )
            .await,
            mkdir(&fs, &top, making(owner), &checked_entry("d"), sent).await,
            symlink(&fs, &top, making(owner), &checked_entry("l"), "f", sent).await,
            mknod(
                &fs,
                &top,
                making(owner),
                &checked_entry("p"),
                (FileType::NamedPipe, (0, 0)),
                sent,
            )
            .await,
        ];
        for (answer, (name, mode)) in
            answers
                .into_iter()
                .zip([("f", 0o640), ("d", 0o750), ("l", 0o777), ("p", 0o750)])
        {
            let (around, made) = made(answer.unwrap());
            assert!(around.before.is_none() && around.after.is_some(), "{name}");
            assert!(made.not_set.is_none(), "{name}");
            let attrs = made.attrs.expect("the new object's attributes");
            assert_eq!(attrs.mode, mode, "{name}");
            let on_disk = std::fs::symlink_metadata(root.path().join(name)).unwrap();
            assert_eq!(attrs.fileid, on_disk.ino(), "{name}");
            assert_eq!(
                fs.getattr(&made.handle).await.unwrap().fileid,
                on_disk.ino()
            );
        }
    }

    /// The default bodies judge the gate: a caller without write
    /// permission on the directory is refused before anything is made,
    /// with the directory's attributes as the gate read them. Through the
    /// default bodies as `FaultyBackend` takes them, when the making is
    /// told to fail: the refusal comes first.
    #[tokio::test]
    async fn a_making_by_parts_is_refused_without_permission() {
        let (root, fs) = export(0o755);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        for op in [Op::Create, Op::Mkdir, Op::Symlink, Op::Mknod] {
            fs.fail(op, ErrorKind::Other);
        }
        let sent = SetAttributes::default();
        let name = checked_entry("new");
        let answers = [
            fs.create_checked(&top, making(stranger), &name, unchecked(None))
                .await,
            fs.mkdir_checked(&top, making(stranger), &name, sent).await,
            fs.symlink_checked(&top, making(stranger), &name, "x", sent)
                .await,
            fs.mknod_checked(
                &top,
                making(stranger),
                &name,
                (FileType::NamedPipe, (0, 0)),
                sent,
            )
            .await,
        ];
        for answer in answers {
            match answer {
                Err(Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(seen),
                }) => assert_eq!(seen.mode, 0o755),
                other => panic!("{other:?}"),
            }
        }
        assert!(!root.path().join("new").exists());
    }

    /// CREATE by parts asks the search half of its gate first: a caller
    /// that may not search the directory is refused before the name is
    /// looked at, whatever is there.
    #[tokio::test]
    async fn create_by_parts_asks_search_first() {
        let (root, fs) = export(0o700);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        fs.fail(Op::Lookup, ErrorKind::Other);
        let entry = checked_entry("entry");
        let answer = create(&fs, &top, making(stranger), &entry, unchecked(None)).await;
        assert!(
            matches!(
                answer,
                Err(Stopped::Refused {
                    refused: Refused::Denied,
                    seen: Some(_)
                })
            ),
            "{answer:?}"
        );
    }

    /// Where the whole gate refuses, a name that is taken asks nothing
    /// more of the directory: UNCHECKED answers what is there, found;
    /// GUARDED is `AlreadyExists`; a name that is free is the refusal.
    /// Either way the directory's attributes after, and nothing before.
    #[tokio::test]
    async fn create_by_parts_on_a_taken_name_asks_nothing_of_the_directory() {
        let (root, fs) = export(0o755);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        let entry = checked_entry("entry");
        let (around, kept) = made(
            create(&fs, &top, making(stranger), &entry, unchecked(None))
                .await
                .unwrap(),
        );
        assert_eq!(
            kept.attrs.map(|attrs| attrs.size),
            Some(1),
            "the file there, as it is"
        );
        assert!(around.before.is_none() && around.after.is_some());
        assert_eq!(std::fs::read(root.path().join("entry")).unwrap(), b"e");

        let guarded = CreateHow::Guarded(SetAttributes::default());
        let changed = create(&fs, &top, making(stranger), &entry, guarded)
            .await
            .unwrap();
        assert!(taken(&changed.done.unwrap_err()));
        assert!(changed.around.before.is_none() && changed.around.after.is_some());

        let free = checked_entry("free");
        let refused = create(&fs, &top, making(stranger), &free, unchecked(None)).await;
        assert!(
            matches!(refused, Err(Stopped::Refused { .. })),
            "{refused:?}"
        );
    }

    /// EXCLUSIVE of a name that is taken, where the whole gate refuses
    /// (for want of write permission, or in a read-only export): the file
    /// that carries the request's verifier is answered, found, as nfsd
    /// answers it, nothing made; a file with another verifier is
    /// `AlreadyExists`.
    #[tokio::test]
    async fn exclusive_by_parts_on_a_taken_name_where_the_gate_refuses() {
        let (root, fs) = export(0o777);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let verifier = [4; 8];
        let excl = checked_entry("excl");
        let how = CreateHow::Exclusive(verifier);
        create(&fs, &top, making(owner), &excl, how)
            .await
            .unwrap()
            .done
            .unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let again = create(&fs, &top, making(owner + 1), &excl, how).await;
        assert!(again.unwrap().done.is_ok(), "a retransmission, found");
        let read_only = Gate {
            read_only: true,
            ..making(owner)
        };
        let found = create(&fs, &top, read_only, &excl, how).await.unwrap();
        assert!(found.done.is_ok(), "read-only: its own file, found");
        let other = create(
            &fs,
            &top,
            making(owner + 1),
            &excl,
            CreateHow::Exclusive([5; 8]),
        );
        assert!(
            taken(&other.await.unwrap().done.unwrap_err()),
            "another verifier"
        );
    }

    /// The look at the name, where the whole gate refuses, fails closed:
    /// a failure to look for anything but the name's not being there is
    /// the request's error, neither "free" (the refusal) nor "taken".
    #[tokio::test]
    async fn create_by_parts_fails_closed_where_it_cannot_look() {
        let (root, fs) = export(0o755);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        fs.fail(Op::Lookup, ErrorKind::OutOfMemory);
        let free = checked_entry("free");
        let changed = create(&fs, &top, making(stranger), &free, unchecked(None))
            .await
            .unwrap();
        let error = changed.done.unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_none(), "{error:#}");
        assert!(format!("{error:#}").contains("Could not see"), "{error:#}");
    }

    /// UNCHECKED on a taken name by parts sets a size on the file as a
    /// change of the file, by its own gate: a caller who may not write
    /// the file is refused that (the request's error), and the file is
    /// left as it is; one who may has the size set.
    #[tokio::test]
    async fn unchecked_by_parts_sets_a_size_only_for_who_may_write_the_file() {
        let (root, fs) = export(0o777);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let entry = checked_entry("entry");
        let changed = create(&fs, &top, making(owner + 1), &entry, unchecked(Some(0)))
            .await
            .unwrap();
        let error = changed.done.unwrap_err();
        assert_eq!(error.downcast_ref::<Refused>(), Some(&Refused::Denied));
        assert_eq!(std::fs::read(root.path().join("entry")).unwrap(), b"e");
        let (_, kept) = made(
            create(&fs, &top, making(owner), &entry, unchecked(Some(0)))
                .await
                .unwrap(),
        );
        assert_eq!(kept.attrs.unwrap().size, 0);
    }

    /// What of the rest cannot be set leaves the object as made, and says
    /// why in `not_set`: a refusal by `may_set` (a size on a directory, a
    /// size too large for a file), or a change that failed having set
    /// nothing; a change that set something and failed is the request's
    /// error.
    #[tokio::test]
    async fn the_rest_not_set_by_parts_leaves_the_object_as_made() {
        let (root, fs) = export(0o755);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let sized = |size| SetAttributes {
            size: Some(size),
            ..SetAttributes::default()
        };
        let (_, dir) = made(
            mkdir(&fs, &top, making(owner), &checked_entry("d"), sized(1))
                .await
                .unwrap(),
        );
        let refused = dir.not_set.expect("refused");
        assert!(matches!(
            refused.downcast_ref::<Refused>(),
            Some(Refused::Kind(ErrorKind::IsADirectory, FileType::Directory))
        ));
        let too_large = unchecked(Some(crate::limits::MAX_FILE_SIZE + 1));
        let (_, file) = made(
            create(&fs, &top, making(owner), &checked_entry("f"), too_large)
                .await
                .unwrap(),
        );
        let refused = file.not_set.expect("refused");
        assert_eq!(refused.downcast_ref::<Refused>(), Some(&Refused::TooLarge));
        assert!(root.path().join("d").is_dir() && root.path().join("f").is_file());

        fs.fail(Op::Setattr, ErrorKind::PermissionDenied);
        let (_, failed) = made(
            create(
                &fs,
                &top,
                making(owner),
                &checked_entry("g"),
                unchecked(Some(5)),
            )
            .await
            .unwrap(),
        );
        assert!(failed.not_set.is_some());
        fs.fail_having_set(
            Op::Setattr,
            ErrorKind::Other,
            SetAttributes {
                size: Some(5),
                ..SetAttributes::default()
            },
        );
        let changed = create(
            &fs,
            &top,
            making(owner),
            &checked_entry("h"),
            unchecked(Some(5)),
        )
        .await
        .unwrap();
        assert!(changed.done.is_err());
    }
}
