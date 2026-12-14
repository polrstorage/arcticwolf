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

use super::access::{self, Object, Subject};
use super::name::{EntryName, LookupName};
use super::{
    Around, Caller, Changed, Checked, CreateHow, Durable, FileAttributes, FileHandle, FileType,
    Filesystem, Gate, Made, ReadRange, SetAttributes, Stopped, Verifier, WriteAt, Written,
};
use anyhow::{Context, Result};

/// The attributes of the object `handle` names, once `gate` lets the
/// request through on them; a refusal carries them when `seen` says the
/// call answers with them on a refusal.
async fn judged<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: &Gate,
    seen: bool,
) -> Result<FileAttributes, Stopped> {
    judged_on(fs, handle, gate, seen)
        .await
        .map(|(attrs, _)| attrs)
}

/// The attributes of the object `handle` names, and the object as `gate`
/// judges it: a GETATTR, and the mode alone (`access::NoAcls`).
async fn look<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: &Gate,
) -> Result<(FileAttributes, Subject)> {
    let attrs = fs.getattr(handle).await?;
    let on = Subject::of(Object::from(&attrs), gate, &access::NoAcls)?;
    Ok((attrs, on))
}

/// [`judged`], with the object as the gate judged it ([`look`]).
async fn judged_on<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: &Gate,
    seen: bool,
) -> Result<(FileAttributes, Subject), Stopped> {
    let (attrs, on) = look(fs, handle, gate).await.map_err(Stopped::Failed)?;
    match gate.judge(&on) {
        Ok(()) => Ok((attrs, on)),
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

/// [`Filesystem::setattr_checked`], by parts: the object's attributes
/// had, the mode dropped on a symbolic link
/// ([`SetAttributes::for_object`]), the gate and the rules of a change of
/// attributes ([`access::may_set`]) judged on them, the change made with
/// what they give (none, and no sync, when they give nothing to set), and
/// the attributes after. A refusal carries the
/// attributes judged, as the local backend's does. Nothing before is
/// vouched for: the attributes are read in a trip of their own, and
/// another change can fall between.
pub async fn setattr<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    wanted: SetAttributes,
    guard: Option<super::FileTime>,
) -> Result<Changed<Durable<()>>, Stopped> {
    let attrs = judged(fs, handle, &gate, true).await?;
    let wanted = wanted.for_object(attrs.ftype);
    // The object again, as its permission is judged, with its ACL where
    // the change asks one: a second look, as by parts every rule is.
    let setting = Gate::setting(&gate.who, &wanted);
    let (attrs, on) = look(fs, handle, &setting).await.map_err(Stopped::Failed)?;
    let to_set = access::may_set(&attrs, &on, &gate.who, &wanted, guard).map_err(|refused| {
        Stopped::Refused {
            refused,
            seen: Some(attrs),
        }
    })?;
    // A change that comes to nothing sets nothing and syncs nothing
    // (`Filesystem::setattr_checked` says why), where the unchecked call
    // of nothing would sync.
    let done = if to_set.is_empty() {
        Ok(Durable::unchanged(()))
    } else {
        fs.setattr(handle, &to_set).await
    };
    let around = Around {
        before: None,
        after: fs.getattr(handle).await.ok(),
    };
    Ok(Changed { around, done })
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
    let on = Object::from(&attrs);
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
        match look(fs, &new, &Gate::setting(who, &rest)).await {
            Err(error) => (made, Some(error)),
            Ok((attrs, on)) => match access::may_set(&attrs, &on, who, &rest, None) {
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
    // One look for both halves of the gate: the subject is made for
    // search, which reads the ACL wherever write and search would.
    let (attrs, on) = judged_on(fs, dir, &gate.searching(), true).await?;
    let who = &gate.who;
    if let Err(refused) = gate.judge(&on) {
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
            let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Object::from(&attrs));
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
/// made ([`Durable::unchanged`], made in this file and in the local
/// backend's checked SETATTR of nothing only: `tests/test_architecture.rs`).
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
        let writing = gate.writing();
        let (_, on) = look(fs, &existing, &writing).await?;
        writing.judge(&on).map_err(anyhow::Error::new)?;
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
    let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Object::from(&attrs));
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
    let mode = access::mode_for_new(sent.mode.unwrap_or(0), who, &Object::from(&attrs));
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

/// The handle and attributes of the entry `name` of `dir`, looked up and
/// read: what the rules of RENAME judge an entry by, by parts. `Ok(None)`
/// for an entry that is not there; any other failure to see it is the
/// error, which the rules fail closed on.
async fn entry<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    name: &EntryName,
) -> Result<Option<(FileHandle, FileAttributes)>> {
    let found = LookupName::Entry(name.clone());
    match fs.lookup(dir, &found).await {
        // An entry removed between the look and the read of its handle is
        // not there either: its handle is the backend's, not the client's,
        // and answering it as a handle gone would answer two good handles
        // NFS3ERR_STALE.
        Ok(handle) => match fs.getattr(&handle).await {
            Ok(attrs) => Ok(Some((handle, attrs))),
            Err(error) if super::HandleError::of(&error) == Some(super::Unusable::Gone) => Ok(None),
            Err(error) => Err(error),
        },
        Err(error) if not_there(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// [`Filesystem::rename_checked`], by parts: each directory judged by its
/// gate (`from`'s first), the rules judged on the entries looked up (the
/// sticky rule on the entry moved and on the one replaced,
/// [`access::may_reparent`] on a directory moved to another parent, the
/// two parents told apart by their handles), the rename, and both
/// directories' attributes after. Nothing before is vouched for. As the
/// local backend's, the rules fail closed: an entry that is not there
/// passes on to the rename, which answers for it; any other failure to
/// see one is the operation's error, and nothing is renamed.
pub async fn rename<F: Filesystem + ?Sized>(
    fs: &F,
    from: super::RenameEnd<'_>,
    to: super::RenameEnd<'_>,
) -> Result<super::Renamed<Durable<()>>, super::StoppedAt> {
    use super::StoppedAt;
    let from_attrs = judged(fs, from.dir, &from.gate, true)
        .await
        .map_err(StoppedAt::first)?;
    let to_attrs = judged(fs, to.dir, &to.gate, true)
        .await
        .map_err(|stopped| StoppedAt::second(stopped, Some(from_attrs.clone())))?;
    let who = &from.gate.who;
    let parents_differ = from.dir != to.dir;
    let judged = async {
        let (from_now, to_now) = (Object::from(&from_attrs), Object::from(&to_attrs));
        let mut moved = None;
        if access::sticky_asks_owner(&from_now, who)
            || access::reparent_asks_moved(parents_differ, who)
        {
            let seen = entry(fs, from.dir, from.name)
                .await
                .context("Could not see the entry moved, which a rule judges")?;
            if let Some((_, seen)) = &seen {
                access::may_unname(&from_now, seen.uid, who)?;
            }
            // The entry moved as write on it is judged, its ACL with it.
            let writing = Gate {
                kind: super::Requires::Any,
                read_only: false,
                who: who.clone(),
                want: access::Want::Bits(access::WRITE),
            };
            if let Some((handle, _)) = seen {
                moved = Some(look(fs, &handle, &writing).await?.1);
            }
        }
        if access::sticky_asks_owner(&to_now, who) {
            let seen = entry(fs, to.dir, to.name)
                .await
                .context("Could not see the entry replaced, which the sticky rule judges")?;
            if let Some((_, seen)) = &seen {
                access::may_unname(&to_now, seen.uid, who)?;
            }
        }
        // Not there, or not asked: the rename answers for it.
        let Some(moved) = moved else {
            return Ok(());
        };
        let target = if access::reparent_asks_target(&moved, parents_differ, who) {
            Some(match entry(fs, to.dir, to.name).await? {
                None => access::Target::Free,
                Some((_, found)) if found.ftype != FileType::Directory => {
                    access::Target::NotDirectory
                }
                Some((handle, _)) if &handle == from.dir => access::Target::SourceParent,
                Some(_) => access::Target::Directory,
            })
        } else {
            None
        };
        access::may_reparent(&moved, parents_differ, who, target).map_err(anyhow::Error::new)
    }
    .await;
    let done = match judged {
        Ok(()) => fs.rename(from.dir, from.name, to.dir, to.name).await,
        Err(error) => Err(error),
    };
    let from_after = after(fs, from.dir).await;
    let to_after = if parents_differ {
        after(fs, to.dir).await
    } else {
        from_after.clone()
    };
    Ok(super::Renamed {
        from: from_after,
        to: to_after,
        done,
    })
}

/// [`Filesystem::link_checked`], by parts: the directory judged by its
/// gate, then the object by its own, the link, the object's attributes
/// and the directory's after. Nothing before is vouched for.
pub async fn link<F: Filesystem + ?Sized>(
    fs: &F,
    file: &FileHandle,
    file_gate: Gate,
    dir: &FileHandle,
    dir_gate: Gate,
    name: &EntryName,
) -> Result<super::Linked<Durable<()>>, super::StoppedAt> {
    use super::StoppedAt;
    let dir_attrs = judged(fs, dir, &dir_gate, true)
        .await
        .map_err(StoppedAt::first)?;
    judged(fs, file, &file_gate, true)
        .await
        .map_err(|stopped| StoppedAt::second(stopped, Some(dir_attrs)))?;
    let done = fs.link(file, dir, name).await.map(|done| done.map(|_| ()));
    Ok(super::Linked {
        file: fs.getattr(file).await.ok(),
        dir: after(fs, dir).await,
        done,
    })
}

/// One of the two objects of a call that a router finds of two exports:
/// the backend of its export (`E`: had now for the first, an error where
/// the handle is of none; asked for only once the first is judged for the
/// second, so that a request stopped by the first does not reach the
/// second's export), its handle, the gate it is judged by.
pub type OfAnExport<'a, E> = (E, &'a FileHandle, &'a Gate);

/// The two objects of a RENAME or a LINK that a router finds of two
/// exports, each judged by its gate through its own export, the first
/// first, in two trips: their attributes as judged, which the call is
/// then answered NFS3ERR_XDEV with, nothing attempted; or what stopped it
/// ([`StoppedAt`](super::StoppedAt)). As nfsd answers XDEV only once it
/// has verified both handles (`nfsd_rename`, fs/nfsd/vfs.c), so that a
/// caller refused on the first still gets that refusal.
pub async fn two_exports<F: Filesystem>(
    (first, first_handle, first_gate): OfAnExport<'_, Result<std::sync::Arc<F>>>,
    (second, second_handle, second_gate): OfAnExport<
        '_,
        impl FnOnce() -> Result<std::sync::Arc<F>>,
    >,
) -> Result<(FileAttributes, FileAttributes), super::StoppedAt> {
    use super::StoppedAt;
    let first = first.map_err(|error| StoppedAt::first(Stopped::Failed(error)))?;
    let first_attrs = judged(&*first, first_handle, first_gate, true)
        .await
        .map_err(StoppedAt::first)?;
    let other = || Some(first_attrs.clone());
    let second = second().map_err(|error| StoppedAt::second(Stopped::Failed(error), other()))?;
    let second_attrs = judged(&*second, second_handle, second_gate, true)
        .await
        .map_err(|stopped| StoppedAt::second(stopped, other()))?;
    Ok((first_attrs, second_attrs))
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

    /// One end of a RENAME.
    fn end<'a>(
        dir: &'a FileHandle,
        gate: Gate,
        name: &'a EntryName,
    ) -> super::super::RenameEnd<'a> {
        super::super::RenameEnd { dir, gate, name }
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

    /// By parts, RENAME and LINK vouch for nothing: a rename within one
    /// directory, one to another, and a link answer each directory after
    /// and nothing before, and LINK the file after, one link more.
    #[tokio::test]
    async fn a_rename_and_a_link_by_parts_answer_nothing_before() {
        let (root, fs) = export(0o755);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let sub = fs
            .lookup(&top, &LookupName::Entry(checked_entry("sub")))
            .await
            .unwrap();
        let (entry, moved, second) = (
            checked_entry("entry"),
            checked_entry("moved"),
            checked_entry("second"),
        );
        let within = rename(
            &fs,
            end(&top, removing(owner), &entry),
            end(&top, removing(owner), &moved),
        )
        .await
        .unwrap();
        let across = rename(
            &fs,
            end(&top, removing(owner), &moved),
            end(&sub, removing(owner), &moved),
        )
        .await
        .unwrap();
        for renamed in [within, across] {
            assert!(renamed.done.is_ok());
            for around in [renamed.from, renamed.to] {
                assert!(around.before.is_none() && around.after.is_some());
            }
        }
        assert!(root.path().join("sub/moved").exists());
        let file = fs
            .lookup(&sub, &LookupName::Entry(moved.clone()))
            .await
            .unwrap();
        let files = Gate::without_permission(Requires::NotDirectory, false);
        let linked = link(&fs, &file, files, &top, removing(owner), &second)
            .await
            .unwrap();
        assert!(linked.done.is_ok());
        assert!(linked.dir.before.is_none() && linked.dir.after.is_some());
        assert_eq!(linked.file.expect("the file after").nlink, 2);
    }

    /// The default bodies of RENAME and LINK judge each gate, the first
    /// first, before anything is done, even where the operation is told to
    /// fail (`FaultyBackend` takes the default bodies): a stranger is
    /// refused at the first object with nothing of the second, at the
    /// second with the first's attributes, and nothing before; and the
    /// sticky rule on the entry moved is the operation's error, with the
    /// directory after and nothing before.
    #[tokio::test]
    async fn a_rename_and_a_link_by_parts_are_refused_without_permission() {
        use super::super::{StoppedAt, Which};
        let (root, fs) = export(0o777);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        std::fs::create_dir(root.path().join("shut")).unwrap();
        std::fs::set_permissions(
            root.path().join("shut"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let shut = fs
            .lookup(&top, &LookupName::Entry(checked_entry("shut")))
            .await
            .unwrap();
        fs.fail(Op::Rename, ErrorKind::Other);
        fs.fail(Op::Link, ErrorKind::Other);
        let stranger = owner + 1;
        let (entry, moved) = (checked_entry("entry"), checked_entry("moved"));
        let first = fs
            .rename_checked(
                end(&shut, removing(stranger), &entry),
                end(&top, removing(stranger), &moved),
            )
            .await;
        let second = fs
            .rename_checked(
                end(&top, removing(stranger), &entry),
                end(&shut, removing(stranger), &moved),
            )
            .await;
        let file = fs
            .lookup(&top, &LookupName::Entry(entry.clone()))
            .await
            .unwrap();
        let files = || Gate::without_permission(Requires::NotDirectory, false);
        let linked = fs
            .link_checked(&file, files(), &shut, removing(stranger), &moved)
            .await;
        let stops = [
            (first.map(drop), Which::First, false),
            (second.map(drop), Which::Second, true),
            (linked.map(drop), Which::First, false),
        ];
        for (answer, at, other) in stops {
            match answer {
                Err(StoppedAt {
                    at: stopped_at,
                    stopped:
                        Stopped::Refused {
                            refused: Refused::Denied,
                            seen: Some(seen),
                        },
                    other: carried,
                }) => {
                    assert_eq!((stopped_at, seen.mode & 0o7777), (at, 0o755));
                    assert_eq!(carried.is_some(), other, "{at:?}");
                }
                other => panic!("{other:?}"),
            }
        }

        // The sticky rule, on the entry moved: the owner's, in a sticky
        // directory of the owner's, moved by a stranger.
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        let mine = checked_entry("mine");
        let renamed = fs
            .rename_checked(
                end(&top, removing(stranger), &entry),
                end(&top, removing(stranger), &mine),
            )
            .await
            .unwrap();
        let error = renamed.done.unwrap_err();
        assert_eq!(error.downcast_ref::<Refused>(), Some(&Refused::Sticky));
        assert!(renamed.from.before.is_none() && renamed.from.after.is_some());
        assert!(root.path().join("entry").exists());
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

    /// By parts, RENAME's rules fail closed as the local backend's: in a
    /// sticky directory, a stranger's rename whose entry cannot be looked
    /// up (out of memory) is the operation's error, no refusal, and
    /// nothing moves; one whose entry the lookup says is not there passes
    /// on to the rename, which then moves it (the lookup was told to say
    /// so; the entry is there).
    #[tokio::test]
    async fn the_rules_by_parts_fail_closed_but_for_an_entry_not_there() {
        for (kind, moved) in [(ErrorKind::OutOfMemory, false), (ErrorKind::NotFound, true)] {
            let (root, fs) = export(0o1777);
            let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
            fs.fail(Op::Lookup, kind);
            let (entry, mine) = (checked_entry("entry"), checked_entry("mine"));
            let renamed = fs
                .rename_checked(
                    end(&top, removing(stranger), &entry),
                    end(&top, removing(stranger), &mine),
                )
                .await
                .unwrap();
            match renamed.done {
                Ok(_) => assert!(moved, "{kind:?}: moved"),
                Err(error) => {
                    assert!(!moved, "{kind:?}: {error:#}");
                    assert!(error.downcast_ref::<Refused>().is_none(), "{error:#}");
                    assert!(format!("{error:#}").contains("Could not see"), "{error:#}");
                }
            }
            assert_eq!(root.path().join("mine").exists(), moved, "{kind:?}");
        }
    }

    /// By parts, an entry found whose own read then fails is "not there"
    /// only when its handle is gone (it was removed in between); any other
    /// failure of that read fails closed, the operation's error, and in a
    /// sticky directory a stranger's rename then moves nothing.
    #[tokio::test]
    async fn an_entry_whose_read_fails_is_not_there_only_when_gone() {
        for (kind, moved) in [
            (ErrorKind::OutOfMemory, false),
            (ErrorKind::StaleNetworkFileHandle, true),
        ] {
            let (root, fs) = export(0o1777);
            let fs = std::sync::Arc::new(fs);
            let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
            fs.answer_by_parts(Op::RenameChecked);
            // The entry's read, after its look: the only GETATTR after a
            // LOOKUP here.
            let failing = std::sync::Arc::clone(&fs);
            fs.after_next(Op::Lookup, move || failing.fail(Op::Getattr, kind));
            let (entry, mine) = (checked_entry("entry"), checked_entry("mine"));
            let renamed = fs
                .rename_checked(
                    end(&top, removing(stranger), &entry),
                    end(&top, removing(stranger), &mine),
                )
                .await
                .unwrap();
            match renamed.done {
                // The read failed as a handle gone: not there, so the
                // rename answers; here the entry is there and moves.
                Ok(_) => assert!(moved, "{kind:?}"),
                Err(error) => {
                    assert!(!moved, "{kind:?}: {error:#}");
                    assert!(format!("{error:#}").contains("Could not see"), "{error:#}");
                }
            }
            assert_eq!(root.path().join("mine").exists(), moved, "{kind:?}");
        }
    }

    /// By parts, the sticky rule on the entry replaced: a stranger's
    /// rename from a plain directory onto another's entry in a sticky one
    /// is the operation's error, `Refused::Sticky`, and nothing moves.
    #[tokio::test]
    async fn the_entry_replaced_by_parts_keeps_the_sticky_rule() {
        let (root, fs) = export(0o1777);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        std::fs::set_permissions(
            root.path().join("sub"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::write(root.path().join("sub/moving"), b"m").unwrap();
        let sub = fs
            .lookup(&top, &LookupName::Entry(checked_entry("sub")))
            .await
            .unwrap();
        let (moving, entry) = (checked_entry("moving"), checked_entry("entry"));
        let renamed = rename(
            &fs,
            end(&sub, removing(stranger), &moving),
            end(&top, removing(stranger), &entry),
        )
        .await
        .unwrap();
        let error = renamed.done.unwrap_err();
        assert_eq!(error.downcast_ref::<Refused>(), Some(&Refused::Sticky));
        assert_eq!(std::fs::read(root.path().join("entry")).unwrap(), b"e");
        assert!(root.path().join("sub/moving").exists());
    }

    /// By parts, LINK judges the file's gate after the directory's: a
    /// directory linked is refused for its kind (NFS3ERR_ISDIR's
    /// refusal), a stop at the second object with the directory's
    /// attributes, as the local backend refuses it; nothing is linked.
    #[tokio::test]
    async fn a_link_by_parts_judges_the_file() {
        use super::super::{StoppedAt, Which};
        let (root, fs) = export(0o777);
        let (top, owner) = (fs.inner().root_file_handle(), owner_of(&root));
        let sub = fs
            .lookup(&top, &LookupName::Entry(checked_entry("sub")))
            .await
            .unwrap();
        let files = Gate::without_permission(Requires::NotDirectory, false);
        let linked = link(
            &fs,
            &sub,
            files,
            &top,
            removing(owner),
            &checked_entry("again"),
        )
        .await;
        match linked.map(drop) {
            Err(StoppedAt {
                at: Which::Second,
                stopped:
                    Stopped::Refused {
                        refused: Refused::Kind(ErrorKind::IsADirectory, _),
                        ..
                    },
                other: Some(_),
            }) => {}
            other => panic!("{other:?}"),
        }
        assert!(!root.path().join("again").exists());
    }

    /// By parts, the rule on a directory moved to another parent, as a
    /// table, through the default body: a stranger's move of a directory
    /// it may not write to another parent is refused (`Refused::Denied`)
    /// onto a free name and onto another directory; onto what is no
    /// directory, or onto the source's own parent, the rename answers
    /// (ENOTDIR, ENOTEMPTY), no refusal; within one directory nothing is
    /// asked and it moves.
    #[tokio::test]
    async fn a_directory_moved_by_parts_is_judged_by_its_target() {
        let (root, fs) = export(0o777);
        let (top, stranger) = (fs.inner().root_file_handle(), owner_of(&root) + 1);
        for dir in ["a", "b", "b/empty"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
            std::fs::set_permissions(
                root.path().join(dir),
                std::fs::Permissions::from_mode(0o777),
            )
            .unwrap();
        }
        std::fs::create_dir(root.path().join("a/moved")).unwrap();
        std::fs::set_permissions(
            root.path().join("a/moved"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(root.path().join("b/file"), b"f").unwrap();
        let at = |name: &'static str| {
            let (fs, top) = (&fs, &top);
            async move {
                fs.lookup(top, &LookupName::Entry(checked_entry(name)))
                    .await
                    .unwrap()
            }
        };
        let (a, b) = (at("a").await, at("b").await);
        let moved = checked_entry("moved");
        // (onto, the directory, the name, refused)
        let rows: [(&str, &FileHandle, &str, bool); 4] = [
            ("a free name", &b, "free", true),
            ("another directory", &b, "empty", true),
            ("no directory", &b, "file", false),
            ("the source's own parent", &top, "a", false),
        ];
        for (onto, dir, name, refused) in rows {
            let name = checked_entry(name);
            let renamed = rename(
                &fs,
                end(&a, removing(stranger), &moved),
                end(dir, removing(stranger), &name),
            )
            .await
            .unwrap();
            let error = renamed.done.expect_err(onto);
            let denied = error.downcast_ref::<Refused>() == Some(&Refused::Denied);
            assert_eq!(denied, refused, "{onto}: {error:#}");
            assert!(root.path().join("a/moved").is_dir(), "{onto}");
        }
        let within = checked_entry("within");
        let renamed = rename(
            &fs,
            end(&a, removing(stranger), &moved),
            end(&a, removing(stranger), &within),
        )
        .await
        .unwrap();
        assert!(renamed.done.is_ok());
        assert!(root.path().join("a/within").is_dir());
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

    /// SETATTR by parts refuses what the local backend refuses, by each
    /// rule (the kind, a read-only export, write permission, the guard, a
    /// size too large, ownership), with the attributes judged, and sets
    /// nothing; a change it makes is answered with the attributes after
    /// alone: nothing before is vouched for, where the local backend
    /// answers both sides.
    #[tokio::test]
    async fn a_setattr_by_parts_refuses_as_the_local_backend_and_vouches_for_nothing() {
        use crate::fsal::FileTime;
        let (root, fs) = export(0o755);
        let at = root.path().join("entry");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        let top = fs.inner().root_file_handle();
        let entry = fs
            .lookup(&top, &LookupName::Entry(checked_entry("entry")))
            .await
            .unwrap();
        let sub = fs
            .lookup(&top, &LookupName::Entry(checked_entry("sub")))
            .await
            .unwrap();
        let gate = |uid: u32, wanted: &SetAttributes, read_only: bool| Gate {
            kind: if wanted.size.is_some() {
                Requires::RegularFile
            } else {
                Requires::Any
            },
            read_only,
            who: Identity::new(uid, uid, []),
            want: Want::Nothing,
        };
        let mode = SetAttributes {
            mode: Some(0o600),
            ..Default::default()
        };
        let size = |size| SetAttributes {
            size: Some(size),
            ..Default::default()
        };
        let stale = Some(FileTime {
            seconds: 9,
            nseconds: 9,
        });
        let stranger = 54321;
        let huge = size(crate::limits::MAX_FILE_SIZE + 1);
        let cases = [
            (&sub, gate(0, &size(0), false), size(0), None),
            (&entry, gate(0, &mode, true), mode, None),
            (&entry, gate(stranger, &size(0), false), size(0), None),
            (&entry, gate(0, &mode, false), mode, stale),
            (&entry, gate(0, &huge, false), huge, None),
            (&entry, gate(stranger, &mode, false), mode, None),
        ];
        fs.answer_by_parts(Op::SetattrChecked);
        for (handle, gate, wanted, guard) in cases {
            let local = fs
                .inner()
                .setattr_checked(handle, gate.clone(), wanted, guard)
                .await;
            let parts = fs.setattr_checked(handle, gate, wanted, guard).await;
            let refusal = |answer: std::result::Result<Changed<Durable<()>>, Stopped>| match answer
            {
                Err(Stopped::Refused {
                    refused,
                    seen: Some(_),
                }) => refused,
                other => panic!("{wanted:?}: {other:?}"),
            };
            assert_eq!(refusal(parts), refusal(local), "{wanted:?}");
        }
        let entry_mode = || std::fs::metadata(root.path().join("entry")).unwrap().mode() & 0o7777;
        assert_eq!(entry_mode(), 0o644, "nothing set");
        assert_eq!(std::fs::read(root.path().join("entry")).unwrap(), b"e");

        let changed = fs
            .setattr_checked(&entry, gate(0, &mode, false), mode, None)
            .await
            .unwrap();
        changed.done.unwrap();
        assert!(changed.around.before.is_none(), "nothing before");
        assert_eq!(changed.around.after.map(|after| after.mode), Some(0o600));
        assert_eq!(entry_mode(), 0o600);
    }

    /// The gate of SETATTR by the caller `uid` (`gid` its group, no
    /// other): a regular file when a size is set, anything otherwise.
    fn setting(uid: u32, gid: u32, wanted: &SetAttributes) -> Gate {
        Gate {
            kind: if wanted.size.is_some() {
                Requires::RegularFile
            } else {
                Requires::Any
            },
            read_only: false,
            who: Identity::new(uid, gid, []),
            want: Want::Nothing,
        }
    }

    /// SETATTR by parts of a symbolic link given a mode and a time: the
    /// mode is dropped (`SetAttributes::for_object`) and the time set, on
    /// the link and not on what it points at, as the local backend does.
    #[tokio::test]
    async fn a_setattr_by_parts_drops_a_links_mode_and_sets_its_time() {
        use crate::fsal::{FileTime, SetTime};
        let (root, fs) = export(0o755);
        let at = root.path().join("entry");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("entry", root.path().join("link")).unwrap();
        let top = fs.inner().root_file_handle();
        let link = fs
            .lookup(&top, &LookupName::Entry(checked_entry("link")))
            .await
            .unwrap();
        let wanted = SetAttributes {
            mode: Some(0o600),
            mtime: SetTime::ClientTime(FileTime {
                seconds: 77,
                nseconds: 7,
            }),
            ..Default::default()
        };
        fs.answer_by_parts(Op::SetattrChecked);
        let changed = fs
            .setattr_checked(&link, setting(0, 0, &wanted), wanted, None)
            .await
            .unwrap();
        changed.done.unwrap();
        let link_meta = std::fs::symlink_metadata(root.path().join("link")).unwrap();
        assert_eq!((link_meta.mtime(), link_meta.mtime_nsec()), (77, 7));
        assert_eq!(std::fs::metadata(&at).unwrap().mode() & 0o7777, 0o644);
        assert_ne!(std::fs::metadata(&at).unwrap().mtime(), 77);
    }

    /// SETATTR by parts whose change comes to nothing (no attribute sent;
    /// a mode alone on a symbolic link) calls no `setattr` of the backend
    /// and syncs nothing, as the local backend's checked call does: of the
    /// file, its directory (the export root) and the link, no sync.
    #[tokio::test]
    async fn a_setattr_by_parts_of_nothing_syncs_nothing() {
        use crate::fsal::durable::{Event, record};
        let (root, fs) = export(0o755);
        std::os::unix::fs::symlink("entry", root.path().join("link")).unwrap();
        let top = fs.inner().root_file_handle();
        let lookup = async |name: &str| {
            fs.lookup(&top, &LookupName::Entry(checked_entry(name)))
                .await
                .unwrap()
        };
        let (entry, link) = (lookup("entry").await, lookup("link").await);
        let ids = ["entry", "link", ""].map(|name| record::at(&root.path().join(name)));
        let mode = SetAttributes {
            mode: Some(0o600),
            ..Default::default()
        };
        fs.answer_by_parts(Op::SetattrChecked);
        for (what, handle, wanted) in [
            ("nothing on a file", &entry, SetAttributes::default()),
            ("nothing on a link", &link, SetAttributes::default()),
            ("a mode alone on a link", &link, mode),
        ] {
            let mark = record::mark();
            let changed = fs
                .setattr_checked(handle, setting(0, 0, &wanted), wanted, None)
                .await
                .unwrap();
            changed.done.unwrap();
            assert!(changed.around.after.is_some(), "{what}: after");
            let synced: Vec<_> = record::since(mark, &ids)
                .into_iter()
                .filter(|(_, event)| matches!(event, Event::Synced(_)))
                .collect();
            assert_eq!(synced, [], "{what}");
        }
    }

    /// SETATTR by parts of every attribute, each alone
    /// (`SetAttributes::each_alone`), on a regular file and a symbolic
    /// link, calls the backend's `setattr`, the call that syncs: made to
    /// fail here, so that a change answered without it would be answered
    /// OK.
    #[tokio::test]
    async fn a_setattr_by_parts_of_any_attribute_calls_the_backend() {
        use crate::fsal::FileType;
        let (root, fs) = export(0o755);
        std::os::unix::fs::symlink("entry", root.path().join("link")).unwrap();
        let top = fs.inner().root_file_handle();
        let lookup = async |name: &str| {
            fs.lookup(&top, &LookupName::Entry(checked_entry(name)))
                .await
                .unwrap()
        };
        let (entry, link) = (lookup("entry").await, lookup("link").await);
        let (uid, gid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        fs.answer_by_parts(Op::SetattrChecked);
        fs.fail(Op::Setattr, ErrorKind::Other);
        for (name, handle, ftype) in [
            ("entry", &entry, FileType::RegularFile),
            ("link", &link, FileType::SymbolicLink),
        ] {
            for (what, wanted) in SetAttributes::each_alone(ftype, uid, gid) {
                let changed = fs
                    .setattr_checked(handle, setting(0, 0, &wanted), wanted, None)
                    .await
                    .unwrap();
                assert!(
                    changed.done.is_err(),
                    "{name}: {what}: the backend's setattr"
                );
            }
        }
    }

    /// CREATE by parts that finds its name taken by a regular file
    /// answers it once the file and then its directory are synced, through
    /// the unchecked `setattr` of nothing ([`taken_by`]), which still syncs
    /// where a client's checked one does not: UNCHECKED sent no size, and
    /// EXCLUSIVE's retransmission (here in a read-only export, where the
    /// name is looked up and its verifier asked, as nfsd does), the first
    /// request's sync having perhaps failed.
    #[tokio::test]
    async fn a_create_by_parts_of_a_taken_name_syncs_the_file_then_its_directory() {
        use crate::fsal::durable::{Event, How, record};
        let (root, fs) = export(0o755);
        let top = fs.inner().root_file_handle();
        let gate = |read_only| Gate {
            kind: Requires::Directory,
            read_only,
            who: Identity::new(
                nix::unistd::geteuid().as_raw(),
                nix::unistd::getegid().as_raw(),
                [],
            ),
            want: Want::Bits(WRITE | EXEC),
        };
        let verifier = [1, 2, 3, 4, 5, 6, 7, 8];
        let made = fs
            .create_checked(
                &top,
                gate(false),
                &checked_entry("new"),
                CreateHow::Exclusive(verifier),
            )
            .await
            .unwrap();
        made.done.unwrap();
        fs.answer_by_parts(Op::CreateChecked);
        for (what, name, read_only, how) in [
            (
                "UNCHECKED",
                "entry",
                false,
                CreateHow::Unchecked(SetAttributes::default()),
            ),
            (
                "EXCLUSIVE, again",
                "new",
                true,
                CreateHow::Exclusive(verifier),
            ),
        ] {
            let ids = [name, ""].map(|name| record::at(&root.path().join(name)));
            let mark = record::mark();
            let changed = fs
                .create_checked(&top, gate(read_only), &checked_entry(name), how)
                .await
                .unwrap();
            changed.done.unwrap();
            let synced: Vec<_> = record::since(mark, &ids)
                .into_iter()
                .filter(|(_, event)| matches!(event, Event::Synced(_)))
                .collect();
            let file_then_dir = [
                (ids[0], Event::Synced(How::Fsync)),
                (ids[1], Event::Synced(How::Fsync)),
            ];
            assert_eq!(synced, file_then_dir, "{what}");
        }
    }

    /// SETATTR by parts sets what the rules give (`access::may_set`), not
    /// what was asked: a mode with the set-gid bit, from the owner outside
    /// the file's group, is set without the bit.
    #[tokio::test]
    async fn a_setattr_by_parts_sets_what_the_rules_give() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to give the file to another owner");
            return;
        }
        let (root, fs) = export(0o755);
        let at = root.path().join("entry");
        std::os::unix::fs::chown(&at, Some(1000), Some(4321)).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        let top = fs.inner().root_file_handle();
        let entry = fs
            .lookup(&top, &LookupName::Entry(checked_entry("entry")))
            .await
            .unwrap();
        let wanted = SetAttributes {
            mode: Some(0o2755),
            ..Default::default()
        };
        fs.answer_by_parts(Op::SetattrChecked);
        let changed = fs
            .setattr_checked(&entry, setting(1000, 1000, &wanted), wanted, None)
            .await
            .unwrap();
        changed.done.unwrap();
        assert_eq!(std::fs::metadata(&at).unwrap().mode() & 0o7777, 0o755);
    }
}
