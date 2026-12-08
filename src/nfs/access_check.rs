// Entry gates shared by the NFS procedure handlers.
//
// Two policies are enforced here, both resolved through the
// [`ExportRegistry`] view of the backend:
//
// - the per-export `read_only` flag: every handler that mutates the
//   filesystem (write, create, setattr, mkdir, remove, rmdir, rename,
//   symlink, link, mknod) passes [`ReadOnly::Refuses`] to the gate it
//   goes through and is answered `NFS3ERR_ROFS` (CREATE asks it in
//   [`may_make_in`], once it is to make a file: see there). COMMIT is
//   intentionally not gated — see the dispatcher for the rationale;
// - POSIX permissions for the caller: [`identity_for`] applies the export's
//   squash policy to the RPC credential, and [`require`] / [`require_io`]
//   judge a [`Gate`] of the resulting identity against the object's mode
//   bits (the rules are the FSAL's, `crate::fsal::access`) before the
//   backend call, returning `NFS3ERR_ACCES`.
//
// A handle argument is for one kind of object, and every gate that looks
// at one is told which: [`require`], [`require_io`] and [`attributes`] take
// a [`Requires`] and answer an object of another kind with its status
// (`NFS3ERR_NOTDIR`, `NFS3ERR_ISDIR`, `NFS3ERR_INVAL`) before any
// permission is looked at.
//
// The gates ask in one order, which is the order of Linux nfsd: the kind
// of the object, then the read-only export, then the caller's permission.
// `__fh_verify` (nfsfh.c) runs `nfsd_mode_check` before `nfsd_permission`,
// and `nfsd_permission` (vfs.c) answers `nfserr_rofs` before it looks at a
// mode bit. RFC 1813 gives the statuses no precedence. So WRITE to a
// directory of a read-only export is `NFS3ERR_ISDIR`, and CREATE in one of
// its regular files `NFS3ERR_NOTDIR`: what is wrong with the request
// whatever the export allows.

use crate::fsal::Stopped;
use crate::fsal::access::{Gate, Identity, Subject, Want};
use crate::fsal::{
    Caller, Durable, EntryName, ExportRegistry, FileAttributes, FileHandle, FileType, LookupName,
    NfsBackend, Requires, SetAttributes,
};
use crate::protocol::v3::nfs::nfsstat3;
use crate::rpc::auth::Credentials;

use super::error::{classify_handle_error, refused_status};
use super::perm;

/// Whether a read-only export stands in the way of a request. Every gate
/// is told, so that it asks at the right moment: after the kind of the
/// object, before the caller's permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnly {
    /// The request changes what the export holds: a read-only export
    /// refuses it with `NFS3ERR_ROFS`.
    Refuses,
    /// A read-only export serves the request too: whatever only reads,
    /// and COMMIT (see the dispatcher).
    Serves,
}

/// The identity `cred` acts as inside the export that owns `handle`.
///
/// `AUTH_NONE` is always the export's anonymous identity. For `AUTH_SYS`,
/// `squash = "all"` maps everyone, `"root"` maps uid 0 / gid 0 (including
/// a 0 in the supplementary groups) to `anonuid` / `anongid`, and `"none"`
/// trusts the credential as sent.
///
/// Whatever the policy, a uid or gid of `0xFFFFFFFF` is no id ([`NO_ID`])
/// and acts as the anonymous one, and such a supplementary group is no
/// group: so no identity this gives has one, an export's `anonuid` and
/// `anongid` being of a type that cannot hold it
/// (`crate::config::AnonId`). That is nfsd's rule: "-1 uid or
/// gid is later mapped to the (export-specific) anonymous id by
/// nfsd_setuser. Supplementary gid's will be left alone"
/// (net/sunrpc/svcauth_unix.c, `svcauth_unix_accept`; fs/nfsd/auth.c,
/// `nfsd_setuser`), where a group left alone is one no object has.
pub fn identity_for(
    registry: &dyn ExportRegistry,
    handle: &FileHandle,
    cred: &Credentials,
) -> Identity {
    use crate::config::Squash;

    let policy = registry.squash_policy(handle);
    let (anonuid, anongid) = (policy.anonuid.get(), policy.anongid.get());
    let anonymous = || Identity::new(anonuid, anongid, []);
    let (uid, gid, gids) = match cred {
        Credentials::Anonymous => return anonymous(),
        Credentials::Sys { uid, gid, gids } => (*uid, *gid, gids),
    };
    // The groups are held in place, with no allocation: `fsal::access`
    // holds sixteen, which is all AUTH_SYS sends.
    let or_anonymous = |id: u32, anonymous: u32| if id == NO_ID { anonymous } else { id };
    let sent = gids.iter().copied().filter(|gid| *gid != NO_ID);
    match policy.squash {
        Squash::All => anonymous(),
        Squash::None => Identity::new(or_anonymous(uid, anonuid), or_anonymous(gid, anongid), sent),
        Squash::Root => {
            let map_uid = |id: u32| {
                if id == 0 {
                    anonuid
                } else {
                    or_anonymous(id, anonuid)
                }
            };
            let map_gid = |id: u32| {
                if id == 0 {
                    anongid
                } else {
                    or_anonymous(id, anongid)
                }
            };
            Identity::new(map_uid(uid), map_gid(gid), sent.map(map_gid))
        }
    }
}

/// The id that is none: `-1` as a `uid_t` or `gid_t`, which Linux takes
/// for "leave it as it is" wherever an id is set (`chown(2)`,
/// `setresuid(2)`) and gives no object. A caller that sends it acts as
/// the anonymous id ([`identity_for`]).
pub const NO_ID: u32 = u32::MAX;

/// The [`Gate`] of a request by `cred` on the object `handle` names: an
/// object of the kind `kind`, an export that takes the request (the
/// export of `handle` refuses what `read_only` says, as the registry
/// tells, with no I/O), and the permission `want`. What a backend's
/// checked call is handed, and what the gates below judge on what a
/// GETATTR read: one decision, in one place (`crate::fsal::access`).
pub fn gate(
    registry: &dyn ExportRegistry,
    handle: &FileHandle,
    cred: &Credentials,
    kind: Requires,
    read_only: ReadOnly,
    want: Want,
) -> Gate {
    Gate {
        kind,
        read_only: refuses(registry, handle, read_only),
        who: identity_for(registry, handle, cred),
        want,
    }
}

/// The status of a checked call that did nothing (a backend's
/// `read_checked` and the others): what the gates here answer the same
/// request with. An object that could not be had is answered as a GETATTR
/// of its handle that failed ([`classify_handle_error`]: `NFS3ERR_STALE`
/// or `NFS3ERR_BADHANDLE` for a handle that reaches nothing,
/// `NFS3ERR_IO` for any other failure); a refusal by its kind, the export
/// or the permission ([`refused_status`]).
pub fn stopped_status(stopped: &Stopped) -> nfsstat3 {
    match stopped {
        Stopped::Refused(refused) => refused_status(*refused),
        Stopped::Failed(error) => classify_handle_error(error),
    }
}

/// Whether the export of `handle` refuses a request that `read_only`
/// says is a change. A handle whose export is not known is taken as
/// writable here: such a handle fails the object's open, which is asked
/// before the export is.
fn refuses(registry: &dyn ExportRegistry, handle: &FileHandle, read_only: ReadOnly) -> bool {
    read_only == ReadOnly::Refuses && registry.is_read_only(handle)
}

/// The attributes of the object `handle` names, once `gate` lets the
/// request through on them: a handle the backend cannot resolve maps
/// through [`classify_handle_error`] (usually `NFS3ERR_STALE`); then the
/// gate's refusal, in its order (the kind, the export, the permission),
/// is answered by [`refused_status`].
async fn judged(
    backend: &dyn NfsBackend,
    handle: &FileHandle,
    gate: &Gate,
) -> Result<FileAttributes, nfsstat3> {
    let attrs = backend
        .getattr(handle)
        .await
        .map_err(|e| classify_handle_error(&e))?;
    gate.judge(&Subject::from(&attrs)).map_err(refused_status)?;
    Ok(attrs)
}

/// Fetch the attributes of the object `handle` names, which has to be of
/// the kind `kind`, in an export that takes the request.
///
/// On its own this is the gate for an argument no permission is asked on:
/// LINK's `file`, and SETATTR's `object`, whose rules are
/// [`perm::check_setattr`]. It is also how [`require`] and [`require_io`]
/// begin, so the order is the same at every gate: a handle the backend
/// cannot resolve maps through [`classify_handle_error`] (usually
/// `NFS3ERR_STALE`); then an object of another kind gets the status of
/// [`perm::of_kind`]; then a read-only export refuses what `read_only`
/// says it refuses, with `NFS3ERR_ROFS`.
pub async fn attributes(
    backend: &dyn NfsBackend,
    handle: &FileHandle,
    kind: Requires,
    read_only: ReadOnly,
) -> Result<FileAttributes, nfsstat3> {
    let refused = refuses(backend, handle, read_only);
    judged(backend, handle, &Gate::without_permission(kind, refused)).await
}

/// Fetch `handle`'s attributes, require an object of the kind `kind` in
/// an export that takes the request, and then `want` permission bits on
/// the object.
///
/// Returns the attributes so the handler can reuse them (most need the
/// pre-op attributes for `wcc_data` anyway). What comes before the
/// permission is [`attributes`], and is answered whoever asks; a
/// permission miss is `NFS3ERR_ACCES`.
pub async fn require(
    backend: &dyn NfsBackend,
    handle: &FileHandle,
    cred: &Credentials,
    kind: Requires,
    read_only: ReadOnly,
    want: u32,
) -> Result<FileAttributes, nfsstat3> {
    let gate = gate(backend, handle, cred, kind, read_only, Want::Bits(want));
    judged(backend, handle, &gate).await
}

/// The second half of CREATE's gate: whether `cred` may make an entry in
/// the directory `handle`, whose attributes the first half
/// ([`require`] with search permission alone) fetched as `dir_attrs`. A
/// read-only export is `NFS3ERR_ROFS`, then a caller without write and
/// search permission `NFS3ERR_ACCES`: what [`require`] with
/// [`ReadOnly::Refuses`] and both bits answers, from the attributes
/// already in hand.
///
/// CREATE asks it in two halves because nfsd does: search permission on
/// the directory first, and "create" permission only when the name is free
/// (`nfsd3_create_file`, fs/nfsd/nfs3proc.c: `fh_verify` with
/// `NFSD_MAY_EXEC`, then, for a negative dentry, with `NFSD_MAY_CREATE`,
/// which is `NFSD_MAY_EXEC | NFSD_MAY_WRITE`, fs/nfsd/vfs.h).
pub fn may_make_in(
    backend: &dyn NfsBackend,
    handle: &FileHandle,
    dir_attrs: &FileAttributes,
    cred: &Credentials,
) -> Result<(), nfsstat3> {
    let want = Want::Bits(perm::WRITE | perm::EXEC);
    let directory = Requires::Directory;
    let gate = gate(backend, handle, cred, directory, ReadOnly::Refuses, want);
    gate.judge(&Subject::from(dir_attrs))
        .map_err(refused_status)
}

/// [`require`] with the owner override ([`Want::Io`]): CREATE's of the
/// file whose size it sets.
pub async fn require_io(
    backend: &dyn NfsBackend,
    handle: &FileHandle,
    cred: &Credentials,
    kind: Requires,
    read_only: ReadOnly,
    want: u32,
) -> Result<FileAttributes, nfsstat3> {
    let gate = gate(backend, handle, cred, kind, read_only, Want::Io(want));
    judged(backend, handle, &gate).await
}

/// Who an object the caller is about to create is made as: the caller, as
/// the export of `dir_handle` leaves it ([`identity_for`]), with its
/// supplementary groups.
///
/// CREATE, MKDIR, SYMLINK and MKNOD pass this to the backend, which makes
/// the object as that caller (`crate::fsal::Caller`), the way nfsd makes
/// it under the credentials `fh_verify` put on its thread
/// (fs/nfsd/auth.c, `nfsd_setuser`). The object is then the caller's from
/// the moment it exists, and what the filesystem decides for a new object
/// it decides for the caller: the group of a set-gid directory, its
/// set-gid bit for a directory made in it, quota. Nobody is given the
/// object after.
///
/// The gates of this module are asked first, and answer what they
/// answered before; the backend's call, made as the caller, is the
/// second check, and the last word: nfsd's `nfsd_create_locked` does the
/// same two (`nfsd_permission`, then `vfs_create` as the caller). Where
/// only the filesystem refuses (an ACL on the directory; a mode changed
/// since the gate looked), the handler answers by its error.
pub fn caller_for_new(
    backend: &dyn NfsBackend,
    dir_handle: &FileHandle,
    cred: &Credentials,
) -> Caller {
    let who = identity_for(backend, dir_handle, cred);
    Caller::client(who.uid, who.gid, who.groups.as_slice().to_vec())
}

/// Mode for an object the caller is about to create (CREATE UNCHECKED and
/// GUARDED, MKDIR, MKNOD), from the `sattr3` it sent: the mode it gave,
/// or 0 when it gave none.
///
/// RFC 1813 lets the server choose when `set_mode3` is not set (it says
/// nothing of a default). nfsd makes the object with 0 then
/// (fs/nfsd/nfs3proc.c, `nfsd3_create_file`: "if (!(iap->ia_valid &
/// ATTR_MODE)) iap->ia_mode = 0"; fs/nfsd/vfs.c, `nfsd_create_locked`,
/// the same for MKDIR and MKNOD); so do we. (For NFSv4, RFC 8881 section
/// 6.4.3 case 4 has an object made with no attributes at all deny all
/// access; one made with other attributes but no mode takes its mode
/// from the parent's inheritable ACEs, which NFSv3 has not.) A client
/// that wants another mode sends it, or a SETATTR after.
///
/// The set-gid bit is dropped where Linux drops it for the caller
/// (`perm::mode_for_new`): a group-executable set-gid mode in a set-gid
/// directory `dir_attrs` describes, from a caller outside its group.
pub fn mode_for_new(
    backend: &dyn NfsBackend,
    dir_handle: &FileHandle,
    dir_attrs: &FileAttributes,
    cred: &Credentials,
    sent: &SetAttributes,
) -> u32 {
    let who = identity_for(backend, dir_handle, cred);
    perm::mode_for_new(sent.mode.unwrap_or(0), &who, dir_attrs)
}

/// Set on `new`, the object a creating procedure (CREATE UNCHECKED and
/// GUARDED, MKDIR, SYMLINK, MKNOD) has just made for `cred`, what else of
/// the `sattr3` it was `sent` is the caller's to set, the way nfsd does it
/// (`nfsd_create_setattr` in fs/nfsd/vfs.c):
///
/// - not the mode, which the object was made with ("Mode has already
///   been set by file creation");
/// - a uid or gid only when the caller is the superuser, once the
///   export's squash is applied ("Setting uid/gid works only for root");
///   anyone else's new object is theirs, with the group it was made with
///   ([`caller_for_new`]). This is the one change of owner a creating
///   procedure makes;
/// - the size and the times, as a SETATTR of the new object would set
///   them: with the same rules (`perm::check_setattr`, no guard) and the
///   same backend call. The caller owns what it just made, so the rules
///   refuse nothing but a size on what is no regular file.
///
/// What each procedure drops before it asks is its own: MKDIR any size,
/// CREATE a size of 0, which a new file has. When this fails the object
/// stays and the status says why, as nfsd leaves it.
///
/// `made` is what the creating call answered, on stable storage; what
/// this answers is what the procedure answers from: `made` itself when
/// nothing is set, else the same answer made from the SETATTR's own sync,
/// the last change's. So a reply never comes from a sync that came before
/// the last change, and a failed SETATTR (its sync included) leaves no
/// `Durable` to answer a success from but the one it hands back with a
/// refusal made before anything was set ([`NotSet::Refused`]).
pub async fn set_on_new(
    backend: &dyn NfsBackend,
    made: Durable<FileHandle>,
    sent: SetAttributes,
    cred: &Credentials,
) -> Result<Durable<FileHandle>, NotSet> {
    let new: &FileHandle = &made;
    let who = identity_for(backend, new, cred);
    let (uid, gid) = if who.is_superuser() {
        (sent.uid, sent.gid)
    } else {
        (None, None)
    };
    let rest = SetAttributes {
        mode: None,
        uid,
        gid,
        ..sent
    };
    if rest.is_empty() {
        return Ok(made);
    }
    let attrs = match backend.getattr(new).await {
        Ok(attrs) => attrs,
        Err(e) => return Err(NotSet::Refused(classify_handle_error(&e), made)),
    };
    let rest = match perm::check_setattr(&attrs, &who, &rest, None) {
        Ok(rest) => rest,
        Err(status) => return Err(NotSet::Refused(status, made)),
    };
    match backend.setattr(new, &rest).await {
        Ok(set) => Ok(made.after(set)),
        Err(e) => {
            let status = super::error::setattr_error_status(&e);
            // Something set, or a sync that failed: nothing known on
            // stable storage. Nothing set (refused, EPERM, EINVAL): the
            // object is as made, and its answer stands.
            let set_something = crate::fsal::applied(&e).is_some_and(|set| !set.is_empty());
            if crate::fsal::not_synced(&e).is_some() || set_something {
                Err(NotSet::Failed(status))
            } else {
                Err(NotSet::Refused(status, made))
            }
        }
    }
}

/// Why [`set_on_new`] set nothing it was asked to, or not all of it.
pub enum NotSet {
    /// Refused with nothing set, with this status (by the rules, or by the
    /// backend's SETATTR, which set nothing and synced nothing): the object
    /// is as the creating call made it, on stable storage, and here is its
    /// answer back.
    Refused(nfsstat3, Durable<FileHandle>),
    /// The backend's SETATTR failed, with this status: some of it may be
    /// set, and none of it is known to be on stable storage.
    Failed(nfsstat3),
}

impl NotSet {
    /// The status, whichever it was.
    pub fn status(&self) -> nfsstat3 {
        match self {
            NotSet::Refused(status, _) | NotSet::Failed(status) => *status,
        }
    }
}

/// Sticky-bit rule for REMOVE / RMDIR / RENAME: in a directory with
/// `S_ISVTX` set, an entry may only be removed or renamed by its owner,
/// the directory's owner or root (`NFS3ERR_PERM` otherwise). `dir_attrs`
/// are the ones [`require`] already fetched. An entry that cannot be
/// looked up passes, so the backend call reports `NFS3ERR_NOENT` itself.
/// `name` is checked: `.` and `..` never get here, so the rule is about
/// an entry of the directory and nothing else.
pub async fn check_sticky(
    backend: &dyn NfsBackend,
    dir_handle: &FileHandle,
    dir_attrs: &FileAttributes,
    name: &EntryName,
    cred: &Credentials,
) -> Result<(), nfsstat3> {
    let who = identity_for(backend, dir_handle, cred);
    if !sticky_needs_entry(dir_attrs, &who) {
        return Ok(());
    }
    let entry = entry_attrs(backend, dir_handle, name).await;
    sticky_rule(dir_attrs, entry.as_ref(), &who)
}

/// Whether [`sticky_rule`] has to see the entry: in a sticky directory,
/// for a caller who is neither the superuser nor the directory's owner.
pub fn sticky_needs_entry(dir_attrs: &FileAttributes, who: &Identity) -> bool {
    dir_attrs.mode & 0o1000 != 0 && !who.is_superuser() && dir_attrs.uid != who.uid
}

/// [`check_sticky`]'s rule, given the entry's attributes: `None` for one
/// that was not looked up (the rule does not need it) or could not be.
pub fn sticky_rule(
    dir_attrs: &FileAttributes,
    entry: Option<&FileAttributes>,
    who: &Identity,
) -> Result<(), nfsstat3> {
    match entry {
        Some(attrs) if sticky_needs_entry(dir_attrs, who) && attrs.uid != who.uid => {
            Err(nfsstat3::NFS3ERR_PERM)
        }
        _ => Ok(()),
    }
}

/// The attributes of the entry `name` of `dir`, or `None` where it cannot
/// be looked up (the backend's own call then answers for it).
pub async fn entry_attrs(
    backend: &dyn NfsBackend,
    dir: &FileHandle,
    name: &EntryName,
) -> Option<FileAttributes> {
    entry(backend, dir, name).await.map(|(_, attrs)| attrs)
}

/// The handle and the attributes of the entry `name` of `dir`, or `None`
/// where it cannot be looked up: [`entry_attrs`], with the handle that
/// says which object the entry is ([`same_object`]).
async fn entry(
    backend: &dyn NfsBackend,
    dir: &FileHandle,
    name: &EntryName,
) -> Option<(FileHandle, FileAttributes)> {
    let entry = LookupName::Entry(name.clone());
    let handle = backend.lookup(dir, &entry).await.ok()?;
    let attrs = backend.getattr(&handle).await.ok()?;
    Some((handle, attrs))
}

/// One end of a RENAME: the directory's handle and the entry's name.
pub struct RenameEnd<'a> {
    pub dir: &'a FileHandle,
    pub name: &'a EntryName,
}

/// RENAME of a directory to another parent needs write permission on the
/// directory moved, whose `..` changes: `NFS3ERR_ACCES` otherwise. This is
/// Linux's rule (fs/namei.c, `vfs_rename`: "If we are going to change the
/// parent - check write permissions, we'll need to flip '..'", an
/// `inode_permission(source, MAY_WRITE)` when `new_dir != old_dir` and the
/// source is a directory), which nfsd reaches by running `vfs_rename`
/// with the caller's credentials (fs/nfsd/vfs.c, `nfsd_rename`), EACCES
/// becoming `nfserr_acces`. RFC 1813 3.3.14 does not say it.
///
/// When the kernel asks it: only when the parents differ (compared here
/// as objects, by their handles, as the kernel compares inodes:
/// [`same_object`]), only for a directory, and never for the target, which only an exchange
/// (`RENAME_EXCHANGE`, which NFSv3 has not) checks. What nfsd answers
/// first, in its order, and how this check stands with each:
///
/// - both parents' write and search permission (`fh_verify`), then
///   NFS3ERR_XDEV for two exports (`nfsd_rename`): the handler's gates,
///   before this check;
/// - the source moved into its own subtree, EINVAL, and the target an
///   ancestor of the source, ENOTEMPTY (`lock_rename`'s trap, before
///   `vfs_rename`): telling either needs a walk up the tree, which this
///   check does not make. The one corner it tells without a walk, a
///   target that is the source's own parent, is left to the backend's
///   rename(2); a deeper ancestor, and the subtree, are answered
///   NFS3ERR_ACCES where nfsd answers NFS3ERR_NOTEMPTY and NFS3ERR_INVAL;
/// - `may_delete` of the source and of an existing target: the sticky
///   rule (the handler's [`check_sticky`], before this check), then
///   EPERM for an append-only parent or an append-only or immutable
///   source or target, which this check does not read (it answers
///   NFS3ERR_ACCES there for a source the caller may not write), then
///   ENOTDIR for a target that is no directory, which it leaves to the
///   backend's rename(2).
///
/// The caller is the identity the export leaves it ([`identity_for`]): an
/// unsquashed root passes, as the kernel's `CAP_DAC_OVERRIDE` does; a
/// squashed one is the anonymous id, which needs the bit like anyone.
///
/// What it is, and is not: a check the server makes before a rename the
/// daemon then makes by name (only the creating procedures act as the
/// caller, [`caller_for_new`]). So a caller who may write both parents
/// can put another directory under the name between the check and the
/// rename; before this check there was none at all. It reads the mode
/// bits alone: an ACL that grants write is refused, and one that denies
/// it is let through. A source that cannot be looked up passes, and the
/// rename then fails. The structural answer is to make the rename as the
/// caller (`src/fsal/local/handles/as_caller.rs`), where the kernel
/// judges the sticky rule, write permission and ACLs at once, in its own
/// order: planned with the other procedures that still run as the daemon.
///
/// Its cost: within one directory, or for an unsquashed root, nothing.
/// Across directories, the source's lookup and getattr, which the handler
/// makes once for this check and the sticky rule (`moved`); and the
/// target's, only for a directory the caller may not write.
pub async fn check_moved_directory(
    backend: &dyn NfsBackend,
    from: RenameEnd<'_>,
    to: RenameEnd<'_>,
    moved: Option<&FileAttributes>,
    who: &Identity,
) -> Result<(), nfsstat3> {
    if !moved_needs_entry(from.dir, to.dir, who) {
        return Ok(());
    }
    let Some(moved) = moved else {
        return Ok(());
    };
    if moved.ftype != FileType::Directory {
        return Ok(());
    }
    if crate::fsal::access::allows(&Subject::from(moved), who, perm::WRITE) {
        return Ok(());
    }
    // Refused: unless the kernel would answer for the target first.
    if let Some((handle, target)) = entry(backend, to.dir, to.name).await
        && (target.ftype != FileType::Directory || same_object(&handle, from.dir))
    {
        return Ok(());
    }
    Err(nfsstat3::NFS3ERR_ACCES)
}

/// Whether [`check_moved_directory`] has to see the entry moved: for a
/// rename to another parent by a caller who is not the superuser (who
/// may write any directory, as the kernel's `CAP_DAC_OVERRIDE` lets it).
/// The RENAME handler looks the entry up once, for this and for
/// [`sticky_rule`].
pub fn moved_needs_entry(from_dir: &FileHandle, to_dir: &FileHandle, who: &Identity) -> bool {
    !same_object(from_dir, to_dir) && !who.is_superuser()
}

/// Whether two handles of one export name one object, as the kernel
/// compares inodes: whether they are equal. A backend never gives two
/// objects one handle, and gives an object one however it was reached,
/// with one known exception below ([`crate::fsal::Filesystem`];
/// `nfs::handle_promises` holds both), and the router has already found both handles to be of
/// one export (RENAME's NFS3ERR_XDEV comes first).
///
/// Never by the attributes the server reports, `(fsid, fileid)`: those
/// are what a client is told of an object, chosen for the client (an
/// `fsid` per inode-number space), and a permission decision must not
/// change when what is reported changes. Measured on btrfs: two
/// subvolumes' directories have one inode number, and an `fsid` that did
/// not tell the subvolumes apart turned this check's ACCES into a move
/// of another user's directory. Where a backend gives one object two
/// handles (an XFS mounted again with `inode32`, [`crate::fsal::Filesystem`]
/// says), this takes two parents for two and asks the write permission
/// the kernel would not: it errs towards refusing.
fn same_object(a: &FileHandle, b: &FileHandle) -> bool {
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BackendConfig as ConfigBackend, DEFAULT_ANON_ID, ExportConfig, Squash};
    use crate::fsal::MultiExportFilesystem;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use tempfile::TempDir;

    /// The mode sent is the mode taken; none sent is 0.
    #[test]
    fn mode_for_new_is_the_mode_sent_or_0() {
        let temp_dir = TempDir::new().unwrap();
        let fs = crate::fsal::LocalFilesystem::new(
            temp_dir.path(),
            1,
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root = fs.root_file_handle();
        let dir = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(crate::fsal::Filesystem::getattr(&fs, &root))
            .unwrap();
        let sent = |mode| SetAttributes {
            mode,
            ..Default::default()
        };
        let caller = Credentials::sys(2000, 2000);
        assert_eq!(
            mode_for_new(&fs, &root, &dir, &caller, &sent(Some(0o4755))),
            0o4755
        );
        assert_eq!(mode_for_new(&fs, &root, &dir, &caller, &sent(None)), 0);
    }

    fn export(name: &str, uid: u32, path: std::path::PathBuf, read_only: bool) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: ConfigBackend::Local {
                path,
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    fn export_with_squash(
        name: &str,
        uid: u32,
        path: std::path::PathBuf,
        squash: Squash,
    ) -> ExportConfig {
        ExportConfig {
            squash,
            anonuid: crate::config::AnonId::new(4000).unwrap(),
            anongid: crate::config::AnonId::new(4001).unwrap(),
            ..export(name, uid, path, false)
        }
    }

    #[test]
    fn a_writable_export_refuses_nothing() {
        let data = TempDir::new().unwrap();
        let backup = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/data", 1, data.path().to_path_buf(), false),
                export("/backup", 2, backup.path().to_path_buf(), true),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();

        let rw = router.root_handle_for("/data").unwrap();
        assert!(!refuses(&router, &rw, ReadOnly::Refuses));
    }

    #[test]
    fn a_read_only_export_refuses_a_change_and_serves_the_rest() {
        let data = TempDir::new().unwrap();
        let backup = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[
                export("/data", 1, data.path().to_path_buf(), false),
                export("/backup", 2, backup.path().to_path_buf(), true),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();

        let ro = router.root_handle_for("/backup").unwrap();
        assert!(refuses(&router, &ro, ReadOnly::Refuses));
        assert!(!refuses(&router, &ro, ReadOnly::Serves));
    }

    #[test]
    fn an_unknown_export_refuses_nothing() {
        // The handler will fail this handle with NFS3ERR_STALE downstream
        // when the backend can't resolve it; the read-only gate should not
        // also masquerade an unknown handle as NFS3ERR_ROFS.
        let data = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export("/data", 1, data.path().to_path_buf(), false)],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();

        let bogus: FileHandle = vec![0xff; 32];
        assert!(!refuses(&router, &bogus, ReadOnly::Refuses));
    }

    #[test]
    fn identity_follows_export_squash_policy() {
        let r = TempDir::new().unwrap();
        let a = TempDir::new().unwrap();
        let n = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[
                export_with_squash("/root", 1, r.path().to_path_buf(), Squash::Root),
                export_with_squash("/all", 2, a.path().to_path_buf(), Squash::All),
                export_with_squash("/none", 3, n.path().to_path_buf(), Squash::None),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root_h = router.root_handle_for("/root").unwrap();
        let all_h = router.root_handle_for("/all").unwrap();
        let none_h = router.root_handle_for("/none").unwrap();

        let root_cred = Credentials::Sys {
            uid: 0,
            gid: 0,
            gids: vec![0, 10],
        };
        let user_cred = Credentials::Sys {
            uid: 1000,
            gid: 100,
            gids: vec![24],
        };
        let anon = Identity::new(4000, 4001, []);

        // root squash: only the zero ids move.
        assert_eq!(
            identity_for(&router, &root_h, &root_cred),
            Identity::new(4000, 4001, [4001, 10])
        );
        assert_eq!(
            identity_for(&router, &root_h, &user_cred),
            Identity::new(1000, 100, [24])
        );
        // all squash: everyone is anonymous.
        assert_eq!(identity_for(&router, &all_h, &user_cred), anon);
        // no squash: root stays root.
        assert_eq!(
            identity_for(&router, &none_h, &root_cred),
            Identity::new(0, 0, [0, 10])
        );
        // AUTH_NONE is anonymous under every policy.
        for h in [&root_h, &all_h, &none_h] {
            assert_eq!(identity_for(&router, h, &Credentials::Anonymous), anon);
        }
    }

    /// A uid or gid of 0xFFFFFFFF is no id: under every policy that
    /// trusts what was sent it acts as the export's anonymous one, and
    /// such a supplementary group is dropped. No identity has one.
    #[test]
    fn an_id_that_is_none_acts_as_the_anonymous_one() {
        let r = TempDir::new().unwrap();
        let n = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[
                export_with_squash("/root", 1, r.path().to_path_buf(), Squash::Root),
                export_with_squash("/none", 3, n.path().to_path_buf(), Squash::None),
            ],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        for export in ["/root", "/none"] {
            let handle = router.root_handle_for(export).unwrap();
            let sent = |uid, gid, gids: &[u32]| {
                let cred = Credentials::Sys {
                    uid,
                    gid,
                    gids: gids.to_vec(),
                };
                let who = identity_for(&router, &handle, &cred);
                (who.uid, who.gid, who.groups.as_slice().to_vec())
            };
            assert_eq!(sent(NO_ID, NO_ID, &[]), (4000, 4001, vec![]), "{export}");
            assert_eq!(sent(NO_ID, 100, &[]), (4000, 100, vec![]), "{export}");
            assert_eq!(sent(1000, NO_ID, &[]), (1000, 4001, vec![]), "{export}");
            assert_eq!(
                sent(1000, 100, &[24, NO_ID, 25, NO_ID]),
                (1000, 100, vec![24, 25]),
                "{export}"
            );
            // One below is an id like any other.
            let last = NO_ID - 1;
            assert_eq!(sent(last, last, &[last]), (last, last, vec![last]));
        }
    }

    /// The procedures that create nothing see the same identity: a caller
    /// whose uid is none passes READ's gate and LOOKUP's as the anonymous
    /// user, on what is that user's and on nothing else.
    #[tokio::test]
    async fn a_caller_whose_id_is_none_reads_and_looks_up_as_the_anonymous_user() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipping: needs root to give files to another user");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let data = TempDir::new().unwrap();
        let give = |name: &str, uid: u32, mode: u32, dir: bool| {
            let path = data.path().join(name);
            if dir {
                std::fs::create_dir(&path).unwrap();
            } else {
                std::fs::write(&path, b"x").unwrap();
            }
            std::os::unix::fs::chown(&path, Some(uid), Some(uid)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // The export's anonymous user is 4000 (`export_with_squash`).
        give("anon-file", 4000, 0o600, false);
        give("other-file", 5000, 0o600, false);
        give("anon-dir", 4000, 0o700, true);
        give("other-dir", 5000, 0o700, true);
        let router = MultiExportFilesystem::build_from_config(
            &[export_with_squash(
                "/data",
                1,
                data.path().to_path_buf(),
                Squash::None,
            )],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let handle = async |name: &str| {
            crate::fsal::Filesystem::lookup(&router, &root, &checked_lookup(name))
                .await
                .unwrap()
        };
        // READ and LOOKUP as a client sends them.
        let nobody = Credentials::sys(NO_ID, NO_ID);
        let read = async |name: &str| {
            let arguments = Wire::default()
                .bytes(&handle(name).await)
                .put(0u64)
                .put(1u32);
            answered(&router, 6, &arguments, &nobody).await
        };
        let search = async |name: &str| {
            let arguments = Wire::default().bytes(&handle(name).await).text(".");
            answered(&router, 3, &arguments, &nobody).await
        };
        let ok = nfsstat3::NFS3_OK;
        assert_eq!(read("anon-file").await, ok);
        assert_eq!(read("other-file").await, nfsstat3::NFS3ERR_ACCES);
        assert_eq!(search("anon-dir").await, ok);
        assert_eq!(search("other-dir").await, nfsstat3::NFS3ERR_ACCES);
    }

    #[test]
    fn identity_for_unknown_handle_is_root_squashed_nobody() {
        let data = TempDir::new().unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export("/data", 1, data.path().to_path_buf(), false)],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let bogus: FileHandle = vec![0xff; 32];
        let who = identity_for(&router, &bogus, &Credentials::root());
        assert_eq!(who.uid, DEFAULT_ANON_ID.get());
        assert_eq!(who.gid, DEFAULT_ANON_ID.get());
    }

    #[tokio::test]
    async fn require_distinguishes_stale_from_acces() {
        let serves = ReadOnly::Serves;
        let data = TempDir::new().unwrap();
        std::fs::write(data.path().join("f"), b"x").unwrap();
        std::fs::set_permissions(
            data.path().join("f"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export_with_squash(
                "/data",
                1,
                data.path().to_path_buf(),
                Squash::None,
            )],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root_h = router.root_handle_for("/data").unwrap();
        let f = crate::fsal::Filesystem::lookup(&router, &root_h, &checked_lookup("f"))
            .await
            .unwrap();
        // `cargo test` runs as root inside the build container, where the
        // file would be root-owned and root bypasses the bits; hand it to
        // uid 1000 there so the owner path is exercised either way.
        let owner = if unsafe { libc::geteuid() } == 0 {
            let c = std::ffi::CString::new(data.path().join("f").to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::chown(c.as_ptr(), 1000, 1000) }, 0);
            1000
        } else {
            std::fs::metadata(data.path().join("f")).unwrap().uid_of()
        };

        // A caller who is neither owner nor root cannot read 0600.
        let stranger = Credentials::sys(owner.wrapping_add(1).max(1), 65000);
        assert_eq!(
            require(
                &router,
                &f,
                &stranger,
                Requires::RegularFile,
                serves,
                perm::READ
            )
            .await
            .unwrap_err(),
            nfsstat3::NFS3ERR_ACCES
        );
        // The owner override lets the owner through even without the bit.
        std::fs::set_permissions(
            data.path().join("f"),
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .unwrap();
        let owner_cred = Credentials::sys(owner, 65000);
        assert!(
            require_io(
                &router,
                &f,
                &owner_cred,
                Requires::RegularFile,
                serves,
                perm::READ
            )
            .await
            .is_ok()
        );
        assert_eq!(
            require(
                &router,
                &f,
                &owner_cred,
                Requires::RegularFile,
                serves,
                perm::READ
            )
            .await
            .unwrap_err(),
            nfsstat3::NFS3ERR_ACCES
        );
        // Unknown handles are stale, not a permission problem: one of the
        // format whose uid names no export. (Bytes of no format at all are
        // malformed, BADHANDLE.)
        let mut bogus: FileHandle = vec![0xff; 32];
        bogus[4] = 1;
        let root = Credentials::root();
        assert_eq!(
            require(
                &router,
                &bogus,
                &root,
                Requires::RegularFile,
                serves,
                perm::READ
            )
            .await
            .unwrap_err(),
            nfsstat3::NFS3ERR_STALE
        );
        assert_eq!(
            require_io(
                &router,
                &bogus,
                &root,
                Requires::RegularFile,
                serves,
                perm::READ
            )
            .await
            .unwrap_err(),
            nfsstat3::NFS3ERR_STALE
        );
        assert_eq!(
            attributes(&router, &bogus, Requires::Any, serves)
                .await
                .unwrap_err(),
            nfsstat3::NFS3ERR_STALE
        );
    }

    /// The three gates answer an object of another kind before they look
    /// at who is asking: a stranger and the owner get the same status.
    #[tokio::test]
    async fn every_gate_answers_another_kind_before_the_permission() {
        let serves = ReadOnly::Serves;
        let data = TempDir::new().unwrap();
        std::fs::write(data.path().join("f"), b"x").unwrap();
        std::fs::set_permissions(
            data.path().join("f"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink("f", data.path().join("l")).unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export_with_squash(
                "/data",
                1,
                data.path().to_path_buf(),
                Squash::None,
            )],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root_h = router.root_handle_for("/data").unwrap();
        let f = crate::fsal::Filesystem::lookup(&router, &root_h, &checked_lookup("f"))
            .await
            .unwrap();
        let l = crate::fsal::Filesystem::lookup(&router, &root_h, &checked_lookup("l"))
            .await
            .unwrap();
        let owner = std::fs::metadata(data.path().join("f")).unwrap().uid_of();
        let callers = [
            Credentials::sys(owner, 65000),
            Credentials::sys(owner.wrapping_add(1).max(1), 65000),
        ];

        for cred in &callers {
            // A file, and a link to one, where a directory is required.
            for handle in [&f, &l] {
                assert_eq!(
                    require(
                        &router,
                        handle,
                        cred,
                        Requires::Directory,
                        serves,
                        perm::EXEC
                    )
                    .await
                    .unwrap_err(),
                    nfsstat3::NFS3ERR_NOTDIR
                );
            }
            // The link is not the file it points at, and the directory is
            // no file either.
            assert_eq!(
                require_io(&router, &l, cred, Requires::RegularFile, serves, perm::READ)
                    .await
                    .unwrap_err(),
                nfsstat3::NFS3ERR_INVAL
            );
            assert_eq!(
                require_io(
                    &router,
                    &root_h,
                    cred,
                    Requires::RegularFile,
                    serves,
                    perm::READ
                )
                .await
                .unwrap_err(),
                nfsstat3::NFS3ERR_ISDIR
            );
        }

        // No permission is asked here, only the kind.
        assert_eq!(
            attributes(&router, &root_h, Requires::NotDirectory, serves)
                .await
                .unwrap_err(),
            nfsstat3::NFS3ERR_ISDIR
        );
        let link = attributes(&router, &l, Requires::NotDirectory, serves)
            .await
            .unwrap();
        assert_eq!(link.ftype, crate::fsal::FileType::SymbolicLink);
    }

    /// A new object is made as the caller the export's squash leaves, with
    /// its groups: its owner the caller's uid, its group the caller's gid,
    /// or the directory's where that is set-gid, which the filesystem
    /// decides, not this module.
    #[tokio::test]
    async fn new_objects_are_made_as_the_caller_and_inherit_a_setgid_group() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping: needs root to act as another uid");
            return;
        }
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let data = TempDir::new().unwrap();
        std::fs::set_permissions(data.path(), PermissionsExt::from_mode(0o777)).unwrap();
        std::fs::create_dir(data.path().join("sgid")).unwrap();
        std::fs::set_permissions(data.path().join("sgid"), PermissionsExt::from_mode(0o2777))
            .unwrap();
        let c = std::ffi::CString::new(data.path().join("sgid").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 0, 4242) }, 0);

        let router = MultiExportFilesystem::build_from_config(
            &[export_with_squash(
                "/data",
                1,
                data.path().to_path_buf(),
                Squash::Root,
            )],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root_h = router.root_handle_for("/data").unwrap();
        let cred = Credentials::Sys {
            uid: 1000,
            gid: 100,
            gids: vec![24, 0],
        };
        use crate::fsal::Filesystem;

        // The caller as sent, a 0 among its groups squashed (the export's
        // anonymous ids are 4000 and 4001); root, squashed; no credential.
        let made_as = caller_for_new(&router, &root_h, &cred);
        assert_eq!(made_as, Caller::client(1000, 100, vec![24, 4001]));
        assert_eq!(
            caller_for_new(&router, &root_h, &Credentials::root()),
            Caller::client(4000, 4001, Vec::new())
        );
        assert_eq!(
            caller_for_new(&router, &root_h, &Credentials::Anonymous),
            Caller::client(4000, 4001, Vec::new())
        );
        router
            .create(&root_h, &checked_entry("plain"), 0o644, &made_as)
            .await
            .unwrap();
        let m = std::fs::metadata(data.path().join("plain")).unwrap();
        assert_eq!((m.uid(), m.gid()), (1000, 100));

        let sgid_h = router
            .lookup(&root_h, &checked_lookup("sgid"))
            .await
            .unwrap();
        assert_eq!(caller_for_new(&router, &sgid_h, &cred), made_as);
        router
            .create(&sgid_h, &checked_entry("inherits"), 0o644, &made_as)
            .await
            .unwrap();
        let m = std::fs::metadata(data.path().join("sgid/inherits")).unwrap();
        assert_eq!((m.uid(), m.gid()), (1000, 4242));
    }

    /// A handle whose object is gone is stale at every gate, whatever
    /// kind the gate asks for: nothing is there to be of a kind. An object
    /// that is there and of another kind is a different matter, and keeps
    /// the status of its kind.
    #[tokio::test]
    async fn a_handle_whose_object_is_gone_is_stale_at_every_gate() {
        let serves = ReadOnly::Serves;
        let data = TempDir::new().unwrap();
        std::fs::create_dir(data.path().join("dir")).unwrap();
        std::fs::write(data.path().join("dir/entry"), b"x").unwrap();
        std::fs::write(data.path().join("file"), b"x").unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[export_with_squash(
                "/data",
                1,
                data.path().to_path_buf(),
                Squash::None,
            )],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root_h = router.root_handle_for("/data").unwrap();
        let dir = crate::fsal::Filesystem::lookup(&router, &root_h, &checked_lookup("dir"))
            .await
            .unwrap();
        let entry = crate::fsal::Filesystem::lookup(&router, &dir, &checked_lookup("entry"))
            .await
            .unwrap();
        let file = crate::fsal::Filesystem::lookup(&router, &root_h, &checked_lookup("file"))
            .await
            .unwrap();
        let root = Credentials::root();

        // The directory and its entry are removed, and a regular file
        // takes the directory's name: neither handle names anything now.
        std::fs::remove_dir_all(data.path().join("dir")).unwrap();
        std::fs::write(data.path().join("dir"), b"a file now").unwrap();

        let stale = nfsstat3::NFS3ERR_STALE;
        for handle in [&entry, &dir] {
            for kind in [Requires::Any, Requires::Directory, Requires::RegularFile] {
                assert_eq!(
                    attributes(&router, handle, kind, serves).await.unwrap_err(),
                    stale,
                    "{kind:?}"
                );
                assert_eq!(
                    require(&router, handle, &root, kind, serves, perm::READ)
                        .await
                        .unwrap_err(),
                    stale,
                    "{kind:?}"
                );
                assert_eq!(
                    require_io(&router, handle, &root, kind, serves, perm::READ)
                        .await
                        .unwrap_err(),
                    stale,
                    "{kind:?}"
                );
            }
        }

        // A handle that names an object: a file, where a directory is
        // asked for.
        assert_eq!(
            require(
                &router,
                &file,
                &root,
                Requires::Directory,
                serves,
                perm::EXEC
            )
            .await
            .unwrap_err(),
            nfsstat3::NFS3ERR_NOTDIR
        );
    }

    /// Arguments in wire order, written field by field: xdrgen cannot
    /// pack the "leave it alone" arms of the unions in `sattr3`.
    #[derive(Default)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn put(mut self, value: impl xdr_codec::Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        /// A file handle or data: a length, the bytes, and padding.
        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        /// A name or a path, which travel like data.
        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }

        /// A `sattr3` that sets the mode and the size that are given, and
        /// nothing else.
        fn attributes(self, mode: Option<u32>, size: Option<u64>) -> Self {
            let wire = match mode {
                Some(mode) => self.put(1u32).put(mode),
                None => self.put(0u32),
            };
            // uid and gid are left alone.
            let wire = wire.put(0u32).put(0u32);
            let wire = match size {
                Some(size) => wire.put(1u32).put(size),
                None => wire.put(0u32),
            };
            // atime and mtime are left alone.
            wire.put(0u32).put(0u32)
        }
    }

    /// The status procedure `number` answers `arguments` with.
    async fn answered(
        backend: &dyn NfsBackend,
        number: u32,
        arguments: &Wire,
        cred: &Credentials,
    ) -> nfsstat3 {
        use xdr_codec::Unpack;

        // xid, CALL, RPC version 2, the NFS program in version 3, the
        // procedure, and an empty AUTH_NONE credential and verifier.
        let words = [7u32, 0, 2, 100003, 3, number, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = crate::protocol::v3::rpc::RpcMessage::deserialize_call(&header).unwrap();
        let metrics = crate::metrics::Metrics::new();
        let reply = crate::nfs::dispatch(&call, &arguments.0, backend, &metrics, cred)
            .await
            .unwrap();
        // The status follows the 24-byte accepted RPC header.
        let (status, _) = nfsstat3::unpack(&mut std::io::Cursor::new(&reply[24..28])).unwrap();
        status
    }

    /// On a read-only export every procedure that changes something asks
    /// in the order of nfsd: the kind of the object, then the export, then
    /// the caller's permission. So an object of the wrong kind has the
    /// status of its kind, the right kind is NFS3ERR_ROFS, and neither
    /// depends on who asks: the stranger here has no right on anything.
    /// CREATE alone asks a permission first, as nfsd does (see below).
    #[tokio::test]
    async fn on_a_read_only_export_the_kind_comes_first_and_the_permission_last() {
        use nfsstat3::{
            NFS3_OK as OK, NFS3ERR_ACCES as ACCES, NFS3ERR_EXIST as EXIST, NFS3ERR_INVAL as INVAL,
            NFS3ERR_ISDIR as ISDIR, NFS3ERR_NOTDIR as NOTDIR, NFS3ERR_ROFS as ROFS,
        };
        use std::os::unix::fs::PermissionsExt;

        let data = TempDir::new().unwrap();
        let path = |name: &str| data.path().join(name);
        std::fs::write(path("file"), b"content").unwrap();
        std::fs::set_permissions(path("file"), PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::create_dir(path("dir")).unwrap();
        std::fs::write(path("dir/entry"), b"entry").unwrap();
        std::fs::create_dir(path("dir/sub")).unwrap();
        std::fs::set_permissions(path("dir"), PermissionsExt::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("file", path("link")).unwrap();
        let router = MultiExportFilesystem::build_from_config(
            &[ExportConfig {
                squash: Squash::None,
                ..export("/data", 1, data.path().to_path_buf(), true)
            }],
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let root = router.root_handle_for("/data").unwrap();
        let (file, dir, link) = (
            crate::fsal::Filesystem::lookup(&router, &root, &checked_lookup("file"))
                .await
                .unwrap(),
            crate::fsal::Filesystem::lookup(&router, &root, &checked_lookup("dir"))
                .await
                .unwrap(),
            crate::fsal::Filesystem::lookup(&router, &root, &checked_lookup("link"))
                .await
                .unwrap(),
        );
        let owner = std::fs::metadata(data.path()).unwrap().uid_of();
        let callers = [
            Credentials::sys(owner, owner),
            Credentials::sys(owner + 1, owner + 1),
        ];

        let size = |handle| Wire::default().bytes(handle).attributes(None, Some(0));
        let mode = |handle| Wire::default().bytes(handle).attributes(Some(0o640), None);
        let write = |handle| {
            let wire = Wire::default().bytes(handle).put(0u64).put(1u32);
            // FILE_SYNC, and the one byte.
            wire.put(2i32).bytes(b"x")
        };
        let named = |handle, name| Wire::default().bytes(handle).text(name);
        let made = |handle| Wire::default().bytes(handle).text("new");
        let rename = |from, to| named(from, "entry").bytes(to).text("new");
        let link_of = |file, dir| Wire::default().bytes(file).bytes(dir).text("new");
        // (what, procedure, arguments, the status)
        let cases = [
            // SETATTR: no guard after the attributes.
            ("SETATTR size, directory", 2, size(&dir).put(0u32), ISDIR),
            ("SETATTR size, link", 2, size(&link).put(0u32), INVAL),
            ("SETATTR size, file", 2, size(&file).put(0u32), ROFS),
            ("SETATTR mode, directory", 2, mode(&dir).put(0u32), ROFS),
            ("SETATTR mode, link", 2, mode(&link).put(0u32), ROFS),
            ("SETATTR mode, file", 2, mode(&file).put(0u32), ROFS),
            ("WRITE, directory", 7, write(&dir), ISDIR),
            ("WRITE, link", 7, write(&link), INVAL),
            ("WRITE, file", 7, write(&file), ROFS),
            // CREATE: UNCHECKED, with a mode.
            (
                "CREATE in a file",
                8,
                made(&file).put(0u32).attributes(Some(0o644), None),
                NOTDIR,
            ),
            (
                "CREATE in a link",
                8,
                made(&link).put(0u32).attributes(Some(0o644), None),
                NOTDIR,
            ),
            // CREATE in a directory: see below, it depends on who asks.
            (
                "MKDIR in a file",
                9,
                made(&file).attributes(Some(0o755), None),
                NOTDIR,
            ),
            (
                "MKDIR in a link",
                9,
                made(&link).attributes(Some(0o755), None),
                NOTDIR,
            ),
            (
                "MKDIR in a directory",
                9,
                made(&dir).attributes(Some(0o755), None),
                ROFS,
            ),
            (
                "SYMLINK in a file",
                10,
                made(&file).attributes(None, None).text("anywhere"),
                NOTDIR,
            ),
            (
                "SYMLINK in a directory",
                10,
                made(&dir).attributes(None, None).text("anywhere"),
                ROFS,
            ),
            // MKNOD: a FIFO, with a mode.
            (
                "MKNOD in a file",
                11,
                made(&file).put(7i32).attributes(Some(0o644), None),
                NOTDIR,
            ),
            (
                "MKNOD in a directory",
                11,
                made(&dir).put(7i32).attributes(Some(0o644), None),
                ROFS,
            ),
            ("REMOVE from a file", 12, named(&file, "entry"), NOTDIR),
            ("REMOVE from a directory", 12, named(&dir, "entry"), ROFS),
            ("RMDIR from a link", 13, named(&link, "sub"), NOTDIR),
            ("RMDIR from a directory", 13, named(&dir, "sub"), ROFS),
            ("RENAME out of a file", 14, rename(&file, &root), NOTDIR),
            // One handle is settled before the other is looked at, as
            // nfsd verifies them one after the other.
            ("RENAME into a file", 14, rename(&dir, &file), ROFS),
            ("RENAME between directories", 14, rename(&dir, &root), ROFS),
            ("LINK into a file", 15, link_of(&file, &file), NOTDIR),
            ("LINK of a directory", 15, link_of(&dir, &root), ROFS),
            ("LINK of a file", 15, link_of(&file, &root), ROFS),
            // COMMIT changes nothing a read-only export keeps anyone
            // from changing: it is served, to whoever may write the file.
            (
                "COMMIT, directory",
                21,
                Wire::default().bytes(&dir).put(0u64).put(0u32),
                ISDIR,
            ),
        ];

        let mut wrong = Vec::new();
        for (who, cred) in ["the owner", "a stranger"].iter().zip(&callers) {
            for (what, procedure, arguments, status) in &cases {
                let answer = answered(&router, *procedure, arguments, cred).await;
                if answer != *status {
                    wrong.push(format!("{what}, by {who}: {answer:?}, not {status:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));

        // CREATE asks search permission on the directory before it looks
        // at the name, and the export only of a name that is free, as nfsd
        // does (`nfsd3_create_file`: `NFSD_MAY_EXEC`, then
        // `NFSD_MAY_CREATE`): so the owner of `dir` (0700) is refused by
        // the export, and a stranger, who may not search it, by the
        // permission. A name that is taken is no file to make: GUARDED
        // answers that it exists, whatever the export.
        let create = made(&dir).put(0u32).attributes(Some(0o644), None);
        assert_eq!(answered(&router, 8, &create, &callers[0]).await, ROFS);
        assert_eq!(answered(&router, 8, &create, &callers[1]).await, ACCES);
        let guarded = named(&dir, "entry").put(1u32).attributes(Some(0o644), None);
        assert_eq!(answered(&router, 8, &guarded, &callers[0]).await, EXIST);

        // COMMIT of a regular file is served to its owner, read-only
        // export or not.
        let commit = Wire::default().bytes(&file).put(0u64).put(0u32);
        assert_eq!(answered(&router, 21, &commit, &callers[0]).await, OK);

        // And nothing was done.
        assert_eq!(std::fs::read(path("file")).unwrap(), b"content");
        let mut names: Vec<_> = std::fs::read_dir(data.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["dir", "file", "link"]);
        assert!(path("dir/entry").exists() && path("dir/sub").exists());
    }

    /// `std::os::unix::fs::MetadataExt::uid` without the trait import noise.
    trait UidOf {
        fn uid_of(&self) -> u32;
    }
    impl UidOf for std::fs::Metadata {
        fn uid_of(&self) -> u32 {
            std::os::unix::fs::MetadataExt::uid(self)
        }
    }
}
