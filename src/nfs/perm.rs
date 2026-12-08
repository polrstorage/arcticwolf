//! The permission rules NFSv3 has of its own (RFC 1813 §4.4).
//!
//! The rules every gate asks (the classes of a mode, the superuser, the
//! owner override, READ's execute permission, what ACCESS grants) are the
//! FSAL's, protocol-neutral, in [`crate::fsal::access`]: a gate is a
//! [`crate::fsal::Gate`], judged there, on what a GETATTR read
//! (`super::access_check`) or in the backend's own trip
//! (`Filesystem::read_checked` and the rest). What stays here is NFSv3's:
//! the status an object of another kind is answered ([`of_kind`]),
//! SETATTR's whole decision, which takes an NFSv3 guard
//! ([`check_setattr`]), and the set-gid bit a caller may give.
//!
//! This is check-then-act where the gate and the act are two calls: a
//! concurrent chmod between the check and the backend call is not caught,
//! except by the creating procedures, where the kernel checks the caller
//! again as the object is made, and by the procedures whose backend call
//! judges the gate on the object it acts on, in one trip.

use crate::fsal::access::{Identity, Subject, io_allows};
use crate::fsal::{FileAttributes, FileType, Requires, SetAttributes, SetTime};
use crate::protocol::v3::nfs::{nfsstat3, nfstime3};

use super::error::status_for_kind;

pub use crate::fsal::access::{EXEC, READ, WRITE};
/// What adding or removing an entry takes: write and search on the directory.
pub const MODIFY_ENTRIES: u32 = WRITE | EXEC;

/// Whether the object described by `attrs` is of the kind `kind`, and
/// when it is not, the status that says so: `NFS3ERR_NOTDIR` where a
/// directory is required; where a regular file is, `NFS3ERR_ISDIR` for a
/// directory and `NFS3ERR_INVAL` for anything else. [`Requires::check`]
/// holds the whole table and its basis.
pub fn of_kind(attrs: &FileAttributes, kind: Requires) -> Result<(), nfsstat3> {
    kind.check(attrs.ftype).map_err(status_for_kind)
}

/// Whether `who` may set `wanted` on the object described by `attrs`, and
/// whether the object is still as the client saw it: the whole decision
/// of a SETATTR, and what is then to be set (`wanted`, its mode without a
/// set-gid bit `who` may not give: [`keep_setgid`]). The statuses come in
/// the order nfsd answers them (`nfsd_setattr` in fs/nfsd/vfs.c:
/// `fh_verify` with what the request needs, then the guard, then
/// `notify_change`, whose `setattr_prepare` is fs/attr.c), all of them
/// before anything is set, where nfsd truncates before `notify_change`
/// (`handle_setattr` says why). RFC 1813 gives the statuses no
/// precedence.
///
/// NFSv3 only as it stands: it takes an NFSv3 guard and answers
/// `nfsstat3`. NFSv4 has no guard in SETATTR (a client sends VERIFY
/// before it in the COMPOUND), and its size change also needs a stateid
/// that lets it write (RFC 8881 18.30.3); the rules on bits and ownership
/// carry over.
///
/// 1. The kind: a size is set on a regular file, and on nothing else:
///    `NFS3ERR_ISDIR` for a directory, `NFS3ERR_INVAL` for anything else,
///    as [`of_kind`] has it. nfsd asks for a regular file when, and only
///    when, a size is set.
/// 2. Write permission, with the owner override of WRITE
///    ([`io_allows`](crate::fsal::access::io_allows)),
///    or `NFS3ERR_ACCES`: for a size (`truncate(2)` needs it), and for
///    times set to the server's time when none is set to the client's.
///    nfsd asks `NFSD_MAY_WRITE | NFSD_MAY_OWNER_OVERRIDE` for both; the
///    second is the rule of `utimes(2)` with no times, which is how a
///    client's `touch` arrives (fs/attr.c `may_setattr`, `ATTR_TOUCH`: "we
///    need to check for write permission"). So `touch` of a file anyone
///    may write works for anyone, and a squashed root is anyone.
/// 3. The guard, when the request has one: the object's ctime has to be
///    `guard`, or nothing is set and the answer is `NFS3ERR_NOT_SYNC` (RFC
///    1813 3.3.2). Compared as nfsd compares it: the seconds as 32 bits,
///    and the nanoseconds.
///    Then a size larger than a file can be: `NFS3ERR_FBIG`.
/// 4. Ownership, or `NFS3ERR_PERM`, which is what `notify_change` answers
///    (EPERM) and nfsd passes on; the superuser, as the export's squash
///    leaves it, may do all of it (nfsd keeps `CAP_FOWNER` and
///    `CAP_CHOWN` for uid 0 alone, fs/nfsd/auth.c):
///    - a mode, a uid or a gid takes the owner (`setattr_prepare`);
///    - a uid that changes takes the superuser (`chown_ok`,
///      `_POSIX_CHOWN_RESTRICTED`);
///    - a gid that changes takes a group the owner is in (`chgrp_ok`);
///    - a time set to the client's takes the owner: "Check for setting
///      the inode time" (`ATTR_TIMES_SET`), and nfsd leaves
///      `NFSD_MAY_WRITE` out then so that the answer is EPERM, not EACCES.
pub fn check_setattr(
    attrs: &FileAttributes,
    who: &Identity,
    wanted: &SetAttributes,
    guard: Option<&nfstime3>,
) -> Result<SetAttributes, nfsstat3> {
    let SetAttributes {
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
    } = *wanted;
    if size.is_some() {
        of_kind(attrs, Requires::RegularFile)?;
    }
    let client_time = atime.is_client_time() || mtime.is_client_time();
    let server_time = atime == SetTime::ServerTime || mtime == SetTime::ServerTime;
    let needs_write = size.is_some() || (server_time && !client_time);
    if needs_write && !io_allows(&Subject::from(attrs), who, WRITE) {
        return Err(nfsstat3::NFS3ERR_ACCES);
    }
    if let Some(guard) = guard
        && (guard.seconds != attrs.ctime.seconds as u32 || guard.nseconds != attrs.ctime.nseconds)
    {
        return Err(nfsstat3::NFS3ERR_NOT_SYNC);
    }
    // A size `off_t` cannot hold, which nfsd asks right after the guard
    // ("if (iap->ia_size < 0) return -EFBIG", the first thing
    // `__nfsd_setattr` does): `limits::MAX_FILE_SIZE`, i64::MAX, the
    // largest file size, which FSINFO advertises and WRITE enforces.
    if size.is_some_and(|size| size > crate::limits::MAX_FILE_SIZE) {
        return Err(nfsstat3::NFS3ERR_FBIG);
    }
    let set = SetAttributes {
        mode: mode_to_set(attrs, who, wanted),
        ..*wanted
    };
    if who.is_superuser() {
        return Ok(set);
    }
    let owner = attrs.uid == who.uid;
    if (mode.is_some() || uid.is_some() || gid.is_some() || client_time) && !owner {
        return Err(nfsstat3::NFS3ERR_PERM);
    }
    if let Some(uid) = uid
        && uid != attrs.uid
    {
        return Err(nfsstat3::NFS3ERR_PERM);
    }
    if let Some(gid) = gid
        && gid != attrs.gid
        && !who.in_group(gid)
    {
        return Err(nfsstat3::NFS3ERR_PERM);
    }
    Ok(set)
}

// The set-gid bit a caller may give
//
// Linux gives an object the set-gid bit of a mode only from a caller in
// the group the object has, or with CAP_FSETID; from anyone else it drops
// the bit and sets the rest of the mode. "In the group" is the caller's
// fsgid or one of its supplementary groups (`in_group_or_capable`,
// fs/inode.c; `in_group_p`, kernel/groups.c). Two places ask:
//
// - a change of mode, of any object, directories included: "Also check
//   the setgid bit!" (`setattr_prepare`, fs/attr.c), against the group
//   the same request gives the object, or the one it has;
// - a new object that is not a directory, made group-executable and
//   set-gid in a set-gid directory, whose group it takes:
//   `mode_strip_sgid` (fs/inode.c, through `vfs_prepare_mode` in
//   fs/namei.c for `vfs_create` and `vfs_mknod`). In any other directory
//   the new object takes the caller's own group, so the caller is in it.
//   A new directory never takes the set-gid bit it is asked for:
//   `vfs_mkdir` masks it off and `inode_init_owner` gives it the parent's.
//
// nfsd has both from the kernel: it acts as the caller, its fsgid and
// supplementary groups the credential's, and with CAP_FSETID dropped for
// anyone but uid 0 (`nfsd_setuser`, fs/nfsd/auth.c). This server changes
// a mode as root, which the kernel lets keep the bit, so the rule is
// asked here, of the caller as the export's squash leaves it: the
// superuser keeps the bit, as nfsd's uid 0 does with its CAP_FSETID. A
// new object it makes as the caller (`crate::fsal::Caller`), so there the
// kernel applies the second rule itself; `mode_for_new` asks it as well,
// to the same answer, and is kept until the first is the kernel's too.

/// The set-gid bit of `mode`.
const SETGID: u32 = 0o2000;

/// Whether `who` may give an object of group `gid` the set-gid bit.
fn may_set_gid(who: &Identity, gid: u32) -> bool {
    who.is_superuser() || who.in_group(gid)
}

/// `mode`, as `who` may set it on an object whose group is to be `gid`:
/// without the set-gid bit when `who` is outside that group.
fn keep_setgid(mode: u32, who: &Identity, gid: u32) -> u32 {
    if may_set_gid(who, gid) {
        mode
    } else {
        mode & !SETGID
    }
}

/// The mode a SETATTR of `wanted` by `who` sets on the object `attrs`
/// describes, the set-gid bit as Linux leaves it:
///
/// - with a mode in the request, the bit is dropped from it when `who` is
///   outside the group the object is to have (`setattr_prepare`);
/// - with an owner or a group and no mode, on anything but a directory,
///   the bit the object has is dropped when `who` is outside the group
///   the object has now: `nfsd_sanitize_attrs` asks for
///   `setattr_should_drop_sgid` (fs/attr.c), which drops it from a
///   group-executable object always, and from any other one for a caller
///   neither in its group nor with CAP_FSETID; `notify_change` then takes
///   it away (`ATTR_KILL_SGID`). The daemon's own chown, as root, drops it
///   from a group-executable object and keeps it on the rest, so for
///   those this sets the mode the object has, less the bit, before the
///   chown. The set-uid bit the chown drops itself (`ATTR_KILL_SUID`,
///   `chown_common` in fs/open.c, for nfsd and for the daemon alike).
fn mode_to_set(attrs: &FileAttributes, who: &Identity, wanted: &SetAttributes) -> Option<u32> {
    match wanted.mode {
        Some(mode) => Some(keep_setgid(mode, who, wanted.gid.unwrap_or(attrs.gid))),
        // A mode only when the bit is to go: an object without it, or a
        // caller who may keep it, gives back the mode the object has.
        None if (wanted.uid.is_some() || wanted.gid.is_some())
            && attrs.ftype != FileType::Directory =>
        {
            Some(keep_setgid(attrs.mode, who, attrs.gid)).filter(|mode| *mode != attrs.mode)
        }
        None => None,
    }
}

/// The mode `who` makes an object with, when it asks for `mode` in the
/// directory described by `dir`: without the set-gid bit when the mode is
/// group-executable and set-gid, the directory set-gid (so the object
/// takes its group), and `who` outside that group (`mode_strip_sgid`).
/// For a directory the kernel drops the bit itself, whatever this gives.
pub fn mode_for_new(mode: u32, who: &Identity, dir: &FileAttributes) -> u32 {
    // `S_ISGID | S_IXGRP`.
    const SETGID_EXECUTABLE: u32 = 0o2010;
    if mode & SETGID_EXECUTABLE == SETGID_EXECUTABLE && dir.mode & SETGID != 0 {
        keep_setgid(mode, who, dir.gid)
    } else {
        mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::FileTime;

    fn attrs(ftype: FileType, mode: u32, uid: u32, gid: u32) -> FileAttributes {
        let t = FileTime {
            seconds: 0,
            nseconds: 0,
        };
        FileAttributes {
            ftype,
            mode,
            nlink: 1,
            uid,
            gid,
            size: 0,
            used: 0,
            rdev: (0, 0),
            fsid: crate::fsal::Fsid { major: 0, minor: 0 },
            fileid: 1,
            atime: t,
            mtime: t,
            ctime: t,
        }
    }

    fn who(uid: u32, gid: u32, gids: &[u32]) -> Identity {
        Identity::new(uid, gid, gids.iter().copied())
    }

    /// A size up to `limits::MAX_FILE_SIZE` passes; one past it is FBIG.
    #[test]
    fn a_size_past_the_largest_file_is_fbig() {
        let f = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let size = |size| SetAttributes {
            size: Some(size),
            ..Default::default()
        };
        let owner = who(1000, 100, &[]);
        let largest = crate::limits::MAX_FILE_SIZE;
        assert!(check_setattr(&f, &owner, &size(largest), None).is_ok());
        assert_eq!(
            check_setattr(&f, &owner, &size(largest + 1), None),
            Err(nfsstat3::NFS3ERR_FBIG)
        );
    }

    #[test]
    fn another_kind_of_object_has_its_status() {
        let dir = attrs(FileType::Directory, 0o755, 1000, 100);
        let file = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let link = attrs(FileType::SymbolicLink, 0o777, 1000, 100);
        let fifo = attrs(FileType::NamedPipe, 0o666, 1000, 100);

        assert_eq!(of_kind(&dir, Requires::Directory), Ok(()));
        for other in [&file, &link, &fifo] {
            assert_eq!(
                of_kind(other, Requires::Directory),
                Err(nfsstat3::NFS3ERR_NOTDIR)
            );
        }

        assert_eq!(of_kind(&file, Requires::RegularFile), Ok(()));
        assert_eq!(
            of_kind(&dir, Requires::RegularFile),
            Err(nfsstat3::NFS3ERR_ISDIR)
        );
        for other in [&link, &fifo] {
            assert_eq!(
                of_kind(other, Requires::RegularFile),
                Err(nfsstat3::NFS3ERR_INVAL)
            );
        }

        // What LINK takes: the link itself gets the second name.
        assert_eq!(of_kind(&link, Requires::NotDirectory), Ok(()));
        assert_eq!(
            of_kind(&dir, Requires::NotDirectory),
            Err(nfsstat3::NFS3ERR_ISDIR)
        );
    }

    /// Whether `check_setattr` lets the request through, whatever it sets.
    fn allowed(
        attrs: &FileAttributes,
        who: &Identity,
        wanted: &SetAttributes,
        guard: Option<&nfstime3>,
    ) -> Result<(), nfsstat3> {
        check_setattr(attrs, who, wanted, guard).map(|_| ())
    }

    /// The mode a SETATTR of `mode` by `who`, and of `gid` too when it is
    /// given, sets on a file of 1000:4321.
    fn mode_set(mode: u32, who: &Identity, gid: Option<u32>) -> Option<u32> {
        let file = attrs(FileType::RegularFile, 0o755, 1000, 4321);
        let wanted = SetAttributes {
            mode: Some(mode),
            gid,
            ..Default::default()
        };
        check_setattr(&file, who, &wanted, None).unwrap().mode
    }

    /// A mode set by a caller outside the group the object is to have
    /// loses its set-gid bit and keeps the rest (`setattr_prepare`, "Also
    /// check the setgid bit!"); one in the group, by its primary or a
    /// supplementary gid, keeps it, as does the superuser. The group is
    /// the one the same request gives, if it gives one.
    #[test]
    fn a_setgid_bit_is_set_only_by_a_member_of_the_group() {
        let outsider = who(1000, 1000, &[]);
        assert_eq!(mode_set(0o2755, &outsider, None), Some(0o0755));
        assert_eq!(mode_set(0o6755, &outsider, None), Some(0o4755));
        assert_eq!(mode_set(0o1755, &outsider, None), Some(0o1755));
        assert_eq!(mode_set(0o2755, &who(1000, 4321, &[]), None), Some(0o2755));
        assert_eq!(
            mode_set(0o2755, &who(1000, 1000, &[4321]), None),
            Some(0o2755)
        );
        assert_eq!(mode_set(0o2755, &who(0, 0, &[]), None), Some(0o2755));
        // Moved to the caller's own group in the same request: kept.
        assert_eq!(mode_set(0o2755, &outsider, Some(1000)), Some(0o2755));
        // A directory is held to it too.
        let dir = attrs(FileType::Directory, 0o755, 1000, 4321);
        let wanted = SetAttributes {
            mode: Some(0o2775),
            ..Default::default()
        };
        assert_eq!(
            check_setattr(&dir, &outsider, &wanted, None).unwrap().mode,
            Some(0o0775)
        );
        // Nothing else is touched.
        let times = SetAttributes {
            mtime: SetTime::ServerTime,
            ..Default::default()
        };
        let file = attrs(FileType::RegularFile, 0o755, 1000, 4321);
        assert_eq!(check_setattr(&file, &outsider, &times, None), Ok(times));
    }

    /// A new object asked to be group-executable and set-gid, in a set-gid
    /// directory, loses the set-gid bit when its caller is outside the
    /// directory's group (`mode_strip_sgid`); in any other case it keeps
    /// the mode asked for.
    #[test]
    fn a_new_object_takes_a_setgid_bit_only_from_a_member_of_the_group() {
        let outsider = who(2000, 2000, &[]);
        let setgid_dir = attrs(FileType::Directory, 0o2777, 0, 4321);
        let plain_dir = attrs(FileType::Directory, 0o777, 0, 4321);
        assert_eq!(mode_for_new(0o2755, &outsider, &setgid_dir), 0o0755);
        assert_eq!(mode_for_new(0o6711, &outsider, &setgid_dir), 0o4711);
        // Not group-executable, or not set-gid: kept as asked.
        assert_eq!(mode_for_new(0o2745, &outsider, &setgid_dir), 0o2745);
        assert_eq!(mode_for_new(0o0755, &outsider, &setgid_dir), 0o0755);
        // A directory that is not set-gid gives the caller's own group.
        assert_eq!(mode_for_new(0o2755, &outsider, &plain_dir), 0o2755);
        // A member, by a supplementary gid, and the superuser keep it.
        let member = who(2000, 2000, &[4321]);
        assert_eq!(mode_for_new(0o2755, &member, &setgid_dir), 0o2755);
        assert_eq!(mode_for_new(0o2755, &who(0, 0, &[]), &setgid_dir), 0o2755);
    }

    /// What a SETATTR sets: a mode, a uid, a gid, a size, and no time.
    fn set(mode: bool, uid: Option<u32>, gid: Option<u32>, size: bool) -> SetAttributes {
        SetAttributes {
            mode: mode.then_some(0o600),
            uid,
            gid,
            size: size.then_some(0),
            ..Default::default()
        }
    }

    /// A SETATTR of the two times alone.
    fn times(atime: SetTime, mtime: SetTime) -> SetAttributes {
        SetAttributes {
            atime,
            mtime,
            ..Default::default()
        }
    }

    const CLIENT: SetTime = SetTime::ClientTime(FileTime {
        seconds: 7,
        nseconds: 8,
    });
    const SERVER: SetTime = SetTime::ServerTime;
    const KEEP: SetTime = SetTime::Keep;

    #[test]
    fn a_size_is_set_on_a_regular_file_only() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);
        let dir = attrs(FileType::Directory, 0o755, 1000, 100);
        let link = attrs(FileType::SymbolicLink, 0o777, 1000, 100);
        let fifo = attrs(FileType::NamedPipe, 0o666, 1000, 100);

        assert_eq!(
            allowed(&dir, &owner, &set(false, None, None, true), None),
            Err(nfsstat3::NFS3ERR_ISDIR)
        );
        for other in [&link, &fifo] {
            assert_eq!(
                allowed(other, &owner, &set(false, None, None, true), None),
                Err(nfsstat3::NFS3ERR_INVAL)
            );
        }
        // The kind comes before the ownership a mode change would need.
        assert_eq!(
            allowed(&dir, &stranger, &set(true, None, None, true), None),
            Err(nfsstat3::NFS3ERR_ISDIR)
        );
        // Without a size any object will do.
        for any in [&dir, &link, &fifo] {
            assert_eq!(
                allowed(any, &owner, &set(true, None, None, false), None),
                Ok(())
            );
        }
    }

    #[test]
    fn setattr_rules() {
        let f = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let owner = who(1000, 100, &[200]);
        let other = who(2000, 100, &[]);
        let root = who(0, 0, &[]);
        let check = |who: &Identity, wanted: SetAttributes| allowed(&f, who, &wanted, None);

        assert_eq!(check(&owner, set(true, None, None, false)), Ok(()));
        assert_eq!(
            check(&other, set(true, None, None, false)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        // chown is root-only; chown to the current owner is a no-op, and
        // still the owner's alone.
        assert_eq!(
            check(&owner, set(false, Some(2000), None, false)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        assert_eq!(check(&owner, set(false, Some(1000), None, false)), Ok(()));
        assert_eq!(
            check(&other, set(false, Some(1000), None, false)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        assert_eq!(check(&root, set(false, Some(2000), None, false)), Ok(()));
        // chgrp: owner may move to a group they belong to, nothing else.
        assert_eq!(check(&owner, set(false, None, Some(200), false)), Ok(()));
        assert_eq!(check(&owner, set(false, None, Some(100), false)), Ok(()));
        assert_eq!(
            check(&owner, set(false, None, Some(300), false)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        assert_eq!(
            check(&other, set(false, None, Some(100), false)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        assert_eq!(check(&root, set(false, None, Some(300), false)), Ok(()));
        // truncate: write permission, owner override included.
        assert_eq!(
            check(&other, set(false, None, None, true)),
            Err(nfsstat3::NFS3ERR_ACCES)
        );
        let ro_owner = attrs(FileType::RegularFile, 0o444, 1000, 100);
        assert_eq!(
            allowed(&ro_owner, &owner, &set(false, None, None, true), None),
            Ok(())
        );
        let shared = attrs(FileType::RegularFile, 0o666, 1000, 100);
        assert_eq!(
            allowed(&shared, &other, &set(false, None, None, true), None),
            Ok(())
        );
        // Asking nothing is asking nobody's permission.
        assert_eq!(check(&other, SetAttributes::default()), Ok(()));
    }

    /// The server's time: the owner, the superuser, or anyone who may
    /// write the object (`touch`), and `NFS3ERR_ACCES` for anyone else.
    /// A squashed root is anyone.
    #[test]
    fn the_servers_time_takes_write_permission_or_ownership() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);
        let root = who(0, 0, &[]);
        let squashed = who(65534, 65534, &[]);
        let private = attrs(FileType::RegularFile, 0o000, 1000, 100);
        let readable = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let writable = attrs(FileType::RegularFile, 0o666, 1000, 100);
        let roots = attrs(FileType::RegularFile, 0o644, 0, 0);

        for wanted in [
            times(SERVER, SERVER),
            times(SERVER, KEEP),
            times(KEEP, SERVER),
        ] {
            assert_eq!(allowed(&private, &owner, &wanted, None), Ok(()));
            assert_eq!(allowed(&private, &root, &wanted, None), Ok(()));
            assert_eq!(allowed(&writable, &stranger, &wanted, None), Ok(()));
            assert_eq!(
                allowed(&readable, &stranger, &wanted, None),
                Err(nfsstat3::NFS3ERR_ACCES),
                "{wanted:?}"
            );
            assert_eq!(
                allowed(&roots, &squashed, &wanted, None),
                Err(nfsstat3::NFS3ERR_ACCES),
                "{wanted:?}"
            );
        }
    }

    /// A time of the client's: the owner or the superuser, and
    /// `NFS3ERR_PERM` for anyone else, write permission or not. With it,
    /// a server time asks no write permission of its own.
    #[test]
    fn a_time_of_the_clients_takes_ownership() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);
        let root = who(0, 0, &[]);
        let private = attrs(FileType::RegularFile, 0o000, 1000, 100);
        let readable = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let writable = attrs(FileType::RegularFile, 0o666, 1000, 100);

        for wanted in [
            times(CLIENT, CLIENT),
            times(CLIENT, KEEP),
            times(KEEP, CLIENT),
            times(CLIENT, SERVER),
            times(SERVER, CLIENT),
        ] {
            assert_eq!(allowed(&private, &owner, &wanted, None), Ok(()));
            assert_eq!(allowed(&private, &root, &wanted, None), Ok(()));
            for object in [&readable, &writable] {
                assert_eq!(
                    allowed(object, &stranger, &wanted, None),
                    Err(nfsstat3::NFS3ERR_PERM),
                    "{wanted:?}"
                );
            }
        }
        // A size still asks write permission, first.
        let with_size = SetAttributes {
            size: Some(0),
            ..times(CLIENT, KEEP)
        };
        assert_eq!(
            allowed(&readable, &stranger, &with_size, None),
            Err(nfsstat3::NFS3ERR_ACCES)
        );
        assert_eq!(
            allowed(&writable, &stranger, &with_size, None),
            Err(nfsstat3::NFS3ERR_PERM)
        );
    }

    /// The guard holds when the ctime is the one given: its seconds as 32
    /// bits, and its nanoseconds.
    #[test]
    fn the_guard_compares_the_ctime() {
        let owner = who(1000, 100, &[]);
        let mut file = attrs(FileType::RegularFile, 0o644, 1000, 100);
        file.ctime = FileTime {
            seconds: (1 << 32) + 5,
            nseconds: 6,
        };
        let guard = |seconds, nseconds| nfstime3 { seconds, nseconds };
        let wanted = set(true, None, None, false);

        assert_eq!(allowed(&file, &owner, &wanted, Some(&guard(5, 6))), Ok(()));
        for other in [guard(4, 6), guard(5, 7), guard(6, 6), guard(5, 5)] {
            assert_eq!(
                allowed(&file, &owner, &wanted, Some(&other)),
                Err(nfsstat3::NFS3ERR_NOT_SYNC),
                "{other:?}"
            );
        }
    }

    /// nfsd's order: the kind, then write permission, then the guard, then
    /// ownership.
    #[test]
    fn the_guard_comes_after_write_permission_and_before_ownership() {
        let stranger = who(2000, 200, &[]);
        let dir = attrs(FileType::Directory, 0o755, 1000, 100);
        let file = attrs(FileType::RegularFile, 0o644, 1000, 100);
        let stale = nfstime3 {
            seconds: 9,
            nseconds: 9,
        };
        let held = nfstime3 {
            seconds: 0,
            nseconds: 0,
        };
        let size = set(true, None, None, true);
        let mode = set(true, None, None, false);

        assert_eq!(
            allowed(&dir, &stranger, &size, Some(&stale)),
            Err(nfsstat3::NFS3ERR_ISDIR)
        );
        assert_eq!(
            allowed(&file, &stranger, &size, Some(&stale)),
            Err(nfsstat3::NFS3ERR_ACCES)
        );
        assert_eq!(
            allowed(&file, &stranger, &mode, Some(&stale)),
            Err(nfsstat3::NFS3ERR_NOT_SYNC)
        );
        assert_eq!(
            allowed(&file, &stranger, &mode, Some(&held)),
            Err(nfsstat3::NFS3ERR_PERM)
        );
        // The superuser, too, is held to the guard.
        assert_eq!(
            allowed(&file, &who(0, 0, &[]), &mode, Some(&stale)),
            Err(nfsstat3::NFS3ERR_NOT_SYNC)
        );
    }
}
