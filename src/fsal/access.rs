// Who asks, and what a request requires of the object it acts on
//
// The permission decision, as data: who asks ([`Identity`], once the
// export's squash policy is applied), the kind of object the request is
// for, whether the export refuses it as a change, and the permission it
// needs ([`Want`]). A [`Gate`] is judged on the attributes of the object
// ([`Gate::judge`]), and the rules it is judged by are here and nowhere
// else: the NFSv3 gates (`crate::nfs::access_check`) judge one on what a
// GETATTR read, and a backend's checked calls judge one on what they read
// in the same trip as their operation (`Filesystem::read_checked` and the
// rest), so that a request's check and its act are one look at the object.
//
// Nothing here is of a protocol: a front end makes a `Gate` from what it
// was sent and maps a [`Refused`] to its own status. NFSv3 maps the kind
// to NFS3ERR_NOTDIR, NFS3ERR_ISDIR or NFS3ERR_INVAL, the export to
// NFS3ERR_ROFS, the permission to NFS3ERR_ACCES; NFSv4 has its own of
// each (NFS4ERR_NOTDIR, NFS4ERR_ISDIR, NFS4ERR_SYMLINK or NFS4ERR_INVAL,
// NFS4ERR_ROFS, NFS4ERR_ACCESS), and a refusal of the kind carries the
// type found, so that NFSv4 can tell a symbolic link (NFS4ERR_SYMLINK)
// from anything else (NFS4ERR_INVAL). Its ACCESS asks the same six bits
// NFSv3's does, by the same values (RFC 8881 18.1.3, RFC 1813 3.3.4),
// which [`granted`] answers. Its READ and WRITE ask what NFSv3's do
// ([`Want::Read`], [`Want::Io`] for write), on every call, under a
// stateid too: "The OPEN operation (Section 18.16.4) does not impose any
// requirement that I/O operations on an open file have the same
// credentials as the OPEN itself ... and so it requires the server's
// READ and WRITE operations to perform appropriate access checking"
// (RFC 8881 13.9.2.3; 18.16.4 says the same), as nfsd checks them with
// the owner override (`nfs4_check_file`, fs/nfsd/nfs4state.c). A plain
// OPEN asks read (or execute) and write without the override
// (`do_open_permission`, fs/nfsd/nfs4proc.c, which adds the override
// only for a file the OPEN created and for a delegation's claim): [`Want`]
// has no variant for it yet, and gets one with OPEN.
//
// These reproduce `generic_permission()` (fs/namei.c, v6.8 and v7.0): the
// owner by the owner bits, then the object's access ACL where it has one
// ([`Acl`], read as the kernel reads it: [`Subject::of`]), then group or
// other by the mode, supplementary groups, the superuser's bypass from
// the mode alone. The server makes its calls as itself but for the
// creating ones and the local backend's rename (`crate::fsal::Caller`),
// so the kernel does not ask them; a test compares this copy of the rule
// with the kernel's own answer (`as_caller`'s tests).

use std::io;

use super::{FileAttributes, FileTime, FileType, Requires, SetAttributes, SetTime};

/// Permission bits in the low octal digit, as `access(2)` uses them.
pub const READ: u32 = 0o4;
pub const WRITE: u32 = 0o2;
pub const EXEC: u32 = 0o1;

// What ACCESS can ask, by the values NFSv3's ACCESS3 (RFC 1813 3.3.4) and
// NFSv4's ACCESS4 (RFC 8881 18.1.3) both give them.
pub const ACCESS_READ: u32 = 0x0001;
pub const ACCESS_LOOKUP: u32 = 0x0002;
pub const ACCESS_MODIFY: u32 = 0x0004;
pub const ACCESS_EXTEND: u32 = 0x0008;
pub const ACCESS_DELETE: u32 = 0x0010;
pub const ACCESS_EXECUTE: u32 = 0x0020;

/// The most supplementary groups held in place, with no allocation:
/// AUTH_SYS sends no more (RFC 5531 Appendix A). More (a server-side
/// lookup of an NFSv4 principal's groups) are held on the heap.
const IN_PLACE: usize = 16;

/// The supplementary groups of an [`Identity`].
#[derive(Clone, Debug)]
pub struct Groups(Held);

#[derive(Clone, Debug)]
enum Held {
    InPlace { count: u8, ids: [u32; IN_PLACE] },
    Heap(Vec<u32>),
}

impl Groups {
    /// No group.
    pub const NONE: Groups = Groups(Held::InPlace {
        count: 0,
        ids: [0; IN_PLACE],
    });

    /// The groups `ids` gives, in its order: in place when they are no
    /// more than AUTH_SYS sends, so that a request makes no allocation for
    /// its caller's groups.
    pub fn of(ids: impl IntoIterator<Item = u32>) -> Groups {
        let mut held = [0; IN_PLACE];
        let mut count = 0;
        let mut ids = ids.into_iter();
        for id in ids.by_ref() {
            match held.get_mut(count) {
                Some(slot) => {
                    *slot = id;
                    count += 1;
                }
                None => {
                    let mut all: Vec<u32> = held.to_vec();
                    all.push(id);
                    all.extend(ids);
                    return Groups(Held::Heap(all));
                }
            }
        }
        Groups(Held::InPlace {
            count: count as u8,
            ids: held,
        })
    }

    /// The groups, in their order.
    pub fn as_slice(&self) -> &[u32] {
        match &self.0 {
            Held::InPlace { count, ids } => ids.get(..usize::from(*count)).unwrap_or(&[]),
            Held::Heap(ids) => ids,
        }
    }
}

impl PartialEq for Groups {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Groups {}

/// Who asks: a caller's uid, gid and supplementary groups, as the export's
/// squash policy leaves them (for NFSv3, `crate::nfs::access_check::identity_for`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Groups,
}

impl Identity {
    /// The caller whose ids these are.
    pub fn new(uid: u32, gid: u32, groups: impl IntoIterator<Item = u32>) -> Self {
        Identity {
            uid,
            gid,
            groups: Groups::of(groups),
        }
    }

    pub fn is_superuser(&self) -> bool {
        self.uid == 0
    }

    /// Whether `gid` is the primary group or one of the supplementary ones.
    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.as_slice().contains(&gid)
    }

    /// Whether this caller holds every one of the bits `want` (of
    /// [`READ`], [`WRITE`], [`EXEC`]) on `on`, before the superuser's
    /// bypass: `acl_permission_check` (fs/namei.c), in its order.
    ///
    /// 1. The owner: the owner bits, and the ACL is never looked at.
    /// 2. The ACL, only where the mode's group bits are not all zero (with
    ///    an ACL they are its mask): [`Acl::permits`]. With the group bits
    ///    all zero a named user or group falls through to 3.
    /// 3. No ACL: the group bits for a member of the object's group, the
    ///    other bits for anyone else.
    ///
    /// A subject whose ACL was not read where step 2 needs it (made for
    /// another caller, or a request that asked nothing) grants nothing by
    /// it: refused, never let in on the mode alone.
    fn holds(&self, on: &Subject, want: u32) -> bool {
        let (object, want) = (&on.object, want & 0o7);
        let mode = object.mode;
        if object.uid == self.uid {
            return (mode >> 6) & want == want;
        }
        if mode & 0o070 != 0 {
            match &on.acl {
                Seen::Read(acl) => return acl.permits(self, object, want),
                Seen::NotRead => return false,
                Seen::None => {}
            }
        }
        let bits = if self.in_group(object.gid) {
            mode >> 3
        } else {
            mode
        };
        bits & want == want
    }
}

/// What of an object the rules read that ask no permission (the set-gid
/// bit of a new object, the sticky rule): its type, its mode, its owner
/// and its group. A backend has them from the one `fstat` it opened the
/// object with; a front end, from the attributes it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object {
    pub ftype: FileType,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl From<&FileAttributes> for Object {
    fn from(attrs: &FileAttributes) -> Self {
        Object {
            ftype: attrs.ftype,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
        }
    }
}

/// The tag of an entry of an ACL (include/uapi/linux/posix_acl.h), with
/// the id a named entry carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    UserObj,
    User(u32),
    GroupObj,
    Group(u32),
    Mask,
    Other,
}

/// An object's access ACL, its entries in their order: the kernel judges
/// them in that order (`posix_acl_permission`, fs/posix_acl.c), and the
/// value of `system.posix_acl_access` gives them in it. Each entry is a
/// tag and its permission bits ([`READ`], [`WRITE`], [`EXEC`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl(Vec<(Tag, u32)>);

/// A value of `system.posix_acl_access` that is no ACL the kernel would
/// hold: what [`Acl::from_xattr`] refuses, and why. Its own type, never an
/// OS error, so that nothing can take it for "no ACL", which only the
/// system call's ENODATA and EOPNOTSUPP mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadAcl(&'static str);

impl std::fmt::Display for BadAcl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "an access ACL the kernel would not hold: {}", self.0)
    }
}

impl std::error::Error for BadAcl {}

impl Acl {
    /// The ACL `value` holds, read as `posix_acl_from_xattr` reads it
    /// (fs/posix_acl.c; the layout is include/uapi/linux/posix_acl_xattr.h,
    /// little-endian): a version word, 2, then 8-byte entries (tag,
    /// permission, id). `Ok(None)` for a version and no entry, which the
    /// kernel takes for no ACL. Refused, as the kernel refuses it: a value
    /// too short, of another version, not a whole number of entries, or
    /// with a tag it does not know; and, as `posix_acl_valid` refuses
    /// what is stored, permission bits beyond `rwx`, entries out of their
    /// order (the owner, named users, the group, named groups, the mask,
    /// other), one of the four required ones missing or twice, or named
    /// entries and no mask.
    pub fn from_xattr(value: &[u8]) -> Result<Option<Acl>, BadAcl> {
        let word = |at: usize, size: usize| -> Result<u32, BadAcl> {
            let bytes = value.get(at..at + size).ok_or(BadAcl("cut short"))?;
            Ok(bytes
                .iter()
                .rev()
                .fold(0u32, |word, byte| (word << 8) | u32::from(*byte)))
        };
        if word(0, 4)? != 2 {
            return Err(BadAcl("not version 2"));
        }
        let entries = value.len() - 4;
        if !entries.is_multiple_of(8) {
            return Err(BadAcl("not a whole number of entries"));
        }
        if entries == 0 {
            return Ok(None);
        }
        let mut acl = Vec::with_capacity(entries / 8);
        for at in (4..value.len()).step_by(8) {
            let id = word(at + 4, 4)?;
            let tag = match word(at, 2)? {
                0x01 => Tag::UserObj,
                0x02 => Tag::User(id),
                0x04 => Tag::GroupObj,
                0x08 => Tag::Group(id),
                0x10 => Tag::Mask,
                0x20 => Tag::Other,
                _ => return Err(BadAcl("a tag the kernel does not know")),
            };
            acl.push((tag, word(at + 2, 2)?));
        }
        Acl::valid(acl).map(Some)
    }

    /// `entries` as an ACL, whatever they are: for a test, and for what
    /// the rule does with one the kernel would not hold.
    pub fn of(entries: impl IntoIterator<Item = (Tag, u32)>) -> Acl {
        Acl(entries.into_iter().collect())
    }

    /// `entries`, if `posix_acl_valid` (fs/posix_acl.c) holds them valid:
    /// each step of its walk, in its order.
    fn valid(entries: Vec<(Tag, u32)>) -> Result<Acl, BadAcl> {
        // Where the walk is: 0 before the owner, 1 among named users, 2
        // among named groups, 3 after the mask, 4 after other.
        let (mut at, mut named) = (0, false);
        for (tag, perm) in &entries {
            if *perm & !0o7 != 0 {
                return Err(BadAcl("permission bits beyond rwx"));
            }
            at = match (tag, at) {
                (Tag::UserObj, 0) => 1,
                (Tag::User(_), 1) | (Tag::Group(_), 2) => {
                    named = true;
                    at
                }
                (Tag::GroupObj, 1) => 2,
                (Tag::Mask, 2) => 3,
                (Tag::Other, 3) => 4,
                (Tag::Other, 2) if !named => 4,
                _ => return Err(BadAcl("entries out of their order, or missing")),
            };
        }
        if at == 4 {
            Ok(Acl(entries))
        } else {
            Err(BadAcl("entries out of their order, or missing"))
        }
    }

    /// Whether `who`, not the owner of `object` (the owner is judged by
    /// the owner bits before an ACL is looked at), holds `want` by this
    /// ACL: `posix_acl_permission` (fs/posix_acl.c, v6.8 and v7.0 alike),
    /// step for step, over the entries in their order.
    ///
    /// - The owner's entry decides for the owner, unmasked.
    /// - A named user's entry decides for that user, through the mask.
    /// - The owning group's entry and the named groups' are asked of each
    ///   group the caller is in: the first whose own bits hold all of
    ///   `want` decides, through the mask (a mask that takes a bit away
    ///   refuses; no other group is asked then). A caller in some such
    ///   group that none of them lets in is refused: other is not asked.
    /// - Other's entry decides for anyone else.
    ///
    /// The mask is the one after the entry; an ACL with none there judges
    /// the entry by its own bits. One with no other entry grants nothing
    /// (the kernel's EIO), as [`Acl::from_xattr`] never gives one.
    fn permits(&self, who: &Identity, object: &Object, want: u32) -> bool {
        let holds = |perm: u32| perm & want == want;
        let masked = |at: usize, perm: u32| {
            let mask = self
                .0
                .iter()
                .skip(at + 1)
                .find_map(|(tag, mask)| (*tag == Tag::Mask).then_some(*mask));
            holds(perm & mask.unwrap_or(0o7))
        };
        let mut found = false;
        for (at, (tag, perm)) in self.0.iter().enumerate() {
            let group = match *tag {
                Tag::UserObj if object.uid == who.uid => return holds(*perm),
                Tag::User(uid) if uid == who.uid => return masked(at, *perm),
                Tag::GroupObj => object.gid,
                Tag::Group(gid) => gid,
                Tag::Other => return !found && holds(*perm),
                Tag::UserObj | Tag::User(_) | Tag::Mask => continue,
            };
            if who.in_group(group) {
                found = true;
                if holds(*perm) {
                    return masked(at, *perm);
                }
            }
        }
        false
    }
}

/// Where an object's access ACL is read from, when [`Subject::of`] reads
/// it.
pub trait AclSource {
    /// The object's access ACL: `Ok(None)` where it has none, which only
    /// the system call's ENODATA (none set) and EOPNOTSUPP (a filesystem
    /// without ACLs, a symbolic link) say. Any other failure, a value
    /// [`Acl::from_xattr`] refuses included, is an error, and the request
    /// that asked fails with it: an ACL that cannot be read is never
    /// judged by the mode alone.
    fn access_acl(&self) -> io::Result<Option<Acl>>;
}

/// The source of a backend whose objects have no ACLs, saying so where it
/// judges.
pub struct NoAcls;

impl AclSource for NoAcls {
    fn access_acl(&self) -> io::Result<Option<Acl>> {
        Ok(None)
    }
}

/// An ACL in hand (or none), as a test gives it.
impl AclSource for Option<Acl> {
    fn access_acl(&self) -> io::Result<Option<Acl>> {
        Ok(self.clone())
    }
}

/// What of the object's ACL a [`Subject`] was made with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// Looked at, and there is none: none set, a filesystem without them,
    /// or an object the kernel reads none of (group bits all zero, a
    /// symbolic link). The mode decides.
    None,
    /// Read.
    Read(Acl),
    /// Not read, as the kernel would not read it for the caller and the
    /// request it was made for: the superuser, the owner, a request that
    /// asks no permission.
    NotRead,
}

/// What a permission is decided by: the object, and its access ACL as
/// far as the kernel would read it for the request the subject was made
/// for. Made only by [`Subject::of`], from the request's [`Gate`], so that
/// a place that judges cannot leave the ACL out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub object: Object,
    acl: Seen,
}

impl Subject {
    /// `object` as `gate`'s caller is judged on it for what `gate` asks:
    /// `acls` is asked for the ACL exactly when the kernel would read it
    /// (`acl_permission_check`, fs/namei.c): a permission is asked (not
    /// [`Want::Nothing`]), the caller is not the superuser (whose bypass
    /// is from the mode alone, `generic_permission`; any ACL that grants
    /// execute shows in the mode's group bits, its mask) nor the owner,
    /// the mode's group bits are not all zero, and the object is no
    /// symbolic link (`vfs_get_acl`: EOPNOTSUPP). The gate itself is
    /// taken, never a caller and a want apart, so that the judgment that
    /// follows is of what the subject was made for.
    pub fn of(object: Object, gate: &Gate, acls: &dyn AclSource) -> io::Result<Subject> {
        let who = &gate.who;
        let acl = if gate.want == Want::Nothing || who.is_superuser() || object.uid == who.uid {
            Seen::NotRead
        } else if object.mode & 0o070 == 0 || object.ftype == FileType::SymbolicLink {
            Seen::None
        } else {
            match acls.access_acl()? {
                Some(acl) => Seen::Read(acl),
                None => Seen::None,
            }
        };
        Ok(Subject { object, acl })
    }

    /// `object` with no ACL: for a test of the rules of the mode.
    #[cfg(test)]
    pub fn mode_only(object: Object) -> Subject {
        Subject {
            object,
            acl: Seen::None,
        }
    }
}

/// Does `who` hold every bit in `want` on `on`?
///
/// uid 0 passes read and write unconditionally; execute still needs at
/// least one x bit on anything that is not a directory, so root cannot
/// "execute" a plain data file.
pub fn allows(on: &Subject, who: &Identity, want: u32) -> bool {
    if who.is_superuser() {
        let object = &on.object;
        if want & EXEC != 0 && object.ftype != FileType::Directory && object.mode & 0o111 == 0 {
            return false;
        }
        return true;
    }
    who.holds(on, want)
}

/// [`allows`] with the owner override RFC 1813 4.4 recommends for READ,
/// WRITE and COMMIT: a client checks permissions at `open(2)` time, so a
/// later `chmod` by the owner must not break I/O on the already-open file.
/// nfsd's `NFSD_MAY_OWNER_OVERRIDE` (fs/nfsd/vfs.c, `nfsd_permission`).
pub fn io_allows(on: &Subject, who: &Identity, want: u32) -> bool {
    on.object.uid == who.uid || allows(on, who, want)
}

/// The permission a request needs on its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// None: the kind of the object and the export are all that is asked
    /// (LINK's file, SETATTR's object, whose rules are its own).
    Nothing,
    /// Every one of these bits ([`allows`]).
    Bits(u32),
    /// Every one of these bits, with the owner override ([`io_allows`]):
    /// WRITE and COMMIT.
    Io(u32),
    /// READ's: read with the owner override, or execute. RFC 1813 4.4:
    /// "the server should allow a client to read a file with execute
    /// permission ... so that it can be executed"; so does nfsd ("Allow
    /// read access to binaries even when mode 111", `nfsd_permission`).
    Read,
}

impl Want {
    /// Whether `who` has this on `on`.
    pub fn allowed(self, on: &Subject, who: &Identity) -> bool {
        match self {
            Want::Nothing => true,
            Want::Bits(want) => allows(on, who, want),
            Want::Io(want) => io_allows(on, who, want),
            Want::Read => io_allows(on, who, READ) || allows(on, who, EXEC),
        }
    }
}

/// Why a [`Gate`] refused, in the order it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The object is not of the kind the request is for: the OS error
    /// kind [`Requires::check`] names (`NotADirectory`, `IsADirectory`,
    /// `InvalidInput`), and the type of the object found, for a protocol
    /// whose status says more than the kind does (NFSv4's NFS4ERR_SYMLINK).
    Kind(std::io::ErrorKind, FileType),
    /// The export refuses the request as a change.
    ReadOnly,
    /// The caller has not the permission the request needs: by a gate or
    /// a rule here, or by the kernel, of a call made as the caller
    /// (`crate::fsal::Caller`), which answered EACCES: NFSv3's
    /// NFS3ERR_ACCES, NFSv4's NFS4ERR_ACCESS, as nfsd answers EACCES.
    Denied,
    /// The sticky rule ([`may_unname`]): in a sticky directory, an entry
    /// that is neither the caller's nor in a directory of the caller's.
    /// What `unlink(2)` and `rename(2)` answer there, EPERM: NFSv3's
    /// NFS3ERR_PERM, NFSv4's NFS4ERR_PERM, as nfsd answers both from
    /// `may_delete` (fs/namei.c).
    Sticky,
    /// The kernel refused a call made as the caller (`crate::fsal::Caller`)
    /// with EPERM: for a rename, `may_delete` of the entry moved or
    /// replaced (fs/namei.c: the sticky rule, an append-only parent, an
    /// append-only or immutable entry); for a making (CREATE, MKDIR,
    /// SYMLINK, MKNOD), an immutable directory (`inode_permission`), a
    /// device without `CAP_MKNOD` (`vfs_mknod`), a filesystem without the
    /// operation, a security module. NFSv3's NFS3ERR_PERM, NFSv4's
    /// NFS4ERR_PERM, as nfsd answers EPERM. Told apart from a failure by
    /// where it comes from, never by the number alone: only the one call
    /// made as the caller can give it.
    NotPermitted,
    /// A change of the mode, the owner, the group or a time to the
    /// client's, which only the object's owner (a group change: an owner
    /// in that group; an owner change: the superuser) may make
    /// ([`may_set`]): what `notify_change` answers, EPERM (fs/attr.c
    /// `setattr_prepare`), NFSv3's NFS3ERR_PERM.
    NotOwner,
    /// A size larger than a file can be ([`may_set`]): EFBIG, NFSv3's
    /// NFS3ERR_FBIG.
    TooLarge,
    /// The object has changed since the caller looked: its ctime is not
    /// the one the caller gave with the change ([`may_set`]'s guard,
    /// NFSv3's `sattrguard3`, answered NFS3ERR_NOT_SYNC).
    ChangedSince,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Kind(kind, _) => write!(f, "Refused an object of another kind: {kind}"),
            Refused::ReadOnly => f.write_str("Refused a change of a read-only export"),
            Refused::Denied => f.write_str("Refused the caller the permission it asked"),
            Refused::Sticky => {
                f.write_str("Refused to take away another's entry of a sticky directory")
            }
            Refused::NotPermitted => f.write_str("Refused by the kernel: not permitted"),
            Refused::NotOwner => f.write_str("Refused a change only the object's owner may make"),
            Refused::TooLarge => f.write_str("Refused a size larger than a file can be"),
            Refused::ChangedSince => {
                f.write_str("Refused a change of an object changed since the caller looked")
            }
        }
    }
}

impl std::error::Error for Refused {}

/// What a request requires before it may act on an object: an object of
/// the kind `kind`, an export that takes it (`read_only` says the export
/// refuses it as a change: a front end works that out from its registry,
/// with no I/O), and the permission `want` for `who`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub kind: Requires,
    pub read_only: bool,
    pub who: Identity,
    pub want: Want,
}

impl Gate {
    /// A gate that asks no permission: who asks does not matter, and is
    /// nobody.
    pub fn without_permission(kind: Requires, read_only: bool) -> Self {
        Gate {
            kind,
            read_only,
            who: Identity::new(u32::MAX, u32::MAX, []),
            want: Want::Nothing,
        }
    }

    /// The first half of CREATE's gate, this being the whole of it (a
    /// directory, an export that takes a change, write and search): the
    /// same kind and caller, search permission alone, and an export that
    /// serves the request whatever it takes. nfsd asks this much of the
    /// directory before it looks the name up, and the rest only of a name
    /// that is free (`nfsd3_create_file`, fs/nfsd/nfs3proc.c: `fh_verify`
    /// with `NFSD_MAY_EXEC`, then with `NFSD_MAY_CREATE`, which is
    /// `NFSD_MAY_EXEC | NFSD_MAY_WRITE`, fs/nfsd/vfs.h).
    pub fn searching(&self) -> Gate {
        Gate {
            kind: self.kind,
            read_only: false,
            who: self.who.clone(),
            want: Want::Bits(EXEC),
        }
    }

    /// The gate of setting the size of a file CREATE UNCHECKED finds at
    /// its name, this being CREATE's gate: a regular file, the same export
    /// and caller, write permission with the owner override. What nfsd
    /// asks of a SETATTR of the size (`nfsd_setattr`, fs/nfsd/vfs.c:
    /// `NFSD_MAY_SATTR | NFSD_MAY_WRITE | NFSD_MAY_OWNER_OVERRIDE`), which
    /// is what its CREATE makes of one (`nfsd_create_setattr`).
    pub fn writing(&self) -> Gate {
        Gate {
            kind: Requires::RegularFile,
            read_only: self.read_only,
            who: self.who.clone(),
            want: Want::Io(WRITE),
        }
    }

    /// Whether the request may act on the object `on` describes. Asked in
    /// the order of Linux nfsd, which RFC 1813 leaves open: the kind of the
    /// object, then the read-only export, then the caller's permission.
    /// `__fh_verify` (fs/nfsd/nfsfh.c) runs `nfsd_mode_check` before
    /// `nfsd_permission`, and `nfsd_permission` (fs/nfsd/vfs.c) answers
    /// `nfserr_rofs` before it looks at a mode bit. So what is wrong with
    /// the request whatever the export allows, and whoever asks, is said
    /// first.
    pub fn judge(&self, on: &Subject) -> Result<(), Refused> {
        let ftype = on.object.ftype;
        self.kind
            .check(ftype)
            .map_err(|kind| Refused::Kind(kind, ftype))?;
        if self.read_only {
            return Err(Refused::ReadOnly);
        }
        if self.want.allowed(on, &self.who) {
            Ok(())
        } else {
            Err(Refused::Denied)
        }
    }
}

/// Whether the sticky rule ([`may_unname`]) has to see the entry: in a
/// sticky directory `dir` (`S_ISVTX`), for a caller who is neither the
/// superuser nor the directory's owner.
pub fn sticky_asks_owner(dir: &Object, who: &Identity) -> bool {
    dir.mode & 0o1000 != 0 && !who.is_superuser() && dir.uid != who.uid
}

/// The sticky rule of REMOVE, RMDIR and RENAME: in a sticky directory
/// `dir`, an entry owned by `entry_owner` may be taken away, or renamed,
/// only by its owner, the directory's owner or the superuser. Linux's
/// `check_sticky` (fs/namei.c, through `may_delete`), which nfsd reaches
/// by `vfs_unlink` and `vfs_rename`; RFC 1813 does not say it. The
/// superuser is the caller as the export's squash leaves it, as the
/// kernel's `CAP_FOWNER`.
pub fn may_unname(dir: &Object, entry_owner: u32, who: &Identity) -> Result<(), Refused> {
    if sticky_asks_owner(dir, who) && entry_owner != who.uid {
        Err(Refused::Sticky)
    } else {
        Ok(())
    }
}

/// What is at the name a RENAME moves its entry to, as
/// [`may_reparent`] judges it: the caller says what it found there, and
/// the rule says what that is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Nothing: the name is free.
    Free,
    /// Something that is no directory.
    NotDirectory,
    /// The directory the entry moved is in: the source's own parent.
    SourceParent,
    /// Another directory.
    Directory,
}

/// Whether [`may_reparent`] has to see the entry moved: for a rename to
/// another parent (`parents_differ`: the two directories are two objects,
/// as the kernel compares inodes) by a caller who is not the superuser,
/// who may write any directory, as the kernel's `CAP_DAC_OVERRIDE` lets
/// it.
pub fn reparent_asks_moved(parents_differ: bool, who: &Identity) -> bool {
    parents_differ && !who.is_superuser()
}

/// Whether [`may_reparent`] has to see what is at the target's name: for
/// the directory `moved`, moved to another parent by a caller who may not
/// write it.
pub fn reparent_asks_target(moved: &Subject, parents_differ: bool, who: &Identity) -> bool {
    reparent_asks_moved(parents_differ, who)
        && moved.object.ftype == FileType::Directory
        && !allows(moved, who, WRITE)
}

/// RENAME of a directory to another parent needs write permission on the
/// directory moved, whose `..` changes: [`Refused::Denied`] otherwise
/// (NFSv3's NFS3ERR_ACCES). This is Linux's rule (fs/namei.c v6.8,
/// `vfs_rename`: "If we are going to change the parent - check write
/// permissions, we'll need to flip '..'", an `inode_permission(source,
/// MAY_WRITE)` when `new_dir != old_dir` and the source is a directory),
/// which nfsd reaches by running `vfs_rename` with the caller's
/// credentials (fs/nfsd/vfs.c, `nfsd_rename`), EACCES becoming
/// `nfserr_acces`. RFC 1813 3.3.14 does not say it.
///
/// `moved` is the entry moved, `parents_differ` whether the two
/// directories are two objects (as the kernel compares inodes; never by
/// the attributes the server reports, `(fsid, fileid)`, which are chosen
/// for the client: two btrfs subvolumes' directories have one inode
/// number), and `target` what is at the target's name, for a directory
/// the caller may not write ([`reparent_asks_target`]); `None` where it
/// was not looked at, which refuses when it is needed. The caller is the
/// identity the export leaves it: an unsquashed root passes, as the
/// kernel's `CAP_DAC_OVERRIDE` does; a squashed one is the anonymous id,
/// which needs the bit like anyone.
///
/// When the kernel asks it: only when the parents differ, only for a
/// directory, and never of the target, which only an exchange
/// (`RENAME_EXCHANGE`, which NFSv3 has not) checks. What nfsd answers
/// first, in its order, and how this rule stands with each:
///
/// - both parents' write and search permission (`fh_verify`), then
///   NFS3ERR_XDEV for two exports (`nfsd_rename`): the two gates, and the
///   router, before this rule;
/// - the source moved into its own subtree, EINVAL, and the target an
///   ancestor of the source, ENOTEMPTY (`lock_rename`'s trap, before
///   `vfs_rename`): telling either needs a walk up the tree, which this
///   rule does not make. The one corner it tells without a walk, a target
///   that is the source's own parent ([`Target::SourceParent`]), is left
///   to the rename's own answer; a deeper ancestor, and the subtree, are
///   refused here, where nfsd answers NFS3ERR_NOTEMPTY and NFS3ERR_INVAL;
/// - `may_delete` of the source and of an existing target: the sticky
///   rule ([`may_unname`], judged before this rule), then EPERM for an
///   append-only parent or an append-only or immutable source or target,
///   which this rule does not read (it refuses there a source the caller
///   may not write), then ENOTDIR for a target that is no directory
///   ([`Target::NotDirectory`]), which it leaves to the rename's own
///   answer.
///
/// What it is, and is not: a rule the server judges before a rename the
/// daemon then makes, for a backend that cannot make it as the caller
/// (`crate::fsal::by_parts::rename`, judged on what a LOOKUP and a
/// GETATTR of each entry found, so a change between them and the rename
/// can still come). The local
/// backend judges none of these rules: it makes the rename as the caller
/// (`crate::fsal::Caller`), and the kernel judges the sticky rule, write
/// permission, ACLs and inode flags at the call, in `vfs_rename`'s order,
/// which is nfsd's.
pub fn may_reparent(
    moved: &Subject,
    parents_differ: bool,
    who: &Identity,
    target: Option<Target>,
) -> Result<(), Refused> {
    if !reparent_asks_target(moved, parents_differ, who) {
        return Ok(());
    }
    // Refused: unless the kernel would answer for the target first.
    match target {
        Some(Target::NotDirectory | Target::SourceParent) => Ok(()),
        Some(Target::Free | Target::Directory) | None => Err(Refused::Denied),
    }
}

/// Whether `who` may set `wanted` on the object `attrs` describes, and
/// whether the object is still as the caller saw it: the whole decision
/// of a change of attributes (NFSv3's SETATTR, and the rest of what a
/// creating procedure was sent, [`rest_on_new`]), and what is then to be
/// set (`wanted`, its mode without a set-gid bit `who` may not give:
/// [`keep_setgid`]). The refusals come in the order nfsd answers them
/// (`nfsd_setattr` in fs/nfsd/vfs.c: `fh_verify` with what the request
/// needs, then the guard, then `notify_change`, whose `setattr_prepare`
/// is fs/attr.c), all of them before anything is set. RFC 1813 gives the
/// statuses no precedence.
///
/// `on` is the object as [`Gate::setting`] of `who` and `wanted` made it,
/// for the write permission of step 2.
///
/// `guard` is the ctime the caller expects the object to have, the
/// seconds compared as 32 bits as nfsd compares NFSv3's `sattrguard3`;
/// `None` for a change that has none (NFSv4 has no guard in SETATTR: a
/// client sends VERIFY before it in the COMPOUND; its size change also
/// needs a stateid that lets it write, RFC 8881 18.30.3, which is not
/// asked here).
///
/// 1. The kind: a size is set on a regular file, and on nothing else
///    ([`Refused::Kind`] of [`Requires::RegularFile`]). nfsd asks for a
///    regular file when, and only when, a size is set.
/// 2. Write permission, with the owner override of WRITE ([`io_allows`]),
///    or [`Refused::Denied`]: for a size (`truncate(2)` needs it), and for
///    times set to the server's time when none is set to the client's.
///    nfsd asks `NFSD_MAY_WRITE | NFSD_MAY_OWNER_OVERRIDE` for both; the
///    second is the rule of `utimes(2)` with no times, which is how a
///    client's `touch` arrives (fs/attr.c `may_setattr`, `ATTR_TOUCH`: "we
///    need to check for write permission"). So `touch` of a file anyone
///    may write works for anyone, and a squashed root is anyone.
/// 3. The guard, when there is one: the object's ctime has to be `guard`,
///    or nothing is set ([`Refused::ChangedSince`]; RFC 1813 3.3.2). Then
///    a size larger than a file can be, `limits::MAX_FILE_SIZE`
///    ([`Refused::TooLarge`]): "if (iap->ia_size < 0) return -EFBIG", the
///    first thing `__nfsd_setattr` does.
/// 4. Ownership, or [`Refused::NotOwner`], which is what `notify_change`
///    answers (EPERM) and nfsd passes on; the superuser, as the export's
///    squash leaves it, may do all of it (nfsd keeps `CAP_FOWNER` and
///    `CAP_CHOWN` for uid 0 alone, fs/nfsd/auth.c):
///    - a mode, a uid or a gid takes the owner (`setattr_prepare`);
///    - a uid that changes takes the superuser (`chown_ok`,
///      `_POSIX_CHOWN_RESTRICTED`);
///    - a gid that changes takes a group the owner is in (`chgrp_ok`);
///    - a time set to the client's takes the owner: "Check for setting
///      the inode time" (`ATTR_TIMES_SET`), and nfsd leaves
///      `NFSD_MAY_WRITE` out then so that the answer is EPERM, not EACCES.
pub fn may_set(
    attrs: &FileAttributes,
    on: &Subject,
    who: &Identity,
    wanted: &SetAttributes,
    guard: Option<FileTime>,
) -> Result<SetAttributes, Refused> {
    let SetAttributes {
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
    } = *wanted;
    if size.is_some() {
        Requires::RegularFile
            .check(attrs.ftype)
            .map_err(|kind| Refused::Kind(kind, attrs.ftype))?;
    }
    let client_time = atime.is_client_time() || mtime.is_client_time();
    if asks_write(wanted) && !io_allows(on, who, WRITE) {
        return Err(Refused::Denied);
    }
    if let Some(guard) = guard
        && (guard.seconds as u32 != attrs.ctime.seconds as u32
            || guard.nseconds != attrs.ctime.nseconds)
    {
        return Err(Refused::ChangedSince);
    }
    if size.is_some_and(|size| size > crate::limits::MAX_FILE_SIZE) {
        return Err(Refused::TooLarge);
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
        return Err(Refused::NotOwner);
    }
    if let Some(uid) = uid
        && uid != attrs.uid
    {
        return Err(Refused::NotOwner);
    }
    if let Some(gid) = gid
        && gid != attrs.gid
        && !who.in_group(gid)
    {
        return Err(Refused::NotOwner);
    }
    Ok(set)
}

/// Whether a change of `wanted` asks write permission (step 2 of
/// [`may_set`]): a size, which `truncate(2)` needs it for, or times set
/// to the server's when none is set to the client's.
fn asks_write(wanted: &SetAttributes) -> bool {
    let client_time = wanted.atime.is_client_time() || wanted.mtime.is_client_time();
    let server_time = wanted.atime == SetTime::ServerTime || wanted.mtime == SetTime::ServerTime;
    wanted.size.is_some() || (server_time && !client_time)
}

impl Gate {
    /// The gate a change of `wanted` by `who` asks its permission by, as
    /// [`may_set`] judges it: write with the owner override where it asks
    /// write ([`asks_write`]), nothing otherwise. What the subject `may_set`
    /// is given is made for ([`Subject::of`]); its kind and export are
    /// `may_set`'s own to judge, and asked of nothing here.
    pub fn setting(who: &Identity, wanted: &SetAttributes) -> Gate {
        Gate {
            kind: Requires::Any,
            read_only: false,
            who: who.clone(),
            want: if asks_write(wanted) {
                Want::Io(WRITE)
            } else {
                Want::Nothing
            },
        }
    }
}

/// What of the attributes `sent` with a creating procedure (CREATE
/// UNCHECKED and GUARDED, MKDIR, SYMLINK, MKNOD) is set on the object it
/// has just made for `who`, as nfsd sets it (`nfsd_create_setattr`,
/// fs/nfsd/vfs.c), judged then by [`may_set`] with no guard:
///
/// - not the mode, which the object was made with ("Mode has already
///   been set by file creation");
/// - a uid or gid only when `who` is the superuser ("Setting uid/gid
///   works only for root"); anyone else's new object is theirs, with the
///   group it was made with;
/// - the size and the times as they were sent.
///
/// What each procedure drops before (MKDIR any size, CREATE a size of 0,
/// which a new file has) is its own. Empty: nothing to set.
pub fn rest_on_new(who: &Identity, sent: &SetAttributes) -> SetAttributes {
    let (uid, gid) = if who.is_superuser() {
        (sent.uid, sent.gid)
    } else {
        (None, None)
    };
    SetAttributes {
        mode: None,
        uid,
        gid,
        ..*sent
    }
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

/// The mode a change of `wanted` by `who` sets on the object `attrs`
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
/// directory `dir` describes: without the set-gid bit when the mode is
/// group-executable and set-gid, the directory set-gid (so the object
/// takes its group), and `who` outside that group (`mode_strip_sgid`).
/// For a directory the kernel drops the bit itself, whatever this gives.
pub fn mode_for_new(mode: u32, who: &Identity, dir: &Object) -> u32 {
    // `S_ISGID | S_IXGRP`.
    const SETGID_EXECUTABLE: u32 = 0o2010;
    if mode & SETGID_EXECUTABLE == SETGID_EXECUTABLE && dir.mode & SETGID != 0 {
        keep_setgid(mode, who, dir.gid)
    } else {
        mode
    }
}

/// Answer an ACCESS request: the subset of `asked` that `who` holds on
/// `on`.
///
/// LOOKUP applies to directories and EXECUTE to everything else, both
/// backed by the x bit. MODIFY, EXTEND and DELETE map to the w bit (DELETE
/// on a directory also needs x, like `unlink(2)` of an entry) and are
/// withheld entirely on a read-only export, so that a client that caches
/// the answer does not find the export read-only later.
pub fn granted(on: &Subject, who: &Identity, asked: u32, read_only: bool) -> u32 {
    let is_dir = on.object.ftype == FileType::Directory;
    let mut granted = 0;
    if asked & ACCESS_READ != 0 && allows(on, who, READ) {
        granted |= ACCESS_READ;
    }
    if asked & ACCESS_LOOKUP != 0 && is_dir && allows(on, who, EXEC) {
        granted |= ACCESS_LOOKUP;
    }
    if asked & ACCESS_EXECUTE != 0 && !is_dir && allows(on, who, EXEC) {
        granted |= ACCESS_EXECUTE;
    }
    if !read_only {
        if asked & ACCESS_MODIFY != 0 && allows(on, who, WRITE) {
            granted |= ACCESS_MODIFY;
        }
        if asked & ACCESS_EXTEND != 0 && allows(on, who, WRITE) {
            granted |= ACCESS_EXTEND;
        }
        let delete_want = if is_dir { WRITE | EXEC } else { WRITE };
        if asked & ACCESS_DELETE != 0 && allows(on, who, delete_want) {
            granted |= ACCESS_DELETE;
        }
    }
    granted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::{InvalidInput, IsADirectory, NotADirectory};

    fn on(ftype: FileType, mode: u32, uid: u32, gid: u32) -> Subject {
        Subject::mode_only(Object {
            ftype,
            mode,
            uid,
            gid,
        })
    }

    fn who(uid: u32, gid: u32, groups: &[u32]) -> Identity {
        Identity::new(uid, gid, groups.iter().copied())
    }

    fn gate(who: &Identity, kind: Requires, want: Want) -> Gate {
        Gate {
            kind,
            read_only: false,
            who: who.clone(),
            want,
        }
    }

    /// The rule of a directory moved to another parent, as a table: who
    /// moves what, between one parent or two, onto what, and the answer.
    /// Only a directory the caller may not write, moved to another parent
    /// by one who is not the superuser, onto a free name or another
    /// directory (or onto what was not looked at), is refused; onto what
    /// is no directory, or onto the source's own parent, the kernel's own
    /// answer comes first, and it passes.
    #[test]
    fn a_directory_moved_to_another_parent_is_judged_by_this_table() {
        use Target::{Directory, Free, NotDirectory, SourceParent};
        let (user, root) = (who(1000, 1000, &[]), who(0, 0, &[]));
        let theirs = on(FileType::Directory, 0o755, 2000, 2000);
        let mine_ro = on(FileType::Directory, 0o555, 1000, 1000);
        let open = on(FileType::Directory, 0o777, 2000, 2000);
        let file = on(FileType::RegularFile, 0o644, 2000, 2000);
        let denied = Err(Refused::Denied);
        #[rustfmt::skip]
        let table: &[(&Subject, &Identity, bool, Option<Target>, Result<(), Refused>)] = &[
            (&theirs, &user, true, Some(Free), denied),
            (&theirs, &user, true, Some(Directory), denied),
            (&theirs, &user, true, None, denied),
            (&theirs, &user, true, Some(NotDirectory), Ok(())),
            (&theirs, &user, true, Some(SourceParent), Ok(())),
            (&mine_ro, &user, true, Some(Free), denied),
            (&theirs, &user, false, Some(Free), Ok(())),
            (&theirs, &root, true, Some(Free), Ok(())),
            (&open, &user, true, Some(Free), Ok(())),
            (&file, &user, true, Some(Free), Ok(())),
        ];
        for (moved, caller, differ, target, answer) in table {
            assert_eq!(
                may_reparent(moved, *differ, caller, *target),
                *answer,
                "{moved:?} by {} ({differ}) onto {target:?}",
                caller.uid
            );
            let kernel_first = matches!(target, Some(NotDirectory | SourceParent));
            let asks = reparent_asks_target(moved, *differ, caller);
            assert_eq!(asks, answer.is_err() || kernel_first);
        }
        assert!(!reparent_asks_moved(false, &user));
        assert!(!reparent_asks_moved(true, &root));
        assert!(reparent_asks_moved(true, &user));
    }

    #[test]
    fn owner_group_other_classes() {
        let f = on(FileType::RegularFile, 0o640, 1000, 100);
        assert!(allows(&f, &who(1000, 1, &[]), READ | WRITE));
        assert!(allows(&f, &who(2000, 100, &[]), READ));
        assert!(!allows(&f, &who(2000, 100, &[]), WRITE));
        assert!(allows(&f, &who(2000, 1, &[100]), READ), "supplementary gid");
        assert!(!allows(&f, &who(2000, 1, &[]), READ));
    }

    #[test]
    fn owner_class_wins_even_when_more_restrictive() {
        // 0o077: owner has nothing, everyone else has everything.
        let f = on(FileType::RegularFile, 0o077, 1000, 100);
        assert!(!allows(&f, &who(1000, 100, &[]), READ));
        assert!(allows(&f, &who(2000, 100, &[]), READ | WRITE | EXEC));
    }

    #[test]
    fn root_bypasses_rw_but_not_exec_on_files() {
        let f = on(FileType::RegularFile, 0o000, 1000, 100);
        assert!(allows(&f, &who(0, 0, &[]), READ | WRITE));
        assert!(!allows(&f, &who(0, 0, &[]), EXEC));
        let x = on(FileType::RegularFile, 0o100, 1000, 100);
        assert!(allows(&x, &who(0, 0, &[]), EXEC));
        let d = on(FileType::Directory, 0o000, 1000, 100);
        assert!(allows(&d, &who(0, 0, &[]), EXEC));
    }

    #[test]
    fn io_owner_override() {
        let f = on(FileType::RegularFile, 0o000, 1000, 100);
        assert!(io_allows(&f, &who(1000, 100, &[]), WRITE));
        assert!(!io_allows(&f, &who(2000, 100, &[]), READ));
    }

    #[test]
    fn the_kind_is_settled_before_the_export_and_the_permission() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);
        let root = who(0, 0, &[]);

        // A file nobody else may touch, given where a directory is
        // required: not a directory for everyone, its owner and root
        // included, rather than no access for some; on a read-only export
        // as well.
        let file = on(FileType::RegularFile, 0o600, 1000, 100);
        for caller in [&owner, &stranger, &root] {
            let mut gate = gate(caller, Requires::Directory, Want::Bits(EXEC));
            assert_eq!(
                gate.judge(&file),
                Err(Refused::Kind(NotADirectory, FileType::RegularFile))
            );
            gate.read_only = true;
            assert_eq!(
                gate.judge(&file),
                Err(Refused::Kind(NotADirectory, FileType::RegularFile))
            );
        }

        // A link's own mode grants everything, and still it is no file.
        let link = on(FileType::SymbolicLink, 0o777, 1000, 100);
        for caller in [&owner, &stranger, &root] {
            let gate = gate(caller, Requires::RegularFile, Want::Io(READ));
            assert_eq!(
                gate.judge(&link),
                Err(Refused::Kind(InvalidInput, FileType::SymbolicLink))
            );
        }
        let dir = on(FileType::Directory, 0o777, 1000, 100);
        let of_write = gate(&stranger, Requires::RegularFile, Want::Io(WRITE));
        assert_eq!(
            of_write.judge(&dir),
            Err(Refused::Kind(IsADirectory, FileType::Directory))
        );

        // The export before the permission: a stranger who may not write
        // is told the export is read-only.
        let mut of_write = gate(&stranger, Requires::RegularFile, Want::Io(WRITE));
        of_write.read_only = true;
        assert_eq!(of_write.judge(&file), Err(Refused::ReadOnly));
    }

    #[test]
    fn the_right_kind_still_needs_the_permission() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);

        let dir = on(FileType::Directory, 0o700, 1000, 100);
        let search = Want::Bits(EXEC);
        assert_eq!(
            gate(&owner, Requires::Directory, search).judge(&dir),
            Ok(())
        );
        assert_eq!(
            gate(&stranger, Requires::Directory, search).judge(&dir),
            Err(Refused::Denied)
        );

        // The owner override is for I/O only.
        let file = on(FileType::RegularFile, 0o000, 1000, 100);
        let of_file = |caller, want| gate(caller, Requires::RegularFile, want).judge(&file);
        assert_eq!(of_file(&owner, Want::Io(WRITE)), Ok(()));
        assert_eq!(of_file(&owner, Want::Bits(WRITE)), Err(Refused::Denied));
        assert_eq!(of_file(&stranger, Want::Io(WRITE)), Err(Refused::Denied));

        // Nothing asked: whoever asks.
        let nobody = Gate::without_permission(Requires::RegularFile, false);
        assert_eq!(nobody.judge(&file), Ok(()));
    }

    /// READ: read permission, the owner override, or execute permission.
    #[test]
    fn a_file_that_may_be_executed_may_be_read() {
        let owner = who(1000, 100, &[]);
        let stranger = who(2000, 200, &[]);
        let root = who(0, 0, &[]);
        let read = |caller: &Identity, mode: u32| {
            let file = on(FileType::RegularFile, mode, 1000, 100);
            gate(caller, Requires::RegularFile, Want::Read).judge(&file)
        };
        assert_eq!(read(&stranger, 0o711), Ok(()));
        assert_eq!(read(&stranger, 0o644), Ok(()));
        assert_eq!(read(&stranger, 0o700), Err(Refused::Denied));
        assert_eq!(read(&owner, 0o000), Ok(()));
        assert_eq!(read(&root, 0o000), Ok(()));
        assert_eq!(read(&stranger, 0o000), Err(Refused::Denied));
        let dir = on(FileType::Directory, 0o755, 1000, 100);
        let of_read = gate(&owner, Requires::RegularFile, Want::Read);
        assert_eq!(
            of_read.judge(&dir),
            Err(Refused::Kind(IsADirectory, FileType::Directory))
        );
    }

    #[test]
    fn access_bits_follow_mode_and_type() {
        let all = ACCESS_READ
            | ACCESS_LOOKUP
            | ACCESS_MODIFY
            | ACCESS_EXTEND
            | ACCESS_DELETE
            | ACCESS_EXECUTE;

        let dir = on(FileType::Directory, 0o750, 1000, 100);
        assert_eq!(
            granted(&dir, &who(1000, 100, &[]), all, false),
            ACCESS_READ | ACCESS_LOOKUP | ACCESS_MODIFY | ACCESS_EXTEND | ACCESS_DELETE
        );
        assert_eq!(
            granted(&dir, &who(2000, 100, &[]), all, false),
            ACCESS_READ | ACCESS_LOOKUP
        );
        assert_eq!(granted(&dir, &who(2000, 1, &[]), all, false), 0);

        let file = on(FileType::RegularFile, 0o755, 1000, 100);
        assert_eq!(
            granted(&file, &who(2000, 1, &[]), all, false),
            ACCESS_READ | ACCESS_EXECUTE
        );
        // Read-only export withholds every write-class bit, even for the owner.
        assert_eq!(
            granted(&file, &who(1000, 100, &[]), all, true),
            ACCESS_READ | ACCESS_EXECUTE
        );
    }

    /// ACCESS grants no bit it was not asked: asked one, it answers that
    /// one, where the caller holds it, and nothing else; asked none,
    /// nothing.
    #[test]
    fn access_grants_no_more_than_it_is_asked() {
        let root = who(0, 0, &[]);
        let bits = [
            ACCESS_READ,
            ACCESS_LOOKUP,
            ACCESS_MODIFY,
            ACCESS_EXTEND,
            ACCESS_DELETE,
            ACCESS_EXECUTE,
        ];
        for ftype in [FileType::Directory, FileType::RegularFile] {
            let open = on(ftype, 0o777, 1000, 100);
            let all = granted(&open, &root, 0x3f, false);
            assert_eq!(all.count_ones(), 5, "{ftype:?}");
            for bit in bits {
                let alone = granted(&open, &root, bit, false);
                assert_eq!(alone, all & bit, "{ftype:?} asked {bit:#x}");
            }
            assert_eq!(granted(&open, &root, 0, false), 0, "{ftype:?}");
        }
    }

    /// A refusal says what it refused.
    #[test]
    fn a_refusal_says_what_it_refused() {
        let said = [
            Refused::Kind(NotADirectory, FileType::RegularFile),
            Refused::ReadOnly,
            Refused::Denied,
            Refused::Sticky,
            Refused::NotPermitted,
            Refused::NotOwner,
            Refused::TooLarge,
            Refused::ChangedSince,
        ]
        .map(|refused| refused.to_string());
        assert_eq!(
            said,
            [
                "Refused an object of another kind: not a directory",
                "Refused a change of a read-only export",
                "Refused the caller the permission it asked",
                "Refused to take away another's entry of a sticky directory",
                "Refused by the kernel: not permitted",
                "Refused a change only the object's owner may make",
                "Refused a size larger than a file can be",
                "Refused a change of an object changed since the caller looked",
            ]
        );
    }

    /// The sticky rule: in a sticky directory only the entry's owner, the
    /// directory's owner or the superuser takes an entry away; in any
    /// other directory, whoever passed the gate.
    #[test]
    fn in_a_sticky_directory_only_an_owner_takes_an_entry_away() {
        let sticky = on(FileType::Directory, 0o1777, 1000, 100);
        let plain = on(FileType::Directory, 0o777, 1000, 100);
        let (dir_owner, entry_owner, stranger, root) = (
            who(1000, 1, &[]),
            who(2000, 1, &[]),
            who(3000, 100, &[]),
            who(0, 0, &[]),
        );
        for caller in [&dir_owner, &entry_owner, &root] {
            assert_eq!(
                may_unname(&sticky.object, 2000, caller),
                Ok(()),
                "{caller:?}"
            );
        }
        assert_eq!(
            may_unname(&sticky.object, 2000, &stranger),
            Err(Refused::Sticky)
        );
        assert_eq!(may_unname(&plain.object, 2000, &stranger), Ok(()));
        assert!(sticky_asks_owner(&sticky.object, &stranger));
        assert!(!sticky_asks_owner(&sticky.object, &dir_owner));
        assert!(!sticky_asks_owner(&sticky.object, &root));
        assert!(!sticky_asks_owner(&plain.object, &stranger));
    }

    /// Up to sixteen groups are held in place, more on the heap: either
    /// way the same groups in the same order, and equal by them.
    #[test]
    fn groups_are_held_in_place_up_to_sixteen() {
        let sixteen: Vec<u32> = (1..=16).collect();
        let seventeen: Vec<u32> = (1..=17).collect();
        assert!(matches!(
            Groups::of(sixteen.clone()).0,
            Held::InPlace { .. }
        ));
        assert!(matches!(Groups::of(seventeen.clone()).0, Held::Heap(_)));
        assert_eq!(Groups::of(sixteen.clone()).as_slice(), sixteen.as_slice());
        assert_eq!(
            Groups::of(seventeen.clone()).as_slice(),
            seventeen.as_slice()
        );
        assert_eq!(Groups::of([]).as_slice(), &[] as &[u32]);
        assert_eq!(Groups::of([]), Groups::NONE);
        assert_ne!(Groups::of([1, 2]), Groups::of([2, 1]));
        let caller = Identity::new(1, 1, seventeen);
        assert!(caller.in_group(17) && caller.in_group(1) && !caller.in_group(18));
    }

    // The access ACL, case by case, on data alone. The kernel's own
    // answer on random ACLs is `as_caller`'s comparing test.

    use Tag::{GroupObj, Mask, Other, User, UserObj};

    /// The entries `text` writes, `getfacl`'s way shortened: `u6` the
    /// owner's, `u2000=7` a named user's, `g4`, `g200=2`, `m4`, `o0`, and
    /// `x7` a tag the kernel does not know (0x40).
    fn entries(text: &str) -> Vec<(u16, u32, u32)> {
        let entry = |word: &str| {
            let (tag, rest) = word.split_at(1);
            let (id, perm) = match rest.split_once('=') {
                Some((id, perm)) => (id.parse().unwrap(), perm),
                None => (u32::MAX, rest),
            };
            let named = id != u32::MAX;
            let tag = match (tag, named) {
                ("u", false) => 0x01,
                ("u", true) => 0x02,
                ("g", false) => 0x04,
                ("g", true) => 0x08,
                ("m", _) => 0x10,
                ("o", _) => 0x20,
                _ => 0x40,
            };
            (tag, perm.parse().unwrap(), id)
        };
        text.split_whitespace().map(entry).collect()
    }

    /// The ACL `text` writes ([`entries`]), as it is, valid or not.
    fn acl(text: &str) -> Acl {
        let tag = |(tag, id): (u16, u32)| match tag {
            0x01 => UserObj,
            0x02 => User(id),
            0x04 => GroupObj,
            0x08 => Tag::Group(id),
            0x10 => Mask,
            _ => Other,
        };
        Acl::of(
            entries(text)
                .into_iter()
                .map(|(t, perm, id)| (tag((t, id)), perm)),
        )
    }

    /// The value of `system.posix_acl_access` of `version` and `text`.
    fn xattr(version: u32, text: &str) -> Vec<u8> {
        let mut value = version.to_le_bytes().to_vec();
        for (tag, perm, id) in entries(text) {
            value.extend_from_slice(&tag.to_le_bytes());
            value.extend_from_slice(&(perm as u16).to_le_bytes());
            value.extend_from_slice(&id.to_le_bytes());
        }
        value
    }

    /// A file of `mode` owned by 1000, group 100, its ACL as `text` writes
    /// it, read.
    fn with_acl(mode: u32, text: &str) -> Subject {
        let object = Object {
            ftype: FileType::RegularFile,
            mode,
            uid: 1000,
            gid: 100,
        };
        let acl = Seen::Read(acl(text));
        Subject { object, acl }
    }

    /// A source that counts the reads made of it.
    struct Counted(std::cell::Cell<usize>, Option<Acl>);

    impl AclSource for Counted {
        fn access_acl(&self) -> io::Result<Option<Acl>> {
            self.0.set(self.0.get() + 1);
            Ok(self.1.clone())
        }
    }

    #[test]
    fn an_acl_is_read_from_its_value_as_the_kernel_reads_and_holds_it() {
        let five = "u6 u2000=4 g4 m5 o0";
        let read = Acl::from_xattr(&xattr(2, five)).unwrap();
        assert_eq!(read, Some(acl(five)));
        assert_eq!(Acl::from_xattr(&xattr(2, "")[..4]), Ok(None));
        for kept in ["u7 g5 o1", "u7 g5 m1 o1", "u7 u5=7 g7 g200=1 g300=7 m1 o1"] {
            assert_eq!(
                Acl::from_xattr(&xattr(2, kept)),
                Ok(Some(acl(kept))),
                "{kept}"
            );
        }
        let mut cut = xattr(2, five);
        cut.pop();
        let short = Acl::from_xattr(&[2, 0, 0]).unwrap_err().to_string();
        assert_eq!(short, "an access ACL the kernel would not hold: cut short");
        assert!(Acl::from_xattr(&cut).is_err(), "cut");
        assert!(Acl::from_xattr(&xattr(1, five)).is_err(), "version");
        for refused in [
            "u7 x7 g7 o7",      // a tag it does not know
            "u8 g7 o7",         // beyond rwx
            "g7 u7 o7",         // out of order
            "u7 u5=7 g7 o7",    // named, no mask
            "u7 g7",            // no other
            "u7 u7 g7 o7",      // two owners
            "u7 g7 u5=7 m7 o7", // a named user after the group
            "u7 g7 m7 g5=7 o7", // a named group after the mask
        ] {
            assert!(Acl::from_xattr(&xattr(2, refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_owner_is_judged_by_the_owner_bits_and_never_by_the_acl() {
        let owner = who(1000, 100, &[]);
        assert!(!allows(&with_acl(0o077, "u7 g7 m7 o7"), &owner, READ));
        assert!(allows(&with_acl(0o470, "u0 g0 m7 o0"), &owner, READ));
        // Its own entry, where the rule itself is asked for the owner.
        let object = with_acl(0o770, "").object;
        assert!(!acl("u0 g7 m7 o7").permits(&owner, &object, READ));
        assert!(acl("u7 g0 m0 o0").permits(&owner, &object, READ));
    }

    #[test]
    fn a_named_users_entry_decides_for_that_user_through_the_mask() {
        let named = who(2000, 300, &[]);
        let read_mask = with_acl(0o647, "u6 u2000=7 g4 m4 o7");
        assert!(allows(&read_mask, &named, READ));
        assert!(!allows(&read_mask, &named, WRITE), "the mask, not other");
        let denied = with_acl(0o677, "u6 u2000=0 g7 m7 o7");
        assert!(!allows(&denied, &named, READ), "its entry, not other");
        assert!(allows(&denied, &who(2001, 300, &[]), READ), "other");
        let unmasked = acl("u7 u2000=4 g0 o0");
        assert!(unmasked.permits(&named, &read_mask.object, READ), "no mask");
    }

    #[test]
    fn any_group_whose_entry_holds_the_want_decides_through_the_mask() {
        let member = who(3000, 100, &[200, 300]);
        let on = with_acl(0o770, "u7 g4 g200=2 g300=6 m7 o0");
        assert!(
            allows(&on, &member, READ | WRITE),
            "the third group holds it"
        );
        assert!(allows(&on, &member, READ), "the owning group");
        assert!(allows(&on, &who(3000, 7, &[200]), WRITE), "a named group");
        assert!(!allows(&on, &who(3000, 7, &[400]), READ), "no group of its");
        let masked = with_acl(0o747, "u7 g4 g300=6 m4 o7");
        assert!(!allows(&masked, &member, READ | WRITE), "the mask");
        assert!(allows(&masked, &member, READ));
    }

    #[test]
    fn a_matching_group_that_lets_nothing_in_is_refused_and_not_judged_as_other() {
        let on = with_acl(0o777, "u7 g0 g200=0 m7 o7");
        assert!(!allows(&on, &who(3000, 100, &[]), READ), "the owning group");
        assert!(!allows(&on, &who(3000, 7, &[200]), READ), "a named group");
        assert!(allows(&on, &who(3000, 7, &[]), READ), "other");
    }

    #[test]
    fn with_the_group_bits_all_zero_the_acl_is_not_read_and_the_mode_decides() {
        let text = "u7 u2000=0 g7 m0 o7";
        let named = who(2000, 300, &[]);
        assert!(allows(&with_acl(0o704, text), &named, READ), "other's bits");
        let member = who(2001, 100, &[]);
        assert!(
            !allows(&with_acl(0o704, text), &member, READ),
            "the group's"
        );
        let source = Counted(Default::default(), Some(acl(text)));
        let gate = gate(&named, Requires::Any, Want::Bits(READ));
        let on = Subject::of(with_acl(0o704, "").object, &gate, &source).unwrap();
        assert_eq!((source.0.get(), gate.judge(&on)), (0, Ok(())));
    }

    #[test]
    fn the_acl_is_read_only_where_the_kernel_reads_it() {
        let object = |ftype, mode| Object {
            ftype,
            mode,
            uid: 1000,
            gid: 100,
        };
        let file = object(FileType::RegularFile, 0o777);
        let (named, root, owner) = (who(2000, 300, &[]), who(0, 0, &[]), who(1000, 1, &[]));
        let read = |who: &Identity| gate(who, Requires::Any, Want::Bits(READ));
        let cases = [
            ("the superuser", file, read(&root), 0),
            ("the owner", file, read(&owner), 0),
            (
                "nothing asked",
                file,
                gate(&named, Requires::Any, Want::Nothing),
                0,
            ),
            (
                "a link",
                object(FileType::SymbolicLink, 0o777),
                read(&named),
                0,
            ),
            (
                "no group bits",
                object(FileType::RegularFile, 0o707),
                read(&named),
                0,
            ),
            ("a stranger", file, read(&named), 1),
            (
                "a directory",
                object(FileType::Directory, 0o777),
                read(&named),
                1,
            ),
        ];
        for (what, object, gate, reads) in cases {
            let source = Counted(Default::default(), Some(acl("u7 u2000=0 g7 m7 o7")));
            let on = Subject::of(object, &gate, &source).unwrap();
            assert_eq!(source.0.get(), reads, "{what}");
            assert_eq!(gate.judge(&on).is_err(), reads == 1, "{what}");
        }
    }

    #[test]
    fn a_subject_whose_acl_was_not_read_never_grants_by_the_acl() {
        let file = with_acl(0o777, "").object;
        let stranger = gate(&who(2000, 300, &[]), Requires::Any, Want::Bits(READ));
        for made_for in [
            gate(&who(1000, 100, &[]), Requires::Any, Want::Bits(READ)),
            gate(&who(2000, 300, &[]), Requires::Any, Want::Nothing),
        ] {
            let on = Subject::of(file, &made_for, &NoAcls).unwrap();
            assert_eq!(stranger.judge(&on), Err(Refused::Denied), "{made_for:?}");
        }
    }

    #[test]
    fn an_acl_that_cannot_be_read_fails_the_subject_and_is_no_refusal() {
        struct Failing;
        impl AclSource for Failing {
            fn access_acl(&self) -> io::Result<Option<Acl>> {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        }
        let stranger = gate(&who(2000, 300, &[]), Requires::Any, Want::Bits(READ));
        let failed = Subject::of(with_acl(0o777, "").object, &stranger, &Failing);
        assert_eq!(failed.unwrap_err().raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn an_acl_without_an_other_entry_grants_nothing() {
        let on = with_acl(0o777, "u7 g7 m7");
        assert!(!allows(&on, &who(2000, 300, &[]), READ));
    }

    #[test]
    fn the_superuser_is_judged_by_the_mode_alone() {
        let root = who(0, 0, &[]);
        let denying = "u0 u0=0 g0 m6 o0";
        assert!(allows(&with_acl(0o060, denying), &root, READ | WRITE));
        assert!(!allows(&with_acl(0o060, denying), &root, EXEC));
        assert!(allows(&with_acl(0o070, denying), &root, EXEC));
    }

    #[test]
    fn access_grants_what_the_acl_grants() {
        let file = with_acl(0o750, "u7 u2000=5 g0 m5 o0");
        let directory = Object {
            ftype: FileType::Directory,
            ..file.object
        };
        let dir = Subject {
            object: directory,
            ..file
        };
        let all = 0x3f;
        let named = granted(&dir, &who(2000, 300, &[]), all, false);
        assert_eq!(named, ACCESS_READ | ACCESS_LOOKUP);
        assert_eq!(granted(&dir, &who(2001, 300, &[]), all, false), 0);
    }
}
