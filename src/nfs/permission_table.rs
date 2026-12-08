//! Every permission decision the gates make, as a table written out: for
//! each kind of object a request requires and each type of object a
//! handle names, and for each type, mode and caller, what each permission
//! a procedure asks for is answered, and what ACCESS grants.
//!
//! The table is what the rules gave when it was written, and a change to
//! where the rules live or how a gate composes them must leave every cell
//! as it is: a cell that changes is a decision that changed.

#[cfg(test)]
mod tests {
    use crate::fsal::access::{self, EXEC, Gate, Identity, READ, Subject, WRITE, Want};
    use crate::fsal::{FileAttributes, FileTime, FileType, Fsid, Requires};
    use crate::protocol::v3::nfs::nfsstat3;

    use super::super::error::refused_status;

    /// The object's owner and group in every row.
    const OWNER: (u32, u32) = (1000, 100);

    fn object(ftype: FileType, mode: u32) -> FileAttributes {
        let time = FileTime {
            seconds: 0,
            nseconds: 0,
        };
        FileAttributes {
            ftype,
            mode,
            nlink: 1,
            uid: OWNER.0,
            gid: OWNER.1,
            size: 0,
            used: 0,
            rdev: (0, 0),
            fsid: Fsid { major: 0, minor: 0 },
            fileid: 1,
            atime: time,
            mtime: time,
            ctime: time,
        }
    }

    /// The callers, by name: the superuser, the owner, one in the
    /// object's group by its gid, one in it by a supplementary group, and
    /// one in neither.
    fn callers() -> [(&'static str, Identity); 5] {
        let who = |uid, gid, gids: &[u32]| Identity::new(uid, gid, gids.iter().copied());
        [
            ("root", who(0, 0, &[])),
            ("owner", who(1000, 100, &[])),
            ("group", who(2000, 100, &[])),
            ("groups", who(2000, 300, &[100])),
            ("other", who(3000, 300, &[7])),
        ]
    }

    const KINDS: [Requires; 6] = [
        Requires::Directory,
        Requires::RegularFile,
        Requires::SymbolicLink,
        Requires::NotDirectory,
        Requires::NotSymbolicLink,
        Requires::Any,
    ];

    const TYPES: [FileType; 7] = [
        FileType::RegularFile,
        FileType::Directory,
        FileType::BlockDevice,
        FileType::CharDevice,
        FileType::SymbolicLink,
        FileType::Socket,
        FileType::NamedPipe,
    ];

    const MODES: [u32; 8] = [0o000, 0o700, 0o070, 0o007, 0o644, 0o755, 0o111, 0o600];

    /// One character for an answer.
    fn cell(answer: Result<(), nfsstat3>) -> char {
        match answer {
            Ok(()) => '.',
            Err(nfsstat3::NFS3ERR_ACCES) => 'A',
            Err(nfsstat3::NFS3ERR_ISDIR) => 'D',
            Err(nfsstat3::NFS3ERR_NOTDIR) => 'N',
            Err(nfsstat3::NFS3ERR_INVAL) => 'I',
            Err(nfsstat3::NFS3ERR_ROFS) => 'R',
            Err(nfsstat3::NFS3ERR_PERM) => 'P',
            Err(_) => '?',
        }
    }

    /// What `who` is answered by the gate of a request that requires
    /// `kind` and asks `want`, on an export that refuses it as a change or
    /// not (`read_only`).
    fn judged(
        attrs: &FileAttributes,
        who: &Identity,
        kind: Requires,
        read_only: bool,
        want: Want,
    ) -> Result<(), nfsstat3> {
        let gate = Gate {
            kind,
            read_only,
            who: who.clone(),
            want,
        };
        gate.judge(&Subject::from(attrs)).map_err(refused_status)
    }

    /// The gate of a request that requires `kind`, on an export that
    /// refuses it or not (`read_only`), asking write permission: the kind,
    /// then the export, then the permission.
    fn gate(attrs: &FileAttributes, who: &Identity, kind: Requires, read_only: bool) -> char {
        cell(judged(attrs, who, kind, read_only, Want::Bits(WRITE)))
    }

    /// What each permission a procedure asks is answered, by `who` on
    /// `attrs`: search, read, write, write and search, read and write with
    /// the owner override, and READ's.
    fn wants(attrs: &FileAttributes, who: &Identity) -> String {
        let any = |want| judged(attrs, who, Requires::Any, false, want);
        [
            any(Want::Bits(READ)),
            any(Want::Bits(WRITE)),
            any(Want::Bits(EXEC)),
            any(Want::Bits(WRITE | EXEC)),
            any(Want::Io(READ)),
            any(Want::Io(WRITE)),
            judged(attrs, who, Requires::RegularFile, false, Want::Read),
        ]
        .into_iter()
        .map(cell)
        .collect()
    }

    /// What ACCESS grants `who` on `attrs` of everything it can be asked,
    /// on an export that takes changes and on a read-only one.
    fn granted(attrs: &FileAttributes, who: &Identity) -> String {
        let (all, on) = (0x3f, Subject::from(attrs));
        format!(
            "{:02x} {:02x}",
            access::granted(&on, who, all, false),
            access::granted(&on, who, all, true)
        )
    }

    fn table() -> String {
        let mut lines = Vec::new();
        let callers = callers();
        let (owner, other) = (&callers[1].1, &callers[4].1);
        for kind in KINDS {
            for ftype in TYPES {
                let attrs = object(ftype, 0o600);
                let cells: String = [false, true]
                    .into_iter()
                    .flat_map(|read_only| {
                        [owner, other].map(|who| gate(&attrs, who, kind, read_only))
                    })
                    .collect();
                lines.push(format!("{kind:?} {ftype:?}: {cells}"));
            }
        }
        for ftype in [
            FileType::Directory,
            FileType::RegularFile,
            FileType::SymbolicLink,
            FileType::NamedPipe,
        ] {
            for mode in MODES {
                let attrs = object(ftype, mode);
                for (name, who) in &callers {
                    lines.push(format!(
                        "{ftype:?} {mode:04o} {name}: {} {}",
                        wants(&attrs, who),
                        granted(&attrs, who)
                    ));
                }
            }
        }
        // REMOVE and RMDIR: write and search on the directory, then the
        // sticky rule on the entry, owned by the directory's owner or by
        // the stranger.
        for mode in [0o1777, 0o1770, 0o0777] {
            let dir = object(FileType::Directory, mode);
            for (entry, owner) in [("the owner's", OWNER.0), ("the other's", 3000)] {
                let cells: String = callers
                    .iter()
                    .map(|(_, who)| {
                        let want = Want::Bits(WRITE | EXEC);
                        let gate = judged(&dir, who, Requires::Directory, false, want);
                        cell(gate.and_then(|()| {
                            access::may_unname(&Subject::from(&dir), owner, who)
                                .map_err(refused_status)
                        }))
                    })
                    .collect();
                lines.push(format!("REMOVE in {mode:04o}, {entry} entry: {cells}"));
            }
        }
        lines.join("\n")
    }

    /// The table, as the rules gave it. The kinds: for an object of
    /// mode 0600, write permission asked by its owner and by a stranger,
    /// on an export that takes changes and on a read-only one. Then, by
    /// type, mode and caller: search, read, write, write and search, read
    /// and write with the owner override, READ's permission; and what
    /// ACCESS grants on an export that takes changes and on a read-only
    /// one. Last, REMOVE's and RMDIR's decision in a directory owned by
    /// the owner, sticky or not, of an entry of the owner's or of the
    /// stranger's, by root, the owner, the group by gid and by a
    /// supplementary gid, and the stranger. `.` passes; `A` is ACCES, `D`
    /// ISDIR, `N` NOTDIR, `I` INVAL, `R` ROFS, `P` PERM (the sticky
    /// rule).
    const WRITTEN: &str = r"
Directory RegularFile: NNNN
Directory Directory: .ARR
Directory BlockDevice: NNNN
Directory CharDevice: NNNN
Directory SymbolicLink: NNNN
Directory Socket: NNNN
Directory NamedPipe: NNNN
RegularFile RegularFile: .ARR
RegularFile Directory: DDDD
RegularFile BlockDevice: IIII
RegularFile CharDevice: IIII
RegularFile SymbolicLink: IIII
RegularFile Socket: IIII
RegularFile NamedPipe: IIII
SymbolicLink RegularFile: IIII
SymbolicLink Directory: IIII
SymbolicLink BlockDevice: IIII
SymbolicLink CharDevice: IIII
SymbolicLink SymbolicLink: .ARR
SymbolicLink Socket: IIII
SymbolicLink NamedPipe: IIII
NotDirectory RegularFile: .ARR
NotDirectory Directory: DDDD
NotDirectory BlockDevice: .ARR
NotDirectory CharDevice: .ARR
NotDirectory SymbolicLink: .ARR
NotDirectory Socket: .ARR
NotDirectory NamedPipe: .ARR
NotSymbolicLink RegularFile: .ARR
NotSymbolicLink Directory: .ARR
NotSymbolicLink BlockDevice: .ARR
NotSymbolicLink CharDevice: .ARR
NotSymbolicLink SymbolicLink: IIII
NotSymbolicLink Socket: .ARR
NotSymbolicLink NamedPipe: .ARR
Any RegularFile: .ARR
Any Directory: .ARR
Any BlockDevice: .ARR
Any CharDevice: .ARR
Any SymbolicLink: .ARR
Any Socket: .ARR
Any NamedPipe: .ARR
Directory 0000 root: ......D 1f 03
Directory 0000 owner: AAAA..D 00 00
Directory 0000 group: AAAAAAD 00 00
Directory 0000 groups: AAAAAAD 00 00
Directory 0000 other: AAAAAAD 00 00
Directory 0700 root: ......D 1f 03
Directory 0700 owner: ......D 1f 03
Directory 0700 group: AAAAAAD 00 00
Directory 0700 groups: AAAAAAD 00 00
Directory 0700 other: AAAAAAD 00 00
Directory 0070 root: ......D 1f 03
Directory 0070 owner: AAAA..D 00 00
Directory 0070 group: ......D 1f 03
Directory 0070 groups: ......D 1f 03
Directory 0070 other: AAAAAAD 00 00
Directory 0007 root: ......D 1f 03
Directory 0007 owner: AAAA..D 00 00
Directory 0007 group: AAAAAAD 00 00
Directory 0007 groups: AAAAAAD 00 00
Directory 0007 other: ......D 1f 03
Directory 0644 root: ......D 1f 03
Directory 0644 owner: ..AA..D 0d 01
Directory 0644 group: .AAA.AD 01 01
Directory 0644 groups: .AAA.AD 01 01
Directory 0644 other: .AAA.AD 01 01
Directory 0755 root: ......D 1f 03
Directory 0755 owner: ......D 1f 03
Directory 0755 group: .A.A.AD 03 03
Directory 0755 groups: .A.A.AD 03 03
Directory 0755 other: .A.A.AD 03 03
Directory 0111 root: ......D 1f 03
Directory 0111 owner: AA.A..D 02 02
Directory 0111 group: AA.AAAD 02 02
Directory 0111 groups: AA.AAAD 02 02
Directory 0111 other: AA.AAAD 02 02
Directory 0600 root: ......D 1f 03
Directory 0600 owner: ..AA..D 0d 01
Directory 0600 group: AAAAAAD 00 00
Directory 0600 groups: AAAAAAD 00 00
Directory 0600 other: AAAAAAD 00 00
RegularFile 0000 root: ..AA... 1d 01
RegularFile 0000 owner: AAAA... 00 00
RegularFile 0000 group: AAAAAAA 00 00
RegularFile 0000 groups: AAAAAAA 00 00
RegularFile 0000 other: AAAAAAA 00 00
RegularFile 0700 root: ....... 3d 21
RegularFile 0700 owner: ....... 3d 21
RegularFile 0700 group: AAAAAAA 00 00
RegularFile 0700 groups: AAAAAAA 00 00
RegularFile 0700 other: AAAAAAA 00 00
RegularFile 0070 root: ....... 3d 21
RegularFile 0070 owner: AAAA... 00 00
RegularFile 0070 group: ....... 3d 21
RegularFile 0070 groups: ....... 3d 21
RegularFile 0070 other: AAAAAAA 00 00
RegularFile 0007 root: ....... 3d 21
RegularFile 0007 owner: AAAA... 00 00
RegularFile 0007 group: AAAAAAA 00 00
RegularFile 0007 groups: AAAAAAA 00 00
RegularFile 0007 other: ....... 3d 21
RegularFile 0644 root: ..AA... 1d 01
RegularFile 0644 owner: ..AA... 1d 01
RegularFile 0644 group: .AAA.A. 01 01
RegularFile 0644 groups: .AAA.A. 01 01
RegularFile 0644 other: .AAA.A. 01 01
RegularFile 0755 root: ....... 3d 21
RegularFile 0755 owner: ....... 3d 21
RegularFile 0755 group: .A.A.A. 21 21
RegularFile 0755 groups: .A.A.A. 21 21
RegularFile 0755 other: .A.A.A. 21 21
RegularFile 0111 root: ....... 3d 21
RegularFile 0111 owner: AA.A... 20 20
RegularFile 0111 group: AA.AAA. 20 20
RegularFile 0111 groups: AA.AAA. 20 20
RegularFile 0111 other: AA.AAA. 20 20
RegularFile 0600 root: ..AA... 1d 01
RegularFile 0600 owner: ..AA... 1d 01
RegularFile 0600 group: AAAAAAA 00 00
RegularFile 0600 groups: AAAAAAA 00 00
RegularFile 0600 other: AAAAAAA 00 00
SymbolicLink 0000 root: ..AA..I 1d 01
SymbolicLink 0000 owner: AAAA..I 00 00
SymbolicLink 0000 group: AAAAAAI 00 00
SymbolicLink 0000 groups: AAAAAAI 00 00
SymbolicLink 0000 other: AAAAAAI 00 00
SymbolicLink 0700 root: ......I 3d 21
SymbolicLink 0700 owner: ......I 3d 21
SymbolicLink 0700 group: AAAAAAI 00 00
SymbolicLink 0700 groups: AAAAAAI 00 00
SymbolicLink 0700 other: AAAAAAI 00 00
SymbolicLink 0070 root: ......I 3d 21
SymbolicLink 0070 owner: AAAA..I 00 00
SymbolicLink 0070 group: ......I 3d 21
SymbolicLink 0070 groups: ......I 3d 21
SymbolicLink 0070 other: AAAAAAI 00 00
SymbolicLink 0007 root: ......I 3d 21
SymbolicLink 0007 owner: AAAA..I 00 00
SymbolicLink 0007 group: AAAAAAI 00 00
SymbolicLink 0007 groups: AAAAAAI 00 00
SymbolicLink 0007 other: ......I 3d 21
SymbolicLink 0644 root: ..AA..I 1d 01
SymbolicLink 0644 owner: ..AA..I 1d 01
SymbolicLink 0644 group: .AAA.AI 01 01
SymbolicLink 0644 groups: .AAA.AI 01 01
SymbolicLink 0644 other: .AAA.AI 01 01
SymbolicLink 0755 root: ......I 3d 21
SymbolicLink 0755 owner: ......I 3d 21
SymbolicLink 0755 group: .A.A.AI 21 21
SymbolicLink 0755 groups: .A.A.AI 21 21
SymbolicLink 0755 other: .A.A.AI 21 21
SymbolicLink 0111 root: ......I 3d 21
SymbolicLink 0111 owner: AA.A..I 20 20
SymbolicLink 0111 group: AA.AAAI 20 20
SymbolicLink 0111 groups: AA.AAAI 20 20
SymbolicLink 0111 other: AA.AAAI 20 20
SymbolicLink 0600 root: ..AA..I 1d 01
SymbolicLink 0600 owner: ..AA..I 1d 01
SymbolicLink 0600 group: AAAAAAI 00 00
SymbolicLink 0600 groups: AAAAAAI 00 00
SymbolicLink 0600 other: AAAAAAI 00 00
NamedPipe 0000 root: ..AA..I 1d 01
NamedPipe 0000 owner: AAAA..I 00 00
NamedPipe 0000 group: AAAAAAI 00 00
NamedPipe 0000 groups: AAAAAAI 00 00
NamedPipe 0000 other: AAAAAAI 00 00
NamedPipe 0700 root: ......I 3d 21
NamedPipe 0700 owner: ......I 3d 21
NamedPipe 0700 group: AAAAAAI 00 00
NamedPipe 0700 groups: AAAAAAI 00 00
NamedPipe 0700 other: AAAAAAI 00 00
NamedPipe 0070 root: ......I 3d 21
NamedPipe 0070 owner: AAAA..I 00 00
NamedPipe 0070 group: ......I 3d 21
NamedPipe 0070 groups: ......I 3d 21
NamedPipe 0070 other: AAAAAAI 00 00
NamedPipe 0007 root: ......I 3d 21
NamedPipe 0007 owner: AAAA..I 00 00
NamedPipe 0007 group: AAAAAAI 00 00
NamedPipe 0007 groups: AAAAAAI 00 00
NamedPipe 0007 other: ......I 3d 21
NamedPipe 0644 root: ..AA..I 1d 01
NamedPipe 0644 owner: ..AA..I 1d 01
NamedPipe 0644 group: .AAA.AI 01 01
NamedPipe 0644 groups: .AAA.AI 01 01
NamedPipe 0644 other: .AAA.AI 01 01
NamedPipe 0755 root: ......I 3d 21
NamedPipe 0755 owner: ......I 3d 21
NamedPipe 0755 group: .A.A.AI 21 21
NamedPipe 0755 groups: .A.A.AI 21 21
NamedPipe 0755 other: .A.A.AI 21 21
NamedPipe 0111 root: ......I 3d 21
NamedPipe 0111 owner: AA.A..I 20 20
NamedPipe 0111 group: AA.AAAI 20 20
NamedPipe 0111 groups: AA.AAAI 20 20
NamedPipe 0111 other: AA.AAAI 20 20
NamedPipe 0600 root: ..AA..I 1d 01
NamedPipe 0600 owner: ..AA..I 1d 01
NamedPipe 0600 group: AAAAAAI 00 00
NamedPipe 0600 groups: AAAAAAI 00 00
NamedPipe 0600 other: AAAAAAI 00 00
REMOVE in 1777, the owner's entry: ..PPP
REMOVE in 1777, the other's entry: ..PP.
REMOVE in 1770, the owner's entry: ..PPA
REMOVE in 1770, the other's entry: ..PPA
REMOVE in 0777, the owner's entry: .....
REMOVE in 0777, the other's entry: .....
";

    #[test]
    fn every_permission_decision_is_the_one_written() {
        let table = table();
        let wrong: Vec<String> = table
            .lines()
            .zip(WRITTEN.trim_start().lines())
            .filter(|(made, written)| made != written)
            .map(|(made, written)| format!("{made}  (written: {written})"))
            .collect();
        assert!(
            wrong.is_empty() && table.lines().count() == WRITTEN.trim_start().lines().count(),
            "\n{}\n\nThe whole table now:\n{table}\n",
            wrong.join("\n")
        );
    }
}
