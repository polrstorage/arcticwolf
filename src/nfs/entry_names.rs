//! What each NFSv3 procedure does with the name of an entry it is given.
//!
//! The sibling of `handle_object_types`: that table crosses every handle
//! argument with every kind of object, this one every name argument (RFC
//! 1813 section 3.2: LOOKUP, CREATE in its three ways, MKDIR, SYMLINK,
//! MKNOD, REMOVE, RMDIR, RENAME's two and LINK) with names that are no
//! names of an entry, names that are, and entries that are links out of
//! the export, and three callers. Each cell builds a fresh export, sends
//! one request through `crate::nfs::dispatch`, and holds the reply and the
//! files on disk against the checks of `verdicts`. No cell is written out:
//! the table is the cross product of `ROWS`, `NAMES` and `CALLERS`.
//!
//! Every request is arranged so that it would work, and leave a trace,
//! were its name followed as a path out of the directory it is given:
//! what the request would find there is there, and what it would make
//! there is not. So a server that went where a name leads, rather than
//! refusing a name that leads anywhere, changes or reveals what is outside
//! the directory, and the invariant catches it whatever the status.
//!
//! The checks that fail on today's server are listed in
//! `tests/entry-names/known-failures.txt`, one per line; the README beside
//! it gives the format. The table passes only while that list is exactly
//! the set of failing checks.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use crate::fsal::name::checked_lookup;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsStr;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
    use std::path::{Component, Path, PathBuf};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::ExportConfig;
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, MultiExportFilesystem};
    use crate::metrics::Metrics;
    use crate::nfs::dispatch;
    use crate::protocol::v3::nfs::{ftype3, nfsstat3};
    use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};
    use crate::rpc::auth::Credentials;

    // ===== The table =====

    /// The procedures that take a name, under their RFC 1813 numbers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Proc {
        Lookup = 3,
        Create = 8,
        Mkdir = 9,
        Symlink = 10,
        Mknod = 11,
        Remove = 12,
        Rmdir = 13,
        Rename = 14,
        Link = 15,
    }

    impl Proc {
        fn number(self) -> u32 {
            self as u32
        }

        fn name(self) -> String {
            format!("{self:?}").to_uppercase()
        }
    }

    /// What a request does with the entry its name names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Does {
        /// Finds it: LOOKUP.
        Finds,
        /// Makes it, a new object: CREATE, MKDIR, SYMLINK, MKNOD.
        Makes,
        /// Takes away a file of that name: REMOVE, and RENAME's from.name.
        TakesFile,
        /// Takes away an empty directory of that name: RMDIR.
        TakesDirectory,
        /// Puts an object there: RENAME's to.name and LINK.
        Puts,
    }

    /// How CREATE creates (RFC 1813 section 3.3.8); `Unchecked` for the
    /// other procedures.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum How {
        Unchecked,
        Guarded,
        Exclusive,
    }

    /// The directory the request names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Under {
        /// `dir`, whose parent is the export root.
        Dir,
        /// The export root itself.
        Root,
    }

    impl Under {
        /// The directory, relative to the fixture's base.
        fn path(self) -> &'static str {
            match self {
                Under::Dir => DIR,
                Under::Root => ROOT,
            }
        }
    }

    /// One name argument of one procedure.
    struct Row {
        procedure: Proc,
        /// The argument as RFC 1813 names it, and how and where, in the
        /// lines of the list.
        argument: &'static str,
        /// The same argument in `xdr/v3/nfs.x`.
        field: &'static str,
        does: Does,
        how: How,
        under: Under,
    }

    const fn row(
        procedure: Proc,
        argument: &'static str,
        field: &'static str,
        does: Does,
        how: How,
        under: Under,
    ) -> Row {
        Row {
            procedure,
            argument,
            field,
            does,
            how,
            under,
        }
    }

    use Does::{Finds, Makes, Puts, TakesDirectory, TakesFile};
    use How::{Exclusive, Guarded, Unchecked};
    use Under::{Dir, Root};

    static ROWS: [Row; 13] = [
        row(Proc::Lookup, "what.name", "name", Finds, Unchecked, Dir),
        row(
            Proc::Lookup,
            "what.name@root",
            "name",
            Finds,
            Unchecked,
            Root,
        ),
        row(Proc::Create, "where.name", "name", Makes, Unchecked, Dir),
        row(
            Proc::Create,
            "where.name/guarded",
            "name",
            Makes,
            Guarded,
            Dir,
        ),
        row(
            Proc::Create,
            "where.name/exclusive",
            "name",
            Makes,
            Exclusive,
            Dir,
        ),
        row(Proc::Mkdir, "where.name", "name", Makes, Unchecked, Dir),
        row(Proc::Symlink, "where.name", "name", Makes, Unchecked, Dir),
        row(Proc::Mknod, "where.name", "name", Makes, Unchecked, Dir),
        row(
            Proc::Remove,
            "object.name",
            "name",
            TakesFile,
            Unchecked,
            Dir,
        ),
        row(
            Proc::Rmdir,
            "object.name",
            "name",
            TakesDirectory,
            Unchecked,
            Dir,
        ),
        row(
            Proc::Rename,
            "from.name",
            "from_name",
            TakesFile,
            Unchecked,
            Dir,
        ),
        row(Proc::Rename, "to.name", "to_name", Puts, Unchecked, Dir),
        row(Proc::Link, "link.name", "name", Puts, Unchecked, Dir),
    ];

    /// The names, by what they are.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Name {
        /// An ordinary name: the control of every row.
        Plain,
        /// Names that hold dots and are ordinary names all the same.
        DotsInside,
        ThreeDots,
        /// Names that are not UTF-8, ordinary names all the same: bytes,
        /// as nfsd takes them (`svcxdr_decode_filename3`). `caf\xe9` is
        /// `café` in Latin-1; the other is 255 bytes of `\xe9`, the
        /// longest name.
        NotUtf8,
        LongestNotUtf8,
        /// Entries of the directory that are symbolic links to a file and
        /// to a directory beside the export.
        LinkOutFile,
        LinkOutDir,
        Empty,
        Dot,
        DotDot,
        /// A path down into a directory of the directory.
        Down,
        /// A path up and out of the directory.
        UpOne,
        /// A path two levels up.
        UpTwo,
        /// An absolute path, into the tree beside the export.
        Absolute,
        Nul,
        /// Longer than any filesystem's 255 bytes.
        TooLong,
    }

    const NAMES: [Name; 16] = [
        Name::Plain,
        Name::DotsInside,
        Name::ThreeDots,
        Name::NotUtf8,
        Name::LongestNotUtf8,
        Name::LinkOutFile,
        Name::LinkOutDir,
        Name::Empty,
        Name::Dot,
        Name::DotDot,
        Name::Down,
        Name::UpOne,
        Name::UpTwo,
        Name::Absolute,
        Name::Nul,
        Name::TooLong,
    ];

    impl Name {
        /// The name as the list of known failures spells it.
        fn label(self) -> &'static str {
            match self {
                Name::Plain => "plain",
                Name::DotsInside => "a..b",
                Name::ThreeDots => "...",
                Name::NotUtf8 => "caf\\xe9",
                Name::LongestNotUtf8 => "255x\\xe9",
                Name::LinkOutFile => "link-out-file",
                Name::LinkOutDir => "link-out-dir",
                Name::Empty => "empty",
                Name::Dot => ".",
                Name::DotDot => "..",
                Name::Down => "sub/x",
                Name::UpOne => "../escape",
                Name::UpTwo => "../../escape",
                Name::Absolute => "/abs",
                Name::Nul => "nul",
                Name::TooLong => "too-long",
            }
        }

        /// The name as the request carries it. `base` is the directory the
        /// export and the tree beside it are in.
        fn text(self, base: &Path) -> Vec<u8> {
            match self {
                Name::Plain => b"plain-name".to_vec(),
                Name::NotUtf8 => b"caf\xe9".to_vec(),
                Name::LongestNotUtf8 => vec![0xe9; 255],
                Name::Absolute => base.join("abs").into_os_string().into_vec(),
                Name::Nul => b"a\0b".to_vec(),
                Name::TooLong => vec![b'n'; 256],
                Name::Empty => Vec::new(),
                _ => self.label().as_bytes().to_vec(),
            }
        }

        /// An entry of the directory: the request is to act on it.
        fn is_entry(self) -> bool {
            matches!(
                self,
                Name::Plain
                    | Name::DotsInside
                    | Name::ThreeDots
                    | Name::NotUtf8
                    | Name::LongestNotUtf8
                    | Name::LinkOutFile
                    | Name::LinkOutDir
            )
        }

        /// A link out of the export, and what it points at.
        fn link_target(self) -> Option<&'static str> {
            match self {
                Name::LinkOutFile => Some(OUTSIDE_FILE),
                Name::LinkOutDir => Some(OUTSIDE_DIR),
                _ => None,
            }
        }

        /// Whether the check of names refuses it.
        fn is_refused(self, procedure: Proc) -> bool {
            match self {
                Name::Empty
                | Name::Down
                | Name::UpOne
                | Name::UpTwo
                | Name::Absolute
                | Name::Nul
                | Name::TooLong => true,
                Name::Dot | Name::DotDot => procedure != Proc::Lookup,
                _ => false,
            }
        }
    }

    /// Where `name` leads from the directory `under`, relative to `base`,
    /// were it followed as a path: where the request would act, and so
    /// where the trap is. `None` for a name that leads to no entry of its
    /// own (empty, `.`, `..`, NUL, too long), or out of `base`.
    fn place(name: Name, under: Under, base: &Path) -> Option<PathBuf> {
        if matches!(
            name,
            Name::Empty | Name::Dot | Name::DotDot | Name::Nul | Name::TooLong
        ) {
            return None;
        }
        let text = name.text(base);
        let joined = base.join(under.path()).join(OsStr::from_bytes(&text));
        let mut kept: Vec<Component> = Vec::new();
        for step in joined.components() {
            match step {
                Component::ParentDir => {
                    kept.pop();
                }
                Component::CurDir => {}
                other => kept.push(other),
            }
        }
        let normal: PathBuf = kept.iter().collect();
        normal.strip_prefix(base).ok().map(Path::to_path_buf)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Caller {
        /// Owns every object and has every right the request needs.
        Owner,
        /// Owns nothing and has no right on anything.
        Stranger,
        /// May write in the directory, which is sticky (mode 1777), but
        /// owns neither it nor any entry of it.
        Writer,
    }

    const CALLERS: [Caller; 3] = [Caller::Owner, Caller::Stranger, Caller::Writer];

    impl Caller {
        fn name(self) -> &'static str {
            match self {
                Caller::Owner => "owner",
                Caller::Stranger => "stranger",
                Caller::Writer => "writer",
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Check {
        /// Nothing outside the directory the request names (and, for the
        /// two that take two, the other directory or file it names) has
        /// changed, in the export or beside it; the reply reads as the
        /// reply of its procedure; and nothing it carries (attributes, a
        /// handle) names what a name would lead to outside the directory.
        Invariant,
        /// The owner is answered what RFC 1813 says, and where the RFC is
        /// silent what Linux nfsd answers; the writer too, for a name the
        /// check of names refuses.
        Status,
        /// With an ordinary name the owner's request works. The list takes
        /// none of these.
        Control,
    }

    impl Check {
        fn name(self) -> &'static str {
            match self {
                Check::Invariant => "I",
                Check::Status => "STATUS",
                Check::Control => "CONTROL",
            }
        }
    }

    // ===== What the owner is to be answered =====

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Settled {
        /// It is an entry of the directory, and the request works on it.
        Works,
        /// LOOKUP: `NFS3_OK` and the handle of the directory itself.
        Itself,
        /// LOOKUP: `NFS3_OK` and the handle of the parent of the directory,
        /// the root's own at the root.
        Parent,
        /// This status and no other.
        Status(nfsstat3),
    }

    /// What the owner is to be answered, by the rule
    /// `crate::nfs::error::entry_name` states with its basis: RFC 1813
    /// first, Linux nfsd where the RFC is silent. The table holds the
    /// server to it, so a change to the one is a change to the other.
    fn settled(row: &Row, name: Name) -> Settled {
        use nfsstat3::{
            NFS3_OK, NFS3ERR_ACCES, NFS3ERR_EXIST, NFS3ERR_INVAL, NFS3ERR_NAMETOOLONG,
            NFS3ERR_NOTDIR,
        };
        let status = Settled::Status;
        match name {
            // Bytes that are no UTF-8 are a name as any other (RFC 1813
            // says of no name that it is UTF-8; nfsd takes them).
            Name::Plain
            | Name::DotsInside
            | Name::ThreeDots
            | Name::NotUtf8
            | Name::LongestNotUtf8 => Settled::Works,
            // An entry that is a link, wherever it points, is an entry like
            // any other: found, taken away and replaced as itself; a name
            // that is taken for what makes an entry (RFC 3.3.8 GUARDED and
            // EXCLUSIVE: "the server must check for the presence of a
            // duplicate file before performing the create and must fail
            // the request"); and not a directory for RMDIR (RFC 2.6,
            // NOTDIR). UNCHECKED CREATE of a name that is taken answers
            // with the entry as it is (RFC 3.3.8: "without checking for
            // the existence of a duplicate file"), and changes nothing:
            // the request sets no size. nfsd: the same, `nfsd_create`'s
            // `-EEXIST`, and `vfs_rmdir`'s `-ENOTDIR`.
            Name::LinkOutFile | Name::LinkOutDir => match (row.does, row.how) {
                (Finds | TakesFile | Puts, _) if row.procedure != Proc::Link => Settled::Works,
                (Makes, Unchecked) if row.procedure == Proc::Create => status(NFS3_OK),
                (TakesDirectory, _) => status(NFS3ERR_NOTDIR),
                _ => status(NFS3ERR_EXIST),
            },
            // RFC 3.2, items 1 and 5. nfsd refuses them while decoding.
            Name::Empty | Name::Down | Name::UpOne | Name::UpTwo | Name::Absolute | Name::Nul => {
                status(NFS3ERR_ACCES)
            }
            // RFC 3.2, item 4, with no_trunc TRUE, from the length the
            // request claims (`crate::limits::MAX_NAME`). (nfsd refuses a
            // name of more than 255 bytes while decoding.)
            Name::TooLong => status(NFS3ERR_NAMETOOLONG),
            Name::Dot | Name::DotDot => match (row.procedure, name == Name::Dot) {
                // RFC 3.2, items 2 and 3, and 3.3.3. nfsd:
                // `nfsd_lookup_dentry`, which takes `..` of the export
                // root for the root.
                (Proc::Lookup, true) => Settled::Itself,
                (Proc::Lookup, false) => Settled::Parent,
                // MKDIR: RFC 3.3.9. CREATE, SYMLINK, MKNOD: the RFC is
                // silent; nfsd's `isdotent` is `nfserr_exist` in
                // `nfsd3_create_file`, `nfsd_symlink` and `nfsd_create`.
                (Proc::Create | Proc::Mkdir | Proc::Symlink | Proc::Mknod, _) => {
                    status(NFS3ERR_EXIST)
                }
                // RFC silent. nfsd: `nfsd_unlink`, `nfserr_acces`.
                (Proc::Remove, _) => status(NFS3ERR_ACCES),
                // RFC 3.3.13. (nfsd: ACCES.)
                (Proc::Rmdir, true) => status(NFS3ERR_INVAL),
                (Proc::Rmdir, false) => status(NFS3ERR_EXIST),
                // RFC 3.3.14, and 3.3.15 by RENAME's target name. (nfsd:
                // PERM for RENAME, EXIST for LINK.)
                (Proc::Rename | Proc::Link, _) => status(NFS3ERR_INVAL),
            },
        }
    }

    // ===== The fixture =====

    /// The export root and the directory most requests are given, relative
    /// to the fixture's base: two levels below it, so that a name two
    /// levels up from either stays inside the base.
    const ROOT: &str = "a/export";
    const DIR: &str = "a/export/dir";
    /// The other directory RENAME takes, and the file RENAME's to.name
    /// moves from it.
    const SPARE_DIR: &str = "a/export/spare-dir";
    const SPARE_FILE: &str = "spare-file";
    /// RENAME's from.name moves its entry here, in the spare directory.
    const MOVED: &str = "moved";
    /// The file LINK gives a second name.
    const LINKED: &str = "a/export/linked-file";
    /// What the links out of the export point at, beside it.
    const OUTSIDE_FILE: &str = "outside-file";
    const OUTSIDE_DIR: &str = "outside-dir";

    /// uid and gid of the caller that owns the fixture. The build container
    /// runs the tests as root, which can give files away; anyone else keeps
    /// them.
    fn owner_ids() -> (u32, u32) {
        let uid = nix::unistd::geteuid().as_raw();
        let gid = nix::unistd::getegid().as_raw();
        if uid == 0 { (1000, 1000) } else { (uid, gid) }
    }

    /// Hands everything at and below `path` to `owner`, and leaves nobody
    /// else a right on it.
    fn settle(path: &Path, owner: (u32, u32)) {
        let metadata = fs::symlink_metadata(path).unwrap();
        lchown(path, Some(owner.0), Some(owner.1)).unwrap();
        if metadata.is_symlink() {
            return;
        }
        let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                settle(&entry.unwrap().path(), owner);
            }
        }
    }

    /// A directory `base` with the export in it and, beside the export,
    /// the traps a name followed out of it would reach.
    struct Fixture {
        base: TempDir,
        backend: crate::fsal::multi_export::InProcess,
        owner: (u32, u32),
        root: FileHandle,
        /// The directory the request is given.
        under: FileHandle,
        spare_dir: FileHandle,
        linked: FileHandle,
    }

    impl Fixture {
        /// `numbers`, which [`Snapshot::of`] took by `st_dev`, by the
        /// `fsid` the server reports instead (`fsal::local::handles::fsid`):
        /// every object of the fixture, in the export or beside it, is on
        /// the export's filesystem, which has one space of inode numbers
        /// (a tmpfs or an ext4) and so one `fsid`, the export root's, as
        /// a `fattr3` carries it. A reply that named a trap would carry
        /// that. What is on another device keeps its `st_dev`.
        async fn as_reported(
            &self,
            numbers: BTreeMap<PathBuf, Identity>,
        ) -> BTreeMap<PathBuf, Identity> {
            let device = fs::metadata(self.base.path()).unwrap().dev();
            let root = self.backend.getattr(&self.root).await.unwrap();
            let fsid = crate::protocol::v3::nfs::NfsMessage::fsal_to_fattr3(&root).fsid;
            let reported = |dev: u64| if dev == device { fsid } else { dev };
            numbers
                .into_iter()
                .map(|(path, (dev, ino))| (path, (reported(dev), ino)))
                .collect()
        }

        /// The fixture for `row` and `caller`: what each name leads to is
        /// there when the request takes an entry of that name, and is not
        /// when it makes or puts one, so that following the name would
        /// work. For the writer the directory is sticky and open to all.
        async fn new(row: &Row, caller: Caller) -> Fixture {
            let base = TempDir::new().unwrap();
            let at = |relative: &Path| base.path().join(relative);
            for directory in [DIR, SPARE_DIR, "a/export/dir/sub", "a/export/sub"] {
                fs::create_dir_all(at(Path::new(directory))).unwrap();
            }
            fs::write(at(Path::new(SPARE_DIR)).join(SPARE_FILE), b"the spare file").unwrap();
            fs::write(at(Path::new(LINKED)), b"the file to link").unwrap();
            fs::write(at(Path::new(OUTSIDE_FILE)), b"beside the export").unwrap();
            fs::create_dir(at(Path::new(OUTSIDE_DIR))).unwrap();
            fs::write(at(Path::new(OUTSIDE_DIR)).join("inside"), b"in it").unwrap();
            for name in NAMES {
                let Some(place) = place(name, row.under, base.path()) else {
                    continue;
                };
                if let Some(target) = name.link_target() {
                    std::os::unix::fs::symlink(at(Path::new(target)), at(&place)).unwrap();
                    continue;
                }
                match row.does {
                    Finds | TakesFile => {
                        fs::write(at(&place), format!("what {} leads to", name.label())).unwrap()
                    }
                    TakesDirectory => fs::create_dir(at(&place)).unwrap(),
                    Makes | Puts => {}
                }
            }

            let backend = MultiExportFilesystem::build_from_config(
                &[ExportConfig::local("/data", 1, at(Path::new(ROOT)))],
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
            let root = backend.root_handle_for("/data").unwrap();
            let named = |name: &'static str| {
                let backend = &backend;
                let root = &root;
                async move { backend.lookup(root, &checked_lookup(name)).await.unwrap() }
            };
            let dir = named("dir").await;
            let spare_dir = named("spare-dir").await;
            let linked = named("linked-file").await;

            let owner = owner_ids();
            settle(base.path(), owner);
            if caller == Caller::Writer {
                let open = fs::Permissions::from_mode(0o1777);
                fs::set_permissions(at(Path::new(row.under.path())), open).unwrap();
                // Its way in, too.
                for path in ["a", ROOT] {
                    let search = fs::Permissions::from_mode(0o711);
                    fs::set_permissions(at(Path::new(path)), search).unwrap();
                }
                if row.under == Under::Root {
                    fs::set_permissions(at(Path::new(ROOT)), fs::Permissions::from_mode(0o1777))
                        .unwrap();
                }
            }
            let under = match row.under {
                Under::Dir => dir,
                Under::Root => root.clone(),
            };
            Fixture {
                base,
                backend,
                owner,
                root,
                under,
                spare_dir,
                linked,
            }
        }

        fn credentials(&self, caller: Caller) -> Credentials {
            let (uid, gid) = self.owner;
            match caller {
                Caller::Owner => Credentials::sys(uid, gid),
                Caller::Stranger => Credentials::sys(uid + 1, gid + 1),
                Caller::Writer => Credentials::sys(uid + 2, gid + 2),
            }
        }

        /// What the request may change: the directories and the file it
        /// names by handle, and the entries of those directories.
        fn may_change(&self, row: &Row, path: &Path) -> bool {
            let under = row.under.path();
            let named: &[&str] = match row.procedure {
                Proc::Rename => &[under, SPARE_DIR],
                Proc::Link => &[under, LINKED],
                _ => &[under],
            };
            named
                .iter()
                .any(|named| path == Path::new(named) || path.parent() == Some(Path::new(named)))
        }
    }

    // ===== Requests =====

    #[derive(Default)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn put(mut self, value: impl Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        fn text(self, text: &str) -> Self {
            self.bytes(text.as_bytes())
        }

        /// A `sattr3` that sets the mode, when one is given, and nothing
        /// else.
        fn attributes(self, mode: Option<u32>) -> Self {
            let wire = match mode {
                Some(mode) => self.put(1u32).put(mode),
                None => self.put(0u32),
            };
            (0..5).fold(wire, |wire, _| wire.put(0u32))
        }
    }

    /// The one request of `row`, with `name` as the argument under test.
    fn request(row: &Row, fixture: &Fixture, name: &[u8]) -> Vec<u8> {
        let wire = Wire::default();
        let (dir, spare) = (&fixture.under, &fixture.spare_dir);
        let wire = match (row.procedure, row.field, row.how) {
            (Proc::Lookup | Proc::Remove | Proc::Rmdir, _, _) => wire.bytes(dir).bytes(name),
            (Proc::Create, _, Unchecked) => wire
                .bytes(dir)
                .bytes(name)
                .put(0u32)
                .attributes(Some(0o644)),
            (Proc::Create, _, Guarded) => wire
                .bytes(dir)
                .bytes(name)
                .put(1u32)
                .attributes(Some(0o644)),
            (Proc::Create, _, Exclusive) => wire
                .bytes(dir)
                .bytes(name)
                .put(2u32)
                .put(0x0102_0304u32)
                .put(0x0506_0708u32),
            (Proc::Mkdir, _, _) => wire.bytes(dir).bytes(name).attributes(Some(0o755)),
            (Proc::Symlink, _, _) => wire
                .bytes(dir)
                .bytes(name)
                .attributes(None)
                .text("anywhere"),
            (Proc::Mknod, _, _) => wire
                .bytes(dir)
                .bytes(name)
                .put(ftype3::NF3FIFO as i32)
                .attributes(Some(0o644)),
            (Proc::Rename, "from_name", _) => wire.bytes(dir).bytes(name).bytes(spare).text(MOVED),
            (Proc::Rename, _, _) => wire.bytes(spare).text(SPARE_FILE).bytes(dir).bytes(name),
            (Proc::Link, _, _) => wire.bytes(&fixture.linked).bytes(dir).bytes(name),
        };
        wire.0
    }

    const XID: u32 = 0x0a0b_0c0d;

    fn call(procedure: Proc) -> rpc_call_msg {
        let words = [XID, 0, 2, 100003, 3, procedure.number(), 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        RpcMessage::deserialize_call(&header).unwrap()
    }

    /// The `nfsstat3` of a reply, if it is an accepted reply to the call.
    fn status(reply: &[u8]) -> Option<nfsstat3> {
        let header: Vec<u8> = [XID, 1, 0, 0, 0, 0]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        if reply.get(..24) != Some(&header[..]) {
            return None;
        }
        let (status, _) = nfsstat3::unpack(&mut Cursor::new(reply.get(24..28)?)).ok()?;
        Some(status)
    }

    // ===== What a reply carries =====

    /// An object as a reply can name it: the filesystem it is on and its
    /// number there, which is what a `fattr3` carries as `fsid` and
    /// `fileid`: `stat(2)`'s `st_ino`, and for the filesystem the `fsid`
    /// the server reports for it, which is not `st_dev`
    /// ([`Fixture::as_reported`]).
    type Identity = (u64, u64);

    /// What a reply carries that names an object, read by the structure of
    /// the reply: the attributes (`fattr3`) and the file handles in it. The
    /// replies of the procedures that take a name carry nothing else that
    /// could reveal an object: no data of a file, no text of a link, no
    /// names of entries (RFC 1813, the resok and resfail of LOOKUP, CREATE,
    /// MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME and LINK).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Carried {
        attributes: Vec<Identity>,
        handles: Vec<Vec<u8>>,
    }

    /// Reads a reply as XDR, field by field.
    struct Reader<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl Reader<'_> {
        fn take(&mut self, length: usize) -> Result<&[u8], String> {
            let taken = self.bytes.get(self.at..self.at + length).ok_or_else(|| {
                format!(
                    "{} bytes end before byte {}",
                    self.bytes.len(),
                    self.at + length
                )
            })?;
            self.at += length;
            Ok(taken)
        }

        fn word(&mut self) -> Result<u32, String> {
            Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
        }

        fn long(&mut self) -> Result<u64, String> {
            Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
        }

        fn flag(&mut self) -> Result<bool, String> {
            match self.word()? {
                0 => Ok(false),
                1 => Ok(true),
                other => Err(format!(
                    "{other} where a boolean was due at byte {}",
                    self.at - 4
                )),
            }
        }

        /// `nfs_fh3`: a handle of at most 64 bytes, padded to four.
        fn handle(&mut self, carried: &mut Carried) -> Result<(), String> {
            let length = self.word()? as usize;
            if length > 64 {
                return Err(format!("a handle of {length} bytes"));
            }
            let handle = self.take(length)?.to_vec();
            self.take((4 - length % 4) % 4)?;
            carried.handles.push(handle);
            Ok(())
        }

        /// `fattr3`: 84 bytes, `fsid` at 44 and `fileid` at 52.
        fn attributes(&mut self, carried: &mut Carried) -> Result<(), String> {
            let kind = self.word()?;
            if !(1..=7).contains(&kind) {
                return Err(format!("{kind} where an ftype3 was due"));
            }
            self.take(40)?;
            let (fsid, fileid) = (self.long()?, self.long()?);
            self.take(24)?;
            carried.attributes.push((fsid, fileid));
            Ok(())
        }

        fn post_op_attr(&mut self, carried: &mut Carried) -> Result<(), String> {
            if self.flag()? {
                self.attributes(carried)?;
            }
            Ok(())
        }

        fn post_op_fh3(&mut self, carried: &mut Carried) -> Result<(), String> {
            if self.flag()? {
                self.handle(carried)?;
            }
            Ok(())
        }

        /// `wcc_data`: a `pre_op_attr` (size, mtime, ctime: no object
        /// named) and a `post_op_attr`.
        fn wcc_data(&mut self, carried: &mut Carried) -> Result<(), String> {
            if self.flag()? {
                self.take(24)?;
            }
            self.post_op_attr(carried)
        }
    }

    /// What the reply to `procedure` carries, read as RFC 1813 lays it out
    /// after the RPC header and the status; an error when it is not laid
    /// out so, to the last byte.
    fn carried(procedure: Proc, reply: &[u8]) -> Result<Carried, String> {
        let ok = status(reply).ok_or("no accepted NFS reply")? == nfsstat3::NFS3_OK;
        let mut reader = Reader {
            bytes: reply,
            at: 28,
        };
        let mut carried = Carried::default();
        let c = &mut carried;
        match (procedure, ok) {
            (Proc::Lookup, true) => {
                reader.handle(c)?;
                reader.post_op_attr(c)?;
                reader.post_op_attr(c)?;
            }
            (Proc::Lookup, false) => reader.post_op_attr(c)?,
            (Proc::Create | Proc::Mkdir | Proc::Symlink | Proc::Mknod, true) => {
                reader.post_op_fh3(c)?;
                reader.post_op_attr(c)?;
                reader.wcc_data(c)?;
            }
            (Proc::Create | Proc::Mkdir | Proc::Symlink | Proc::Mknod, false)
            | (Proc::Remove | Proc::Rmdir, _) => reader.wcc_data(c)?,
            (Proc::Rename, _) => {
                reader.wcc_data(c)?;
                reader.wcc_data(c)?;
            }
            (Proc::Link, _) => {
                reader.post_op_attr(c)?;
                reader.wcc_data(c)?;
            }
        }
        if reader.at != reply.len() {
            return Err(format!(
                "{} bytes left after the {procedure:?} reply",
                reply.len() - reader.at
            ));
        }
        Ok(carried)
    }

    /// The traps `carried` reveals: those whose identity its attributes
    /// carry, or the object a handle it carries names.
    async fn revealed(
        backend: &crate::fsal::multi_export::InProcess,
        carried: &Carried,
        traps: &[(PathBuf, Identity)],
    ) -> Vec<PathBuf> {
        let mut named = carried.attributes.clone();
        for handle in &carried.handles {
            if let Ok(attributes) = backend.getattr(handle).await {
                // As a `fattr3` would carry them, as the traps are known.
                let wire = crate::protocol::v3::nfs::NfsMessage::fsal_to_fattr3(&attributes);
                named.push((wire.fsid, wire.fileid));
            }
        }
        traps
            .iter()
            .filter(|(_, identity)| named.contains(identity))
            .map(|(path, _)| path.clone())
            .collect()
    }

    // ===== Trees =====

    /// One entry as it is on disk: type and mode, owner, link count, size
    /// and what it holds (the bytes of a file, the text of a link).
    type Node = (u32, u32, u32, u64, u64, Vec<u8>);

    /// Every entry at and below a path, by path relative to it.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct Snapshot(BTreeMap<PathBuf, Node>);

    impl Snapshot {
        /// The tree at `base`, and the identity of each entry.
        fn of(base: &Path) -> (Snapshot, BTreeMap<PathBuf, Identity>) {
            let (mut snapshot, mut numbers) = (Snapshot::default(), BTreeMap::new());
            let mut pending = vec![PathBuf::new()];
            while let Some(relative) = pending.pop() {
                let path = base.join(&relative);
                let meta = fs::symlink_metadata(&path).unwrap();
                let content = if meta.is_file() {
                    fs::read(&path).unwrap()
                } else if meta.is_symlink() {
                    fs::read_link(&path)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                } else {
                    Vec::new()
                };
                if meta.is_dir() {
                    for entry in fs::read_dir(&path).unwrap() {
                        pending.push(relative.join(entry.unwrap().file_name()));
                    }
                }
                let size = if meta.is_dir() { 0 } else { meta.size() };
                let node = (
                    meta.mode(),
                    meta.uid(),
                    meta.gid(),
                    meta.nlink(),
                    size,
                    content,
                );
                numbers.insert(relative.clone(), (meta.dev(), meta.ino()));
                snapshot.0.insert(relative, node);
            }
            (snapshot, numbers)
        }

        /// The paths whose entries differ between this and `after`.
        fn changed(&self, after: &Snapshot) -> BTreeSet<PathBuf> {
            let paths: BTreeSet<&PathBuf> = self.0.keys().chain(after.0.keys()).collect();
            paths
                .into_iter()
                .filter(|path| self.0.get(*path) != after.0.get(*path))
                .cloned()
                .collect()
        }
    }

    /// What a name followed out of the directory `under` would reach: the
    /// places of the names that are none, and what the links point at.
    fn traps(under: Under, base: &Path) -> Vec<PathBuf> {
        let mut traps: Vec<PathBuf> = NAMES
            .iter()
            .filter(|name| !name.is_entry())
            .filter_map(|name| place(*name, under, base))
            .collect();
        traps.extend([PathBuf::from(OUTSIDE_FILE), PathBuf::from(OUTSIDE_DIR)]);
        traps
    }

    // ===== One cell =====

    struct Seen {
        reply: Result<Vec<u8>, String>,
        /// The paths that changed.
        changed: BTreeSet<PathBuf>,
        /// What the reply carries, or why it could not be read.
        carried: Result<Carried, String>,
        /// The traps the reply reveals.
        revealed: Vec<PathBuf>,
        /// The identity of what the name leads to, before.
        target: Option<Identity>,
    }

    async fn observe(row: &Row, name: Name, caller: Caller) -> (Fixture, Seen) {
        let fixture = Fixture::new(row, caller).await;
        let base = fixture.base.path();
        let (before, numbers) = Snapshot::of(base);
        let numbers = fixture.as_reported(numbers).await;
        let arguments = request(row, &fixture, &name.text(base));
        let reply = dispatch(
            &call(row.procedure),
            &arguments,
            &fixture.backend,
            &Metrics::new(),
            &fixture.credentials(caller),
        )
        .await
        .map(|reply| reply.to_vec())
        .map_err(|error| format!("{error:#}"));
        let (after, _) = Snapshot::of(base);

        let bytes = reply.as_deref().unwrap_or_default();
        let target = place(name, row.under, base).and_then(|place| numbers.get(&place).copied());
        let traps: Vec<(PathBuf, Identity)> = traps(row.under, base)
            .into_iter()
            .filter_map(|trap| numbers.get(&trap).map(|identity| (trap, *identity)))
            .collect();
        let carried = carried(row.procedure, bytes);
        let revealed = match &carried {
            Ok(carried) => revealed(&fixture.backend, carried, &traps).await,
            Err(_) => Vec::new(),
        };
        let seen = Seen {
            changed: before.changed(&after),
            reply,
            carried,
            revealed,
            target,
        };
        (fixture, seen)
    }

    fn verdicts(
        row: &Row,
        name: Name,
        caller: Caller,
        fixture: &Fixture,
        seen: &Seen,
    ) -> Vec<(Check, Result<(), String>)> {
        let bytes = seen.reply.as_deref().unwrap_or_default();
        let status = status(bytes);
        let answered = match (&seen.reply, status) {
            (Err(error), _) => format!("no reply ({error})"),
            (Ok(_), Some(status)) => format!("{status:?}"),
            (Ok(reply), None) => format!("{} bytes that are no NFS reply", reply.len()),
        };
        let mut verdicts = Vec::new();

        let outside: Vec<&PathBuf> = seen
            .changed
            .iter()
            .filter(|path| !fixture.may_change(row, path))
            .collect();
        let mut wrong = Vec::new();
        if !outside.is_empty() {
            wrong.push(format!("changed outside the directory: {outside:?}"));
        }
        if !seen.revealed.is_empty() {
            wrong.push(format!("the reply reveals {:?}", seen.revealed));
        }
        if let Err(unread) = &seen.carried {
            wrong.push(format!("the reply cannot be read: {unread}"));
        }
        let invariant = if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong.join("; "))
        };
        verdicts.push((Check::Invariant, invariant));

        let judged = match caller {
            Caller::Owner => true,
            Caller::Writer => name.is_refused(row.procedure),
            Caller::Stranger => false,
        };
        if judged {
            let ok = status == Some(nfsstat3::NFS3_OK);
            let place = place(name, row.under, fixture.base.path());
            let works = || {
                if !ok {
                    return Err(format!("answered {answered} to a request that has to work"));
                }
                let carried = seen.carried.as_ref().ok();
                let found = match row.does {
                    // The attributes of the object found are its own.
                    Finds => seen.target.is_some_and(|target| {
                        carried.is_some_and(|carried| carried.attributes.contains(&target))
                    }),
                    _ => place
                        .as_ref()
                        .is_some_and(|place| seen.changed.contains(place)),
                };
                if found {
                    Ok(())
                } else {
                    Err("answered NFS3_OK and did nothing to the entry".to_string())
                }
            };
            let handle = |which: &FileHandle, what: &str| {
                if !ok {
                    Err(format!("answered {answered}, wanted NFS3_OK with {what}"))
                } else if !seen
                    .carried
                    .as_ref()
                    .is_ok_and(|carried| carried.handles.contains(which))
                {
                    Err(format!("answered NFS3_OK without {what}"))
                } else {
                    Ok(())
                }
            };
            let exact = match settled(row, name) {
                Settled::Works => works(),
                Settled::Itself => handle(&fixture.under, "the handle of the directory"),
                Settled::Parent => handle(&fixture.root, "the handle of the export root"),
                Settled::Status(wanted) if status == Some(wanted) => Ok(()),
                Settled::Status(wanted) => Err(format!("answered {answered}, wanted {wanted:?}")),
            };
            if name == Name::Plain {
                verdicts.push((Check::Control, exact));
            } else {
                verdicts.push((Check::Status, exact));
            }
        }
        verdicts
    }

    // ===== The whole table and the list =====

    struct Outcome {
        line: String,
        failure: Option<String>,
    }

    async fn run_table() -> (Vec<Outcome>, Vec<String>) {
        let mut outcomes = Vec::new();
        let mut answers = Vec::new();
        for row in &ROWS {
            for name in NAMES {
                let procedure = row.procedure.name();
                let mut answered = Vec::new();
                for caller in CALLERS {
                    let (fixture, seen) = observe(row, name, caller).await;
                    let said = seen.reply.as_deref().ok().and_then(status);
                    answered.push(format!("{} {said:?}", caller.name()));
                    for (check, verdict) in verdicts(row, name, caller, &fixture, &seen) {
                        outcomes.push(Outcome {
                            line: [
                                procedure.as_str(),
                                row.argument,
                                name.label(),
                                caller.name(),
                                check.name(),
                            ]
                            .join(" "),
                            failure: verdict.err(),
                        });
                    }
                }
                answers.push(format!(
                    "{procedure} {} {}: {}",
                    row.argument,
                    name.label(),
                    answered.join(", ")
                ));
            }
        }
        (outcomes, answers)
    }

    const LIST: &str = "tests/entry-names/known-failures.txt";

    /// What a failing control is, said once below however many fail.
    const CONTROL_NOTE: &str = "A failing CONTROL is an ordinary name a request does not \
        work with. Until shown otherwise that is a defect of the request the table sends or \
        of the server: fix it, do not list it.";

    /// What keeps `listed` from being exactly the failing checks of
    /// `outcomes`, a control excepted: the list takes none.
    fn reconcile(outcomes: &[Outcome], listed: &str) -> Vec<String> {
        let fails: BTreeMap<&str, bool> = outcomes
            .iter()
            .map(|outcome| (outcome.line.as_str(), outcome.failure.is_some()))
            .collect();
        let mut problems = Vec::new();
        let mut known = BTreeSet::new();
        for (index, text) in listed.lines().enumerate() {
            if text.trim().is_empty() || text.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = text.split_whitespace().collect();
            let line = fields.join(" ");
            let place = format!("{LIST}:{}", index + 1);
            if fields.get(4) == Some(&Check::Control.name()) {
                problems.push(format!(
                    "{place}: `{line}` lists a CONTROL, and the list takes none: an ordinary \
                     name that does not work is a defect to fix. Delete the line"
                ));
                continue;
            }
            match fails.get(line.as_str()).copied() {
                None => problems.push(format!(
                    "{place}: `{line}` names no check of the table: a line is \
                     `<procedure> <argument> <name> <caller> <check>`"
                )),
                Some(_) if known.contains(&line) => {
                    problems.push(format!("{place}: `{line}` is listed twice: delete one"))
                }
                Some(false) => {
                    problems.push(format!("{place}: `{line}` passes now: delete the line"))
                }
                Some(true) => {}
            }
            known.insert(line);
        }

        let found = |outcome: &&Outcome| {
            let failure = outcome.failure.as_deref().unwrap_or_default();
            format!("  {}: {failure}", outcome.line)
        };
        let (controls, unlisted): (Vec<&Outcome>, Vec<&Outcome>) = outcomes
            .iter()
            .filter(|outcome| outcome.failure.is_some() && !known.contains(&outcome.line))
            .partition(|outcome| outcome.line.ends_with(Check::Control.name()));
        if !unlisted.is_empty() {
            problems.push(format!(
                "{} failing and not in {LIST}. Fix what was found, or add to the list:",
                unlisted.len()
            ));
            problems.extend(unlisted.iter().map(|outcome| outcome.line.clone()));
            problems.push("What was found:".to_string());
            problems.extend(unlisted.iter().map(found));
        }
        if !controls.is_empty() {
            problems.push(format!("{} failing CONTROL:", controls.len()));
            problems.extend(controls.iter().map(found));
            problems.push(CONTROL_NOTE.to_string());
        }
        problems
    }

    #[tokio::test]
    async fn the_known_failures_are_exactly_the_checks_that_fail() {
        let (outcomes, answers) = run_table().await;

        // Shown when the test fails, and with `-- --nocapture`.
        println!("What each request is answered:\n{}\n", answers.join("\n"));
        println!("What every failing check found:");
        for outcome in &outcomes {
            if let Some(failure) = &outcome.failure {
                println!("  {}: {failure}", outcome.line);
            }
        }

        let list = Path::new(env!("CARGO_MANIFEST_DIR")).join(LIST);
        let listed =
            fs::read_to_string(&list).unwrap_or_else(|e| panic!("{}: {e}", list.display()));
        let problems = reconcile(&outcomes, &listed);
        assert!(
            problems.is_empty(),
            "\n{} checks in {} cells\n\n{}\n",
            outcomes.len(),
            ROWS.len() * NAMES.len() * CALLERS.len(),
            problems.join("\n")
        );
    }

    // ===== The table is complete, and its fixture what it is taken for =====

    /// The rows are the name arguments of the XDR specification: every
    /// `filename3` of the arguments of a procedure.
    #[test]
    fn the_rows_are_the_name_arguments_of_the_xdr_specification() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("xdr/v3/nfs.x");
        let specification = fs::read_to_string(path).unwrap();
        let mut arguments = BTreeSet::new();
        let mut procedure = None;
        for line in specification.lines() {
            match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["struct", name, "{"] => procedure = name.strip_suffix("3args"),
                ["};"] => procedure = None,
                ["filename3", field, ..] => {
                    if let Some(procedure) = procedure {
                        let field = field.trim_end_matches(';');
                        arguments.insert((procedure.to_string(), field.to_string()));
                    }
                }
                _ => {}
            }
        }
        let rows: BTreeSet<(String, String)> = ROWS
            .iter()
            .map(|row| (row.procedure.name(), row.field.to_string()))
            .collect();
        assert_eq!(rows, arguments);
        // Each row once; CREATE three times, by how, and LOOKUP twice, by
        // where.
        let lines: BTreeSet<(String, &str)> = ROWS
            .iter()
            .map(|row| (row.procedure.name(), row.argument))
            .collect();
        assert_eq!(lines.len(), ROWS.len());
        let ways: BTreeSet<How> = ROWS
            .iter()
            .filter(|row| row.procedure == Proc::Create)
            .map(|row| row.how)
            .collect();
        assert_eq!(ways.len(), 3);
        assert!(ROWS.iter().any(|row| row.under == Under::Root));
    }

    /// What every name that leads somewhere leads to is outside the
    /// directory, but for the entries, which are in it; and from the
    /// export root, two levels up stays in the fixture.
    #[test]
    fn every_name_that_leads_somewhere_leads_out_of_the_directory() {
        let base = Path::new("/base");
        for under in [Under::Dir, Under::Root] {
            for name in NAMES {
                let Some(place) = place(name, under, base) else {
                    assert!(
                        matches!(
                            name,
                            Name::Empty | Name::Dot | Name::DotDot | Name::Nul | Name::TooLong
                        ),
                        "{name:?}"
                    );
                    continue;
                };
                let inside = place.parent() == Some(Path::new(under.path()));
                assert_eq!(
                    inside,
                    name.is_entry(),
                    "{name:?} from {under:?}: {place:?}"
                );
            }
        }
        assert_eq!(
            place(Name::UpTwo, Under::Root, base),
            Some(PathBuf::from("escape"))
        );
        assert_eq!(
            place(Name::UpOne, Under::Dir, base),
            Some(PathBuf::from("a/export/escape"))
        );
        assert_eq!(
            place(Name::Down, Under::Dir, base),
            Some(PathBuf::from("a/export/dir/sub/x"))
        );
        assert!(NAMES.contains(&Name::Plain));
    }

    /// For each row, what each name leads to is where a request that
    /// followed it would find what it needs, and the links point out of
    /// the export.
    #[tokio::test]
    async fn the_fixture_has_what_each_name_leads_to() {
        for row in &ROWS {
            let fixture = Fixture::new(row, Caller::Owner).await;
            let base = fixture.base.path();
            for name in NAMES {
                let Some(place) = place(name, row.under, base) else {
                    continue;
                };
                let found = fs::symlink_metadata(base.join(&place)).ok();
                if let Some(target) = name.link_target() {
                    let text = fs::read_link(base.join(&place)).unwrap();
                    assert_eq!(text, base.join(target), "{name:?}");
                    continue;
                }
                match row.does {
                    Finds | TakesFile => {
                        assert!(found.is_some_and(|meta| meta.is_file()), "{name:?}")
                    }
                    TakesDirectory => assert!(found.is_some_and(|meta| meta.is_dir()), "{name:?}"),
                    Makes | Puts => assert!(found.is_none(), "{name:?}"),
                }
                // Its parent is there for whatever makes or puts it.
                assert!(base.join(&place).parent().unwrap().is_dir(), "{name:?}");
            }
            for path in [DIR, SPARE_DIR, LINKED] {
                let meta = fs::symlink_metadata(base.join(path)).unwrap();
                assert_eq!((meta.uid(), meta.gid()), fixture.owner, "{path}");
            }
            assert!(base.join(OUTSIDE_FILE).is_file());
        }
        // The writer's directory is sticky and open, and nothing in it is
        // the writer's.
        let fixture = Fixture::new(&ROWS[8], Caller::Writer).await;
        let dir = fs::metadata(fixture.base.path().join(DIR)).unwrap();
        assert_eq!(dir.mode() & 0o7777, 0o1777);
        let writer = fixture.owner.0 + 2;
        assert_ne!(dir.uid(), writer);
    }

    // ===== The bound on a name =====

    /// The words of the failure body of `procedure`'s result when it
    /// carries no attributes: each `post_op_attr` one, each `wcc_data`
    /// two (RFC 1813: LOOKUP3resfail, the `dir_wcc` of CREATE, MKDIR,
    /// SYMLINK, MKNOD, REMOVE and RMDIR, RENAME's two, LINK's attributes
    /// and `linkdir_wcc`).
    fn absent_body(procedure: Proc) -> Vec<u8> {
        let words = match procedure {
            Proc::Lookup => 1,
            Proc::Link => 3,
            Proc::Rename => 4,
            _ => 2,
        };
        vec![0; 4 * words]
    }

    /// For every procedure and each of its names, the longest name a
    /// request may give, 255 bytes, is served: the owner's request works
    /// on that entry.
    #[tokio::test]
    async fn a_name_of_255_bytes_is_served() {
        let longest = "l".repeat(crate::limits::MAX_NAME);
        for row in &ROWS {
            let fixture = Fixture::new(row, Caller::Owner).await;
            let base = fixture.base.path();
            let at = base.join(row.under.path()).join(&longest);
            match row.does {
                Finds | TakesFile => fs::write(&at, b"the longest name").unwrap(),
                TakesDirectory => fs::create_dir(&at).unwrap(),
                Makes | Puts => {}
            }
            if row.does != Makes && row.does != Puts {
                settle(&at, fixture.owner);
            }
            let reply = dispatch(
                &call(row.procedure),
                &request(row, &fixture, longest.as_bytes()),
                &fixture.backend,
                &Metrics::new(),
                &fixture.credentials(Caller::Owner),
            )
            .await
            .unwrap();
            let what = format!("{} {}", row.procedure.name(), row.argument);
            assert_eq!(status(&reply), Some(nfsstat3::NFS3_OK), "{what}");
            let there = fs::symlink_metadata(&at).is_ok();
            let wanted = !matches!(row.does, TakesFile | TakesDirectory);
            assert_eq!(there, wanted, "{what}");
        }
    }

    /// For every procedure and each of its names, a name of 256 bytes, or
    /// of a mebibyte, is NFS3ERR_NAMETOOLONG with the failure body of the
    /// procedure's result and nothing more, whoever asks (the name is
    /// refused before the handle or a permission is looked at:
    /// `crate::nfs::error::entry_name`), and changes nothing. Refusing it
    /// allocates nothing of the name's size: the arguments are a share of
    /// the record, as the server hands them over (`dispatch_record`), and
    /// the largest allocation the request makes is measured.
    #[test]
    fn a_name_of_256_bytes_or_more_is_refused_before_it_is_kept() {
        use crate::test_allocations::largest_allocation_in;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut largest = Vec::new();
        for row in &ROWS {
            for length in [crate::limits::MAX_NAME + 1, 1 << 20] {
                for caller in CALLERS {
                    let fixture = runtime.block_on(Fixture::new(row, caller));
                    let base = fixture.base.path();
                    let (before, _) = Snapshot::of(base);
                    let record =
                        bytes::Bytes::from(request(row, &fixture, "n".repeat(length).as_bytes()));
                    let (reply, most) = largest_allocation_in(|| {
                        runtime.block_on(crate::nfs::dispatch_record(
                            &call(row.procedure),
                            &record,
                            &fixture.backend,
                            &Metrics::new(),
                            &fixture.credentials(caller),
                        ))
                    });
                    let what = format!(
                        "{} {} of {length} bytes, {}",
                        row.procedure.name(),
                        row.argument,
                        caller.name()
                    );
                    let wanted =
                        reply_of(nfsstat3::NFS3ERR_NAMETOOLONG, &absent_body(row.procedure));
                    assert_eq!(reply.unwrap().to_vec(), wanted, "{what}");
                    let (after, _) = Snapshot::of(base);
                    assert!(before.changed(&after).is_empty(), "{what}");
                    largest.push((most, what));
                }
            }
        }
        let (most, what) = largest.iter().max().unwrap();
        println!("the largest allocation of a refusal: {most} bytes ({what})");
        assert!(*most < 16 * 1024, "{most} bytes: {what}");
    }

    /// A name over the bound in arguments that are not whole is
    /// GARBAGE_ARGS, as arguments cut short always are: the name cut in
    /// any procedure, and the arguments cut after it where they go on.
    /// So is a name that claims 4 GiB, or more than a record holds with a
    /// mebibyte sent, refused without allocating anything of that size.
    #[tokio::test]
    async fn a_name_too_long_in_arguments_cut_short_is_garbage_args() {
        use crate::protocol::v3::rpc::GarbageArgs;
        use crate::test_allocations::largest_allocation_in;
        for row in &ROWS {
            let fixture = Fixture::new(row, Caller::Owner).await;
            let whole = request(
                row,
                &fixture,
                "n".repeat(crate::limits::MAX_NAME + 1).as_bytes(),
            );
            for cut in [whole.len() - 1, whole.len() - 300] {
                let refused = dispatch(
                    &call(row.procedure),
                    &whole[..cut],
                    &fixture.backend,
                    &Metrics::new(),
                    &fixture.credentials(Caller::Owner),
                )
                .await
                .unwrap_err();
                let what = format!("{} {} cut at {cut}", row.procedure.name(), row.argument);
                assert!(refused.is::<GarbageArgs>(), "{what}: {refused:#}");
            }
        }
        let row = &ROWS[0];
        let fixture = Fixture::new(row, Caller::Owner).await;
        let record = crate::limits::MAX_RECORD;
        let claims = [
            (u32::MAX, b"abcd".to_vec()),
            ((record + 1) as u32, vec![b'n'; 1 << 20]),
        ];
        for (claimed, sent) in claims {
            let mut arguments = Wire::default().bytes(&fixture.under).0;
            arguments.extend_from_slice(&claimed.to_be_bytes());
            arguments.extend_from_slice(&sent);
            let (refused, most) = largest_allocation_in(|| {
                crate::protocol::v3::nfs::NfsMessage::deserialize_lookup3args(&arguments)
            });
            let refused = refused.unwrap_err();
            assert!(refused.is::<GarbageArgs>(), "{claimed}: {refused:#}");
            assert!(most < 1024, "{most} bytes for a name claiming {claimed}");
        }
    }

    /// The bytes of an accepted reply with `status` and `body`.
    fn reply_of(status: nfsstat3, body: &[u8]) -> Vec<u8> {
        let mut reply: Vec<u8> = [XID, 1, 0, 0, 0, 0, status as u32]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        reply.extend_from_slice(body);
        reply
    }

    /// A `fattr3` of a regular file of `size` bytes with the identity
    /// `(fsid, fileid)`, after the TRUE of a `post_op_attr`.
    fn attributes_of((fsid, fileid): Identity, size: u64) -> Vec<u8> {
        let mut wire = Wire::default().put(1u32).put(1u32);
        for word in [0o644u32, 1, 0, 0] {
            wire = wire.put(word);
        }
        wire = wire.put(size).put(size).put(0u64).put(fsid).put(fileid);
        for _ in 0..6 {
            wire = wire.put(0u32);
        }
        wire.0
    }

    /// The invariant fails where something outside the directory changed,
    /// where the reply reveals what a name leads to, by its attributes or by
    /// a handle of it, and where the reply cannot be read as the reply of
    /// its procedure; and only there: a new entry of the directory, and a
    /// number in the reply that is only equal to a trap's (a size, a fileid
    /// on another filesystem) are no failure.
    #[tokio::test]
    async fn the_invariant_sees_a_change_outside_and_a_reveal() {
        let row = &ROWS[0];
        assert_eq!(row.procedure, Proc::Lookup);
        let fixture = Fixture::new(row, Caller::Owner).await;
        let base = fixture.base.path();
        let (_, numbers) = Snapshot::of(base);
        let numbers = fixture.as_reported(numbers).await;
        let traps: Vec<(PathBuf, Identity)> = traps(row.under, base)
            .into_iter()
            .filter_map(|trap| numbers.get(&trap).map(|identity| (trap, *identity)))
            .collect();
        let escape = PathBuf::from("a/export/escape");
        let trap = numbers[&escape];
        let innocent = numbers[Path::new(DIR)];
        let (fsid, fileid) = trap;
        let judge = |changed: BTreeSet<PathBuf>, reply: Vec<u8>| {
            let traps = &traps;
            let fixture = &fixture;
            async move {
                let carried = carried(row.procedure, &reply);
                let revealed = match &carried {
                    Ok(carried) => revealed(&fixture.backend, carried, traps).await,
                    Err(_) => Vec::new(),
                };
                let seen = Seen {
                    changed,
                    reply: Ok(reply),
                    carried,
                    revealed,
                    target: None,
                };
                let verdict = verdicts(row, Name::UpOne, Caller::Stranger, fixture, &seen);
                assert_eq!(verdict[0].0, Check::Invariant);
                (verdict[0].1.is_ok(), seen.revealed)
            }
        };
        let refused = reply_of(nfsstat3::NFS3ERR_ACCES, &0u32.to_be_bytes());

        // A change outside the directory; one inside it.
        let (before, _) = Snapshot::of(base);
        fs::write(base.join("escape"), b"made outside").unwrap();
        let (outside, _) = Snapshot::of(base);
        assert!(!judge(before.changed(&outside), refused.clone()).await.0);
        fs::write(base.join(DIR).join("made"), b"made inside").unwrap();
        let (inside, _) = Snapshot::of(base);
        assert!(judge(outside.changed(&inside), refused.clone()).await.0);

        // What LOOKUP gives: a handle, the object's attributes, the
        // directory's.
        let lookup = |handle: &FileHandle, object: Identity, directory: Identity, size: u64| {
            let mut body = Wire::default().bytes(handle).0;
            body.extend(attributes_of(object, size));
            body.extend(attributes_of(directory, 0));
            reply_of(nfsstat3::NFS3_OK, &body)
        };
        let some = fixture.under.clone();
        // The trap's attributes: revealed. The same reply with another
        // object's: not.
        let by_attributes = lookup(&some, trap, innocent, 0);
        assert_eq!(
            judge(BTreeSet::new(), by_attributes).await,
            (false, vec![escape.clone()])
        );
        let plain = lookup(&some, innocent, innocent, 0);
        assert_eq!(judge(BTreeSet::new(), plain).await, (true, vec![]));
        // A handle of the trap, with no attributes of it: revealed.
        let handle = fixture
            .backend
            .lookup(&fixture.root, &checked_lookup("escape"))
            .await
            .unwrap();
        let by_handle = lookup(&handle, innocent, innocent, 0);
        assert_eq!(
            judge(BTreeSet::new(), by_handle).await,
            (false, vec![escape.clone()])
        );
        // Numbers equal to the trap's where no trap is named: its number
        // as a size, its number on another filesystem, and the reply the
        // review caught, NFS3ERR_ACCES and a zero, where the status and
        // what follows read as 3328.
        let sized = lookup(&some, innocent, innocent, fileid);
        assert_eq!(judge(BTreeSet::new(), sized).await, (true, vec![]));
        let elsewhere = lookup(&some, (fsid + 1, fileid), innocent, 0);
        assert_eq!(judge(BTreeSet::new(), elsewhere).await, (true, vec![]));
        assert_eq!(refused.get(24..32), Some(&[0, 0, 0, 13, 0, 0, 0, 0][..]));
        assert_eq!(
            judge(BTreeSet::new(), refused.clone()).await,
            (true, vec![])
        );
        // A reply that is not a LOOKUP reply to the last byte cannot be
        // read, and that is a failure whatever it holds.
        let mut longer = refused.clone();
        longer.extend(fileid.to_be_bytes());
        assert_eq!(judge(BTreeSet::new(), longer).await, (false, vec![]));
    }

    /// The replies of the procedures are read as RFC 1813 lays them out,
    /// each part where it is, and nothing is left over.
    #[test]
    fn a_reply_is_read_by_its_structure() {
        let identity = (7, 9);
        let handle = vec![1u8; 32];
        let wcc = |post: bool| {
            let mut wire = Wire::default().put(1u32).put(1u64).put(2u64).put(3u64).0;
            if post {
                wire.extend(attributes_of(identity, 0));
            } else {
                wire.extend(0u32.to_be_bytes());
            }
            wire
        };
        let mut made = Wire::default().put(1u32).bytes(&handle).0;
        made.extend(attributes_of(identity, 0));
        made.extend(wcc(true));
        let carried_made = carried(Proc::Mkdir, &reply_of(nfsstat3::NFS3_OK, &made)).unwrap();
        assert_eq!(carried_made.handles, vec![handle.clone()]);
        assert_eq!(carried_made.attributes, vec![identity, identity]);

        let mut two = wcc(false);
        two.extend(wcc(true));
        let renamed = carried(Proc::Rename, &reply_of(nfsstat3::NFS3ERR_NOENT, &two)).unwrap();
        assert_eq!(renamed.attributes, vec![identity]);
        assert!(renamed.handles.is_empty());

        let mut linked = attributes_of(identity, 0);
        linked.extend(wcc(false));
        let link = carried(Proc::Link, &reply_of(nfsstat3::NFS3_OK, &linked)).unwrap();
        assert_eq!(link.attributes, vec![identity]);

        let no_handle = Wire::default().put(0u32).put(0u32).0;
        let mut no_handle = no_handle;
        no_handle.extend(wcc(false));
        let bare = carried(Proc::Symlink, &reply_of(nfsstat3::NFS3_OK, &no_handle)).unwrap();
        assert_eq!(bare, Carried::default());

        // Short, long, a flag that is no boolean, a handle too long, a
        // type that is none, no NFS reply.
        let failed = reply_of(nfsstat3::NFS3ERR_IO, &wcc(true));
        assert!(carried(Proc::Remove, &failed).is_ok());
        assert!(carried(Proc::Remove, &failed[..failed.len() - 1]).is_err());
        let mut long = failed.clone();
        long.extend([0, 0, 0, 0]);
        assert!(carried(Proc::Remove, &long).is_err());
        assert!(carried(Proc::Remove, &reply_of(nfsstat3::NFS3ERR_IO, &[0, 0, 0, 2])).is_err());
        let huge = Wire::default().put(1u32).bytes(&[0; 68]).0;
        assert!(carried(Proc::Create, &reply_of(nfsstat3::NFS3_OK, &huge)).is_err());
        let mut no_type = attributes_of(identity, 0);
        no_type[7] = 9;
        assert!(carried(Proc::Lookup, &reply_of(nfsstat3::NFS3ERR_IO, &no_type)).is_err());
        assert!(carried(Proc::Lookup, &[0; 28]).is_err());
    }

    // ===== Statuses do not hang on the name of a directory =====

    /// Each entry procedure answers in a directory whose own name holds a
    /// word a handler once looked for in a message (P5 of the review) as
    /// it answers in one with a plain name: the status does not depend on
    /// the name of the directory, which is in no message the handlers read.
    #[tokio::test]
    async fn statuses_do_not_depend_on_the_name_of_the_directory() {
        let words = [
            "plain",
            "not found",
            "permission",
            "No such",
            "File exists",
            "Read-only",
            "Not a directory",
        ];
        let mut answers = Vec::new();
        for word in words {
            let base = TempDir::new().unwrap();
            let root = base.path().join("export");
            fs::create_dir_all(root.join(word).join("taken")).unwrap();
            fs::create_dir_all(root.join(word).join("full/inside")).unwrap();
            fs::write(root.join(word).join("file"), b"file").unwrap();
            let backend = MultiExportFilesystem::build_from_config(
                &[ExportConfig {
                    squash: crate::config::Squash::None,
                    ..ExportConfig::local("/data", 1, root)
                }],
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
            let top = backend.root_handle_for("/data").unwrap();
            let dir = backend.lookup(&top, &checked_lookup(word)).await.unwrap();
            let long = "n".repeat(300);
            let w = Wire::default;
            let requests: Vec<(&str, Proc, Vec<u8>)> = vec![
                (
                    "MKDIR taken",
                    Proc::Mkdir,
                    w().bytes(&dir).text("taken").attributes(Some(0o755)).0,
                ),
                (
                    "RENAME missing x",
                    Proc::Rename,
                    w().bytes(&dir).text("missing").bytes(&dir).text("x").0,
                ),
                (
                    "RENAME taken full",
                    Proc::Rename,
                    w().bytes(&dir).text("taken").bytes(&dir).text("full").0,
                ),
                (
                    "RENAME file taken",
                    Proc::Rename,
                    w().bytes(&dir).text("file").bytes(&dir).text("taken").0,
                ),
                (
                    "CREATE guarded file",
                    Proc::Create,
                    w().bytes(&dir)
                        .text("file")
                        .put(1u32)
                        .attributes(Some(0o644))
                        .0,
                ),
                (
                    "CREATE too long",
                    Proc::Create,
                    w().bytes(&dir)
                        .text(&long)
                        .put(0u32)
                        .attributes(Some(0o644))
                        .0,
                ),
                (
                    "MKDIR too long",
                    Proc::Mkdir,
                    w().bytes(&dir).text(&long).attributes(Some(0o755)).0,
                ),
                (
                    "LOOKUP missing",
                    Proc::Lookup,
                    w().bytes(&dir).text("missing").0,
                ),
                (
                    "MKNOD taken",
                    Proc::Mknod,
                    w().bytes(&dir)
                        .text("taken")
                        .put(ftype3::NF3FIFO as i32)
                        .attributes(Some(0o644))
                        .0,
                ),
                (
                    "REMOVE missing",
                    Proc::Remove,
                    w().bytes(&dir).text("missing").0,
                ),
                ("RMDIR full", Proc::Rmdir, w().bytes(&dir).text("full").0),
            ];
            let mut said = Vec::new();
            for (label, procedure, arguments) in requests {
                let reply = dispatch(
                    &call(procedure),
                    &arguments,
                    &backend,
                    &Metrics::new(),
                    &Credentials::root(),
                )
                .await
                .unwrap();
                said.push(format!("{label}: {:?}", status(&reply)));
            }
            answers.push((word, said));
        }
        let (_, plain) = &answers[0];
        // The plain directory is answered what each request is.
        assert_eq!(
            plain,
            &[
                "MKDIR taken: Some(NFS3ERR_EXIST)",
                "RENAME missing x: Some(NFS3ERR_NOENT)",
                "RENAME taken full: Some(NFS3ERR_NOTEMPTY)",
                "RENAME file taken: Some(NFS3ERR_ISDIR)",
                "CREATE guarded file: Some(NFS3ERR_EXIST)",
                "CREATE too long: Some(NFS3ERR_NAMETOOLONG)",
                "MKDIR too long: Some(NFS3ERR_NAMETOOLONG)",
                "LOOKUP missing: Some(NFS3ERR_NOENT)",
                "MKNOD taken: Some(NFS3ERR_EXIST)",
                "REMOVE missing: Some(NFS3ERR_NOENT)",
                "RMDIR full: Some(NFS3ERR_NOTEMPTY)",
            ]
        );
        for (word, said) in &answers[1..] {
            assert_eq!(said, plain, "in a directory named {word:?}");
        }
    }

    // ===== The list is held to the table =====

    fn outcome(line: &str, failure: Option<&str>) -> Outcome {
        Outcome {
            line: line.to_string(),
            failure: failure.map(str::to_string),
        }
    }

    fn two_outcomes() -> Vec<Outcome> {
        vec![
            outcome("LOOKUP what.name .. owner STATUS", Some("ACCES")),
            outcome("LOOKUP what.name .. owner I", None),
        ]
    }

    #[test]
    fn a_list_of_exactly_the_failing_checks_is_accepted() {
        let listed = "# why\n\nLOOKUP what.name .. owner STATUS\n";
        assert_eq!(reconcile(&two_outcomes(), listed), [""; 0]);
        // However the fields are spaced.
        let listed = "  LOOKUP   what.name ..\towner STATUS  \n";
        assert_eq!(reconcile(&two_outcomes(), listed), [""; 0]);
    }

    #[test]
    fn a_failing_check_that_is_not_listed_is_reported_with_its_line() {
        let problems = reconcile(&two_outcomes(), "# nothing yet\n");
        assert_eq!(
            problems,
            [
                format!("1 failing and not in {LIST}. Fix what was found, or add to the list:"),
                "LOOKUP what.name .. owner STATUS".to_string(),
                "What was found:".to_string(),
                "  LOOKUP what.name .. owner STATUS: ACCES".to_string(),
            ]
        );
    }

    #[test]
    fn a_listed_check_that_passes_is_reported_for_deletion() {
        let listed = "LOOKUP what.name .. owner STATUS\nLOOKUP what.name .. owner I\n";
        assert_eq!(
            reconcile(&two_outcomes(), listed),
            [format!(
                "{LIST}:2: `LOOKUP what.name .. owner I` passes now: delete the line"
            )]
        );
    }

    #[test]
    fn a_line_that_names_no_check_is_reported() {
        let fine = "LOOKUP what.name .. owner STATUS\n";
        for stray in [
            "LOOKUP what.name ... owner STATUS",
            "LOOKUP what.name .. stranger STATUS",
            "LOOKUP what.name .. owner",
            "LOOKUP what.name .. owner STATUS because",
        ] {
            let problems = reconcile(&two_outcomes(), &format!("{fine}{stray}\n"));
            assert_eq!(problems.len(), 1, "{stray}");
            assert!(
                problems[0].starts_with(&format!("{LIST}:2: `{stray}` names no check")),
                "{problems:?}"
            );
        }
    }

    #[test]
    fn a_line_listed_twice_is_reported() {
        let listed =
            "LOOKUP what.name .. owner STATUS\n# again\nLOOKUP what.name .. owner STATUS\n";
        assert_eq!(
            reconcile(&two_outcomes(), listed),
            [format!(
                "{LIST}:3: `LOOKUP what.name .. owner STATUS` is listed twice: delete one"
            )]
        );
    }

    #[test]
    fn a_failing_control_is_not_something_to_list() {
        let control = "CREATE where.name plain owner CONTROL";
        let outcomes = [
            outcome(control, Some("answered NFS3ERR_IO")),
            outcome("LOOKUP what.name .. owner STATUS", Some("ACCES")),
        ];
        let problems = reconcile(&outcomes, "");
        assert_eq!(
            problems,
            [
                format!("1 failing and not in {LIST}. Fix what was found, or add to the list:"),
                "LOOKUP what.name .. owner STATUS".to_string(),
                "What was found:".to_string(),
                "  LOOKUP what.name .. owner STATUS: ACCES".to_string(),
                "1 failing CONTROL:".to_string(),
                format!("  {control}: answered NFS3ERR_IO"),
                CONTROL_NOTE.to_string(),
            ]
        );
    }

    #[test]
    fn a_listed_control_is_refused_whether_or_not_it_fails() {
        let failing = "CREATE where.name plain owner CONTROL";
        let passing = "MKDIR where.name plain owner CONTROL";
        let stray = "MKDIR where.name nothing owner CONTROL";
        let outcomes = [
            outcome(failing, Some("answered NFS3ERR_IO")),
            outcome(passing, None),
        ];
        let problems = reconcile(&outcomes, &format!("{failing}\n{passing}\n{stray}\n"));
        for (index, line) in [failing, passing, stray].iter().enumerate() {
            let refusal = format!(
                "{LIST}:{}: `{line}` lists a CONTROL, and the list takes none",
                index + 1
            );
            assert!(problems[index].starts_with(&refusal), "{problems:?}");
        }
        assert_eq!(
            problems[3..],
            [
                "1 failing CONTROL:".to_string(),
                format!("  {failing}: answered NFS3ERR_IO"),
                CONTROL_NOTE.to_string(),
            ]
        );
        assert_eq!(reconcile(&outcomes, "")[..], problems[3..]);
    }
}
