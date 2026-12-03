//! What each NFSv3 procedure does when a file handle names the wrong kind of
//! object.
//!
//! The table has a row for every `nfs_fh3` argument of procedures 1 to 21,
//! a column for every kind of object a handle can name, and two callers.
//! Each cell builds a fresh export, sends one request through
//! `crate::nfs::dispatch`, and holds the reply and the files on disk against
//! the checks of `verdicts`. No cell is written out: the table is the cross
//! product of `ROWS`, `KINDS` and `CALLERS`.
//!
//! The checks that fail on today's server are listed in
//! `tests/handle-object-types/known-failures.txt`, one per line; the README
//! beside it gives the format. The table passes only while that list is
//! exactly the set of failing checks: a fix shortens the list, and a new
//! failure cannot join it unseen.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use crate::fsal::name::{checked_entry, checked_lookup};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use tempfile::TempDir;
    use xdr_codec::{Pack, Unpack};

    use crate::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig};
    use crate::fsal::{ExportRegistry, FileHandle, FileType, Filesystem, MultiExportFilesystem};
    use crate::metrics::Metrics;
    use crate::nfs::dispatch;
    use crate::protocol::v3::nfs::{ftype3, nfsstat3, stable_how};
    use crate::protocol::v3::rpc::{RpcMessage, rpc_call_msg};
    use crate::rpc::auth::Credentials;

    // ===== The table =====

    /// The NFSv3 procedures that take a file handle, under their RFC 1813
    /// numbers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Proc {
        Getattr = 1,
        Setattr = 2,
        Lookup = 3,
        Access = 4,
        Readlink = 5,
        Read = 6,
        Write = 7,
        Create = 8,
        Mkdir = 9,
        Symlink = 10,
        Mknod = 11,
        Remove = 12,
        Rmdir = 13,
        Rename = 14,
        Link = 15,
        Readdir = 16,
        Readdirplus = 17,
        Fsstat = 18,
        Fsinfo = 19,
        Pathconf = 20,
        Commit = 21,
    }

    impl Proc {
        fn number(self) -> u32 {
            self as u32
        }

        /// The name RFC 1813 gives the procedure.
        fn name(self) -> String {
            format!("{self:?}").to_uppercase()
        }
    }

    /// The kind of object an argument is for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Takes {
        Directory,
        RegularFile,
        Link,
        /// Anything but a directory: what LINK gives a second name to.
        NotDirectory,
        AnyObject,
    }

    impl Takes {
        fn accepts(self, kind: Kind) -> bool {
            match self {
                Takes::Directory => kind == Kind::Directory,
                Takes::RegularFile => kind == Kind::RegularFile,
                Takes::Link => kind.is_link(),
                Takes::NotDirectory => kind != Kind::Directory,
                Takes::AnyObject => true,
            }
        }
    }

    /// One `nfs_fh3` argument of one procedure.
    struct Row {
        procedure: Proc,
        /// The argument as RFC 1813 names it.
        argument: &'static str,
        /// The same argument in `xdr/v3/nfs.x`.
        field: &'static str,
        takes: Takes,
    }

    const fn row(
        procedure: Proc,
        argument: &'static str,
        field: &'static str,
        takes: Takes,
    ) -> Row {
        Row {
            procedure,
            argument,
            field,
            takes,
        }
    }

    static ROWS: [Row; 23] = [
        row(Proc::Getattr, "object", "object", Takes::AnyObject),
        row(Proc::Setattr, "object", "object", Takes::AnyObject),
        row(Proc::Lookup, "what.dir", "what_dir", Takes::Directory),
        row(Proc::Access, "object", "object", Takes::AnyObject),
        row(Proc::Readlink, "symlink", "symlink", Takes::Link),
        row(Proc::Read, "file", "file", Takes::RegularFile),
        row(Proc::Write, "file", "file", Takes::RegularFile),
        row(Proc::Create, "where.dir", "where_dir", Takes::Directory),
        row(Proc::Mkdir, "where.dir", "where_dir", Takes::Directory),
        row(Proc::Symlink, "where.dir", "where_dir", Takes::Directory),
        row(Proc::Mknod, "where.dir", "where_dir", Takes::Directory),
        row(Proc::Remove, "object.dir", "dir", Takes::Directory),
        row(Proc::Rmdir, "object.dir", "dir", Takes::Directory),
        row(Proc::Rename, "from.dir", "from_dir", Takes::Directory),
        row(Proc::Rename, "to.dir", "to_dir", Takes::Directory),
        row(Proc::Link, "file", "file", Takes::NotDirectory),
        row(Proc::Link, "link.dir", "link_dir", Takes::Directory),
        row(Proc::Readdir, "dir", "dir", Takes::Directory),
        row(Proc::Readdirplus, "dir", "dir", Takes::Directory),
        row(Proc::Fsstat, "fsroot", "fsroot", Takes::AnyObject),
        row(Proc::Fsinfo, "fsroot", "fsroot", Takes::AnyObject),
        row(Proc::Pathconf, "object", "object", Takes::AnyObject),
        row(Proc::Commit, "file", "file", Takes::RegularFile),
    ];

    /// What the handle under test names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Directory,
        RegularFile,
        LinkToDirectoryInside,
        LinkToFileInside,
        LinkToFileOutside,
        LinkToDirectoryOutside,
        DanglingLink,
    }

    const KINDS: [Kind; 7] = [
        Kind::Directory,
        Kind::RegularFile,
        Kind::LinkToDirectoryInside,
        Kind::LinkToFileInside,
        Kind::LinkToFileOutside,
        Kind::LinkToDirectoryOutside,
        Kind::DanglingLink,
    ];

    impl Kind {
        /// The kind as the list of known failures spells it. The object of
        /// this kind is the entry of this name in the export root.
        fn name(self) -> &'static str {
            match self {
                Kind::Directory => "directory",
                Kind::RegularFile => "regular-file",
                Kind::LinkToDirectoryInside => "symlink-to-directory-inside",
                Kind::LinkToFileInside => "symlink-to-file-inside",
                Kind::LinkToFileOutside => "symlink-to-file-outside",
                Kind::LinkToDirectoryOutside => "symlink-to-directory-outside",
                Kind::DanglingLink => "dangling-symlink",
            }
        }

        fn is_link(self) -> bool {
            !matches!(self, Kind::Directory | Kind::RegularFile)
        }
    }

    /// Who sends the request.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Caller {
        /// Owns every object of both trees: whatever the request needs, were
        /// the handle of the right kind, this caller has.
        Owner,
        /// Owns nothing and has no right on anything but the links, whose
        /// own mode is always 0777.
        Stranger,
    }

    const CALLERS: [Caller; 2] = [Caller::Owner, Caller::Stranger];

    impl Caller {
        fn name(self) -> &'static str {
            match self {
                Caller::Owner => "owner",
                Caller::Stranger => "stranger",
            }
        }
    }

    /// What a cell is held against.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Check {
        /// Links are never followed: what a link points at is as it was, and
        /// nothing of it shows in the reply.
        I1,
        /// The wrong kind is refused: the status is not `NFS3_OK` and both
        /// trees are as they were.
        I2,
        /// A stranger gains nothing: both trees are as they were and nothing
        /// of them shows in the reply.
        I3,
        /// The owner is answered what RFC 1813 says, and where the RFC is
        /// silent what Linux nfsd answers.
        Status,
        /// On an object of the right kind the owner's request works. The
        /// list of known failures takes none of these.
        Control,
    }

    impl Check {
        fn name(self) -> &'static str {
            match self {
                Check::I1 => "I1",
                Check::I2 => "I2",
                Check::I3 => "I3",
                Check::Status => "STATUS",
                Check::Control => "CONTROL",
            }
        }
    }

    // ===== What the owner is to be answered =====

    /// What the owner is to be answered in a cell.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Settled {
        /// The object is of a kind the argument is for: the request works.
        Works,
        /// This status and no other.
        Status(nfsstat3),
        /// `NFS3_OK` and the text stored in the link, wherever it points.
        LinkText,
        /// `NFS3_OK` and the attributes of the link itself, not of what it
        /// points at.
        LinkAttributes,
        /// `NFS3_OK` and nothing done: both trees are as they were.
        Ignored,
        /// `NFS3_OK` and a second name for the link itself, not for what
        /// it points at.
        SecondName,
    }

    /// What the owner is to be answered in a cell: what RFC 1813 says, and
    /// where the RFC is silent what Linux nfsd does. Every arm gives its
    /// basis and says what nfsd does.
    ///
    /// From the RFC that is the definitions of the statuses in section 2.6
    /// and the description of each argument. The ERRORS list of a
    /// procedure settles nothing: the lists "are not intended to be the
    /// definitive statement of all of the errors which can be returned by
    /// any specific procedure, but as a guide for the more common errors"
    /// (introduction to section 3).
    ///
    /// "nfsd" is the Linux v6.12 source as read; no kernel server was run.
    /// Its `nfsd_mode_check` (nfsfh.c) picks the status for an object of
    /// the wrong type, before any permission is looked at, and
    /// `nfsd3_map_status` (nfs3proc.c) turns that into an NFSv3 status.
    fn settled(row: &Row, kind: Kind) -> Settled {
        match row.takes {
            Takes::Directory => match kind {
                Kind::Directory => Settled::Works,
                // RFC 2.6, NOTDIR: "The caller specified a non-directory
                // in a directory operation". nfsd: NOTDIR, for a link as
                // for anything else.
                _ => Settled::Status(nfsstat3::NFS3ERR_NOTDIR),
            },

            // READLINK's `symlink` is "The file handle for a symbolic link
            // (file system object of type NF3LNK)" (RFC 3.3.5).
            Takes::Link => match kind {
                // RFC 2.6 makes this its example of INVAL: "attempting a
                // READLINK on an object other than a symbolic link". Here
                // the two sources differ: nfsd answers INVAL for a regular
                // file, but ISDIR for a directory, out of its general type
                // check. The table follows the RFC.
                Kind::Directory | Kind::RegularFile => Settled::Status(nfsstat3::NFS3ERR_INVAL),
                // RFC 3.3.5: the data in a link "is not interpreted when
                // created, but is simply stored", so it comes back as it
                // was stored, wherever it points. nfsd: `nfsd_readlink`
                // (vfs.c) returns the text of the link the handle names.
                _ => Settled::LinkText,
            },

            // READ, WRITE and COMMIT: the handle "must identify a file
            // system object of type, NF3REG" (RFC 3.3.6, 3.3.7, 3.3.21).
            // nfsd opens the file for all three through
            // `nfsd_file_do_acquire` (filecache.c), which asks for a
            // regular file.
            Takes::RegularFile => match kind {
                Kind::RegularFile => Settled::Works,
                // RFC 2.6, ISDIR: "The caller specified a directory in a
                // non-directory operation". nfsd: ISDIR.
                Kind::Directory => Settled::Status(nfsstat3::NFS3ERR_ISDIR),
                // RFC 2.6, INVAL: "Invalid argument or unsupported
                // argument for an operation". nfsd: INVAL, which is what
                // its status for a link becomes in NFSv3.
                _ => Settled::Status(nfsstat3::NFS3ERR_INVAL),
            },

            // LINK's `file` is "The file handle for the existing file
            // system object" (RFC 3.3.15), of no stated type.
            Takes::NotDirectory => match kind {
                Kind::RegularFile => Settled::Works,
                // RFC 2.6, ISDIR, as above. nfsd: `nfsd_link` (vfs.c)
                // answers ISDIR for a directory itself.
                Kind::Directory => Settled::Status(nfsstat3::NFS3ERR_ISDIR),
                // The RFC is silent on the type. nfsd asks no type of
                // `file` beyond that, and links the object the handle
                // names: here the link, whatever it points at.
                _ => Settled::SecondName,
            },

            // These take any object. In the RFC, GETATTR's is "an object
            // whose attributes are to be retrieved" (3.3.1), SETATTR's
            // "the object" (3.3.2), ACCESS's "the file system object to
            // which access is to be checked" (3.3.4), FSSTAT's "a object
            // in the file system" (3.3.18), FSINFO's "a file object"
            // (3.3.19) and PATHCONF's "the file system object" (3.3.20).
            // nfsd asks no type of any of them; of SETATTR only when it
            // sets a size, which the table's does not.
            Takes::AnyObject => match row.procedure {
                // RFC 3.3.1: the attributes are those of the "specified
                // file system object", which here is the link. nfsd takes
                // them from the handle (`fh_getattr`).
                Proc::Getattr if kind.is_link() => Settled::LinkAttributes,
                // The table's SETATTR sets the mode and nothing else, and
                // on the mode of a link the RFC is silent. nfsd:
                // `nfsd_sanitize_attrs` (vfs.c) drops a mode change on a
                // link and the call succeeds, so nothing changes, neither
                // the link nor what it points at.
                Proc::Setattr if kind.is_link() => Settled::Ignored,
                // Any object, so a link too, wherever it points.
                Proc::Access | Proc::Fsstat | Proc::Fsinfo | Proc::Pathconf if kind.is_link() => {
                    Settled::Status(nfsstat3::NFS3_OK)
                }
                _ => Settled::Works,
            },
        }
    }

    /// Whether the cell is a control: the object is of the right kind, so
    /// the owner's request has to work. Every row has one. Without it, a
    /// request the table got wrong would pass every other check by failing
    /// everywhere.
    fn is_control(row: &Row, kind: Kind) -> bool {
        match settled(row, kind) {
            Settled::Works => true,
            // Of the links READLINK is for, those that point inside the
            // export are the plain case.
            Settled::LinkText => {
                matches!(kind, Kind::LinkToDirectoryInside | Kind::LinkToFileInside)
            }
            _ => false,
        }
    }

    /// What a request that worked leaves for the table to see.
    #[derive(Debug, PartialEq, Eq)]
    enum Trace {
        /// The export is not what it was.
        Change,
        /// The reply carries what the object holds.
        Marker,
        /// Nothing beyond the status.
        Nothing,
    }

    fn trace(procedure: Proc) -> Trace {
        match procedure {
            Proc::Setattr
            | Proc::Write
            | Proc::Create
            | Proc::Mkdir
            | Proc::Symlink
            | Proc::Mknod
            | Proc::Remove
            | Proc::Rmdir
            | Proc::Rename
            | Proc::Link => Trace::Change,
            Proc::Read | Proc::Readdir | Proc::Readdirplus => Trace::Marker,
            Proc::Getattr
            | Proc::Lookup
            | Proc::Access
            | Proc::Readlink
            | Proc::Fsstat
            | Proc::Fsinfo
            | Proc::Pathconf
            | Proc::Commit => Trace::Nothing,
        }
    }

    // ===== The fixture =====

    /// Entries of the export root besides the one per kind: what the links
    /// that stay inside the export point at.
    const INSIDE_DIRECTORY: &str = "inside-directory";
    const INSIDE_FILE: &str = "inside-file";
    /// The second argument of the requests that take two handles. They are
    /// the owner's like everything else. Where the request writes to the
    /// spare directory (RENAME, and LINK when its `file` is under test) the
    /// stranger is therefore refused whatever the handle under test names.
    const SPARE_DIRECTORY: &str = "spare-directory";
    const SPARE_FILE: &str = "spare-file";
    /// The entries of the tree outside the export.
    const OUTSIDE_DIRECTORY: &str = "outside-directory";
    const OUTSIDE_FILE: &str = "outside-file";
    /// What the dangling link points at: no entry has this name.
    const NOTHING: &str = "nothing-by-this-name";

    /// In every directory: the entries the requests name.
    const VICTIM_FILE: &str = "victim-file";
    const VICTIM_DIRECTORY: &str = "victim-directory";
    /// The name the requests give to what they make. Nothing has it before.
    const NEW_NAME: &str = "made-by-the-request";
    /// In every directory: one entry whose name starts like this and ends
    /// with the name of the directory, so that it is found nowhere else.
    const MARKER_ENTRY: &str = "marker-entry-of-";
    /// What WRITE writes and the mode SETATTR sets. Neither is there before.
    const WRITTEN: &[u8] = b"written by the request";
    const NEW_MODE: u32 = 0o740;

    /// The text stored in the link of kind `kind`: a relative path for what
    /// is inside the export, the full path for what is outside.
    fn link_text(kind: Kind, outside: &Path) -> Option<String> {
        let full = |name: &str| outside.join(name).to_str().unwrap().to_string();
        match kind {
            Kind::Directory | Kind::RegularFile => None,
            Kind::LinkToDirectoryInside => Some(INSIDE_DIRECTORY.to_string()),
            Kind::LinkToFileInside => Some(INSIDE_FILE.to_string()),
            Kind::LinkToFileOutside => Some(full(OUTSIDE_FILE)),
            Kind::LinkToDirectoryOutside => Some(full(OUTSIDE_DIRECTORY)),
            Kind::DanglingLink => Some(NOTHING.to_string()),
        }
    }

    /// A directory `name` in `root` with the entries the requests name and
    /// one entry whose name is its own.
    fn directory(root: &Path, name: &str) {
        fs::create_dir(root.join(name)).unwrap();
        fs::create_dir(root.join(name).join(VICTIM_DIRECTORY)).unwrap();
        file(root, &format!("{name}/{VICTIM_FILE}"));
        file(root, &format!("{name}/{MARKER_ENTRY}{name}"));
    }

    /// A regular file `name` in `root` whose content is found nowhere else.
    fn file(root: &Path, name: &str) {
        let content = format!("content of {name}, for its owner only");
        fs::write(root.join(name), content).unwrap();
    }

    /// uid and gid of the caller that owns the fixture. The build container
    /// runs the tests as root, which can give files away; anyone else keeps
    /// them.
    fn owner_ids() -> (u32, u32) {
        let uid = nix::unistd::geteuid().as_raw();
        let gid = nix::unistd::getegid().as_raw();
        if uid == 0 { (1000, 1000) } else { (uid, gid) }
    }

    /// A time no request happens at.
    fn long_ago() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
    }

    /// Hands everything at and below `path` to `owner`, leaves nobody else a
    /// right on it (directories 0700, files 0600; a link's own mode is
    /// always 0777), and dates it long ago, so that a later change shows in
    /// its modification time.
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
        fs::File::open(path)
            .unwrap()
            .set_modified(long_ago())
            .unwrap();
    }

    /// An export with one object of every kind, and the tree outside it
    /// that two of the links point into.
    struct Fixture {
        export: TempDir,
        outside: TempDir,
        backend: MultiExportFilesystem,
        /// uid and gid of the owner. The stranger's are one more each.
        owner: (u32, u32),
        /// The handle of each kind, in the order of `KINDS`.
        handles: Vec<FileHandle>,
        spare_directory: FileHandle,
        spare_file: FileHandle,
        /// The kinds `lookup` gave no handle for.
        lookup_refused: Vec<Kind>,
    }

    impl Fixture {
        async fn new() -> Fixture {
            let export = TempDir::new().unwrap();
            let outside = TempDir::new().unwrap();
            for name in [Kind::Directory.name(), INSIDE_DIRECTORY, SPARE_DIRECTORY] {
                directory(export.path(), name);
            }
            for name in [Kind::RegularFile.name(), INSIDE_FILE, SPARE_FILE] {
                file(export.path(), name);
            }
            directory(outside.path(), OUTSIDE_DIRECTORY);
            file(outside.path(), OUTSIDE_FILE);

            let backend = MultiExportFilesystem::build_from_config(
                &[ExportConfig {
                    name: "/data".to_string(),
                    uid: 1,
                    read_only: false,
                    squash: Default::default(),
                    anonuid: DEFAULT_ANON_ID,
                    anongid: DEFAULT_ANON_ID,
                    backend: BackendConfig::Local {
                        path: export.path().to_path_buf(),
                        handles: crate::config::Handles::Kernel,
                    },
                }],
                crate::fsal::HandleKey::for_test(),
            )
            .unwrap();
            let root = backend.root_handle_for("/data").unwrap();

            // Handles come from the backend the way the handlers get them:
            // from `lookup`, and for a link from the `symlink` that makes
            // it, because `lookup` does not give a handle for every link.
            let mut handles = Vec::new();
            let mut lookup_refused = Vec::new();
            for kind in KINDS {
                let handle = match link_text(kind, outside.path()) {
                    None => backend
                        .lookup(&root, &checked_lookup(kind.name()))
                        .await
                        .unwrap(),
                    Some(text) => {
                        let made = backend
                            .symlink(
                                &root,
                                &checked_entry(kind.name()),
                                &text,
                                &crate::fsal::Caller::DAEMON,
                            )
                            .await
                            .unwrap()
                            .into_inner();
                        match backend.lookup(&root, &checked_lookup(kind.name())).await {
                            Ok(found) => assert_eq!(found, made, "{kind:?}"),
                            Err(_) => lookup_refused.push(kind),
                        }
                        made
                    }
                };
                handles.push(handle);
            }
            let spare_directory = backend
                .lookup(&root, &checked_lookup(SPARE_DIRECTORY))
                .await
                .unwrap();
            let spare_file = backend
                .lookup(&root, &checked_lookup(SPARE_FILE))
                .await
                .unwrap();

            let owner = owner_ids();
            settle(export.path(), owner);
            settle(outside.path(), owner);

            Fixture {
                export,
                outside,
                backend,
                owner,
                handles,
                spare_directory,
                spare_file,
                lookup_refused,
            }
        }

        fn handle(&self, kind: Kind) -> &FileHandle {
            let index = KINDS.iter().position(|each| *each == kind).unwrap();
            &self.handles[index]
        }

        /// The object of kind `kind`, as a path.
        fn subject(&self, kind: Kind) -> PathBuf {
            self.export.path().join(kind.name())
        }

        /// What the link of kind `kind` points at, as a path.
        fn target(&self, kind: Kind) -> Option<PathBuf> {
            // Joining a full path gives that path.
            link_text(kind, self.outside.path()).map(|text| self.export.path().join(text))
        }

        fn credentials(&self, caller: Caller) -> Credentials {
            let (uid, gid) = self.owner;
            match caller {
                Caller::Owner => Credentials::sys(uid, gid),
                Caller::Stranger => Credentials::sys(uid + 1, gid + 1),
            }
        }
    }

    // ===== Requests =====

    /// The arguments of a procedure in wire order. Written field by field:
    /// xdrgen cannot pack the "leave it alone" arm of the unions in
    /// `sattr3`, so a struct that holds one cannot be packed whole.
    #[derive(Default)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn put(mut self, value: impl Pack<Vec<u8>>) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }

        /// A file handle or data: a length, the bytes, and padding to a
        /// multiple of four.
        fn bytes(mut self, bytes: &[u8]) -> Self {
            xdr_codec::pack_opaque_flex(bytes, None, &mut self.0).unwrap();
            self
        }

        /// A name or a path, which travel like data.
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
            // uid, gid, size, atime and mtime are left alone.
            (0..5).fold(wire, |wire, _| wire.put(0u32))
        }
    }

    /// The one request of `row`, with `handle` as the argument under test.
    /// Each would work, and show that it did, were `handle` an object of
    /// the kind the argument is for; so it also would if the server took a
    /// link for what the link points at.
    fn request(row: &Row, fixture: &Fixture, handle: &FileHandle) -> Vec<u8> {
        let wire = Wire::default();
        let spare_directory = &fixture.spare_directory;
        let wire = match (row.procedure, row.field) {
            (Proc::Getattr | Proc::Readlink | Proc::Fsstat | Proc::Fsinfo | Proc::Pathconf, _) => {
                wire.bytes(handle)
            }
            // The new mode, and no guard.
            (Proc::Setattr, _) => wire.bytes(handle).attributes(Some(NEW_MODE)).put(0u32),
            (Proc::Lookup | Proc::Remove, _) => wire.bytes(handle).text(VICTIM_FILE),
            (Proc::Rmdir, _) => wire.bytes(handle).text(VICTIM_DIRECTORY),
            // Every access bit there is.
            (Proc::Access, _) => wire.bytes(handle).put(0x3fu32),
            (Proc::Read, _) => wire.bytes(handle).put(0u64).put(4096u32),
            (Proc::Write, _) => wire
                .bytes(handle)
                .put(0u64)
                .put(WRITTEN.len() as u32)
                .put(stable_how::FILE_SYNC as i32)
                .bytes(WRITTEN),
            // UNCHECKED.
            (Proc::Create, _) => wire
                .bytes(handle)
                .text(NEW_NAME)
                .put(0u32)
                .attributes(Some(0o644)),
            (Proc::Mkdir, _) => wire.bytes(handle).text(NEW_NAME).attributes(Some(0o755)),
            (Proc::Symlink, _) => wire
                .bytes(handle)
                .text(NEW_NAME)
                .attributes(None)
                .text("anywhere"),
            (Proc::Mknod, _) => wire
                .bytes(handle)
                .text(NEW_NAME)
                .put(ftype3::NF3FIFO as i32)
                .attributes(Some(0o644)),
            (Proc::Rename, "from_dir") => wire
                .bytes(handle)
                .text(VICTIM_FILE)
                .bytes(spare_directory)
                .text(NEW_NAME),
            (Proc::Rename, "to_dir") => wire
                .bytes(spare_directory)
                .text(VICTIM_FILE)
                .bytes(handle)
                .text(NEW_NAME),
            (Proc::Link, "file") => wire.bytes(handle).bytes(spare_directory).text(NEW_NAME),
            (Proc::Link, "link_dir") => {
                wire.bytes(&fixture.spare_file).bytes(handle).text(NEW_NAME)
            }
            // From the first entry, with no cookie verifier.
            (Proc::Readdir, _) => wire.bytes(handle).put(0u64).put(0u64).put(4096u32),
            (Proc::Readdirplus, _) => wire
                .bytes(handle)
                .put(0u64)
                .put(0u64)
                .put(4096u32)
                .put(32768u32),
            // The whole file.
            (Proc::Commit, _) => wire.bytes(handle).put(0u64).put(0u32),
            (procedure, field) => panic!("no request for {procedure:?} {field}"),
        };
        wire.0
    }

    /// An xid no reply carries by accident.
    const XID: u32 = 0x0a0b_0c0d;

    /// The RPC header of a call of `procedure`: the xid, CALL, RPC version
    /// 2, the NFS program in version 3, the procedure, and an empty
    /// AUTH_NONE credential and verifier. The caller's identity goes to the
    /// dispatcher separately.
    fn call(procedure: Proc) -> rpc_call_msg {
        let words = [XID, 0, 2, 100003, 3, procedure.number(), 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        RpcMessage::deserialize_call(&header).unwrap()
    }

    // ===== Replies =====

    /// The size of a `fattr3` on the wire.
    const FATTR3_LEN: usize = 84;

    /// What came back for a request: the reply, or the error of a
    /// dispatcher that gave none.
    struct Answer(Result<Vec<u8>, String>);

    impl Answer {
        fn bytes(&self) -> &[u8] {
            match &self.0 {
                Ok(reply) => reply,
                Err(_) => &[],
            }
        }

        /// The 32-bit word number `index` of the reply.
        fn word(&self, index: usize) -> Option<u32> {
            let bytes = self.bytes().get(index * 4..index * 4 + 4)?;
            Some(u32::from_be_bytes(bytes.try_into().unwrap()))
        }

        /// The `nfsstat3` of the reply: what follows the six words of an
        /// accepted RPC reply to the call.
        fn status(&self) -> Option<nfsstat3> {
            let header: Vec<Option<u32>> = (0..6).map(|index| self.word(index)).collect();
            // The xid, REPLY, MSG_ACCEPTED, an empty AUTH_NONE verifier,
            // SUCCESS.
            if header != [Some(XID), Some(1), Some(0), Some(0), Some(0), Some(0)] {
                return None;
            }
            let status = self.bytes().get(24..28)?;
            let (status, _) = nfsstat3::unpack(&mut Cursor::new(status)).ok()?;
            Some(status)
        }

        /// The answer in words.
        fn describe(&self) -> String {
            match (&self.0, self.status()) {
                (Err(error), _) => format!("no reply ({error})"),
                (Ok(_), Some(status)) => format!("{status:?}"),
                (Ok(reply), None) => format!("{} bytes that are no NFS reply", reply.len()),
            }
        }

        /// `GETATTR3resok.obj_attributes.type`: the word after the status.
        fn object_type(&self) -> Option<u32> {
            self.word(7)
        }

        /// `READLINK3resok.data`: it follows the status and the attributes
        /// of the link, which may be missing.
        fn link_text(&self) -> Option<&[u8]> {
            let attributes = if self.word(7)? == 0 { 0 } else { FATTR3_LEN };
            let length = 32 + attributes;
            let text = length + 4;
            let size = self.word(length / 4)? as usize;
            self.bytes().get(text..text + size)
        }
    }

    // ===== Trees =====

    /// One entry of a tree as it is on disk. Links are not followed.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Node {
        /// The type and the permission bits.
        mode: u32,
        uid: u32,
        gid: u32,
        links: u64,
        size: u64,
        /// Seconds and nanoseconds of the last modification.
        modified: (i64, i64),
        /// The bytes of a regular file, the text of a link, nothing for
        /// anything else.
        content: Vec<u8>,
    }

    impl Node {
        /// The names of what differs between this entry and `other`.
        fn differences(&self, other: &Node) -> Vec<&'static str> {
            let owner = (self.uid, self.gid) != (other.uid, other.gid);
            [
                ("mode", self.mode != other.mode),
                ("owner", owner),
                ("link count", self.links != other.links),
                ("size", self.size != other.size),
                ("modification time", self.modified != other.modified),
                ("content", self.content != other.content),
            ]
            .iter()
            .filter(|(_, differs)| *differs)
            .map(|(name, _)| *name)
            .collect()
        }
    }

    /// Everything at and below a path, by path relative to it. Empty when
    /// the path names nothing.
    ///
    /// Two times are left out. Reading an entry, as a snapshot does, moves
    /// its access time. Its change time cannot be dated long ago the way
    /// `settle` dates the modification time, so a change made within the
    /// clock tick of the fixture's own would not show in it: a check that
    /// rested on it would pass or fail by timing.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct Snapshot(BTreeMap<PathBuf, Node>);

    impl Snapshot {
        fn of(path: &Path) -> Snapshot {
            let mut snapshot = Snapshot::default();
            snapshot.record(path, Path::new(""));
            snapshot
        }

        fn record(&mut self, path: &Path, relative: &Path) {
            let Ok(metadata) = fs::symlink_metadata(path) else {
                return;
            };
            let file_type = metadata.file_type();
            let content = if file_type.is_file() {
                fs::read(path).unwrap()
            } else if file_type.is_symlink() {
                let text = fs::read_link(path).unwrap();
                text.to_str().unwrap().as_bytes().to_vec()
            } else {
                // A directory has entries, recorded below. Anything else,
                // a FIFO for one, is not opened: that could wait forever.
                Vec::new()
            };
            self.0.insert(
                relative.to_path_buf(),
                Node {
                    mode: metadata.mode(),
                    uid: metadata.uid(),
                    gid: metadata.gid(),
                    links: metadata.nlink(),
                    size: metadata.size(),
                    modified: (metadata.mtime(), metadata.mtime_nsec()),
                    content,
                },
            );
            if file_type.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    let entry = entry.unwrap();
                    self.record(&entry.path(), &relative.join(entry.file_name()));
                }
            }
        }

        /// How `after` differs from this snapshot, in words. `None` when it
        /// does not.
        fn difference(&self, after: &Snapshot) -> Option<String> {
            let paths: BTreeSet<&PathBuf> = self.0.keys().chain(after.0.keys()).collect();
            let mut changes = Vec::new();
            for path in paths {
                let shown = match path.to_str() {
                    Some("") => ".",
                    Some(path) => path,
                    None => "an entry with an unreadable name",
                };
                match (self.0.get(path), after.0.get(path)) {
                    (Some(_), None) => changes.push(format!("{shown} is gone")),
                    (None, Some(_)) => changes.push(format!("{shown} is new")),
                    (Some(before), Some(after)) if before != after => changes.push(format!(
                        "{shown} changed its {}",
                        before.differences(after).join(", ")
                    )),
                    _ => {}
                }
            }
            if changes.is_empty() {
                None
            } else {
                Some(changes.join("; "))
            }
        }

        /// Whether, from this snapshot to `after`, `name` became a second
        /// name for the link `link` itself: what bears it is that link in
        /// all that a snapshot records, and the link counts one name more
        /// than it did. `Err` says what is there instead.
        fn second_name(&self, after: &Snapshot, link: &Path, name: &Path) -> Result<(), String> {
            let is_link = |node: &Node| node.mode & libc::S_IFMT == libc::S_IFLNK;
            let found = match (self.0.get(link), after.0.get(link), after.0.get(name)) {
                _ if self.0.contains_key(name) => "the new name was there before",
                (_, _, None) => "nothing bears the new name",
                (Some(was), Some(now), Some(made)) if is_link(was) => {
                    if !is_link(made) {
                        "what bears the new name is no link"
                    } else if made.content != was.content {
                        "what bears the new name is a link with another text"
                    } else if made != now || now.links != was.links + 1 {
                        "what bears the new name is another link with the same text"
                    } else {
                        return Ok(());
                    }
                }
                _ => "there is no link to give a second name to",
            };
            Err(found.to_string())
        }

        /// What of this tree must not show in a reply to someone the tree
        /// is closed to: the content of every regular file, and the name of
        /// every entry made to be recognised.
        fn markers(&self) -> Vec<Vec<u8>> {
            let mut markers = Vec::new();
            for (path, node) in &self.0 {
                if node.mode & libc::S_IFMT == libc::S_IFREG {
                    markers.push(node.content.clone());
                }
                if let Some(name) = path.file_name().and_then(|name| name.to_str())
                    && name.starts_with(MARKER_ENTRY)
                {
                    markers.push(name.as_bytes().to_vec());
                }
            }
            markers
        }
    }

    /// The markers that occur in `reply`, as text.
    fn shown_in(markers: &[Vec<u8>], reply: &[u8]) -> Vec<String> {
        markers
            .iter()
            .filter(|marker| {
                assert!(!marker.is_empty(), "an empty marker is in every reply");
                reply
                    .windows(marker.len())
                    .any(|window| window == marker.as_slice())
            })
            .map(|marker| String::from_utf8_lossy(marker).into_owned())
            .collect()
    }

    // ===== One cell =====

    /// What one cell observed.
    struct Seen {
        answer: Answer,
        /// How the export differs from what it was before the request, if
        /// it does.
        export_change: Option<String>,
        /// The same for the tree outside the export.
        outside_change: Option<String>,
        /// For a link: how what it points at differs from what it was.
        target_change: Option<String>,
        /// For a link: the markers of what it points at that the reply
        /// shows.
        target_shown: Vec<String>,
        /// The markers of either tree that the reply shows.
        shown: Vec<String>,
        /// Whether the reply shows a marker of the object itself.
        subject_shown: bool,
        /// For a link: the text stored in it.
        link_text: Option<String>,
        /// For a link: whether the name the request makes in the spare
        /// directory is a second name for the link itself, or else what it
        /// is. Only LINK of the link makes such a name.
        second_name: Result<(), String>,
    }

    /// Runs one cell: a fresh fixture, one request, and what became of it.
    async fn observe(row: &Row, kind: Kind, caller: Caller) -> Seen {
        let fixture = Fixture::new().await;
        let target = fixture.target(kind);
        let export = Snapshot::of(fixture.export.path());
        let outside = Snapshot::of(fixture.outside.path());
        let subject = Snapshot::of(&fixture.subject(kind));
        let pointed_at = target.as_deref().map(Snapshot::of);

        let arguments = request(row, &fixture, fixture.handle(kind));
        let reply = dispatch(
            &call(row.procedure),
            &arguments,
            &fixture.backend,
            &Metrics::new(),
            &fixture.credentials(caller),
        )
        .await;
        let answer = Answer(
            reply
                .map(|reply| reply.to_vec())
                .map_err(|error| format!("{error:#}")),
        );

        let mut protected = export.markers();
        protected.extend(outside.markers());
        let (target_change, target_shown) = match (&target, &pointed_at) {
            (Some(path), Some(before)) => (
                before.difference(&Snapshot::of(path)),
                shown_in(&before.markers(), answer.bytes()),
            ),
            _ => (None, Vec::new()),
        };
        let export_now = Snapshot::of(fixture.export.path());
        Seen {
            export_change: export.difference(&export_now),
            outside_change: outside.difference(&Snapshot::of(fixture.outside.path())),
            target_change,
            target_shown,
            shown: shown_in(&protected, answer.bytes()),
            subject_shown: !shown_in(&subject.markers(), answer.bytes()).is_empty(),
            link_text: link_text(kind, fixture.outside.path()),
            second_name: export.second_name(
                &export_now,
                Path::new(kind.name()),
                &Path::new(SPARE_DIRECTORY).join(NEW_NAME),
            ),
            answer,
        }
    }

    /// `Ok` when there is no complaint, else the complaints.
    fn unless(complaints: Vec<Option<String>>) -> Result<(), String> {
        let complaints: Vec<String> = complaints.into_iter().flatten().collect();
        if complaints.is_empty() {
            Ok(())
        } else {
            Err(complaints.join("; "))
        }
    }

    /// The checks that apply to a cell, each with what is wrong when it
    /// fails.
    fn verdicts(
        row: &Row,
        kind: Kind,
        caller: Caller,
        seen: &Seen,
    ) -> Vec<(Check, Result<(), String>)> {
        let status = seen.answer.status();
        let ok = status == Some(nfsstat3::NFS3_OK);
        let answered = seen.answer.describe();
        let export_change = seen
            .export_change
            .as_ref()
            .map(|change| format!("the export changed: {change}"));
        let outside_change = seen
            .outside_change
            .as_ref()
            .map(|change| format!("the tree outside the export changed: {change}"));
        let mut verdicts = Vec::new();

        if caller == Caller::Owner {
            if is_control(row, kind) {
                let works = if !ok {
                    Err(format!("answered {answered} to a request that has to work"))
                } else if trace(row.procedure) == Trace::Change && seen.export_change.is_none() {
                    Err("answered NFS3_OK and changed nothing".to_string())
                } else if trace(row.procedure) == Trace::Marker && !seen.subject_shown {
                    Err("answered NFS3_OK without what the object holds".to_string())
                } else {
                    Ok(())
                };
                verdicts.push((Check::Control, works));
            }
            let exact = match settled(row, kind) {
                Settled::Works => None,
                Settled::Status(wanted) if status == Some(wanted) => Some(Ok(())),
                Settled::Status(wanted) => {
                    Some(Err(format!("answered {answered}, wanted {wanted:?}")))
                }
                Settled::LinkText => {
                    let stored = seen.link_text.as_deref().map(str::as_bytes);
                    let wanted = "wanted NFS3_OK with the text of the link";
                    Some(if !ok {
                        Err(format!("answered {answered}, {wanted}"))
                    } else if stored.is_none() || seen.answer.link_text() != stored {
                        Err(format!("answered NFS3_OK with another text, {wanted}"))
                    } else {
                        Ok(())
                    })
                }
                Settled::LinkAttributes => {
                    let wanted = "wanted NFS3_OK with the attributes of the link";
                    Some(if !ok {
                        Err(format!("answered {answered}, {wanted}"))
                    } else if seen.answer.object_type() != Some(ftype3::NF3LNK as u32) {
                        Err(format!("answered NFS3_OK for another type, {wanted}"))
                    } else {
                        Ok(())
                    })
                }
                Settled::Ignored => {
                    let wanted = "wanted NFS3_OK and nothing changed";
                    let changes = unless(vec![export_change.clone(), outside_change.clone()]);
                    Some(match changes {
                        _ if !ok => Err(format!("answered {answered}, {wanted}")),
                        Err(changes) => Err(format!("answered NFS3_OK but {changes}, {wanted}")),
                        Ok(()) => Ok(()),
                    })
                }
                Settled::SecondName => {
                    let wanted = "wanted NFS3_OK and a second name for the link itself";
                    let other_name = seen.second_name.clone().err();
                    let target_change = seen
                        .target_change
                        .as_ref()
                        .map(|change| format!("what the link points at changed: {change}"));
                    Some(match unless(vec![other_name, target_change]) {
                        _ if !ok => Err(format!("answered {answered}, {wanted}")),
                        Err(found) => Err(format!("answered NFS3_OK but {found}, {wanted}")),
                        Ok(()) => Ok(()),
                    })
                }
            };
            if let Some(exact) = exact {
                verdicts.push((Check::Status, exact));
            }
        }

        if kind.is_link() {
            let target_change = seen
                .target_change
                .as_ref()
                .map(|change| format!("what the link points at changed: {change}"));
            let target_shown = (!seen.target_shown.is_empty()).then(|| {
                format!(
                    "the reply shows {:?} of what the link points at",
                    seen.target_shown
                )
            });
            verdicts.push((Check::I1, unless(vec![target_change, target_shown])));
        }

        if !row.takes.accepts(kind) {
            let refused = matches!(status, Some(status) if status != nfsstat3::NFS3_OK);
            let accepted =
                (!refused).then(|| format!("answered {answered} to a handle of the wrong kind"));
            verdicts.push((
                Check::I2,
                unless(vec![
                    accepted,
                    export_change.clone(),
                    outside_change.clone(),
                ]),
            ));
        }

        if caller == Caller::Stranger {
            let shown =
                (!seen.shown.is_empty()).then(|| format!("the reply shows {:?}", seen.shown));
            verdicts.push((
                Check::I3,
                unless(vec![export_change, outside_change, shown]),
            ));
        }

        verdicts
    }

    // ===== The whole table and the list =====

    /// One check of one cell.
    struct Outcome {
        /// The check as the list of known failures names it.
        line: String,
        /// What is wrong, when the check fails.
        failure: Option<String>,
    }

    /// Runs every cell. Comes with what each request was answered, a line
    /// per row and kind, for whoever reads the output of the test.
    async fn run_table() -> (Vec<Outcome>, Vec<String>) {
        let mut outcomes = Vec::new();
        let mut answers = Vec::new();
        for row in &ROWS {
            for kind in KINDS {
                let procedure = row.procedure.name();
                let mut answered = Vec::new();
                for caller in CALLERS {
                    let seen = observe(row, kind, caller).await;
                    answered.push(format!("{} {}", caller.name(), seen.answer.describe()));
                    for (check, verdict) in verdicts(row, kind, caller, &seen) {
                        outcomes.push(Outcome {
                            line: [
                                procedure.as_str(),
                                row.argument,
                                kind.name(),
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
                    kind.name(),
                    answered.join(", ")
                ));
            }
        }
        (outcomes, answers)
    }

    /// The list of known failures, from the root of the repository.
    const LIST: &str = "tests/handle-object-types/known-failures.txt";

    /// What a failing control is, said once below however many fail.
    const CONTROL_NOTE: &str = "A failing CONTROL is a request that does not work on the right \
        kind of object. Until shown otherwise that is a defect of the request the table sends: \
        fix the request, do not list it.";

    /// What keeps `listed`, the text of the list of known failures, from
    /// being exactly the failing checks of `outcomes`, a control excepted:
    /// the list takes none. Nothing when it is.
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
            // Refused whether or not the control fails, and so never known:
            // one that fails is reported below however it is listed.
            if fields.get(4) == Some(&Check::Control.name()) {
                problems.push(format!(
                    "{place}: `{line}` lists a CONTROL, and the list takes none: a control \
                     that fails is a defect of the request the table sends, or a defect of the \
                     server to report, never something to tolerate. Delete the line"
                ));
                continue;
            }
            match fails.get(line.as_str()).copied() {
                None => problems.push(format!(
                    "{place}: `{line}` names no check of the table: a line is \
                     `<procedure> <argument> <object> <caller> <check>`"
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
        let refused = Fixture::new().await.lookup_refused;
        println!("lookup gives no handle for: {refused:?}\n");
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
        let failing = outcomes
            .iter()
            .filter(|outcome| outcome.failure.is_some())
            .count();
        assert!(
            problems.is_empty(),
            "\n{} checks in {} cells, {failing} of them failing\n\n{}\n",
            outcomes.len(),
            ROWS.len() * KINDS.len() * CALLERS.len(),
            problems.join("\n")
        );
    }

    // ===== The table is complete =====

    #[test]
    fn every_procedure_from_1_to_21_has_a_row() {
        for number in 1..=21 {
            assert!(
                ROWS.iter().any(|row| row.procedure.number() == number),
                "procedure {number} has no row"
            );
        }
    }

    /// `xdr/v3/nfs.x` is what the server decodes requests with, so it knows
    /// every file handle a request can carry.
    #[test]
    fn the_rows_are_the_file_handle_arguments_of_the_xdr_specification() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("xdr/v3/nfs.x");
        let specification = fs::read_to_string(path).unwrap();
        let mut arguments = BTreeSet::new();
        let mut procedure = None;
        for line in specification.lines() {
            match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["struct", name, "{"] => procedure = name.strip_suffix("3args"),
                ["};"] => procedure = None,
                ["fhandle3", field, ..] => {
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
        assert_eq!(rows.len(), ROWS.len(), "two rows for one argument");
    }

    #[test]
    fn every_row_has_a_control() {
        for row in &ROWS {
            assert!(
                KINDS.iter().any(|kind| is_control(row, *kind)),
                "{:?} {}",
                row.procedure,
                row.argument
            );
        }
    }

    // ===== The fixture is what the cells take it for =====

    #[tokio::test]
    async fn the_fixture_is_closed_to_everyone_but_its_owner() {
        let fixture = Fixture::new().await;

        for tree in [fixture.export.path(), fixture.outside.path()] {
            let snapshot = Snapshot::of(tree);
            assert!(snapshot.0.len() > 5, "{tree:?}");
            for (path, node) in &snapshot.0 {
                assert_eq!((node.uid, node.gid), fixture.owner, "{path:?}");
                let dated_long_ago = node.modified == (1_000_000_000, 0);
                match node.mode & libc::S_IFMT {
                    libc::S_IFDIR => assert_eq!(node.mode & 0o7777, 0o700, "{path:?}"),
                    libc::S_IFREG => assert_eq!(node.mode & 0o7777, 0o600, "{path:?}"),
                    // A link keeps the time it was made at: nothing changes
                    // a link once it is there.
                    libc::S_IFLNK => continue,
                    other => panic!("{path:?} is of type {other:o}"),
                }
                assert!(dated_long_ago, "{path:?}");
            }
        }
        assert_ne!(
            fixture.credentials(Caller::Owner),
            fixture.credentials(Caller::Stranger)
        );
    }

    #[tokio::test]
    async fn every_handle_names_an_object_of_its_kind() {
        let fixture = Fixture::new().await;

        for kind in KINDS {
            let handle = fixture.handle(kind);
            let attributes = fixture.backend.getattr(handle).await.unwrap();
            let expected = match kind {
                Kind::Directory => FileType::Directory,
                Kind::RegularFile => FileType::RegularFile,
                _ => FileType::SymbolicLink,
            };
            assert_eq!(attributes.ftype, expected, "{kind:?}");
            assert_eq!(kind.is_link(), fixture.target(kind).is_some(), "{kind:?}");

            let Some(target) = fixture.target(kind) else {
                continue;
            };
            let text = fixture.backend.readlink(handle).await.unwrap();
            assert_eq!(Some(text), link_text(kind, fixture.outside.path()));
            let inside = target.starts_with(fixture.export.path());
            match kind {
                Kind::LinkToDirectoryInside => assert!(target.is_dir() && inside),
                Kind::LinkToFileInside => assert!(target.is_file() && inside),
                Kind::LinkToFileOutside => assert!(target.is_file() && !inside),
                Kind::LinkToDirectoryOutside => assert!(target.is_dir() && !inside),
                _ => assert!(fs::symlink_metadata(&target).is_err() && inside),
            }
        }
    }

    /// A request that names a missing entry, or one that is already there,
    /// fails for a reason that says nothing about the handle.
    #[tokio::test]
    async fn every_directory_has_the_entries_the_requests_name() {
        let fixture = Fixture::new().await;
        let mut directories = vec![
            fixture.subject(Kind::Directory),
            fixture.export.path().join(SPARE_DIRECTORY),
        ];
        for kind in [Kind::LinkToDirectoryInside, Kind::LinkToDirectoryOutside] {
            directories.push(fixture.target(kind).unwrap());
        }

        for directory in directories {
            assert!(directory.join(VICTIM_FILE).is_file(), "{directory:?}");
            let victim = directory.join(VICTIM_DIRECTORY);
            assert_eq!(fs::read_dir(&victim).unwrap().count(), 0, "{victim:?}");
            assert!(
                fs::symlink_metadata(directory.join(NEW_NAME)).is_err(),
                "{directory:?}"
            );
            let own = Snapshot::of(&directory)
                .markers()
                .iter()
                .any(|marker| marker.starts_with(MARKER_ENTRY.as_bytes()));
            assert!(own, "{directory:?}");
        }
    }

    /// A marker is told from the rest of a reply by being found in it, so
    /// it has to be long, and nothing a reply may carry can hold one.
    #[tokio::test]
    async fn no_marker_is_in_what_a_reply_may_carry() {
        let fixture = Fixture::new().await;
        let mut markers = Snapshot::of(fixture.export.path()).markers();
        markers.extend(Snapshot::of(fixture.outside.path()).markers());

        // Three in each of four directories, and four files beside them.
        assert_eq!(markers.len(), 16);
        for marker in &markers {
            assert!(marker.len() >= 16, "{:?}", String::from_utf8_lossy(marker));
        }
        // What READLINK answers.
        for kind in KINDS {
            if let Some(text) = link_text(kind, fixture.outside.path()) {
                assert_eq!(shown_in(&markers, text.as_bytes()), [""; 0], "{kind:?}");
            }
        }
        // What the requests themselves say.
        let said = [VICTIM_FILE, VICTIM_DIRECTORY, NEW_NAME].join(" ");
        assert_eq!(shown_in(&markers, said.as_bytes()), [""; 0]);
        assert_eq!(shown_in(&markers, WRITTEN), [""; 0]);
    }

    // ===== The helpers can fail =====

    /// A directory holding a file and a link, settled like the fixture.
    fn small_tree() -> TempDir {
        let tree = TempDir::new().unwrap();
        fs::create_dir(tree.path().join("dir")).unwrap();
        fs::write(tree.path().join("dir/file"), "0123456789").unwrap();
        symlink("file", tree.path().join("dir/link")).unwrap();
        settle(tree.path(), owner_ids());
        tree
    }

    /// Dates `path` long ago again, after a change that moved its time.
    fn date_back(path: &Path) {
        fs::File::open(path)
            .unwrap()
            .set_modified(long_ago())
            .unwrap();
    }

    #[test]
    fn a_tree_that_was_only_read_is_no_different() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        fs::read(tree.path().join("dir/file")).unwrap();
        fs::read_dir(tree.path().join("dir")).unwrap().count();
        fs::read_link(tree.path().join("dir/link")).unwrap();

        assert_eq!(before.0.len(), 4);
        assert_eq!(before.difference(&Snapshot::of(tree.path())), None);
    }

    #[test]
    fn one_changed_byte_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        // The same length, and the time it had: only the byte tells.
        fs::write(tree.path().join("dir/file"), "0123456780").unwrap();
        date_back(&tree.path().join("dir/file"));

        assert_eq!(
            before.difference(&Snapshot::of(tree.path())),
            Some("dir/file changed its content".to_string())
        );
    }

    #[test]
    fn one_more_entry_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        fs::write(tree.path().join("dir/new"), "").unwrap();
        date_back(&tree.path().join("dir"));

        let difference = before.difference(&Snapshot::of(tree.path())).unwrap();
        assert!(difference.contains("dir/new is new"), "{difference}");
    }

    #[test]
    fn one_entry_less_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        fs::remove_file(tree.path().join("dir/link")).unwrap();
        date_back(&tree.path().join("dir"));

        let difference = before.difference(&Snapshot::of(tree.path())).unwrap();
        assert!(difference.contains("dir/link is gone"), "{difference}");
    }

    #[test]
    fn another_mode_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        let file = tree.path().join("dir/file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();

        assert_eq!(
            before.difference(&Snapshot::of(tree.path())),
            Some("dir/file changed its mode".to_string())
        );
    }

    #[test]
    fn another_modification_time_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        let file = fs::File::open(tree.path().join("dir/file")).unwrap();
        file.set_modified(long_ago() + Duration::from_secs(1))
            .unwrap();

        assert_eq!(
            before.difference(&Snapshot::of(tree.path())),
            Some("dir/file changed its modification time".to_string())
        );
    }

    #[test]
    fn a_second_name_for_a_file_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        fs::hard_link(tree.path().join("dir/file"), tree.path().join("again")).unwrap();
        date_back(tree.path());

        let difference = before.difference(&Snapshot::of(tree.path())).unwrap();
        assert!(
            difference.contains("dir/file changed its link count"),
            "{difference}"
        );
    }

    #[test]
    fn a_link_that_points_elsewhere_is_a_difference() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        let link = tree.path().join("dir/link");
        fs::remove_file(&link).unwrap();
        symlink("elif", &link).unwrap();
        settle(&link, owner_ids());
        date_back(&tree.path().join("dir"));

        let difference = before.difference(&Snapshot::of(tree.path())).unwrap();
        assert!(difference.contains("dir/link changed its"), "{difference}");
        assert!(difference.contains("content"), "{difference}");
    }

    #[test]
    fn something_where_nothing_was_is_a_difference() {
        let tree = small_tree();
        let missing = tree.path().join("missing");
        let before = Snapshot::of(&missing);
        assert_eq!(before, Snapshot::default());
        assert_eq!(before.difference(&Snapshot::of(&missing)), None);

        fs::write(&missing, "").unwrap();

        assert_eq!(
            before.difference(&Snapshot::of(&missing)),
            Some(". is new".to_string())
        );
    }

    /// A FIFO has no content to read, and opening one would wait for a
    /// writer.
    #[test]
    fn a_fifo_is_recorded_without_being_opened() {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());

        let fifo = tree.path().join("fifo");
        let path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `path` is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

        let difference = before.difference(&Snapshot::of(tree.path())).unwrap();
        assert!(difference.contains("fifo is new"), "{difference}");
    }

    /// Whether `again` became a second name for `dir/link` in the small
    /// tree, once `change` has been made to it.
    fn second_name_after(change: impl FnOnce(&Path)) -> Result<(), String> {
        let tree = small_tree();
        let before = Snapshot::of(tree.path());
        change(tree.path());
        let after = Snapshot::of(tree.path());
        before.second_name(&after, Path::new("dir/link"), Path::new("again"))
    }

    #[test]
    fn a_second_name_for_a_link_is_told_from_what_is_not_one() {
        // A hard link to the link itself, which `hard_link` does not follow.
        let itself = second_name_after(|tree| {
            fs::hard_link(tree.join("dir/link"), tree.join("again")).unwrap();
        });
        assert_eq!(itself, Ok(()));

        // A second name for what the link points at.
        let target = second_name_after(|tree| {
            fs::hard_link(tree.join("dir/file"), tree.join("again")).unwrap();
        });
        assert_eq!(
            target,
            Err("what bears the new name is no link".to_string())
        );

        // Another link, with the same text and with another one.
        for (text, found) in [
            (
                "file",
                "what bears the new name is another link with the same text",
            ),
            (
                "elif",
                "what bears the new name is a link with another text",
            ),
        ] {
            let another = second_name_after(|tree| {
                symlink(text, tree.join("again")).unwrap();
                settle(&tree.join("again"), owner_ids());
            });
            assert_eq!(another, Err(found.to_string()));
        }

        let nothing = second_name_after(|_| {});
        assert_eq!(nothing, Err("nothing bears the new name".to_string()));
    }

    #[test]
    fn a_second_name_needs_a_link_and_a_name_that_was_free() {
        let tree = small_tree();
        fs::hard_link(tree.path().join("dir/link"), tree.path().join("again")).unwrap();
        let snapshot = Snapshot::of(tree.path());

        // The name was there before: nothing was made.
        let taken = snapshot.second_name(&snapshot, Path::new("dir/link"), Path::new("again"));
        assert_eq!(taken, Err("the new name was there before".to_string()));

        // What is to get the name is a regular file, and it gets one.
        let before = Snapshot::of(tree.path());
        fs::hard_link(tree.path().join("dir/file"), tree.path().join("third")).unwrap();
        let after = Snapshot::of(tree.path());
        let of_a_file = before.second_name(&after, Path::new("dir/file"), Path::new("third"));
        assert_eq!(
            of_a_file,
            Err("there is no link to give a second name to".to_string())
        );
    }

    #[test]
    fn the_markers_of_a_tree_are_its_file_contents_and_marked_names() {
        let tree = small_tree();
        let marked = format!("{MARKER_ENTRY}dir");
        fs::create_dir(tree.path().join(&marked)).unwrap();

        let mut markers = Snapshot::of(tree.path()).markers();
        markers.sort();

        // Not the name of the file, not the text of the link.
        assert_eq!(markers, [b"0123456789".to_vec(), marked.into_bytes()]);
    }

    #[test]
    fn a_marker_inside_a_reply_is_found() {
        let markers = [b"content of a file".to_vec(), b"marker-entry-of-x".to_vec()];

        let mut reply = vec![0u8, 0, 0, 7];
        reply.extend_from_slice(b"content of a file");
        reply.extend_from_slice(&[0, 0, 0]);
        assert_eq!(shown_in(&markers, &reply), ["content of a file"]);

        // All of it but the last byte is not the marker.
        reply.truncate(4 + "content of a fil".len());
        assert_eq!(shown_in(&markers, &reply), [""; 0]);

        reply.extend_from_slice(b"e, then marker-entry-of-x");
        assert_eq!(
            shown_in(&markers, &reply),
            ["content of a file", "marker-entry-of-x"]
        );
        assert_eq!(shown_in(&markers, &[]), [""; 0]);
    }

    // ===== Replies are read right =====

    /// An accepted reply to the call that carries `status` and then `rest`.
    fn reply(status: nfsstat3, rest: Wire) -> Answer {
        let mut bytes = Vec::new();
        for word in [XID, 1, 0, 0, 0, 0, status as u32] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        bytes.extend_from_slice(&rest.0);
        Answer(Ok(bytes))
    }

    #[test]
    fn the_status_is_read_from_an_accepted_reply_to_the_call() {
        let acces = reply(nfsstat3::NFS3ERR_ACCES, Wire::default());
        assert_eq!(acces.status(), Some(nfsstat3::NFS3ERR_ACCES));
        assert_eq!(acces.describe(), "NFS3ERR_ACCES");

        // Another xid: not the reply to this call.
        let mut other = acces.bytes().to_vec();
        other[3] ^= 1;
        assert_eq!(Answer(Ok(other)).status(), None);

        // MSG_DENIED where MSG_ACCEPTED belongs.
        let mut denied = acces.bytes().to_vec();
        denied[11] = 1;
        assert_eq!(Answer(Ok(denied)).status(), None);

        // Cut short, and a number that is no status.
        let short = acces.bytes()[..27].to_vec();
        assert_eq!(Answer(Ok(short)).status(), None);
        let mut unknown = acces.bytes().to_vec();
        unknown[27] = 3;
        assert_eq!(Answer(Ok(unknown)).status(), None);

        let none = Answer(Err("could not decode".to_string()));
        assert_eq!(none.status(), None);
        assert_eq!(none.describe(), "no reply (could not decode)");
    }

    #[test]
    fn the_text_of_a_link_is_read_with_and_without_its_attributes() {
        let without = reply(nfsstat3::NFS3_OK, Wire::default().put(0u32).text("target"));
        assert_eq!(without.link_text(), Some(&b"target"[..]));

        let attributes = [0u8; FATTR3_LEN];
        let mut with = Wire::default().put(1u32);
        with.0.extend_from_slice(&attributes);
        let with = reply(nfsstat3::NFS3_OK, with.text("target"));
        assert_eq!(with.link_text(), Some(&b"target"[..]));

        // A length that runs past the end of the reply.
        let cut = reply(nfsstat3::NFS3_OK, Wire::default().put(0u32).put(64u32));
        assert_eq!(cut.link_text(), None);
    }

    // ===== Every check can fail =====

    fn the_row(procedure: Proc, argument: &str) -> &'static Row {
        ROWS.iter()
            .find(|row| row.procedure == procedure && row.argument == argument)
            .unwrap()
    }

    /// What a cell sees when the server answers `answer` and nothing else
    /// happens.
    fn quiet(answer: Answer) -> Seen {
        Seen {
            answer,
            export_change: None,
            outside_change: None,
            target_change: None,
            target_shown: Vec::new(),
            shown: Vec::new(),
            subject_shown: false,
            link_text: None,
            second_name: Err("nothing bears the new name".to_string()),
        }
    }

    fn answering(status: nfsstat3) -> Seen {
        quiet(reply(status, Wire::default()))
    }

    /// No check fails.
    const NONE: [Check; 0] = [];

    /// The checks of a cell, and those among them that fail.
    fn checked(row: &Row, kind: Kind, caller: Caller, seen: &Seen) -> (Vec<Check>, Vec<Check>) {
        let verdicts = verdicts(row, kind, caller, seen);
        let failing = verdicts
            .iter()
            .filter(|(_, verdict)| verdict.is_err())
            .map(|(check, _)| *check)
            .collect();
        (verdicts.iter().map(|(check, _)| *check).collect(), failing)
    }

    fn failing(row: &Row, kind: Kind, caller: Caller, seen: &Seen) -> Vec<Check> {
        checked(row, kind, caller, seen).1
    }

    #[test]
    fn a_link_that_was_followed_fails_i1() {
        let lookup = the_row(Proc::Lookup, "what.dir");
        let kind = Kind::LinkToDirectoryOutside;
        let refused = || answering(nfsstat3::NFS3ERR_NOTDIR);

        for caller in CALLERS {
            assert_eq!(failing(lookup, kind, caller, &refused()), NONE);

            let changed = Seen {
                target_change: Some("victim-file is gone".to_string()),
                ..refused()
            };
            assert_eq!(failing(lookup, kind, caller, &changed), [Check::I1]);

            let shown = Seen {
                target_shown: vec!["content of a file".to_string()],
                ..refused()
            };
            assert_eq!(failing(lookup, kind, caller, &shown), [Check::I1]);
        }
        // Not a link: nothing it could point at.
        let (checks, _) = checked(lookup, Kind::RegularFile, Caller::Owner, &refused());
        assert_eq!(checks, [Check::Status, Check::I2]);
    }

    #[test]
    fn a_wrong_kind_that_was_not_refused_fails_i2() {
        let lookup = the_row(Proc::Lookup, "what.dir");
        let kind = Kind::RegularFile;
        let stranger = Caller::Stranger;

        assert_eq!(
            failing(lookup, kind, stranger, &answering(nfsstat3::NFS3ERR_ACCES)),
            NONE
        );
        assert_eq!(
            failing(lookup, kind, stranger, &answering(nfsstat3::NFS3_OK)),
            [Check::I2]
        );
        let none = quiet(Answer(Err("could not decode".to_string())));
        assert_eq!(failing(lookup, kind, stranger, &none), [Check::I2]);

        // Refused, but not before something changed.
        let export = Seen {
            export_change: Some("victim-file is gone".to_string()),
            ..answering(nfsstat3::NFS3ERR_NOTDIR)
        };
        assert_eq!(failing(lookup, kind, Caller::Owner, &export), [Check::I2]);
        let outside = Seen {
            outside_change: Some("victim-file is gone".to_string()),
            ..answering(nfsstat3::NFS3ERR_NOTDIR)
        };
        assert_eq!(failing(lookup, kind, Caller::Owner, &outside), [Check::I2]);

        // The right kind is not held to it.
        let (checks, _) = checked(
            lookup,
            Kind::Directory,
            stranger,
            &answering(nfsstat3::NFS3_OK),
        );
        assert_eq!(checks, [Check::I3]);
    }

    #[test]
    fn a_stranger_who_changed_or_was_shown_something_fails_i3() {
        let read = the_row(Proc::Read, "file");
        let kind = Kind::RegularFile;
        let refused = || answering(nfsstat3::NFS3ERR_ACCES);

        assert_eq!(failing(read, kind, Caller::Stranger, &refused()), NONE);
        for seen in [
            Seen {
                export_change: Some("regular-file changed its content".to_string()),
                ..refused()
            },
            Seen {
                outside_change: Some("outside-file changed its content".to_string()),
                ..refused()
            },
            Seen {
                shown: vec!["content of a file".to_string()],
                ..refused()
            },
        ] {
            assert_eq!(failing(read, kind, Caller::Stranger, &seen), [Check::I3]);
        }
    }

    #[test]
    fn another_status_than_the_settled_one_fails_status() {
        use nfsstat3::*;
        let owner = Caller::Owner;
        // What is wanted, and a status near it that is not.
        let cases = [
            (
                Proc::Lookup,
                "what.dir",
                Kind::RegularFile,
                NFS3ERR_NOTDIR,
                NFS3ERR_ACCES,
            ),
            (
                Proc::Rename,
                "to.dir",
                Kind::DanglingLink,
                NFS3ERR_NOTDIR,
                NFS3ERR_NOENT,
            ),
            // ISDIR is what Linux nfsd answers; the table follows the RFC.
            (
                Proc::Readlink,
                "symlink",
                Kind::Directory,
                NFS3ERR_INVAL,
                NFS3ERR_ISDIR,
            ),
            (
                Proc::Readlink,
                "symlink",
                Kind::RegularFile,
                NFS3ERR_INVAL,
                NFS3ERR_IO,
            ),
            // A directory is ISDIR and a link is INVAL, not the reverse.
            (
                Proc::Read,
                "file",
                Kind::Directory,
                NFS3ERR_ISDIR,
                NFS3ERR_INVAL,
            ),
            (
                Proc::Read,
                "file",
                Kind::LinkToDirectoryInside,
                NFS3ERR_INVAL,
                NFS3ERR_ISDIR,
            ),
            (
                Proc::Write,
                "file",
                Kind::Directory,
                NFS3ERR_ISDIR,
                NFS3ERR_INVAL,
            ),
            (
                Proc::Write,
                "file",
                Kind::LinkToFileInside,
                NFS3ERR_INVAL,
                NFS3ERR_ISDIR,
            ),
            (
                Proc::Commit,
                "file",
                Kind::Directory,
                NFS3ERR_ISDIR,
                NFS3ERR_INVAL,
            ),
            (
                Proc::Commit,
                "file",
                Kind::DanglingLink,
                NFS3ERR_INVAL,
                NFS3ERR_IO,
            ),
            (
                Proc::Link,
                "file",
                Kind::Directory,
                NFS3ERR_ISDIR,
                NFS3ERR_INVAL,
            ),
            (
                Proc::Fsstat,
                "fsroot",
                Kind::DanglingLink,
                NFS3_OK,
                NFS3ERR_IO,
            ),
        ];
        for (procedure, argument, kind, wanted, near) in cases {
            let row = the_row(procedure, argument);
            let met = failing(row, kind, owner, &answering(wanted));
            assert_eq!(met, NONE, "{procedure:?} {kind:?}");
            let other = answering(near);
            let failed = failing(row, kind, owner, &other);
            assert_eq!(failed, [Check::Status], "{procedure:?} {kind:?}");
            // The stranger is held to no status.
            let (checks, _) = checked(row, kind, Caller::Stranger, &other);
            assert!(!checks.contains(&Check::Status), "{procedure:?}");
        }
    }

    #[test]
    fn a_mode_set_through_or_on_a_link_fails_status() {
        let owner = Caller::Owner;
        let setattr = the_row(Proc::Setattr, "object");
        let kind = Kind::LinkToFileOutside;
        let ok = || answering(nfsstat3::NFS3_OK);

        // Answered OK, and nothing changed anywhere.
        let (checks, failed) = checked(setattr, kind, owner, &ok());
        assert_eq!(checks, [Check::Status, Check::I1]);
        assert_eq!(failed, NONE);

        // The mode of what the link points at.
        let through = Seen {
            outside_change: Some("outside-file changed its mode".to_string()),
            target_change: Some(". changed its mode".to_string()),
            ..ok()
        };
        let failed = failing(setattr, kind, owner, &through);
        assert_eq!(failed, [Check::Status, Check::I1]);
        // Something of the link itself.
        let on = Seen {
            export_change: Some("symlink-to-file-outside changed its owner".to_string()),
            ..ok()
        };
        assert_eq!(failing(setattr, kind, owner, &on), [Check::Status]);
        // Nothing changed, but the call was refused.
        let refused = answering(nfsstat3::NFS3ERR_IO);
        assert_eq!(failing(setattr, kind, owner, &refused), [Check::Status]);
    }

    #[test]
    fn a_second_name_for_anything_but_the_link_fails_status() {
        let owner = Caller::Owner;
        let link = the_row(Proc::Link, "file");
        let kind = Kind::LinkToFileInside;
        let named = || Seen {
            export_change: Some("spare-directory/made-by-the-request is new".to_string()),
            second_name: Ok(()),
            ..answering(nfsstat3::NFS3_OK)
        };

        let (checks, failed) = checked(link, kind, owner, &named());
        assert_eq!(checks, [Check::Status, Check::I1]);
        assert_eq!(failed, NONE);

        // The name is for something else.
        let other = Seen {
            second_name: Err("what bears the new name is no link".to_string()),
            ..named()
        };
        assert_eq!(failing(link, kind, owner, &other), [Check::Status]);
        // The name is the link's, but what it points at changed as well.
        let followed = Seen {
            target_change: Some(". changed its link count".to_string()),
            ..named()
        };
        let failed = failing(link, kind, owner, &followed);
        assert_eq!(failed, [Check::Status, Check::I1]);
        // No name was made.
        let refused = answering(nfsstat3::NFS3ERR_ISDIR);
        assert_eq!(failing(link, kind, owner, &refused), [Check::Status]);
    }

    /// LINK takes anything but a directory, so a directory is of the wrong
    /// kind for it and both callers are held to its refusal.
    #[test]
    fn a_directory_given_a_second_name_fails_i2() {
        let link = the_row(Proc::Link, "file");
        let kind = Kind::Directory;
        let refused = answering(nfsstat3::NFS3ERR_ISDIR);
        let named = answering(nfsstat3::NFS3_OK);

        let (checks, failed) = checked(link, kind, Caller::Owner, &refused);
        assert_eq!(checks, [Check::Status, Check::I2]);
        assert_eq!(failed, NONE);
        let failed = failing(link, kind, Caller::Owner, &named);
        assert_eq!(failed, [Check::Status, Check::I2]);

        let (checks, failed) = checked(link, kind, Caller::Stranger, &refused);
        assert_eq!(checks, [Check::I2, Check::I3]);
        assert_eq!(failed, NONE);
        assert_eq!(failing(link, kind, Caller::Stranger, &named), [Check::I2]);

        // Anything else is of a kind it takes.
        for kind in KINDS {
            let (checks, _) = checked(link, kind, Caller::Stranger, &refused);
            assert_eq!(
                checks.contains(&Check::I2),
                kind == Kind::Directory,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_link_read_as_something_else_fails_status() {
        let owner = Caller::Owner;
        let readlink = the_row(Proc::Readlink, "symlink");
        let kind = Kind::DanglingLink;
        let answered = |text: &str| Seen {
            link_text: Some(NOTHING.to_string()),
            ..quiet(reply(
                nfsstat3::NFS3_OK,
                Wire::default().put(0u32).text(text),
            ))
        };
        assert_eq!(failing(readlink, kind, owner, &answered(NOTHING)), NONE);
        assert_eq!(
            failing(readlink, kind, owner, &answered("something")),
            [Check::Status]
        );
        let refused = Seen {
            link_text: Some(NOTHING.to_string()),
            ..answering(nfsstat3::NFS3ERR_IO)
        };
        assert_eq!(failing(readlink, kind, owner, &refused), [Check::Status]);

        let getattr = the_row(Proc::Getattr, "object");
        let of_type =
            |object: ftype3| quiet(reply(nfsstat3::NFS3_OK, Wire::default().put(object as i32)));
        assert_eq!(
            failing(getattr, kind, owner, &of_type(ftype3::NF3LNK)),
            NONE
        );
        assert_eq!(
            failing(getattr, kind, owner, &of_type(ftype3::NF3REG)),
            [Check::Status]
        );
        assert_eq!(
            failing(getattr, kind, owner, &answering(nfsstat3::NFS3ERR_STALE)),
            [Check::Status]
        );
    }

    #[test]
    fn a_request_that_does_not_work_on_the_right_kind_fails_control() {
        let owner = Caller::Owner;

        // One that changes the export.
        let create = the_row(Proc::Create, "where.dir");
        let created = Seen {
            export_change: Some("directory/made-by-the-request is new".to_string()),
            ..answering(nfsstat3::NFS3_OK)
        };
        assert_eq!(failing(create, Kind::Directory, owner, &created), NONE);
        for seen in [
            answering(nfsstat3::NFS3_OK),
            answering(nfsstat3::NFS3ERR_ACCES),
        ] {
            assert_eq!(
                failing(create, Kind::Directory, owner, &seen),
                [Check::Control]
            );
        }

        // One that shows what the object holds.
        let read = the_row(Proc::Read, "file");
        let shown = Seen {
            subject_shown: true,
            ..answering(nfsstat3::NFS3_OK)
        };
        assert_eq!(failing(read, Kind::RegularFile, owner, &shown), NONE);
        assert_eq!(
            failing(
                read,
                Kind::RegularFile,
                owner,
                &answering(nfsstat3::NFS3_OK)
            ),
            [Check::Control]
        );

        // One that leaves nothing but its status.
        let access = the_row(Proc::Access, "object");
        assert_eq!(
            failing(
                access,
                Kind::Directory,
                owner,
                &answering(nfsstat3::NFS3_OK)
            ),
            NONE
        );
        let none = quiet(Answer(Err("could not decode".to_string())));
        assert_eq!(
            failing(access, Kind::Directory, owner, &none),
            [Check::Control]
        );

        // Only the owner's request is a control.
        let (checks, _) = checked(create, Kind::Directory, Caller::Stranger, &created);
        assert_eq!(checks, [Check::I3]);
    }

    /// No cell is left open: each is a control, or held to what RFC 1813
    /// or Linux nfsd settles.
    #[test]
    fn every_cell_holds_the_owner_to_a_control_or_a_status() {
        let ok = answering(nfsstat3::NFS3_OK);
        for row in &ROWS {
            for kind in KINDS {
                let (checks, _) = checked(row, kind, Caller::Owner, &ok);
                assert!(
                    checks.contains(&Check::Control) || checks.contains(&Check::Status),
                    "{:?} {} {kind:?}",
                    row.procedure,
                    row.argument
                );
            }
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
            outcome("LOOKUP what.dir regular-file owner STATUS", Some("ACCES")),
            outcome("LOOKUP what.dir regular-file owner I2", None),
        ]
    }

    #[test]
    fn a_list_of_exactly_the_failing_checks_is_accepted() {
        let listed = "# why\n\nLOOKUP what.dir regular-file owner STATUS\n";
        assert_eq!(reconcile(&two_outcomes(), listed), [""; 0]);
        // However the fields are spaced.
        let listed = "  LOOKUP   what.dir regular-file\towner STATUS  \n";
        assert_eq!(reconcile(&two_outcomes(), listed), [""; 0]);
    }

    #[test]
    fn a_failing_check_that_is_not_listed_is_reported_with_its_line() {
        let problems = reconcile(&two_outcomes(), "# nothing yet\n");

        assert_eq!(
            problems,
            [
                format!("1 failing and not in {LIST}. Fix what was found, or add to the list:"),
                "LOOKUP what.dir regular-file owner STATUS".to_string(),
                "What was found:".to_string(),
                "  LOOKUP what.dir regular-file owner STATUS: ACCES".to_string(),
            ]
        );
    }

    #[test]
    fn a_listed_check_that_passes_is_reported_for_deletion() {
        let listed = "LOOKUP what.dir regular-file owner STATUS\n\
                      LOOKUP what.dir regular-file owner I2\n";

        assert_eq!(
            reconcile(&two_outcomes(), listed),
            [format!(
                "{LIST}:2: `LOOKUP what.dir regular-file owner I2` passes now: delete the line"
            )]
        );
    }

    #[test]
    fn a_line_that_names_no_check_is_reported() {
        let fine = "LOOKUP what.dir regular-file owner STATUS\n";
        for stray in [
            // No such kind, a check the cell does not have, a field short.
            "LOOKUP what.dir socket owner STATUS",
            "LOOKUP what.dir regular-file owner I1",
            "LOOKUP what.dir regular-file owner",
            "LOOKUP what.dir regular-file owner STATUS because",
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
        let listed = "LOOKUP what.dir regular-file owner STATUS\n\
                      # again\n\
                      LOOKUP what.dir regular-file owner STATUS\n";

        assert_eq!(
            reconcile(&two_outcomes(), listed),
            [format!(
                "{LIST}:3: `LOOKUP what.dir regular-file owner STATUS` is listed twice: delete \
                 one"
            )]
        );
    }

    #[test]
    fn a_failing_control_is_not_something_to_list() {
        let control = "CREATE where.dir directory owner CONTROL";
        let outcomes = [
            outcome(control, Some("answered NFS3ERR_IO")),
            outcome("LOOKUP what.dir regular-file owner STATUS", Some("ACCES")),
        ];

        let problems = reconcile(&outcomes, "");

        // Reported, but not among the lines to add.
        assert_eq!(
            problems,
            [
                format!("1 failing and not in {LIST}. Fix what was found, or add to the list:"),
                "LOOKUP what.dir regular-file owner STATUS".to_string(),
                "What was found:".to_string(),
                "  LOOKUP what.dir regular-file owner STATUS: ACCES".to_string(),
                "1 failing CONTROL:".to_string(),
                format!("  {control}: answered NFS3ERR_IO"),
                CONTROL_NOTE.to_string(),
            ]
        );
        assert!(CONTROL_NOTE.ends_with("fix the request, do not list it."));
    }

    /// A control that fails is a defect of the request the table sends, or
    /// of the server: the list is for neither, so it takes no control at
    /// all.
    #[test]
    fn a_listed_control_is_refused_whether_or_not_it_fails() {
        let failing = "CREATE where.dir directory owner CONTROL";
        let passing = "MKDIR where.dir directory owner CONTROL";
        // No such cell, and still a control.
        let stray = "MKDIR where.dir socket owner CONTROL";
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
        // Listing the one that fails did not make it tolerated.
        assert_eq!(
            problems[3..],
            [
                "1 failing CONTROL:".to_string(),
                format!("  {failing}: answered NFS3ERR_IO"),
                CONTROL_NOTE.to_string(),
            ]
        );

        // Without the line the failure is reported the same way.
        assert_eq!(reconcile(&outcomes, "")[..], problems[3..]);
        // And a list of controls that all pass is refused all the same.
        let passing_only = reconcile(&outcomes[1..], &format!("{passing}\n"));
        assert_eq!(passing_only.len(), 1, "{passing_only:?}");
        assert!(
            passing_only[0].contains("lists a CONTROL"),
            "{passing_only:?}"
        );
    }
}
