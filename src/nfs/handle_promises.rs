//! What a file handle promises, for each kind of object.
//!
//! Rows: a promise, or a way of forging a handle. Columns: the kind of the
//! object (a directory, a regular file, a symbolic link, a FIFO). Every
//! cell builds a fresh export, gets the object's handle the way a client
//! does (LOOKUP, through `crate::nfs::dispatch`), does what the row says,
//! and asks again through `dispatch`: GETATTR for the status and the
//! object it names, LOOKUP for the handle a name gives now. No cell is
//! written out: the table is the cross product of `KINDS` and the rows.
//! It has no list of known failures: every cell has to hold.
//!
//! The promises (`Promise`): the handle names its object after a rename in
//! its directory, a move to another directory, a rename of the directory
//! above it, and a restart (the backend dropped and built again on the
//! same export with the same key; and, in a test of its own, a server in
//! another process); two hard links have one handle; a name removed and
//! made again gives another handle, and the old one is STALE to every
//! procedure, in every place a handle goes; a removed object's handle is
//! too. In every cell, equal handles name the same object (RFC 1813 2.4:
//! "If two file handles from the same server are equal, they must refer
//! to the same file").
//!
//! The forgeries (`Forgery`): every single byte changed, the handle cut
//! short, made longer, signed with another key, carrying another export's
//! uid. Each is refused as a handle never issued, and nothing is asked of
//! the kernel: NFS3ERR_BADHANDLE where the forgery is told without the
//! key (the version byte changed, a length no handle has), NFS3ERR_STALE
//! for every other. The table across procedures of what a malformed or a
//! gone handle is answered is `tests/test_rfc1813_coverage.rs`. `made_up_handles` and `a_uid_that_means_another_export`
//! hold what the signature is for.
//!
//! Everything lives in one test module, because `tests/test_architecture.rs`
//! reads whatever comes before a test module as code that ships.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use crate::config::{ExportConfig, Squash};
    use crate::fsal::{ExportRegistry, FileHandle, Filesystem, HandleKey, MultiExportFilesystem};
    use crate::metrics::Metrics;
    use crate::protocol::v3::nfs::nfsstat3;
    use crate::protocol::v3::rpc::RpcMessage;
    use crate::rpc::auth::Credentials;

    // ===== The table =====

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Directory,
        RegularFile,
        SymbolicLink,
        Fifo,
    }

    const KINDS: [Kind; 4] = [
        Kind::Directory,
        Kind::RegularFile,
        Kind::SymbolicLink,
        Kind::Fifo,
    ];

    impl Kind {
        /// Make an object of this kind at `at`.
        fn make(self, at: &Path) {
            match self {
                Kind::Directory => std::fs::create_dir(at).unwrap(),
                Kind::RegularFile => std::fs::write(at, b"content").unwrap(),
                Kind::SymbolicLink => std::os::unix::fs::symlink("anywhere", at).unwrap(),
                Kind::Fifo => rustix::fs::mknodat(
                    rustix::fs::CWD,
                    at,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o644),
                    0,
                )
                .unwrap(),
            }
        }

        /// Take the object of this kind at `at` away.
        fn remove(self, at: &Path) {
            match self {
                Kind::Directory => std::fs::remove_dir(at).unwrap(),
                _ => std::fs::remove_file(at).unwrap(),
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Promise {
        RenamedInItsDirectory,
        MovedToAnotherDirectory,
        DirectoryAboveRenamed,
        Restart,
        HardLinks,
        RemovedAndMadeAgain,
        Removed,
    }

    const PROMISES: [Promise; 7] = [
        Promise::RenamedInItsDirectory,
        Promise::MovedToAnotherDirectory,
        Promise::DirectoryAboveRenamed,
        Promise::Restart,
        Promise::HardLinks,
        Promise::RemovedAndMadeAgain,
        Promise::Removed,
    ];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Forgery {
        /// The byte at this place, every bit of it flipped.
        ByteChanged(usize),
        Truncated,
        Lengthened,
        SignedWithAnotherKey,
        AnotherExportsUid,
    }

    /// The forgeries of a handle `length` bytes long.
    fn forgeries(length: usize) -> Vec<Forgery> {
        let mut all: Vec<Forgery> = (0..length).map(Forgery::ByteChanged).collect();
        all.extend([
            Forgery::Truncated,
            Forgery::Lengthened,
            Forgery::SignedWithAnotherKey,
            Forgery::AnotherExportsUid,
        ]);
        all
    }

    // ===== Requests =====

    /// What GETATTR or LOOKUP answered: the status, or what was asked for.
    type Answer<T> = Result<T, i32>;

    /// One request of `procedure` with `arguments`, to `backend`: the
    /// reply's bytes after the RPC header.
    async fn request(
        backend: &crate::fsal::multi_export::InProcess,
        procedure: u32,
        arguments: &[u8],
    ) -> Vec<u8> {
        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        let reply = crate::nfs::dispatch(
            &call,
            arguments,
            backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        reply[24..].to_vec()
    }

    fn status_of(reply: &[u8]) -> i32 {
        i32::from_be_bytes(reply[..4].try_into().unwrap())
    }

    /// GETATTR of `handle`: the file id of what it names, or the status.
    async fn getattr(backend: &crate::fsal::multi_export::InProcess, handle: &[u8]) -> Answer<u64> {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(handle, None, &mut wire).unwrap();
        let reply = request(backend, 1, &wire).await;
        match status_of(&reply) {
            0 => {
                // fattr3: type, mode, nlink, uid, gid, size, used, rdev,
                // fsid, then fileid.
                let at = 4 + 4 * 5 + 8 * 4;
                Ok(u64::from_be_bytes(reply[at..at + 8].try_into().unwrap()))
            }
            status => Err(status),
        }
    }

    /// LOOKUP of `name` in `dir`: the handle, or the status.
    async fn lookup(
        backend: &crate::fsal::multi_export::InProcess,
        dir: &[u8],
        name: &str,
    ) -> Answer<FileHandle> {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(dir, None, &mut wire).unwrap();
        xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut wire).unwrap();
        let reply = request(backend, 3, &wire).await;
        match status_of(&reply) {
            0 => {
                let length = u32::from_be_bytes(reply[4..8].try_into().unwrap()) as usize;
                Ok(reply[8..8 + length].to_vec())
            }
            status => Err(status),
        }
    }

    const STALE: i32 = nfsstat3::NFS3ERR_STALE as i32;
    const BADHANDLE: i32 = nfsstat3::NFS3ERR_BADHANDLE as i32;

    /// One request of every procedure that takes a handle, with `handle`
    /// in each place a handle goes (and, in the other place of RENAME and
    /// LINK, `dir` and `file`, handles of a directory and a file there are).
    fn every_request_for(
        handle: &[u8],
        dir: &[u8],
        file: &[u8],
    ) -> Vec<(u32, &'static str, Vec<u8>)> {
        let fh = |h: &[u8]| {
            let mut wire = Vec::new();
            xdr_codec::pack_opaque_flex(h, None, &mut wire).unwrap();
            wire
        };
        let name = |n: &str| fh(n.as_bytes());
        let words = |ws: &[u32]| ws.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
        // An sattr3 that sets nothing.
        let sattr = words(&[0, 0, 0, 0, 0, 0]);
        let (h, o, f) = (fh(handle), fh(dir), fh(file));
        vec![
            (1, "GETATTR", h.clone()),
            (2, "SETATTR", [&h[..], &sattr, &words(&[0])].concat()),
            (3, "LOOKUP", [&h[..], &name("x")].concat()),
            (4, "ACCESS", [&h[..], &words(&[0x3f])].concat()),
            (5, "READLINK", h.clone()),
            (6, "READ", [&h[..], &words(&[0, 0, 100])].concat()),
            (
                7,
                "WRITE",
                [&h[..], &words(&[0, 0, 1, 2]), &name("w")].concat(),
            ),
            (
                8,
                "CREATE",
                [&h[..], &name("new"), &words(&[0]), &sattr].concat(),
            ),
            (9, "MKDIR", [&h[..], &name("new"), &sattr].concat()),
            (
                10,
                "SYMLINK",
                [&h[..], &name("new"), &sattr, &name("x")].concat(),
            ),
            (
                11,
                "MKNOD",
                [&h[..], &name("new"), &words(&[7]), &sattr].concat(),
            ),
            (12, "REMOVE", [&h[..], &name("x")].concat()),
            (13, "RMDIR", [&h[..], &name("x")].concat()),
            (
                14,
                "RENAME from",
                [&h[..], &name("x"), &o, &name("y")].concat(),
            ),
            (
                14,
                "RENAME to",
                [&o[..], &name("here"), &h, &name("y")].concat(),
            ),
            (15, "LINK this", [&h[..], &o, &name("y")].concat()),
            (15, "LINK into", [&f[..], &h, &name("y")].concat()),
            (
                16,
                "READDIR",
                [&h[..], &words(&[0, 0, 0, 0, 4096])].concat(),
            ),
            (
                17,
                "READDIRPLUS",
                [&h[..], &words(&[0, 0, 0, 0, 4096, 4096])].concat(),
            ),
            (18, "FSSTAT", h.clone()),
            (19, "FSINFO", h.clone()),
            (20, "PATHCONF", h.clone()),
            (21, "COMMIT", [&h[..], &words(&[0, 0, 0])].concat()),
        ]
    }

    // ===== An export =====

    /// The configuration of an export `name` with `uid` at `path`.
    fn export(name: &str, uid: u32, path: &Path) -> ExportConfig {
        ExportConfig {
            squash: Squash::None,
            ..ExportConfig::local(name, uid, path.to_path_buf())
        }
    }

    /// Two exports on the tests' filesystem: `/a` (uid 1), whose
    /// directory has the directories `here` and `there` and the object
    /// `here/object` of the kind of the cell; and `/b` (uid 2) beside it.
    struct Stage {
        _base: TempDir,
        a: PathBuf,
        b: PathBuf,
        backend: crate::fsal::multi_export::InProcess,
        /// Every handle seen, with the file id GETATTR gave for it.
        seen: Vec<(FileHandle, u64)>,
    }

    impl Stage {
        fn new(kind: Kind) -> Self {
            let base = TempDir::new().unwrap();
            let a = base.path().join("a");
            let b = base.path().join("b");
            for dir in [a.join("here"), a.join("there"), b.clone()] {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::write(a.join("there/spare"), b"a spare file").unwrap();
            kind.make(&a.join("here/object"));
            let backend = Self::build(&a, &b);
            Self {
                _base: base,
                a,
                b,
                backend,
                seen: Vec::new(),
            }
        }

        fn build(a: &Path, b: &Path) -> crate::fsal::multi_export::InProcess {
            MultiExportFilesystem::build_from_config(
                &[export("/a", 1, a), export("/b", 2, b)],
                HandleKey::for_test(),
            )
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS)
        }

        /// The backend dropped, and built again as it was: a restart.
        fn restart(&mut self) {
            self.backend = Self::build(&self.a, &self.b);
        }

        /// The handle a client gets for `path` in `/a`, by LOOKUP from the
        /// root, one name at a time; recorded with what it names.
        async fn handle(&mut self, path: &str) -> Result<FileHandle, String> {
            let mut at = self.backend.root_handle_for("/a").unwrap();
            for name in path.split('/') {
                at = lookup(&self.backend, &at, name)
                    .await
                    .map_err(|status| format!("LOOKUP {name} of {path} answered {status}"))?;
            }
            self.names(&at)
                .await
                .map_err(|status| format!("GETATTR of {path} answered {status}"))?;
            Ok(at)
        }

        /// What `handle` names, by GETATTR; recorded when it names one.
        async fn names(&mut self, handle: &[u8]) -> Answer<u64> {
            let answer = getattr(&self.backend, handle).await;
            if let Ok(id) = answer {
                self.seen.push((handle.to_vec(), id));
            }
            answer
        }

        /// That `handle` names the object `id`.
        async fn still_names(&mut self, handle: &[u8], id: u64) -> Result<(), String> {
            match self.names(handle).await {
                Ok(named) if named == id => Ok(()),
                other => Err(format!("the handle answered {other:?}, not object {id}")),
            }
        }

        /// That `path` gives `handle` now.
        async fn gives(&mut self, path: &str, handle: &[u8]) -> Result<(), String> {
            let now = self.handle(path).await?;
            if now == handle {
                Ok(())
            } else {
                Err(format!("{path} gives another handle"))
            }
        }

        /// That `handle` is STALE.
        async fn stale(&mut self, handle: &[u8]) -> Result<(), String> {
            match self.names(handle).await {
                Err(STALE) => Ok(()),
                other => Err(format!("the handle answered {other:?}, not STALE")),
            }
        }

        /// That `handle`, whose object is gone, is STALE to every procedure
        /// that takes a handle, in every place it takes one.
        async fn stale_everywhere(&mut self, handle: &[u8]) -> Result<(), String> {
            self.stale(handle).await?;
            let root = self.backend.root_handle_for("/a").unwrap();
            let there = lookup(&self.backend, &root, "there").await.unwrap();
            let spare = lookup(&self.backend, &there, "spare").await.unwrap();
            for (procedure, name, arguments) in every_request_for(handle, &root, &spare) {
                let status = status_of(&request(&self.backend, procedure, &arguments).await);
                if status != STALE {
                    return Err(format!("{name} answered {status}, not STALE"));
                }
            }
            Ok(())
        }

        /// That equal handles named the same object, all through the cell.
        fn equal_handles_name_one_object(&self) -> Result<(), String> {
            let mut named: BTreeMap<&FileHandle, u64> = BTreeMap::new();
            for (handle, id) in &self.seen {
                if let Some(other) = named.insert(handle, *id) {
                    if other != *id {
                        return Err(format!("one handle named objects {other} and {id}"));
                    }
                }
            }
            Ok(())
        }

        /// That `handle` is refused as one never issued, with `status` to
        /// the client (BADHANDLE for a malformed one, STALE for one of the
        /// format that is not ours), and, at the backend, an error with no
        /// OS error in it: the kernel was asked nothing.
        async fn never_issued(&mut self, handle: &[u8], status: i32) -> Result<(), String> {
            match self.names(handle).await {
                Err(said) if said == status => {}
                other => return Err(format!("the handle answered {other:?}, not {status}")),
            }
            let error = self.backend.getattr(&handle.to_vec()).await.err();
            match error {
                Some(error) if error.chain().all(|c| !c.is::<std::io::Error>()) => Ok(()),
                other => Err(format!("refused after the kernel was asked: {other:?}")),
            }
        }
    }

    /// The file id of what is at `path` itself.
    fn id_at(path: &Path) -> u64 {
        std::os::unix::fs::MetadataExt::ino(&std::fs::symlink_metadata(path).unwrap())
    }

    /// Whether `promise` holds for an object of `kind`; `Ok(false)` where
    /// it does not apply (a directory has no hard link).
    async fn kept(kind: Kind, promise: Promise) -> Result<bool, String> {
        let mut s = Stage::new(kind);
        let object = s.a.join("here/object");
        let handle = s.handle("here/object").await?;
        let id = id_at(&object);
        match promise {
            Promise::RenamedInItsDirectory => {
                std::fs::rename(&object, s.a.join("here/renamed")).unwrap();
                s.still_names(&handle, id).await?;
                s.gives("here/renamed", &handle).await?;
            }
            Promise::MovedToAnotherDirectory => {
                std::fs::rename(&object, s.a.join("there/moved")).unwrap();
                s.still_names(&handle, id).await?;
                s.gives("there/moved", &handle).await?;
            }
            Promise::DirectoryAboveRenamed => {
                std::fs::rename(s.a.join("here"), s.a.join("elsewhere")).unwrap();
                s.still_names(&handle, id).await?;
                s.gives("elsewhere/object", &handle).await?;
            }
            Promise::Restart => {
                s.restart();
                s.still_names(&handle, id).await?;
                s.gives("here/object", &handle).await?;
            }
            Promise::HardLinks => {
                if kind == Kind::Directory {
                    return Ok(false);
                }
                std::fs::hard_link(&object, s.a.join("there/link")).unwrap();
                s.gives("there/link", &handle).await?;
                s.still_names(&handle, id).await?;
            }
            Promise::RemovedAndMadeAgain => {
                kind.remove(&object);
                kind.make(&object);
                let again = s.handle("here/object").await?;
                if again == handle {
                    return Err("the object made again has the old handle".to_string());
                }
                s.stale_everywhere(&handle).await?;
                s.still_names(&again, id_at(&object)).await?;
            }
            Promise::Removed => {
                kind.remove(&object);
                s.stale_everywhere(&handle).await?;
            }
        }
        s.equal_handles_name_one_object()?;
        Ok(true)
    }

    /// `handle`, forged as `forgery` says.
    fn forge(handle: &[u8], forgery: Forgery, other_key: &[u8]) -> FileHandle {
        let mut forged = handle.to_vec();
        match forgery {
            Forgery::ByteChanged(at) => forged[at] ^= 0xff,
            Forgery::Truncated => {
                forged.pop();
            }
            Forgery::Lengthened => forged.push(0),
            Forgery::SignedWithAnotherKey => forged = other_key.to_vec(),
            Forgery::AnotherExportsUid => forged[..4].copy_from_slice(&2u32.to_be_bytes()),
        }
        forged
    }

    /// The handle of `path` in `/a` as a server signing with another key
    /// issues it.
    async fn signed_with_another_key(stage: &Stage, path: &str) -> FileHandle {
        let other = HandleKey::from_bytes(&[0x42; 32]).unwrap();
        let backend = MultiExportFilesystem::build_from_config(
            &[export("/a", 1, &stage.a), export("/b", 2, &stage.b)],
            other,
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let mut at = backend.root_handle_for("/a").unwrap();
        for name in path.split('/') {
            at = lookup(&backend, &at, name).await.unwrap();
        }
        at
    }

    /// The handle of `here/object` in `/a` as another server with the
    /// same key, and this stage's exports, issues it.
    async fn issued_by_another_server(stage: &Stage) -> FileHandle {
        let backend = MultiExportFilesystem::build_from_config(
            &[export("/a", 1, &stage.a), export("/b", 2, &stage.b)],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let mut at = backend.root_handle_for("/a").unwrap();
        for name in ["here", "object"] {
            at = lookup(&backend, &at, name).await.unwrap();
        }
        at
    }

    /// WRITE of four bytes at 0 through `handle`: the status.
    async fn write(backend: &crate::fsal::multi_export::InProcess, handle: &[u8]) -> i32 {
        let mut wire = Vec::new();
        xdr_codec::pack_opaque_flex(handle, None, &mut wire).unwrap();
        for word in [0u32, 0, 4, 2] {
            wire.extend_from_slice(&word.to_be_bytes());
        }
        xdr_codec::pack_opaque_flex(b"OVER", None, &mut wire).unwrap();
        status_of(&request(backend, 7, &wire).await)
    }

    /// An export that only reads, and squashes every caller.
    fn guarded(name: &str, uid: u32, path: &Path) -> ExportConfig {
        ExportConfig {
            read_only: true,
            squash: Squash::All,
            ..export(name, uid, path)
        }
    }

    /// What an export's `read_only` and `squash` protect, when a uid means
    /// another export than the one a handle was issued by. `/a` (uid 1)
    /// only reads and squashes everyone; `/b` (uid 2) is beside it on the
    /// same filesystem, and writes. Another export's uid written over a
    /// handle of `/a` is refused; so is a handle of `/a` after a restart in
    /// which uid 1 is given to `/b`'s directory (an edited path, or a uid
    /// given to another export): the signature covers the export's root as
    /// well as its uid. The file of `/a` is never written. Without the
    /// signature, both would be served under `/b`'s policy.
    #[tokio::test]
    async fn a_uid_that_means_another_export() {
        let s = Stage::new(Kind::RegularFile);
        let object = s.a.join("here/object");
        let issued_by_a = MultiExportFilesystem::build_from_config(
            &[guarded("/a", 1, &s.a), export("/b", 2, &s.b)],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        // The handle of `/a`'s file, as the stage's server (the same key,
        // the same uid and root) issued it: `/a` squashes every caller to
        // nobody, who may not search its directories under every umask.
        let handle = issued_by_another_server(&s).await;
        assert!(getattr(&issued_by_a, &handle).await.is_ok());
        let rofs = nfsstat3::NFS3ERR_ROFS as i32;
        assert_eq!(write(&issued_by_a, &handle).await, rofs);

        let mut other_uid = handle.clone();
        other_uid[..4].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(write(&issued_by_a, &other_uid).await, STALE, "another uid");

        let restarted = MultiExportFilesystem::build_from_config(
            &[export("/b", 1, &s.b)],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        assert_eq!(write(&restarted, &handle).await, STALE, "after the restart");
        assert_eq!(getattr(&restarted, &handle).await, Err(STALE));
        assert_eq!(std::fs::read(&object).unwrap(), b"content");
    }

    /// Where the child of `a_handle_outlives_the_process_that_issued_it`
    /// builds its export.
    const CHILD_EXPORT: &str = "ARCTICWOLF_TEST_HANDLE_CHILD_EXPORT";

    /// A restart is another process: a handle issued by a server in one
    /// process names the same object to a server built in another, on
    /// the same export, with the same key. (The child is this test binary
    /// again, which builds the export, prints the handle of `here/object`
    /// and exits.)
    #[tokio::test]
    async fn a_handle_outlives_the_process_that_issued_it() {
        if let Some(dir) = std::env::var_os(CHILD_EXPORT) {
            let a = PathBuf::from(dir);
            let backend = Stage::build(&a, &a.join("here"));
            let mut at = backend.root_handle_for("/a").unwrap();
            for name in ["here", "object"] {
                at = lookup(&backend, &at, name).await.unwrap();
            }
            let hex: String = at.iter().map(|byte| format!("{byte:02x}")).collect();
            println!("HANDLE={hex}");
            return;
        }
        let s = Stage::new(Kind::RegularFile);
        let child = crate::test_children::rerun(
            crate::test_children::Setup::Plain,
            &[(CHILD_EXPORT, s.a.as_os_str())],
        );
        let out = String::from_utf8_lossy(&child.stdout);
        let hex = out
            .split("HANDLE=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no handle from the child: {out}"));
        let handle: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect();
        let named = getattr(&s.backend, &handle).await;
        assert_eq!(named, Ok(id_at(&s.a.join("here/object"))));
    }

    /// One directory exported under two uids: `/a` (uid 1), which only
    /// reads and squashes everyone, and `/a2` (uid 2), which writes. A
    /// handle issued under one is refused under the other: with the other
    /// uid written over it (the uid is under the signature), and given
    /// straight to the other export as it is (signed by the same key over
    /// the same root, only the export's own uid comparison refuses it).
    #[tokio::test]
    async fn one_directory_under_two_uids() {
        let s = Stage::new(Kind::RegularFile);
        let object = s.a.join("here/object");
        let backend = MultiExportFilesystem::build_from_config(
            &[guarded("/a", 1, &s.a), export("/a2", 2, &s.a)],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        let handle = issued_by_another_server(&s).await;
        assert!(getattr(&backend, &handle).await.is_ok());
        let mut as_two = handle.clone();
        as_two[..4].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(write(&backend, &as_two).await, STALE);

        let one = crate::fsal::LocalFilesystem::new(&s.a, 1, HandleKey::for_test()).unwrap();
        let two = crate::fsal::LocalFilesystem::new(&s.a, 2, HandleKey::for_test()).unwrap();
        let issued_by_two = two.root_file_handle();
        assert!(two.getattr(&issued_by_two).await.is_ok());
        let error = one.getattr(&issued_by_two).await.unwrap_err();
        assert!(
            error.chain().all(|c| !c.is::<std::io::Error>()),
            "{error:#}"
        );
        assert_eq!(
            error.to_string(),
            "Invalid handle: not found in handle manager"
        );
        assert_eq!(std::fs::read(&object).unwrap(), b"content");
    }

    /// The whole table: every promise and every forgery, for every kind.
    #[tokio::test]
    async fn what_a_handle_promises() {
        let mut failures = Vec::new();
        let (mut cells, mut not_applying) = (0, 0);
        for kind in KINDS {
            for promise in PROMISES {
                cells += 1;
                match kept(kind, promise).await {
                    Ok(true) => {}
                    Ok(false) => not_applying += 1,
                    Err(why) => failures.push(format!("{kind:?} {promise:?}: {why}")),
                }
            }

            let mut stage = Stage::new(kind);
            let handle = stage.handle("here/object").await.unwrap();
            let other_key = signed_with_another_key(&stage, "here/object").await;
            for forgery in forgeries(handle.len()) {
                cells += 1;
                let forged = forge(&handle, forgery, &other_key);
                // The version byte is the one byte whose change is told
                // without the key: malformed. Every other forgery is of
                // the format, and not ours.
                let status = if forgery == Forgery::ByteChanged(4) {
                    BADHANDLE
                } else {
                    STALE
                };
                if let Err(why) = stage.never_issued(&forged, status).await {
                    failures.push(format!("{kind:?} {forgery:?}: {why}"));
                }
            }
            if let Err(why) = stage.equal_handles_name_one_object() {
                failures.push(format!("{kind:?} forgeries: {why}"));
            }
        }

        // Seven promises, and a forgery for each byte of the handle (tmpfs
        // handles are 37 bytes) and four more.
        assert_eq!(cells, 4 * (7 + 37 + 4));
        assert_eq!(not_applying, 1, "a directory's hard link");
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    /// Handles made up by hand: the kernel's own bytes for an object, put
    /// in a handle by someone who is not the server. One made up without
    /// the key is refused before the kernel is asked anything, for an
    /// object inside the export or outside it; so is one without a
    /// signature at all, and one in the format of version 2, which this
    /// server never issues; one signed with the key by a server whose
    /// export of that uid is another directory is refused too (the
    /// signature covers the export's root); one signed with the key for
    /// this export is accepted, which is why the key is kept secret. A
    /// malformed one is never issued.
    #[tokio::test]
    async fn made_up_handles() {
        let mut stage = Stage::new(Kind::RegularFile);
        let base = stage._base.path().to_path_buf();
        std::fs::write(base.join("outside"), b"beside the export").unwrap();
        let inside = id_at(&stage.a.join("here/object"));

        // A forger's server: uid 1, the export's own, at the directory the
        // export is in, signing with `key`.
        let made_up = |key: HandleKey, path: &'static str| {
            let base = base.clone();
            async move {
                let forger =
                    MultiExportFilesystem::build_from_config(&[export("/f", 1, &base)], key)
                        .unwrap()
                        .serving(crate::clients::Client::IN_PROCESS);
                let mut at = forger.root_handle_for("/f").unwrap();
                for name in path.split('/') {
                    at = lookup(&forger, &at, name).await.unwrap();
                }
                at
            }
        };
        let other = || HandleKey::from_bytes(&[0x42; 32]).unwrap();
        let unsigned = |handle: &FileHandle, version: u8| {
            let mut bare = handle[..handle.len() - 16].to_vec();
            bare[4] = version;
            bare
        };
        let keyed_outside = made_up(HandleKey::for_test(), "outside").await;
        let keyed_inside = made_up(HandleKey::for_test(), "a/here/object").await;
        // Without a signature a handle is too short for the format:
        // malformed, as are the shorter ones.
        for (what, handle, status) in [
            (
                "outside, another key",
                made_up(other(), "outside").await,
                STALE,
            ),
            (
                "inside, another key",
                made_up(other(), "a/here/object").await,
                STALE,
            ),
            (
                "outside, no signature",
                unsigned(&keyed_outside, 1),
                BADHANDLE,
            ),
            (
                "inside, no signature, version 2",
                unsigned(&keyed_inside, 2),
                BADHANDLE,
            ),
            (
                "outside, the key, the forger's root",
                keyed_outside.clone(),
                STALE,
            ),
            (
                "inside, the key, the forger's root",
                keyed_inside.clone(),
                STALE,
            ),
            ("empty", vec![], BADHANDLE),
            ("a uid alone", vec![0, 0, 0, 1], BADHANDLE),
            ("nine bytes", vec![0, 0, 0, 1, 2, 0, 0, 0, 1], BADHANDLE),
        ] {
            assert_eq!(stage.never_issued(&handle, status).await, Ok(()), "{what}");
        }
        // Malformed is malformed whatever uid it carries: `/a`'s (1),
        // `/b`'s (2), or one that names no export (999, 0). So the answer
        // tells nothing of which uids are exports.
        let issued = stage.handle("here/object").await.unwrap();
        for uid in [1u32, 2, 999, 0] {
            let with_uid = |rest: &[u8]| [&uid.to_be_bytes()[..], rest].concat();
            let mut version = issued[4..].to_vec();
            version[0] = 9;
            for (what, handle) in [
                ("a uid alone", with_uid(&[])),
                ("a uid and version 1", with_uid(&[1])),
                ("cut to 25 bytes", with_uid(&issued[4..25])),
                ("of version 9", with_uid(&version)),
                ("64 bytes of 0xAB", with_uid(&[0xAB; 60])),
            ] {
                assert_eq!(
                    stage.never_issued(&handle, BADHANDLE).await,
                    Ok(()),
                    "{what}, uid {uid}"
                );
            }
        }

        // The key and this export: the server's own handle.
        let keyed = issued_by_another_server(&stage).await;
        assert_eq!(stage.names(&keyed).await, Ok(inside));
        assert_eq!(stage.equal_handles_name_one_object(), Ok(()));
    }
}
