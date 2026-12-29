// A handle the client sent that reaches no object is NFS3ERR_BADHANDLE or
// NFS3ERR_STALE, wherever in a handler that turns out
//
// The backend says a handle that reaches no object by the FSAL's own type
// (`crate::fsal::HandleError`), which says why: malformed, not ours, or
// its object gone (`HandleError::of` reads the OS's `ESTALE`, from any
// call, as gone). `super::error::handle_status` gives the status of each,
// with its basis: malformed is NFS3ERR_BADHANDLE (RFC 1813 2.6, "failed
// internal consistency checks"), the other two NFS3ERR_STALE. That error
// comes from whatever call of a request meets it: the handler's first
// GETATTR, or the operation itself when the object is removed in between.
// Each handler chooses its own status for a failure, by the error's type,
// but not every one of them asks `handle_status`. So the dispatcher watches
// the backend calls of the request instead (`Watched`), and when one of
// them failed that way ON A HANDLE THE CLIENT SENT (one that is in the
// request's arguments), and the handler answered with an error status,
// that status is the one the first such failure has. A handle the handler
// made itself (the handle of an entry it looked up) is not the client's:
// its object going away says nothing of the handles the client holds, and
// STALE would make a client drop a good one. One place, for every
// procedure, and for every place a handle goes (RENAME and LINK take two:
// the first that failed is answered, which is the one the handler asked
// of first). A handle counts as sent when its bytes are found in the raw
// arguments, so a client that appends a handle after its real arguments
// can change the status of its own reply, and of nothing else.
//
// Every NFSv3 result is a union on its status whose error arms all have
// the same shape (`default: ...resfail`), so the status word of an error
// reply can be changed without changing what follows it. A reply that
// answered NFS3_OK is never touched.
//
// This is an NFSv3-only device, from when most handlers chose their status
// by the words of an error; none does now, and what it still gives is one
// answer for every place a handle goes. An NFSv4 front end
// cannot rewrite a status by its place in a finished reply: NFSv4 results
// are not uniform (SETATTR4res carries `attrsset` in every arm, LOCK4res
// has a DENIED arm with data, and a COMPOUND carries the failing status
// twice, in the operation's result and in the COMPOUND's own). There the
// operation's status has to be chosen when it is made, from the typed
// error the backend gives (`HandleError::of`): which is what every
// handler here should answer from too, by `handle_status`; then this file
// goes. BADHANDLE made it rewrite one status
// more, and no more than that: which status is the typed error's, and
// nothing here knows a reason of its own.

use anyhow::Result;
use async_trait::async_trait;
use std::sync::OnceLock;

use crate::fsal::name::{EntryName, LinkText, LookupName};
use crate::fsal::{
    Caller, Changed, Checked, CreateHow, DirCookie, DirSink, Durable, ExportInfo, ExportRegistry,
    FileAttributes, FileHandle, FileType, Filesystem, FsStats, Gate, Linked, Listing, Made,
    NfsBackend, ReadRange, RenameEnd, Renamed, SetAttributes, SquashPolicy, Stopped, StoppedAt,
    Subject, Verifier, Which, WriteAt, Written,
};
use crate::protocol::v3::nfs::nfsstat3;

/// `backend`, with a note of the first call of the request that failed
/// because a handle the client sent reaches no object: the status that
/// failure is answered with.
pub(crate) struct Watched<'a> {
    backend: &'a dyn NfsBackend,
    /// The request's arguments, as they came: what tells a handle the
    /// client sent from one a handler made.
    arguments: &'a [u8],
    met: OnceLock<nfsstat3>,
}

impl<'a> Watched<'a> {
    pub(crate) fn new(backend: &'a dyn NfsBackend, arguments: &'a [u8]) -> Self {
        Self {
            backend,
            arguments,
            met: OnceLock::new(),
        }
    }

    /// Whether `handle` is one the client sent: its XDR encoding (its
    /// length, then its bytes) is in the arguments. A handle a handler
    /// made is in them only when it is the very handle the client sent.
    fn sent(&self, handle: &FileHandle) -> bool {
        let Ok(length) = u32::try_from(handle.len()) else {
            return false;
        };
        let encoded = [&length.to_be_bytes()[..], handle].concat();
        self.arguments
            .windows(encoded.len())
            .any(|window| window == encoded.as_slice())
    }

    /// `done`, a call on `handles`, noting the status of its failure when
    /// it failed because a handle reaches no object and one of `handles`
    /// is a handle the client sent; the first such failure of the request
    /// is the one kept.
    fn note<T>(&self, done: Result<T>, handles: &[&FileHandle]) -> Result<T> {
        self.notice(done.as_ref().err(), handles);
        done
    }

    /// [`note`](Self::note), of the failure `failed` of a call, if it
    /// failed.
    fn notice(&self, failed: Option<&anyhow::Error>, handles: &[&FileHandle]) {
        if let Some(error) = failed
            && let Some(status) = super::error::handle_status(error)
            && handles.iter().any(|handle| self.sent(handle))
        {
            let _first = self.met.set(status);
        }
    }

    /// `reply`, a whole RPC reply as a handler made it, with its status
    /// made the noted one when a call of the request failed on a handle
    /// the client sent and the handler answered an error.
    pub(crate) fn answer(&self, mut reply: bytes::BytesMut) -> bytes::BytesMut {
        if let Some(&status) = self.met.get() {
            restatus(&mut reply, status);
        }
        reply
    }
}

/// The words of an accepted, successful RPC reply with an empty verifier,
/// before the procedure's result: xid, REPLY (1), MSG_ACCEPTED (0), the
/// verifier's flavor (AUTH_NONE, 0) and length (0), SUCCESS (0). What
/// `RpcMessage::create_success_reply_with_data` writes.
const HEADER_WORDS: usize = 6;

/// Make the status of `reply` `status`, if it is a reply of the shape
/// above whose status is an error. Anything else is left as it is.
fn restatus(reply: &mut [u8], status: nfsstat3) {
    let word = |reply: &[u8], at: usize| {
        reply
            .get(at * 4..at * 4 + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_be_bytes)
    };
    let accepted = (1..HEADER_WORDS)
        .map(|at| word(reply, at))
        .collect::<Vec<_>>();
    if accepted != [Some(1), Some(0), Some(0), Some(0), Some(0)] {
        return;
    }
    match word(reply, HEADER_WORDS) {
        Some(0) | None => {}
        Some(_) => {
            let word = (status as u32).to_be_bytes();
            if let Some(at) = reply.get_mut(HEADER_WORDS * 4..HEADER_WORDS * 4 + 4) {
                at.copy_from_slice(&word);
            }
        }
    }
}

#[async_trait]
impl Filesystem for Watched<'_> {
    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle> {
        self.note(self.backend.lookup(dir_handle, name).await, &[dir_handle])
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        self.note(self.backend.getattr(handle).await, &[handle])
    }

    async fn look(&self, handle: &FileHandle, gate: &Gate) -> Result<(FileAttributes, Subject)> {
        self.note(self.backend.look(handle, gate).await, &[handle])
    }

    async fn read(
        &self,
        handle: &FileHandle,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<(Vec<u8>, FileAttributes)> {
        self.note(self.backend.read(handle, range, into).await, &[handle])
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        from: DirCookie,
        sink: Box<dyn DirSink>,
    ) -> Result<Listing> {
        self.note(
            self.backend.readdir(dir_handle, from, sink).await,
            &[dir_handle],
        )
    }

    async fn write(&self, handle: &FileHandle, at: WriteAt) -> Result<Written> {
        self.note(self.backend.write(handle, at).await, &[handle])
    }

    async fn setattr(&self, handle: &FileHandle, attrs: &SetAttributes) -> Result<Durable<()>> {
        self.note(self.backend.setattr(handle, attrs).await, &[handle])
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.note(
            self.backend.create(dir_handle, name, mode, made_as).await,
            &[dir_handle],
        )
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        made_as: &Caller,
        verifier: [u8; 8],
    ) -> Result<Durable<FileHandle>> {
        let made = self
            .backend
            .create_exclusive(dir_handle, name, made_as, verifier)
            .await;
        self.note(made, &[dir_handle])
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        self.note(self.backend.remove(dir_handle, name).await, &[dir_handle])
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.note(
            self.backend.mkdir(dir_handle, name, mode, made_as).await,
            &[dir_handle],
        )
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        self.note(self.backend.rmdir(dir_handle, name).await, &[dir_handle])
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<Durable<()>> {
        let done = self
            .backend
            .rename(from_dir_handle, from_name, to_dir_handle, to_name)
            .await;
        self.note(done, &[from_dir_handle, to_dir_handle])
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &LinkText,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.note(
            self.backend
                .symlink(dir_handle, name, target, made_as)
                .await,
            &[dir_handle],
        )
    }

    async fn readlink(
        &self,
        handle: &FileHandle,
        gate: Gate,
    ) -> Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped> {
        let answer = self.backend.readlink(handle, gate).await;
        self.checked(answer, handle, |read| read.done.as_ref().err())
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<Durable<FileHandle>> {
        self.note(
            self.backend.link(file_handle, dir_handle, name).await,
            &[file_handle, dir_handle],
        )
    }

    async fn commit(
        &self,
        handle: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<Durable<Verifier>> {
        self.note(self.backend.commit(handle, offset, count).await, &[handle])
    }

    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        let made = self
            .backend
            .mknod(dir_handle, name, file_type, mode, rdev, made_as)
            .await;
        self.note(made, &[dir_handle])
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        self.note(self.backend.fs_stats(handle).await, &[handle])
    }

    async fn read_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
        let answer = self.backend.read_checked(handle, gate, range, into).await;
        self.checked(answer, handle, |done| done.as_ref().err())
    }

    async fn write_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        at: WriteAt,
    ) -> Result<Result<Written>, Stopped> {
        let answer = self.backend.write_checked(handle, gate, at).await;
        self.checked(answer, handle, |done| done.as_ref().err())
    }

    async fn commit_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        offset: u64,
        count: u32,
    ) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
        let answer = self
            .backend
            .commit_checked(handle, gate, offset, count)
            .await;
        self.checked(answer, handle, |checked| checked.done.as_ref().err())
    }

    async fn lookup_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &LookupName,
    ) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
        let answer = self.backend.lookup_checked(dir_handle, gate, name).await;
        self.checked(answer, dir_handle, |checked| checked.done.as_ref().err())
    }

    async fn setattr_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        wanted: SetAttributes,
        guard: Option<crate::fsal::FileTime>,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let answer = self
            .backend
            .setattr_checked(handle, gate, wanted, guard)
            .await;
        self.checked(answer, handle, |changed| changed.done.as_ref().err())
    }

    async fn remove_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let answer = self.backend.remove_checked(dir_handle, gate, name).await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn rmdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> Result<Changed<Durable<()>>, Stopped> {
        let answer = self.backend.rmdir_checked(dir_handle, gate, name).await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn create_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        how: CreateHow,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let answer = self
            .backend
            .create_checked(dir_handle, gate, name, how)
            .await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn mkdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let answer = self
            .backend
            .mkdir_checked(dir_handle, gate, name, sent)
            .await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn symlink_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        target: &LinkText,
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let answer = self
            .backend
            .symlink_checked(dir_handle, gate, name, target, sent)
            .await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn mknod_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        node: (FileType, (u32, u32)),
        sent: SetAttributes,
    ) -> Result<Changed<Durable<Made>>, Stopped> {
        let answer = self
            .backend
            .mknod_checked(dir_handle, gate, name, node, sent)
            .await;
        self.checked(answer, dir_handle, |changed| changed.done.as_ref().err())
    }

    async fn rename_checked(
        &self,
        from: RenameEnd<'_>,
        to: RenameEnd<'_>,
    ) -> Result<Renamed<Durable<()>>, StoppedAt> {
        let handles = [from.dir, to.dir];
        let answer = self.backend.rename_checked(from, to).await;
        self.checked_two(answer, handles, |renamed| renamed.done.as_ref().err())
    }

    async fn link_checked(
        &self,
        file: &FileHandle,
        file_gate: Gate,
        dir: &FileHandle,
        dir_gate: Gate,
        name: &EntryName,
    ) -> Result<Linked<Durable<()>>, StoppedAt> {
        let answer = self
            .backend
            .link_checked(file, file_gate, dir, dir_gate, name)
            .await;
        self.checked_two(answer, [dir, file], |linked| linked.done.as_ref().err())
    }
}

impl Watched<'_> {
    /// [`checked`](Self::checked), of a call of two objects, `[first,
    /// second]` in the order the call judges them: a failure to have one
    /// is noted of that one; one of the operation, of either.
    #[expect(
        clippy::result_large_err,
        reason = "the answer of one request, passed through once, as the trait call it watches answers it"
    )]
    fn checked_two<A>(
        &self,
        answer: std::result::Result<A, StoppedAt>,
        [first, second]: [&FileHandle; 2],
        failed: impl FnOnce(&A) -> Option<&anyhow::Error>,
    ) -> std::result::Result<A, StoppedAt> {
        match &answer {
            Err(StoppedAt {
                stopped: Stopped::Failed(error),
                at,
                ..
            }) => {
                let handle = match at {
                    Which::First => first,
                    Which::Second => second,
                };
                self.notice(Some(error), &[handle]);
            }
            Err(_) => {}
            Ok(answered) => self.notice(failed(answered), &[first, second]),
        }
        answer
    }
}

impl Watched<'_> {
    /// `answer`, a checked call on `handle`, noting the failure of the
    /// object's open ([`Stopped::Failed`]) and that of the operation (the
    /// error `failed` finds in the answer) as [`note`](Self::note) notes a
    /// call's; a refusal of the gate is no handle that reaches nothing.
    fn checked<A>(
        &self,
        answer: std::result::Result<A, Stopped>,
        handle: &FileHandle,
        failed: impl FnOnce(&A) -> Option<&anyhow::Error>,
    ) -> std::result::Result<A, Stopped> {
        match &answer {
            Err(Stopped::Failed(error)) => self.notice(Some(error), &[handle]),
            Err(Stopped::Refused { .. }) => {}
            Ok(answered) => self.notice(failed(answered), &[handle]),
        }
        answer
    }
}

impl ExportRegistry for Watched<'_> {
    fn root_handle_for(&self, name: &str) -> Option<FileHandle> {
        self.backend.root_handle_for(name)
    }

    fn mount(&self, name: &str) -> Result<FileHandle, crate::fsal::Unmountable> {
        self.backend.mount(name)
    }

    fn list_exports(&self) -> Vec<ExportInfo> {
        self.backend.list_exports()
    }

    fn is_read_only(&self, handle: &FileHandle) -> bool {
        self.backend.is_read_only(handle)
    }

    fn squash_policy(&self, handle: &FileHandle) -> SquashPolicy {
        self.backend.squash_policy(handle)
    }

    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32> {
        self.backend.export_for_handle(handle)
    }

    fn retired_uids(&self) -> Vec<u32> {
        self.backend.retired_uids()
    }
}

/// NFS asks no lock object; given as the backend gives it.
impl crate::fsal::locks::Locking for Watched<'_> {
    fn lock_object(&self, handle: &FileHandle) -> Result<crate::fsal::locks::LockObject> {
        self.backend.lock_object(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    /// Only the status of an accepted, successful reply with an empty
    /// verifier and an error status is made the one given; what follows
    /// it, an OK reply, and a reply of any other shape are left as they
    /// are.
    #[test]
    fn only_an_error_status_is_made_stale() {
        let mut io = reply(&[7, 1, 0, 0, 0, 0, 5, 0xabcd]);
        restatus(&mut io, nfsstat3::NFS3ERR_STALE);
        assert_eq!(io, reply(&[7, 1, 0, 0, 0, 0, 70, 0xabcd]));
        restatus(&mut io, nfsstat3::NFS3ERR_BADHANDLE);
        assert_eq!(io, reply(&[7, 1, 0, 0, 0, 0, 10001, 0xabcd]));
        for kept in [
            reply(&[7, 1, 0, 0, 0, 0, 0, 0xabcd]),
            reply(&[7, 1, 1, 0, 0, 0, 5]),
            reply(&[7, 0, 0, 0, 0, 0, 5]),
            reply(&[7, 1, 0, 1, 0, 0, 5]),
            reply(&[7, 1, 0, 0, 4, 0, 5]),
            reply(&[7, 1, 0, 0, 0, 2, 5]),
            reply(&[7, 1, 0, 0, 0, 0]),
            reply(&[7, 1, 0]),
        ] {
            let mut same = kept.clone();
            restatus(&mut same, nfsstat3::NFS3ERR_STALE);
            assert_eq!(same, kept);
        }
    }

    /// What the watched backend says of its exports is what the backend
    /// says: every question is passed on as it is.
    #[test]
    fn the_exports_are_the_backends() {
        use crate::config::ExportConfig;
        use crate::fsal::MultiExportFilesystem;
        let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
        let export = |uid: u32, dir: &TempDir| ExportConfig {
            read_only: uid == 2,
            anonuid: crate::config::AnonId::new(7).unwrap(),
            anongid: crate::config::AnonId::new(8).unwrap(),
            ..ExportConfig::local(format!("/e{uid}"), uid, dir.path().to_path_buf())
        };
        let backend = MultiExportFilesystem::build_from_config(
            &[
                export(1, &dirs[0]),
                export(2, &dirs[1]),
                export(3, &dirs[1]),
            ],
            HandleKey::for_test(),
        )
        .unwrap()
        .serving(crate::clients::Client::IN_PROCESS);
        backend
            .remove_export(&crate::fsal::multi_export::ExportSelector::Uid(3))
            .unwrap();
        let watched = Watched::new(&backend, &[]);
        let root = backend.root_handle_for("/e2").unwrap();
        assert_eq!(watched.root_handle_for("/e2"), Some(root.clone()));
        assert_eq!(watched.root_handle_for("/none"), None);
        assert_eq!(watched.mount("/e2"), Ok(root.clone()));
        assert_eq!(
            watched.mount("/none"),
            Err(crate::fsal::Unmountable::NotExported)
        );
        let names =
            |exports: Vec<ExportInfo>| exports.into_iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(names(watched.list_exports()), ["/e1", "/e2"]);
        assert!(watched.is_read_only(&root));
        assert_eq!(watched.squash_policy(&root), backend.squash_policy(&root));
        assert_eq!(watched.squash_policy(&root).anonuid, 7);
        assert_eq!(watched.export_for_handle(&root), Some(2));
        assert_eq!(watched.retired_uids(), [3]);
    }

    // ===== Every operation, the object gone when it runs =====

    use crate::fsal::faulty::{FaultyBackend, Op};
    use crate::fsal::name::checked_lookup;
    use crate::fsal::{HandleKey, LocalFilesystem};
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;
    use xdr_codec::Pack;

    /// An export with a file `file`, a link `link`, a directory `dir`
    /// with a file `entry` and a directory `sub` in it, behind a backend
    /// that fails what it is told to.
    struct Stage {
        _export: TempDir,
        path: PathBuf,
        backend: FaultyBackend<LocalFilesystem>,
        file: FileHandle,
        dir: FileHandle,
        link: FileHandle,
    }

    impl Stage {
        async fn new() -> Self {
            let export = TempDir::new().unwrap();
            let path = export.path().to_path_buf();
            std::fs::write(path.join("file"), b"content").unwrap();
            std::fs::create_dir_all(path.join("dir/sub")).unwrap();
            std::fs::write(path.join("dir/entry"), b"").unwrap();
            std::os::unix::fs::symlink("file", path.join("link")).unwrap();
            let local = LocalFilesystem::new(&path, 1, HandleKey::for_test()).unwrap();
            let root = local.root_file_handle();
            let file = local.lookup(&root, &checked_lookup("file")).await.unwrap();
            let dir = local.lookup(&root, &checked_lookup("dir")).await.unwrap();
            let link = local.lookup(&root, &checked_lookup("link")).await.unwrap();
            Self {
                _export: export,
                path,
                backend: FaultyBackend::new(local),
                file,
                dir,
                link,
            }
        }

        /// The status of one request of `procedure` with `arguments`.
        async fn status(&self, procedure: u32, arguments: &[u8]) -> u32 {
            let root = crate::rpc::auth::Credentials::root();
            self.status_as(procedure, arguments, &root).await
        }

        /// The status of one request of `procedure` with `arguments`, from
        /// the caller `cred`.
        async fn status_as(
            &self,
            procedure: u32,
            arguments: &[u8],
            cred: &crate::rpc::auth::Credentials,
        ) -> u32 {
            use crate::metrics::Metrics;
            use crate::protocol::v3::rpc::RpcMessage;
            let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
            let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let call = RpcMessage::deserialize_call(&header).unwrap();
            let reply =
                crate::nfs::dispatch(&call, arguments, &self.backend, &Metrics::new(), cred)
                    .await
                    .unwrap();
            u32::from_be_bytes(reply[24..28].try_into().unwrap())
        }
    }

    /// Arguments in wire order.
    #[derive(Default)]
    struct Wire(Vec<u8>);

    impl Wire {
        fn fh(mut self, handle: &FileHandle) -> Self {
            xdr_codec::pack_opaque_flex(handle, None, &mut self.0).unwrap();
            self
        }
        fn name(mut self, name: &str) -> Self {
            xdr_codec::pack_opaque_flex(name.as_bytes(), None, &mut self.0).unwrap();
            self
        }
        fn word(mut self, value: u32) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }
        fn long(mut self, value: u64) -> Self {
            value.pack(&mut self.0).unwrap();
            self
        }
        /// An sattr3 that sets nothing but the arms given: mode, uid, size.
        fn sattr(self, mode: Option<u32>, uid: Option<u32>, size: Option<u64>) -> Self {
            let mut wire = self;
            for value in [mode, uid] {
                wire = match value {
                    Some(value) => wire.word(1).word(value),
                    None => wire.word(0),
                };
            }
            wire = wire.word(0);
            wire = match size {
                Some(size) => wire.word(1).long(size),
                None => wire.word(0),
            };
            wire.word(0).word(0)
        }
    }

    /// The request whose handler calls `op` of the backend (after its
    /// gate), and the object that request is about, by its path in the
    /// export. A match with no catch-all: an operation added to the
    /// backend is one this does not compile without.
    fn request_for(op: Op, s: &Stage) -> (u32, Vec<u8>, &'static str) {
        let (file, dir, link) = (&s.file, &s.dir, &s.link);
        let w = Wire::default;
        let (procedure, wire, object) = match op {
            Op::Lookup | Op::LookupChecked => (3, w().fh(dir).name("entry"), "dir"),
            Op::Getattr => (1, w().fh(file), "file"),
            Op::Look => (16, w().fh(dir).long(0).long(0).word(4096), "dir"),
            Op::Read | Op::ReadChecked => (6, w().fh(file).long(0).word(100), "file"),
            Op::Readdir => (16, w().fh(dir).long(0).long(0).word(4096), "dir"),
            Op::Write | Op::WriteChecked => {
                (7, w().fh(file).long(0).word(4).word(2).name("data"), "file")
            }
            Op::Setattr | Op::SetattrChecked => (
                2,
                w().fh(file).sattr(Some(0o600), Some(0), Some(1)).word(0),
                "file",
            ),
            Op::Create | Op::CreateChecked => (
                8,
                w().fh(dir).name("new").word(0).sattr(None, None, None),
                "dir",
            ),
            Op::CreateExclusive => (8, w().fh(dir).name("new").word(2).long(7), "dir"),
            Op::Remove | Op::RemoveChecked => (12, w().fh(dir).name("entry"), "dir"),
            Op::Mkdir | Op::MkdirChecked => {
                (9, w().fh(dir).name("new").sattr(None, None, None), "dir")
            }
            Op::Rmdir | Op::RmdirChecked => (13, w().fh(dir).name("sub"), "dir"),
            Op::Rename | Op::RenameChecked => {
                (14, w().fh(dir).name("entry").fh(dir).name("moved"), "dir")
            }
            Op::Symlink | Op::SymlinkChecked => (
                10,
                w().fh(dir).name("new").sattr(None, None, None).name("x"),
                "dir",
            ),
            Op::Readlink => (5, w().fh(link), "link"),
            Op::Link | Op::LinkChecked => (15, w().fh(file).fh(dir).name("second"), "file"),
            Op::Commit | Op::CommitChecked => (21, w().fh(file).long(0).word(0), "file"),
            Op::Mknod | Op::MknodChecked => (
                11,
                w().fh(dir).name("new").word(7).sattr(None, None, None),
                "dir",
            ),
            Op::FsStats => (18, w().fh(file), "file"),
        };
        (procedure, wire.0, object)
    }

    /// Take away what is at `path`, whatever it is.
    fn take_away(path: &Path) {
        if std::fs::symlink_metadata(path).unwrap().is_dir() {
            std::fs::remove_dir_all(path).unwrap();
        } else {
            std::fs::remove_file(path).unwrap();
        }
    }

    /// Every operation of the backend, failing because the handle it was
    /// given reaches no object (the backend says why, by its type), is
    /// answered by why in the request that calls it: NFS3ERR_BADHANDLE for
    /// a malformed handle, NFS3ERR_STALE for one not ours or whose object
    /// is gone; NFS3ERR_STALE for every operation failing with the OS's
    /// own ESTALE; and every request whose object is removed between the
    /// handler's gate and the operation itself, by a real removal, is
    /// NFS3ERR_STALE. A request whose operation judges its gate on the
    /// object it holds (READ, WRITE, COMMIT, LOOKUP, READLINK:
    /// `Filesystem::read_checked` and the others) has no moment between
    /// them: its object, removed once held, is still acted on
    /// (`nfs::answer_order`).
    #[tokio::test]
    async fn a_gone_object_is_stale_whatever_call_meets_it() {
        use crate::fsal::Unusable;
        let stale = nfsstat3::NFS3ERR_STALE as u32;
        let mut failures = Vec::new();
        let after = crate::fsal::faulty::operation_after;
        let mut next = after(None);
        let mut cases = 0;
        while let Some(op) = next {
            next = after(Some(op));
            cases += 1;

            for (why, wanted) in [
                (Unusable::Malformed, nfsstat3::NFS3ERR_BADHANDLE),
                (Unusable::NotOurs, nfsstat3::NFS3ERR_STALE),
                (Unusable::Gone, nfsstat3::NFS3ERR_STALE),
            ] {
                let s = Stage::new().await;
                s.backend.refuse(op, why);
                let (procedure, arguments, _) = request_for(op, &s);
                let status = s.status(procedure, &arguments).await;
                if status != wanted as u32 {
                    failures.push(format!("{op:?} refusing {why:?}: status {status}"));
                }
            }

            // The OS's own ESTALE, from the operation, is a gone object too.
            let s = Stage::new().await;
            s.backend
                .fail(op, std::io::ErrorKind::StaleNetworkFileHandle);
            let (procedure, arguments, _) = request_for(op, &s);
            let status = s.status(procedure, &arguments).await;
            if status != stale {
                failures.push(format!("{op:?} failing ESTALE: status {status}"));
            }

            // GETATTR is the gate itself, FSSTAT has none before its
            // operation, and the checked calls judge theirs on the object
            // they hold: none leaves a moment to remove in. RENAME, LINK
            // and SETATTR are checked calls, whichever of their operations is
            // named: a handle of theirs that reaches nothing is held by
            // the cases above for each, and through the dispatcher, with
            // what each `wcc_data` then carries, by
            // `rename_wire::a_handle_gone_or_of_a_file_stops_at_that_object`
            // and `a_rename_stopped_answers_what_was_judged_and_nothing_before`.
            if matches!(
                op,
                Op::Getattr
                    | Op::Look
                    | Op::FsStats
                    | Op::Read
                    | Op::ReadChecked
                    | Op::Readlink
                    | Op::Write
                    | Op::WriteChecked
                    | Op::Commit
                    | Op::CommitChecked
                    | Op::Lookup
                    | Op::LookupChecked
                    | Op::Remove
                    | Op::RemoveChecked
                    | Op::Rmdir
                    | Op::RmdirChecked
                    | Op::Create
                    | Op::CreateExclusive
                    | Op::CreateChecked
                    | Op::Mkdir
                    | Op::MkdirChecked
                    | Op::Symlink
                    | Op::SymlinkChecked
                    | Op::Mknod
                    | Op::MknodChecked
                    | Op::Rename
                    | Op::RenameChecked
                    | Op::Link
                    | Op::LinkChecked
                    | Op::Setattr
                    | Op::SetattrChecked
            ) {
                continue;
            }
            let s = Stage::new().await;
            let (procedure, arguments, object) = request_for(op, &s);
            let gone = s.path.join(object);
            let removed = gone.clone();
            s.backend
                .after_next(Op::Getattr, move || take_away(&removed));
            let status = s.status(procedure, &arguments).await;
            if std::fs::symlink_metadata(&gone).is_ok() {
                failures.push(format!("{op:?}: no GETATTR before the operation"));
            } else if status != stale {
                failures.push(format!(
                    "{op:?}, {object} removed after the gate: status {status}"
                ));
            }
        }
        assert_eq!(cases, 32);
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }

    /// A handle a handler made itself is not the client's: an entry removed
    /// between a handler's own LOOKUP of it and its next call on the
    /// entry's handle is not answered STALE, since the directory handle
    /// the client sent is good (and a client told STALE drops it). Each
    /// request answers what its handler answers of such a failure, as it
    /// did before the dispatcher watched the backend: RENAME by someone
    /// who does not own the entry in a sticky directory, answered by the
    /// trait's default body (`by_parts::rename`, which looks the entry up
    /// and reads it by the handle it got: the entry not there, the rename
    /// NOENT), READDIRPLUS the listing (the entry without its handle).
    /// REMOVE, and RENAME in the local backend, make no handle of an
    /// entry: the backend holds it and judges the sticky rule on it
    /// (`Filesystem::remove_checked`, `rename_checked`). LOOKUP holds the
    /// entry it reaches and reads its attributes from it in one call,
    /// which leaves no moment between: its entry removed after it is
    /// answered as it was found, NFS3_OK. The directory handle sent still
    /// names its directory.
    #[tokio::test]
    async fn a_handle_the_handler_made_is_not_the_clients() {
        use crate::rpc::auth::Credentials;
        use std::os::unix::fs::PermissionsExt;
        let stranger = Credentials::sys(1000, 1000);
        let root = Credentials::root();
        let cases: [(&str, u32, nfsstat3, &Credentials); 3] = [
            ("LOOKUP victim", 3, nfsstat3::NFS3_OK, &root),
            (
                "RENAME victim, by parts",
                14,
                nfsstat3::NFS3ERR_NOENT,
                &stranger,
            ),
            ("READDIRPLUS", 17, nfsstat3::NFS3_OK, &root),
        ];
        let mut failures = Vec::new();
        for (what, procedure, wanted, cred) in cases {
            let s = Stage::new().await;
            s.backend.answer_by_parts(Op::RenameChecked);
            let victim = s.path.join("dir/victim");
            std::fs::write(&victim, b"").unwrap();
            let sticky = std::fs::Permissions::from_mode(0o1777);
            std::fs::set_permissions(s.path.join("dir"), sticky).unwrap();
            let dir = &s.dir;
            let arguments = match procedure {
                3 => Wire::default().fh(dir).name("victim"),
                14 => Wire::default().fh(dir).name("victim").fh(dir).name("moved"),
                _ => Wire::default()
                    .fh(dir)
                    .long(0)
                    .long(0)
                    .word(4096)
                    .word(4096),
            };
            let removed = victim.clone();
            s.backend.after_next(Op::Lookup, move || {
                let _ = std::fs::remove_file(&removed);
            });
            let status = s.status_as(procedure, &arguments.0, cred).await;
            if status != wanted as u32 {
                failures.push(format!("{what}: status {status}, not {wanted:?}"));
            }
            let after = s.status(1, &Wire::default().fh(dir).0).await;
            if after != 0 {
                failures.push(format!(
                    "{what}: the directory handle then answered {after}"
                ));
            }
        }
        assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
    }
}
