// A backend for tests that fails chosen operations
//
// Wraps a real backend and passes every call through, except the
// operations a test has told it to fail: those return the given OS error
// without reaching the backend. That is how a handler test meets a refused
// syscall or a failing disk, whoever runs it and on whatever filesystem.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;

use super::handle::{HandleError, Unusable};
use super::listing::{Entry, Look, Taken};
use super::name::{EntryName, LinkText, LookupName, checked_text};
use super::{
    Caller, Changed, Checked, CreateHow, DirCookie, DirSink, Durable, ExportInfo, ExportRegistry,
    FileAttributes, FileHandle, FileType, Filesystem, FsStats, Gate, Linked, Listing, Made,
    ReadRange, RenameEnd, Renamed, SetAttributes, SquashPolicy, Stopped, StoppedAt, Subject,
    Verifier, WriteAt, Written,
};

/// One operation of [`Filesystem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Lookup,
    Getattr,
    Read,
    Readdir,
    Write,
    Setattr,
    Create,
    CreateExclusive,
    Remove,
    Mkdir,
    Rmdir,
    Rename,
    Symlink,
    Readlink,
    Link,
    Commit,
    Mknod,
    FsStats,
    ReadChecked,
    WriteChecked,
    CommitChecked,
    LookupChecked,
    RemoveChecked,
    RmdirChecked,
    CreateChecked,
    MkdirChecked,
    SymlinkChecked,
    MknodChecked,
    RenameChecked,
    LinkChecked,
    SetattrChecked,
    Look,
}

/// The removal `op` names (REMOVE or RMDIR, unchecked or checked) of
/// `name` in `dir`, by `fs`, answered as the unchecked call answers: for a
/// test that holds the checked calls to what it holds the unchecked ones.
/// The checked calls are given a gate that asks no permission
/// (`Gate::without_permission`) on a directory: it refuses another kind
/// of object, and its caller is nobody (uid `u32::MAX`), which the sticky
/// rule refuses an entry of anyone else's in a sticky directory. The
/// directories of the tests that use this are not sticky.
pub async fn take_away_as<F: Filesystem + ?Sized>(
    op: Op,
    fs: &F,
    dir: &FileHandle,
    name: &EntryName,
) -> Result<Durable<()>> {
    let gate = || Gate::without_permission(super::Requires::Directory, false);
    match op {
        Op::Remove => fs.remove(dir, name).await,
        Op::Rmdir => fs.rmdir(dir, name).await,
        Op::RemoveChecked => {
            super::unchecked(fs.remove_checked(dir, gate(), name).await.map(|c| c.done))
        }
        Op::RmdirChecked => {
            super::unchecked(fs.rmdir_checked(dir, gate(), name).await.map(|c| c.done))
        }
        other => Err(anyhow::anyhow!("{other:?} is no removal")),
    }
}

/// The gate of this process on a directory, which asks no permission: its
/// caller is this process, as the unchecked calls act as the daemon, so
/// that the rules RENAME judges as the caller (the sticky rule, a
/// directory moved to another parent) refuse what they would refuse it.
fn daemons(kind: super::Requires) -> Gate {
    Gate {
        kind,
        read_only: false,
        who: super::Identity::new(
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
            [],
        ),
        want: super::Want::Nothing,
    }
}

/// RENAME of `from`'s `from_name` to `to`'s `to_name`, by `fs`, through the
/// unchecked call (`op` is [`Op::Rename`]) or the checked one (any other),
/// answered as the unchecked call answers: for a test that holds the
/// checked call to what it holds the unchecked one. The checked call is
/// given the gates of this process ([`daemons`]).
pub async fn rename_as<F: Filesystem + ?Sized>(
    op: Op,
    fs: &F,
    (from, from_name): (&FileHandle, &EntryName),
    (to, to_name): (&FileHandle, &EntryName),
) -> Result<Durable<()>> {
    if op == Op::Rename {
        return fs.rename(from, from_name, to, to_name).await;
    }
    let end = |dir, name| RenameEnd {
        dir,
        gate: daemons(super::Requires::Directory),
        name,
    };
    let renamed = fs
        .rename_checked(end(from, from_name), end(to, to_name))
        .await;
    renamed
        .map_err(anyhow::Error::from)
        .and_then(|renamed| renamed.done)
}

/// LINK of what `file` names to `name` in `dir`, by `fs`, as
/// [`rename_as`] is RENAME: unchecked for [`Op::Link`], checked otherwise,
/// answered with the file's handle as the unchecked call answers.
pub async fn link_as<F: Filesystem + ?Sized>(
    op: Op,
    fs: &F,
    file: &FileHandle,
    dir: &FileHandle,
    name: &EntryName,
) -> Result<Durable<FileHandle>> {
    if op == Op::Link {
        return fs.link(file, dir, name).await;
    }
    let file_gate = Gate::without_permission(super::Requires::NotDirectory, false);
    let dir_gate = daemons(super::Requires::Directory);
    let linked = fs.link_checked(file, file_gate, dir, dir_gate, name).await;
    let done = linked
        .map_err(anyhow::Error::from)
        .and_then(|linked| linked.done)?;
    Ok(done.map(|()| file.clone()))
}

/// SETATTR of `attrs` on what `handle` names, by `fs`, through the
/// unchecked call (`op` is [`Op::Setattr`]) or the checked one (any
/// other), answered as the unchecked call answers: for a test that holds
/// the checked call to what it holds the unchecked one. The checked call
/// is given the gate of this process ([`daemons`]: a regular file when a
/// size is set, anything otherwise) and no guard. It drops a mode on a
/// symbolic link where the unchecked call refuses it.
pub async fn setattr_as<F: Filesystem + ?Sized>(
    op: Op,
    fs: &F,
    handle: &FileHandle,
    attrs: &SetAttributes,
) -> Result<Durable<()>> {
    if op == Op::Setattr {
        return fs.setattr(handle, attrs).await;
    }
    let kind = if attrs.size.is_some() {
        super::Requires::RegularFile
    } else {
        super::Requires::Any
    };
    let changed = fs
        .setattr_checked(handle, daemons(kind), *attrs, None)
        .await;
    super::unchecked(changed.map(|changed| changed.done))
}

/// What a making makes, for [`make_as`]: a regular file of a mode (CREATE
/// GUARDED, or the unchecked `create`), one with a verifier (EXCLUSIVE), a
/// directory of a mode, a symbolic link holding a text, or a node of a
/// kind, a mode and device numbers.
#[derive(Clone, Copy, Debug)]
pub enum Making<'a> {
    File(u32),
    Exclusive([u8; 8]),
    Directory(u32),
    Symlink(&'a str),
    Node(FileType, u32, (u32, u32)),
}

/// Whether `op` is one of the creating checked calls.
pub fn makes_checked(op: Op) -> bool {
    matches!(
        op,
        Op::CreateChecked | Op::MkdirChecked | Op::SymlinkChecked | Op::MknodChecked
    )
}

/// The making `making` of `name` in `dir`, by `fs`, through the unchecked
/// call or, when `op` is a creating checked call ([`makes_checked`]),
/// through the checked one, answered as the unchecked call answers: for a
/// test that holds the checked calls to what it holds the unchecked ones.
/// The checked calls are given a gate that asks no permission of the
/// directory but search (CREATE asks that half first) and whose caller is
/// this process, as the unchecked calls make what they make as
/// [`Caller::DAEMON`]; the rest of the attributes is none. Something of
/// the rest not set ([`Made::not_set`]) is an error here: none was sent.
pub async fn make_as<F: Filesystem + ?Sized>(
    op: Op,
    fs: &F,
    dir: &FileHandle,
    name: &EntryName,
    making: Making<'_>,
) -> Result<Durable<FileHandle>> {
    let daemon = &Caller::DAEMON;
    if !makes_checked(op) {
        return match making {
            Making::File(mode) => fs.create(dir, name, mode, daemon).await,
            Making::Exclusive(verifier) => fs.create_exclusive(dir, name, daemon, verifier).await,
            Making::Directory(mode) => fs.mkdir(dir, name, mode, daemon).await,
            Making::Symlink(text) => fs.symlink(dir, name, &checked_text(text), daemon).await,
            Making::Node(kind, mode, rdev) => fs.mknod(dir, name, kind, mode, rdev, daemon).await,
        };
    }
    let who = super::Identity::new(
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
        [],
    );
    let gate = Gate {
        kind: super::Requires::Directory,
        read_only: false,
        who,
        want: super::Want::Nothing,
    };
    let sent = |mode| SetAttributes {
        mode: Some(mode),
        ..SetAttributes::default()
    };
    let changed = match making {
        Making::File(mode) => {
            let how = CreateHow::Guarded(sent(mode));
            fs.create_checked(dir, gate, name, how).await
        }
        Making::Exclusive(verifier) => {
            let how = CreateHow::Exclusive(verifier);
            fs.create_checked(dir, gate, name, how).await
        }
        Making::Directory(mode) => fs.mkdir_checked(dir, gate, name, sent(mode)).await,
        Making::Symlink(text) => {
            let none = SetAttributes::default();
            fs.symlink_checked(dir, gate, name, &checked_text(text), none)
                .await
        }
        Making::Node(kind, mode, rdev) => {
            fs.mknod_checked(dir, gate, name, (kind, rdev), sent(mode))
                .await
        }
    };
    let made = super::unchecked(changed.map(|changed| changed.done))?;
    if let Some(not_set) = &made.not_set {
        return Err(anyhow::anyhow!("nothing was sent to set, and {not_set:#}"));
    }
    Ok(made.map(|made| made.handle))
}

/// The operation of the backend that comes after `op`: the first when
/// `op` is none, none after the last. A match with no catch-all arm,
/// so that an operation added to the backend is one this list does
/// not compile without.
pub fn operation_after(op: Option<Op>) -> Option<Op> {
    match op {
        None => Some(Op::Lookup),
        Some(Op::Lookup) => Some(Op::Getattr),
        Some(Op::Getattr) => Some(Op::Read),
        Some(Op::Read) => Some(Op::Readdir),
        Some(Op::Readdir) => Some(Op::Write),
        Some(Op::Write) => Some(Op::Setattr),
        Some(Op::Setattr) => Some(Op::Create),
        Some(Op::Create) => Some(Op::CreateExclusive),
        Some(Op::CreateExclusive) => Some(Op::Remove),
        Some(Op::Remove) => Some(Op::Mkdir),
        Some(Op::Mkdir) => Some(Op::Rmdir),
        Some(Op::Rmdir) => Some(Op::Rename),
        Some(Op::Rename) => Some(Op::Symlink),
        Some(Op::Symlink) => Some(Op::Readlink),
        Some(Op::Readlink) => Some(Op::Link),
        Some(Op::Link) => Some(Op::Commit),
        Some(Op::Commit) => Some(Op::Mknod),
        Some(Op::Mknod) => Some(Op::FsStats),
        Some(Op::FsStats) => Some(Op::ReadChecked),
        Some(Op::ReadChecked) => Some(Op::WriteChecked),
        Some(Op::WriteChecked) => Some(Op::CommitChecked),
        Some(Op::CommitChecked) => Some(Op::LookupChecked),
        Some(Op::LookupChecked) => Some(Op::RemoveChecked),
        Some(Op::RemoveChecked) => Some(Op::RmdirChecked),
        Some(Op::RmdirChecked) => Some(Op::CreateChecked),
        Some(Op::CreateChecked) => Some(Op::MkdirChecked),
        Some(Op::MkdirChecked) => Some(Op::SymlinkChecked),
        Some(Op::SymlinkChecked) => Some(Op::MknodChecked),
        Some(Op::MknodChecked) => Some(Op::RenameChecked),
        Some(Op::RenameChecked) => Some(Op::LinkChecked),
        Some(Op::LinkChecked) => Some(Op::SetattrChecked),
        Some(Op::SetattrChecked) => Some(Op::Look),
        Some(Op::Look) => None,
    }
}

/// What to do once, after the next call of an operation.
type After = (Op, Box<dyn FnOnce() + Send>);

/// How an operation is told to fail.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// With an OS error of this kind.
    Os(ErrorKind),
    /// With the OS error of this number, as a system call fails.
    Errno(i32),
    /// With an OS error of this kind, having set these attributes first
    /// (a SETATTR that failed part of the way: [`super::Applied`]).
    Partly(ErrorKind, SetAttributes),
    /// Refusing the handle it was given, for this reason.
    Handle(Unusable),
}

/// What to do with each entry of a listing, before the sink has it.
type AsListed = Box<dyn FnMut(&Entry<'_>) + Send>;

/// The sink of a listing, with something done as each entry is offered.
struct Watched {
    sink: Box<dyn DirSink>,
    then: AsListed,
}

impl DirSink for Watched {
    fn room(&self) -> usize {
        self.sink.room()
    }

    fn entry(&mut self, entry: &Entry<'_>, look: &mut Look<'_>) -> Taken {
        (self.then)(entry);
        self.sink.entry(entry, look)
    }
}

/// What to change in what the backend says of its filesystem.
type StatsAs = Box<dyn Fn(&mut FsStats) + Send>;

/// What to change in the attributes the backend gives.
type AttributesAs = Box<dyn Fn(&mut FileAttributes) + Send>;

/// The calls of an operation a test holds at the door
/// ([`FaultyBackend::hold`]): each waits there, before it reaches the
/// backend, until the test lets it go.
#[derive(Clone)]
pub struct Held {
    arrived: std::sync::Arc<tokio::sync::watch::Sender<usize>>,
    go: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Held {
    fn new() -> Self {
        Self {
            arrived: std::sync::Arc::new(tokio::sync::watch::Sender::new(0)),
            go: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    /// Waits until `count` calls in all have come to the door.
    pub async fn arrived(&self, count: usize) {
        let mut arrived = self.arrived.subscribe();
        let _ = arrived.wait_for(|arrived| *arrived >= count).await;
    }

    /// How many calls have come to the door so far.
    pub fn arrived_now(&self) -> usize {
        *self.arrived.borrow()
    }

    /// Lets every call go on from now: those waiting, and those to come.
    pub fn let_all_go(&self) {
        self.go.close();
    }

    /// Lets `count` calls go on and no more: those that have waited
    /// longest, in the order they came to the door.
    pub fn let_go(&self, count: usize) {
        self.go.add_permits(count);
    }

    /// A call comes to the door, and waits there until it is let go.
    async fn wait(&self) {
        self.arrived.send_modify(|arrived| *arrived += 1);
        if let Ok(go) = self.go.acquire().await {
            go.forget();
        }
    }
}

/// `inner`, with failures on demand.
pub struct FaultyBackend<B> {
    inner: B,
    faults: Mutex<HashMap<Op, Fault>>,
    after: Mutex<Option<After>>,
    as_listed: Mutex<Option<AsListed>>,
    stats_as: Mutex<Option<StatsAs>>,
    attributes_as: Mutex<Option<AttributesAs>>,
    held: Mutex<HashMap<Op, Held>>,
    /// The checked calls told to be answered by parts
    /// ([`answer_by_parts`](Self::answer_by_parts)).
    by_parts: Mutex<std::collections::HashSet<Op>>,
    /// The lock arbiter's calls told to fail ([`Self::fail_arbiter`]),
    /// shared with the arbiters of the objects it names.
    arbiter_faults: std::sync::Arc<Mutex<std::collections::HashSet<ArbiterCall>>>,
    /// Where the arbiters' releases wait, once a test says so
    /// ([`Self::hold_releases`]), shared with them likewise.
    held_releases: std::sync::Arc<Mutex<Option<Held>>>,
}

impl<B> FaultyBackend<B> {
    pub fn new(inner: B) -> Self {
        Self {
            inner,
            faults: Mutex::new(HashMap::new()),
            after: Mutex::new(None),
            as_listed: Mutex::new(None),
            stats_as: Mutex::new(None),
            attributes_as: Mutex::new(None),
            held: Mutex::new(HashMap::new()),
            by_parts: Mutex::new(std::collections::HashSet::new()),
            arbiter_faults: Default::default(),
            held_releases: Default::default(),
        }
    }

    /// From now on, what the backend says of its filesystem (`fs_stats`)
    /// is changed by `change` before it is answered: to be a filesystem
    /// whose limits are not those of the one the test runs on.
    pub fn stats_as(&self, change: impl Fn(&mut FsStats) + Send + 'static) {
        *self.stats_as.lock().unwrap() = Some(Box::new(change));
    }

    /// From now on, the attributes GETATTR gives are changed by `change`
    /// before they are answered: to report what another backend would
    /// (another `fsid`, say), and see that nothing but the report changes.
    pub fn attributes_as(&self, change: impl Fn(&mut FileAttributes) + Send + 'static) {
        *self.attributes_as.lock().unwrap() = Some(Box::new(change));
    }

    /// From now on every call of `op` waits, before it reaches the
    /// backend or fails as told, until the test lets it go through what
    /// this returns: to have requests in the backend at once, and to see
    /// how many are.
    pub fn hold(&self, op: Op) -> Held {
        let held = Held::new();
        self.held.lock().unwrap().insert(op, held.clone());
        held
    }

    /// A call of `op` begins: it waits while the test holds `op`, then
    /// fails if `op` was told to.
    async fn enter(&self, op: Op) -> Result<()> {
        let held = self.held.lock().unwrap().get(&op).cloned();
        if let Some(held) = held {
            held.wait().await;
        }
        self.check(op)
    }

    /// From now on, do `then` with each entry of a listing (READDIR) once
    /// the backend has read it out of the directory and before the sink
    /// is offered it: to change the directory between the reading of an
    /// entry and the look at it.
    pub fn as_listed(&self, then: impl FnMut(&Entry<'_>) + Send + 'static) {
        *self.as_listed.lock().unwrap() = Some(Box::new(then));
    }

    /// Once the next call of `op` (GETATTR or LOOKUP) has answered, do
    /// `then` (once): to change the filesystem between a handler's call
    /// and the next one it makes (its gate and its operation; a LOOKUP of
    /// an entry and its use of the entry's handle).
    pub fn after_next(&self, op: Op, then: impl FnOnce() + Send + 'static) {
        *self.after.lock().unwrap() = Some((op, Box::new(then)));
    }

    /// Do what is to be done after `op`, if it is.
    fn done(&self, op: Op) {
        let mut after = self.after.lock().unwrap();
        if after.as_ref().is_some_and(|(when, _)| *when == op) {
            let (_, then) = after.take().unwrap();
            drop(after);
            then();
        }
    }

    /// From now on `op` fails with an OS error of `kind`.
    pub fn fail(&self, op: Op, kind: ErrorKind) {
        self.faults.lock().unwrap().insert(op, Fault::Os(kind));
    }

    /// From now on `op` fails with the OS error `errno` (`libc::EPERM`
    /// and the like), as the system call it makes would: for what is told
    /// by the number and not by the kind (EPERM from EACCES).
    pub fn fail_with(&self, op: Op, errno: i32) {
        self.faults.lock().unwrap().insert(op, Fault::Errno(errno));
    }

    /// From now on `op` fails with an OS error of `kind`, saying it had
    /// set `set` before it failed ([`super::applied`]), as a SETATTR that
    /// fails part of the way does.
    pub fn fail_having_set(&self, op: Op, kind: ErrorKind, set: SetAttributes) {
        self.faults
            .lock()
            .unwrap()
            .insert(op, Fault::Partly(kind, set));
    }

    /// From now on the checked call `checked` is answered by parts (the
    /// trait's default body, `super::by_parts`), through this backend's
    /// own unchecked calls, though none is told to fail: for a test of
    /// the default body through a whole request.
    pub fn answer_by_parts(&self, checked: Op) {
        self.by_parts.lock().unwrap().insert(checked);
    }

    /// From now on `op` fails as a backend fails for a handle that
    /// reaches no object, saying `why` ([`HandleError`]).
    pub fn refuse(&self, op: Op, why: Unusable) {
        self.faults.lock().unwrap().insert(op, Fault::Handle(why));
    }

    /// The backend underneath, for what a test sets up or inspects.
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// The backend underneath, given back: no failure is injected any
    /// more.
    pub fn into_inner(self) -> B {
        self.inner
    }

    /// The error `op` was told to fail with, wrapped the way a backend
    /// wraps an OS error: in a context message.
    fn check(&self, op: Op) -> Result<()> {
        match self.faults.lock().unwrap().get(&op) {
            Some(Fault::Os(kind)) => Err(anyhow::Error::from(std::io::Error::from(*kind))
                .context(format!("injected failure of {op:?}"))),
            Some(Fault::Errno(errno)) => Err(anyhow::Error::from(
                std::io::Error::from_raw_os_error(*errno),
            )
            .context(format!("injected failure of {op:?}"))),
            Some(Fault::Partly(kind, set)) => Err(anyhow::Error::from(std::io::Error::from(*kind))
                .context(super::Applied(*set))
                .context(format!("injected failure of {op:?}"))),
            Some(Fault::Handle(why)) => {
                let error = match why {
                    Unusable::Malformed => HandleError::malformed("injected: malformed"),
                    Unusable::NotOurs => HandleError::not_ours("injected: not ours"),
                    Unusable::Gone => {
                        HandleError::gone(std::io::Error::from(ErrorKind::StaleNetworkFileHandle))
                    }
                    Unusable::PortNotReserved => HandleError::port_not_reserved("injected: port"),
                };
                Err(anyhow::Error::new(error).context(format!("injected failure of {op:?}")))
            }
            None => Ok(()),
        }
    }
}

impl<B: Filesystem> FaultyBackend<B> {
    /// A checked call (`Filesystem::read_checked` and the others) begins:
    /// `checked`, the checked form of the operation `twin`. `true`: a
    /// failure is told to `twin`, the operation, and the call is to be
    /// answered by parts (`super::by_parts`, the trait's default body),
    /// through this backend's own unchecked calls, where the operation
    /// fails as told (and waits, if the test holds it), after the gate:
    /// so that a handler test of an operation that fails holds whichever
    /// call the handler makes. Otherwise it waits while the test holds
    /// either, then fails if `checked` is told to, as a failure to have the
    /// object ([`Stopped::Failed`], nothing judged or done); `false`, and
    /// the call goes to the backend's own checked call: a request a test
    /// holds is served as the backend serves it, in its one trip.
    async fn enter_checked(&self, checked: Op, twin: Op) -> std::result::Result<bool, Stopped> {
        self.enter_checked_of(checked, &[twin]).await
    }

    /// [`enter_checked`](Self::enter_checked) for a checked call made of
    /// several operations (a creating one: the making, then the rest set
    /// with a SETATTR, and CREATE's look at a name that is taken): by
    /// parts when any of `parts` is told to fail; otherwise each hold of
    /// the checked call and of its parts is waited for, on the production
    /// path.
    async fn enter_checked_of(
        &self,
        checked: Op,
        parts: &[Op],
    ) -> std::result::Result<bool, Stopped> {
        let told = self.by_parts.lock().unwrap().contains(&checked);
        if told || parts.iter().any(|part| self.check(*part).is_err()) {
            return Ok(true);
        }
        for op in std::iter::once(checked).chain(parts.iter().copied()) {
            let held = self.held.lock().unwrap().get(&op).cloned();
            if let Some(held) = held {
                held.wait().await;
            }
        }
        self.check(checked).map_err(Stopped::Failed)?;
        Ok(false)
    }
}

#[async_trait]
impl<B: Filesystem> Filesystem for FaultyBackend<B> {
    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle> {
        self.enter(Op::Lookup).await?;
        let answer = self.inner.lookup(dir_handle, name).await;
        self.done(Op::Lookup);
        answer
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        self.enter(Op::Getattr).await?;
        let mut answer = self.inner.getattr(handle).await;
        self.done(Op::Getattr);
        if let (Ok(attributes), Some(change)) =
            (answer.as_mut(), self.attributes_as.lock().unwrap().as_ref())
        {
            change(attributes);
        }
        answer
    }

    /// A look, and the GETATTR it is besides: what a test holds, fails or
    /// changes of either meets it (the gates that judged on a GETATTR
    /// judge on it now); the attributes a test changes are judged as
    /// changed, with no ACL.
    async fn look(&self, handle: &FileHandle, gate: &Gate) -> Result<(FileAttributes, Subject)> {
        self.enter(Op::Look).await?;
        self.enter(Op::Getattr).await?;
        let answer = self.inner.look(handle, gate).await;
        self.done(Op::Getattr);
        self.done(Op::Look);
        let (mut attributes, on) = answer?;
        if let Some(change) = self.attributes_as.lock().unwrap().as_ref() {
            change(&mut attributes);
            let object = super::Object::from(&attributes);
            let on = Subject::of(object, gate, &super::access::NoAcls)?;
            return Ok((attributes, on));
        }
        Ok((attributes, on))
    }

    async fn read(
        &self,
        handle: &FileHandle,
        range: ReadRange,
        into: Vec<u8>,
    ) -> Result<(Vec<u8>, FileAttributes)> {
        self.enter(Op::Read).await?;
        self.inner.read(handle, range, into).await
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        from: DirCookie,
        sink: Box<dyn DirSink>,
    ) -> Result<Listing> {
        self.enter(Op::Readdir).await?;
        let Some(then) = self.as_listed.lock().unwrap().take() else {
            return self.inner.readdir(dir_handle, from, sink).await;
        };
        let watched = Box::new(Watched { sink, then });
        let listing = self.inner.readdir(dir_handle, from, watched).await?;
        let sink: Box<dyn std::any::Any + Send> = listing.sink;
        let Watched { sink, then } = *sink.downcast::<Watched>().ok().unwrap();
        *self.as_listed.lock().unwrap() = Some(then);
        Ok(Listing { sink, ..listing })
    }

    async fn write(&self, handle: &FileHandle, at: WriteAt) -> Result<Written> {
        self.enter(Op::Write).await?;
        self.inner.write(handle, at).await
    }

    async fn setattr(&self, handle: &FileHandle, attrs: &SetAttributes) -> Result<Durable<()>> {
        self.enter(Op::Setattr).await?;
        self.inner.setattr(handle, attrs).await
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.enter(Op::Create).await?;
        self.inner.create(dir_handle, name, mode, made_as).await
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        made_as: &Caller,
        verifier: [u8; 8],
    ) -> Result<Durable<FileHandle>> {
        self.enter(Op::CreateExclusive).await?;
        self.inner
            .create_exclusive(dir_handle, name, made_as, verifier)
            .await
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        self.enter(Op::Remove).await?;
        self.inner.remove(dir_handle, name).await
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.enter(Op::Mkdir).await?;
        self.inner.mkdir(dir_handle, name, mode, made_as).await
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<Durable<()>> {
        self.enter(Op::Rmdir).await?;
        self.inner.rmdir(dir_handle, name).await
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<Durable<()>> {
        self.enter(Op::Rename).await?;
        self.inner
            .rename(from_dir_handle, from_name, to_dir_handle, to_name)
            .await
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &LinkText,
        made_as: &Caller,
    ) -> Result<Durable<FileHandle>> {
        self.enter(Op::Symlink).await?;
        self.inner.symlink(dir_handle, name, target, made_as).await
    }

    /// A failure told to READLINK is that of the reading: the link is had
    /// and the gate judged by the backend underneath first, and what stops
    /// it there is answered as it is.
    async fn readlink(
        &self,
        handle: &FileHandle,
        gate: Gate,
    ) -> std::result::Result<Checked<(LinkText, Option<FileAttributes>)>, Stopped> {
        let told = self.enter(Op::Readlink).await;
        let mut read = self.inner.readlink(handle, gate).await?;
        if let Err(error) = told {
            read.done = Err(error);
        }
        Ok(read)
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<Durable<FileHandle>> {
        self.enter(Op::Link).await?;
        self.inner.link(file_handle, dir_handle, name).await
    }

    async fn commit(
        &self,
        handle: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<Durable<Verifier>> {
        self.enter(Op::Commit).await?;
        self.inner.commit(handle, offset, count).await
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
        self.enter(Op::Mknod).await?;
        self.inner
            .mknod(dir_handle, name, file_type, mode, rdev, made_as)
            .await
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        self.enter(Op::FsStats).await?;
        let mut stats = self.inner.fs_stats(handle).await?;
        if let Some(change) = self.stats_as.lock().unwrap().as_ref() {
            change(&mut stats);
        }
        Ok(stats)
    }

    async fn read_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        range: ReadRange,
        into: Vec<u8>,
    ) -> std::result::Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
        if self.enter_checked(Op::ReadChecked, Op::Read).await? {
            return super::by_parts::read(self, handle, gate, range, into).await;
        }
        let answer = self.inner.read_checked(handle, gate, range, into).await;
        self.done(Op::Read);
        answer
    }

    async fn write_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        at: WriteAt,
    ) -> std::result::Result<Result<Written>, Stopped> {
        if self.enter_checked(Op::WriteChecked, Op::Write).await? {
            return super::by_parts::write(self, handle, gate, at).await;
        }
        let answer = self.inner.write_checked(handle, gate, at).await;
        self.done(Op::Write);
        answer
    }

    async fn commit_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        offset: u64,
        count: u32,
    ) -> std::result::Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
        if self.enter_checked(Op::CommitChecked, Op::Commit).await? {
            return super::by_parts::commit(self, handle, gate, offset, count).await;
        }
        let answer = self.inner.commit_checked(handle, gate, offset, count).await;
        self.done(Op::Commit);
        answer
    }

    async fn lookup_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &LookupName,
    ) -> std::result::Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped>
    {
        if self.enter_checked(Op::LookupChecked, Op::Lookup).await? {
            return super::by_parts::lookup(self, dir_handle, gate, name).await;
        }
        let answer = self.inner.lookup_checked(dir_handle, gate, name).await;
        self.done(Op::Lookup);
        answer
    }

    async fn remove_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> std::result::Result<Changed<Durable<()>>, Stopped> {
        if self.enter_checked(Op::RemoveChecked, Op::Remove).await? {
            let file = super::by_parts::Unnamed::File;
            return super::by_parts::take_away(self, dir_handle, gate, name, file).await;
        }
        let answer = self.inner.remove_checked(dir_handle, gate, name).await;
        self.done(Op::Remove);
        answer
    }

    async fn rmdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
    ) -> std::result::Result<Changed<Durable<()>>, Stopped> {
        if self.enter_checked(Op::RmdirChecked, Op::Rmdir).await? {
            let directory = super::by_parts::Unnamed::Directory;
            return super::by_parts::take_away(self, dir_handle, gate, name, directory).await;
        }
        let answer = self.inner.rmdir_checked(dir_handle, gate, name).await;
        self.done(Op::Rmdir);
        answer
    }

    async fn create_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        how: CreateHow,
    ) -> std::result::Result<Changed<Durable<Made>>, Stopped> {
        let making = match how {
            CreateHow::Exclusive(_) => Op::CreateExclusive,
            CreateHow::Unchecked(_) | CreateHow::Guarded(_) => Op::Create,
        };
        let parts = [making, Op::Setattr, Op::Lookup];
        if self.enter_checked_of(Op::CreateChecked, &parts).await? {
            return super::by_parts::create(self, dir_handle, gate, name, how).await;
        }
        let answer = self.inner.create_checked(dir_handle, gate, name, how).await;
        self.done(making);
        answer
    }

    async fn mkdir_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        sent: SetAttributes,
    ) -> std::result::Result<Changed<Durable<Made>>, Stopped> {
        let parts = [Op::Mkdir, Op::Setattr];
        if self.enter_checked_of(Op::MkdirChecked, &parts).await? {
            return super::by_parts::mkdir(self, dir_handle, gate, name, sent).await;
        }
        let answer = self.inner.mkdir_checked(dir_handle, gate, name, sent).await;
        self.done(Op::Mkdir);
        answer
    }

    async fn symlink_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        target: &LinkText,
        sent: SetAttributes,
    ) -> std::result::Result<Changed<Durable<Made>>, Stopped> {
        let parts = [Op::Symlink, Op::Setattr];
        if self.enter_checked_of(Op::SymlinkChecked, &parts).await? {
            return super::by_parts::symlink(self, dir_handle, gate, name, target, sent).await;
        }
        let answer = self
            .inner
            .symlink_checked(dir_handle, gate, name, target, sent)
            .await;
        self.done(Op::Symlink);
        answer
    }

    async fn mknod_checked(
        &self,
        dir_handle: &FileHandle,
        gate: Gate,
        name: &EntryName,
        node: (FileType, (u32, u32)),
        sent: SetAttributes,
    ) -> std::result::Result<Changed<Durable<Made>>, Stopped> {
        let parts = [Op::Mknod, Op::Setattr];
        if self.enter_checked_of(Op::MknodChecked, &parts).await? {
            return super::by_parts::mknod(self, dir_handle, gate, name, node, sent).await;
        }
        let answer = self
            .inner
            .mknod_checked(dir_handle, gate, name, node, sent)
            .await;
        self.done(Op::Mknod);
        answer
    }

    async fn rename_checked(
        &self,
        from: RenameEnd<'_>,
        to: RenameEnd<'_>,
    ) -> std::result::Result<Renamed<Durable<()>>, StoppedAt> {
        let parts = [Op::Rename, Op::Lookup];
        let by_parts = self.enter_checked_of(Op::RenameChecked, &parts).await;
        if by_parts.map_err(StoppedAt::first)? {
            return super::by_parts::rename(self, from, to).await;
        }
        let answer = self.inner.rename_checked(from, to).await;
        self.done(Op::Rename);
        answer
    }

    async fn setattr_checked(
        &self,
        handle: &FileHandle,
        gate: Gate,
        wanted: SetAttributes,
        guard: Option<super::FileTime>,
    ) -> std::result::Result<Changed<Durable<()>>, Stopped> {
        if self.enter_checked(Op::SetattrChecked, Op::Setattr).await? {
            return super::by_parts::setattr(self, handle, gate, wanted, guard).await;
        }
        let answer = self
            .inner
            .setattr_checked(handle, gate, wanted, guard)
            .await;
        self.done(Op::Setattr);
        answer
    }

    async fn link_checked(
        &self,
        file: &FileHandle,
        file_gate: Gate,
        dir: &FileHandle,
        dir_gate: Gate,
        name: &EntryName,
    ) -> std::result::Result<Linked<Durable<()>>, StoppedAt> {
        let by_parts = self.enter_checked(Op::LinkChecked, Op::Link).await;
        if by_parts.map_err(StoppedAt::first)? {
            return super::by_parts::link(self, file, file_gate, dir, dir_gate, name).await;
        }
        let answer = self
            .inner
            .link_checked(file, file_gate, dir, dir_gate, name)
            .await;
        self.done(Op::Link);
        answer
    }
}

impl<B: ExportRegistry> ExportRegistry for FaultyBackend<B> {
    fn root_handle_for(&self, name: &str) -> Option<FileHandle> {
        self.inner.root_handle_for(name)
    }

    fn mount(&self, name: &str) -> Result<FileHandle, super::Unmountable> {
        self.inner.mount(name)
    }

    fn list_exports(&self) -> Vec<ExportInfo> {
        self.inner.list_exports()
    }

    fn is_read_only(&self, handle: &FileHandle) -> bool {
        self.inner.is_read_only(handle)
    }

    fn squash_policy(&self, handle: &FileHandle) -> SquashPolicy {
        self.inner.squash_policy(handle)
    }

    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32> {
        self.inner.export_for_handle(handle)
    }

    fn retired_uids(&self) -> Vec<u32> {
        self.inner.retired_uids()
    }
}

/// A call of the lock arbiter a test can fail
/// ([`FaultyBackend::fail_arbiter`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArbiterCall {
    Acquire,
    Release,
}

impl<B> FaultyBackend<B> {
    /// From now on the arbiter of every object this backend names for
    /// locking fails `call` (`ArbiterError::Failed`: nothing changed), as
    /// a backend whose locks live elsewhere can.
    pub fn fail_arbiter(&self, call: ArbiterCall) {
        self.arbiter_faults.lock().unwrap().insert(call);
    }

    /// From now on every release the arbiters are asked for waits until
    /// the test lets it go, as [`Self::hold`] has a call wait.
    pub fn hold_releases(&self) -> Held {
        let held = Held::new();
        *self.held_releases.lock().unwrap() = Some(held.clone());
        held
    }

    /// `call` of the arbiter no longer fails.
    pub fn heal_arbiter(&self, call: ArbiterCall) {
        self.arbiter_faults.lock().unwrap().remove(&call);
    }
}

impl<B: super::locks::Locking> super::locks::Locking for FaultyBackend<B> {
    fn lock_object(&self, handle: &FileHandle) -> Result<super::locks::LockObject> {
        let object = self.inner.lock_object(handle)?;
        let arbiter = std::sync::Arc::new(FaultyArbiter {
            inner: object.arbiter,
            faults: std::sync::Arc::clone(&self.arbiter_faults),
            held_releases: std::sync::Arc::clone(&self.held_releases),
        });
        Ok(super::locks::LockObject {
            key: object.key,
            arbiter,
        })
    }
}

/// The backend's arbiter, failing the calls its backend was told to.
struct FaultyArbiter {
    inner: std::sync::Arc<dyn super::locks::LockArbiter>,
    faults: std::sync::Arc<Mutex<std::collections::HashSet<ArbiterCall>>>,
    held_releases: std::sync::Arc<Mutex<Option<Held>>>,
}

impl FaultyArbiter {
    fn check(&self, call: ArbiterCall) -> super::locks::Answer<()> {
        if self.faults.lock().unwrap().contains(&call) {
            let error = anyhow::anyhow!("{call:?} failed, as the test told it");
            return Err(super::locks::ArbiterError::Failed(error));
        }
        Ok(())
    }
}

#[async_trait]
impl super::locks::LockArbiter for FaultyArbiter {
    async fn test(
        &self,
        key: &super::locks::LockKey,
        who: &super::locks::OwnerToken,
        range: super::locks::Range,
        mode: super::locks::Mode,
    ) -> super::locks::Answer<Option<super::locks::Holder>> {
        self.inner.test(key, who, range, mode).await
    }

    async fn acquire(
        &self,
        key: &super::locks::LockKey,
        who: &super::locks::OwnerToken,
        range: super::locks::Range,
        mode: super::locks::Mode,
        reclaim: bool,
    ) -> super::locks::Answer<super::locks::Acquired> {
        self.check(ArbiterCall::Acquire)?;
        self.inner.acquire(key, who, range, mode, reclaim).await
    }

    async fn release(
        &self,
        key: &super::locks::LockKey,
        who: &super::locks::OwnerToken,
        range: super::locks::Range,
    ) -> super::locks::Answer<()> {
        let held = self.held_releases.lock().unwrap().clone();
        if let Some(held) = held {
            held.wait().await;
        }
        self.check(ArbiterCall::Release)?;
        self.inner.release(key, who, range).await
    }

    fn revoked(&self) -> Vec<super::locks::Revoked> {
        self.inner.revoked()
    }

    fn wakeups(&self) -> super::locks::Wakeups {
        self.inner.wakeups()
    }

    fn survives(&self) -> super::locks::Survival {
        self.inner.survives()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use tempfile::TempDir;

    #[tokio::test]
    async fn only_the_operation_told_to_fail_fails() {
        let root = TempDir::new().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        let local = LocalFilesystem::new(
            root.path().to_str().unwrap().to_string(),
            1,
            crate::fsal::HandleKey::for_test(),
        )
        .unwrap();
        let top = local.root_file_handle();
        let backend = FaultyBackend::new(local);
        backend.fail(Op::Rmdir, ErrorKind::StorageFull);

        let error = backend
            .rmdir(&top, &checked_entry("dir"))
            .await
            .unwrap_err();
        let os_error = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .unwrap();
        assert_eq!(os_error.kind(), ErrorKind::StorageFull);
        assert!(
            root.path().join("dir").exists(),
            "the backend was not reached"
        );

        // Everything else still goes through.
        backend.lookup(&top, &checked_lookup("dir")).await.unwrap();
    }
}
