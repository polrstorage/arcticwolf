//! The server's own state directory: what the lock books keep across a
//! restart (design 4.1, 4.2 "Durable part"). Not an export: no handle,
//! no `Filesystem` method, no registry entry, and a local directory
//! whatever the exports' backend is. It is here because this is where
//! the server's calls on files live, and because a record is put on
//! stable storage by the rules of [`super::durable`]: `fsync(2)`, never
//! `fdatasync(2)`, of the file and then of its directory, both through a
//! [`Canary`] of the directory's filesystem, which confirms that it can
//! still commit (an ext4 directory's fsync answers 0 after another sync
//! took a failed commit: see `Canary`).
//!
//! The lock books hold it as a [`RecordStore`], and know no more of it.
//! The other store, for a server in a Kubernetes pod, is a Secret
//! ([`kubernetes`]), which keeps the same records and the same number in
//! the formats below.
//!
//! # What is in it
//!
//! - `state`: the server's state number ([`StateNumber`]), made new at
//!   each [`StateDir::open`] and on stable storage before `open` returns.
//! - `clients/<hex>`: one record for each client that may hold a lock
//!   ([`Record`]), named by the first 16 bytes of the SHA-256 of its kind
//!   and name, so that one client is always one file. Written as
//!   `clients/.tmp-<hex>-<n>`, synced, renamed, and the directory synced
//!   ([`RecordStore::record`]): a final name is never a torn file.
//! - `damaged/`: records that did not read back whole, moved aside at
//!   [`StateDir::open`] and named in what it returns.
//!
//! # The format
//!
//! A record, big-endian: `"awcr"`, a version (2), a kind (1 an NLM
//! client, 2 an NFSv4 client), the client's epoch (eight bytes, 0 for
//! none), the name's length (two bytes) and the name, the extra's length
//! (two bytes) and the extra, then the SHA-256 of everything before. NLM:
//! the epoch is the NSM state number the client locked with, the name its
//! address and its `caller_name` (`crate::nlm::edge`), the extra where it
//! reached the server (`crate::locks::records`). NFSv4: the name would be
//! its `co_ownerid`, and the extra, of a form of its own, its boot
//! verifier (which has no order, so it is no epoch) and whether it is
//! confirmed; the file is named by kind and name alone, so a new verifier
//! replaces the file with no change of format. The state file: `"awst"`,
//! a version (1), the number (four bytes), and the SHA-256 of the nine
//! bytes before.
//!
//! Version 1 of a record, which builds before 0.1.0 wrote, has no epoch
//! and is the same otherwise. It is read as one of epoch 0, and stays as
//! it is until its client's record is next written. The other way, such a
//! build does not read version 2: its `open` moves each such record to
//! `damaged/`, where nothing reads it again, and its start then holds the
//! full grace period (45 s). Those clients are not told of the restart,
//! so they reclaim nothing and what they held is lost; each is recorded
//! anew, in version 1, at its next lock. The state file is the same for
//! both. No release wrote version 1.
//!
//! # What it stands on
//!
//! - An ext4 without a journal is refused, as an export on one is, by the
//!   same check (`super::local::journal_required`): its syncs do not keep
//!   what they are made for.
//! - The directory is held under `flock(LOCK_EX | LOCK_NB)` for as long as
//!   the `StateDir` lives: a second server on it is refused at `open`.
//! - A server's directory ([`StateDir::open_kept`]) on tmpfs, ramfs or
//!   overlayfs (a container's own layer) is refused, saying why
//!   (`super::local::kept_across_restart`, by the table the exports'
//!   filesystems are named with): its files are lost at a restart, and a
//!   server on one would take every start for a first one and give the
//!   locks of its clients away without a word. [`StateDir::open`] does
//!   not ask: the tests' directories are on a tmpfs. What `statfs` cannot
//!   tell apart is not refused: an `emptyDir` on the node's disk is the
//!   node's filesystem, and goes with the pod (docs/clients.md, "Locks", says so).
//!
//! # Descriptors
//!
//! Three for as long as it lives (the directory, `clients/`, the canary),
//! and one more for each record being written, at most [`WRITERS`] at
//! once ([`StateDir::DESCRIPTORS_TO_COME`]).
//!
//! NFSv4 uses all of it as it stands: its client records by client id,
//! and the number as its boot epoch.

use std::any::Any;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use sha2::{Digest, Sha256};

use super::durable::{self, Canary, WriteVerifier};

pub mod kubernetes;

/// The most records written at once: each holds a descriptor while it is.
pub const WRITERS: usize = 8;

/// The most bytes of a record's name and of its extra.
pub const MOST_PART_BYTES: usize = 1024;

const RECORD_MAGIC: &[u8; 4] = b"awcr";
const STATE_MAGIC: &[u8; 4] = b"awst";
/// The state file's version.
const VERSION: u8 = 1;
/// The version of the records written.
const RECORD_VERSION: u8 = 2;
/// The records' version before they had an epoch: read, never written.
const RECORD_WITHOUT_EPOCH: u8 = 1;
const DIGEST: usize = 32;
const TEMP: &str = ".tmp-";

/// A client's record, as the store keeps it: bytes, which the lock books
/// give a meaning (`crate::locks::records`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Record {
    pub kind: u8,
    /// The client's incarnation, where its front end numbers them; 0 for
    /// none known.
    pub epoch: u64,
    pub name: Vec<u8>,
    pub extra: Vec<u8>,
}

/// What is left of a record's bytes, read from the front.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// The next `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("shorter than its lengths say".into());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    /// The next part: its length (two bytes), then that many bytes.
    fn part(&mut self) -> Result<Vec<u8>, String> {
        let length = match self.take(2)? {
            [high, low] => usize::from(u16::from_be_bytes([*high, *low])),
            _ => return Err("no length".into()),
        };
        self.take(length).map(<[u8]>::to_vec)
    }
}

impl Record {
    /// The record's bytes on disk (the top of this file); `None` past
    /// [`MOST_PART_BYTES`].
    pub fn encoded(&self) -> Option<Vec<u8>> {
        let length = |part: &[u8]| {
            (part.len() <= MOST_PART_BYTES)
                .then(|| u16::try_from(part.len()).ok())
                .flatten()
                .map(u16::to_be_bytes)
        };
        let (name, extra) = (length(&self.name)?, length(&self.extra)?);
        let mut bytes = Vec::with_capacity(18 + self.name.len() + self.extra.len() + DIGEST);
        bytes.extend_from_slice(RECORD_MAGIC);
        bytes.extend_from_slice(&[RECORD_VERSION, self.kind]);
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(&name);
        bytes.extend_from_slice(&self.name);
        bytes.extend_from_slice(&extra);
        bytes.extend_from_slice(&self.extra);
        let digest = Sha256::digest(&bytes);
        bytes.extend_from_slice(&digest);
        Some(bytes)
    }

    /// The record `bytes` hold, or why they hold none whole.
    pub fn decoded(bytes: &[u8]) -> Result<Record, String> {
        let body_len = bytes
            .len()
            .checked_sub(DIGEST)
            .ok_or_else(|| format!("{} bytes, shorter than a record", bytes.len()))?;
        let (body, digest) = bytes.split_at(body_len);
        if Sha256::digest(body).as_slice() != digest {
            return Err("its checksum does not match: torn or changed".into());
        }
        let mut rest = Cursor(body);
        if rest.take(4)? != RECORD_MAGIC {
            return Err("not a client record".into());
        }
        let version = rest.take(1)?;
        if version != [RECORD_VERSION] && version != [RECORD_WITHOUT_EPOCH] {
            return Err(format!(
                "of version {version:?}, which this server does not read"
            ));
        }
        let kind = *rest.take(1)?.first().ok_or("no kind")?;
        let epoch = if version == [RECORD_WITHOUT_EPOCH] {
            0
        } else {
            let bytes = rest.take(8)?.try_into().map_err(|_| "no epoch")?;
            u64::from_be_bytes(bytes)
        };
        let name = rest.part()?;
        let extra = rest.part()?;
        if !rest.0.is_empty() {
            return Err("longer than its lengths say".into());
        }
        Ok(Record {
            kind,
            epoch,
            name,
            extra,
        })
    }

    /// The name of its file: the first 16 bytes of the SHA-256 of its kind
    /// and name, in hex.
    pub fn file_name(&self) -> String {
        let mut hash = Sha256::new();
        hash.update([self.kind]);
        hash.update(&self.name);
        hash.finalize()
            .iter()
            .take(16)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// The server's state number: NSM's `state` (`sm_inter.x`: odd while the
/// server is up, made new at each start), and the epoch NFSv4 would give
/// its client ids. Never 0, and never one this directory has had before:
/// a Linux client takes a notification as a restart only when its number
/// differs from the last it saw (`next_host_state`, fs/lockd/host.c:
/// `h_nsmstate != info->state`, a host starting at 0; statd's
/// `sm_notify_1_svc`, utils/statd/callback.c: `NL_STATE(lp) !=
/// argp->state`; both v6.12 and v7.0, nfs-utils 2.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateNumber(u32);

impl StateNumber {
    /// The number as NSM sends it.
    pub fn nsm(self) -> i32 {
        i32::try_from(self.0).unwrap_or(1)
    }

    /// The number after `stored`: made odd, then 2 more, as nfs-utils'
    /// `nsm_get_state` (support/nsm/file.c), within the positive `int`
    /// NSM sends, starting again at 1 past it.
    pub fn after(stored: u32) -> Self {
        let next = (stored | 1).wrapping_add(2);
        Self(if next > i32::MAX.unsigned_abs() {
            1
        } else {
            next
        })
    }

    /// A number for a directory that has none, or none that reads back:
    /// drawn, odd, at least 2^16. Not nfs-utils' 3, which a directory
    /// lost and made again would give again: a client that saw it last
    /// would take the next notification for none.
    fn drawn() -> io::Result<Self> {
        Ok(Self::odd_from(drawn_u64()?))
    }

    /// The number `random` gives: odd, from 2^16 + 1 to `i32::MAX`.
    fn odd_from(random: u64) -> Self {
        const LEAST: u32 = 1 << 16;
        let span = u64::from(i32::MAX.unsigned_abs() - LEAST);
        let offset = u32::try_from(random % span).unwrap_or(0);
        Self((offset + LEAST) | 1)
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

/// What the store said of the server's number at `open`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Number {
    /// There was none: a new store, or one that lost everything.
    Absent,
    /// It read back whole.
    Kept,
    /// It was there and did not read back whole, why.
    Unreadable(String),
}

/// Whether `open` asks that the directory's files outlive a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    /// A server's directory ([`StateDir::open_kept`]).
    Required,
    /// The tests', on a tmpfs ([`StateDir::open`]).
    Unasked,
}

/// Why a client was not recorded, so that no lock is granted to it.
#[derive(Debug, thiserror::Error)]
pub enum NotRecorded {
    /// The store cannot be reached: to be asked for again.
    #[error("{0}")]
    Later(io::Error),
    /// Asking again is not known to change it.
    #[error("{0:#}")]
    Refused(#[from] anyhow::Error),
}

impl From<io::Error> for NotRecorded {
    fn from(error: io::Error) -> Self {
        Self::Refused(error.into())
    }
}

/// Where the lock books keep their clients' records, once it is open. How
/// a store is opened is its own ([`StateDir::open_kept`]); what opening
/// gives is [`Opened`].
///
/// `Any`, so that a test that holds the trait object reaches the store it
/// opened (`crate::locks::records`, `DurableRecords::store`).
#[async_trait]
pub trait RecordStore: Any + Send + Sync {
    /// `record` on stable storage, in place of the one of the same kind
    /// and name: returns once it is. After an error nothing is taken for
    /// written (the old record or the new one may be there), so the lock
    /// it was asked for is not granted, and the next call writes
    /// everything anew.
    async fn record(&self, record: &Record) -> Result<(), NotRecorded>;

    /// The record of `record`'s kind and name removed; one that is not
    /// there is no error. It may be back after a crash: a record of a
    /// client that holds nothing costs a notification and a grace period
    /// and loses nobody's lock (design 4.1).
    async fn forget(&self, record: &Record) -> io::Result<()>;

    /// Whether the store is this server's now, and no other may have
    /// begun to serve on it: asked before each grant of a lock, so
    /// answered from what is known, waiting for nothing. One that is not
    /// may be again.
    fn is_ours(&self) -> bool;

    /// For how long, in all, the store has not been this server's: by the
    /// clock, whatever ran meanwhile, and up to now while it is not.
    fn not_ours_for(&self) -> Duration;

    /// The store given back at a clean stop, once no lock is granted any
    /// more: the next server need not wait for this one. Nothing is
    /// recorded after it. A store that is not given back (a crash) is
    /// opened all the same, in its own way.
    async fn give_back(&self) -> io::Result<()>;
}

/// The steps of a write, which the tests hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Written,
    FileSynced,
    Renamed,
    DirSynced,
    Confirmed,
}

#[cfg(test)]
type Hook = Box<dyn FnMut(Step) -> io::Result<()> + Send>;

struct Inner {
    /// The state directory, held under the `flock`; the canary is made in
    /// it.
    _dir: Arc<OwnedFd>,
    clients: fs::File,
    canary: Canary,
    next_temp: AtomicU64,
    #[cfg(test)]
    hook: std::sync::Mutex<Option<Hook>>,
}

impl Inner {
    #[cfg(test)]
    fn at(&self, step: Step) -> io::Result<()> {
        let mut hook = self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match hook.as_mut() {
            Some(hook) => hook(step),
            None => Ok(()),
        }
    }

    #[cfg(not(test))]
    fn at(&self, _step: Step) -> io::Result<()> {
        Ok(())
    }
}

/// The state directory, open. See the top of this file.
pub struct StateDir {
    inner: Arc<Inner>,
    writers: Arc<tokio::sync::Semaphore>,
}

/// What opening a store `S` found and made.
pub struct Opened<S> {
    /// The store, open.
    pub store: S,
    /// The number made for this start, on stable storage.
    pub number: StateNumber,
    pub found: Number,
    /// The records that read back whole.
    pub records: Vec<Record>,
    /// The records that did not, each with why, set aside.
    pub damaged: Vec<String>,
    /// What to warn of: a check that could not be made.
    pub warnings: Vec<String>,
}

fn opened_at(dir: impl AsFd, name: impl rustix::path::Arg, flags: OFlags) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        dir,
        name,
        flags.union(OFlags::CLOEXEC),
        Mode::from_raw_mode(0o600),
    )?)
}

fn directory_in(dir: impl AsFd + Copy, name: &str) -> io::Result<fs::File> {
    match rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(errno) => return Err(errno.into()),
    }
    let flags = OFlags::RDONLY.union(OFlags::DIRECTORY);
    Ok(fs::File::from(opened_at(dir, name, flags)?))
}

fn read_all(dir: impl AsFd, name: impl rustix::path::Arg) -> io::Result<Vec<u8>> {
    let mut file = fs::File::from(opened_at(dir, name, OFlags::RDONLY)?);
    let mut bytes = Vec::new();
    Read::take(&mut file, 4 * MOST_PART_BYTES as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn unlinked(dir: impl AsFd, name: impl rustix::path::Arg) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// The names `dir` lists, as the bytes they are, `.` and `..` left out.
/// An error of the read fails the whole: a client not read would be a
/// client never recorded.
fn listed(dir: &fs::File) -> io::Result<Vec<Vec<u8>>> {
    let entries = rustix::fs::Dir::read_from(dir)?;
    names_of(entries.map(|entry| {
        entry
            .map(|entry| entry.file_name().to_bytes().to_vec())
            .map_err(io::Error::from)
    }))
}

/// [`listed`] from the directory's `entries`, each a name or an error.
fn names_of(entries: impl IntoIterator<Item = io::Result<Vec<u8>>>) -> io::Result<Vec<Vec<u8>>> {
    entries
        .into_iter()
        .filter(|entry| !matches!(entry, Ok(name) if name == b"." || name == b".."))
        .collect()
}

/// A name of a file, written for a message: its bytes, quoted, those
/// that are not printable ASCII escaped (a newline is no new line).
fn shown_name(name: &[u8]) -> String {
    format!("\"{}\"", name.escape_ascii())
}

impl StateDir {
    /// Descriptors a lock service's store opens later than startup counts
    /// them: one for each record being written.
    pub const DESCRIPTORS_TO_COME: usize = WRITERS;

    /// Open the state directory at `path`, which must exist: take its
    /// `flock`, check what it stands on, read its records, and make the
    /// server's number for this start and put it on stable storage. The
    /// error says why, for the server not to start.
    pub fn open(path: &Path) -> anyhow::Result<Opened<Self>> {
        Self::opening(
            path,
            Kept::Unasked,
            #[cfg(test)]
            None,
        )
    }

    /// [`open`](Self::open) for a server: a directory on a filesystem
    /// whose files a restart loses (tmpfs, ramfs, overlayfs) is refused
    /// first, saying why (the top of this file, "What it stands on").
    pub fn open_kept(path: &Path) -> anyhow::Result<Opened<Self>> {
        Self::opening(
            path,
            Kept::Required,
            #[cfg(test)]
            None,
        )
    }

    /// [`open`](Self::open), with `hook` at each step of the number's
    /// write and of every record's write after.
    #[cfg(test)]
    pub(crate) fn open_hooked(path: &Path, hook: Hook) -> anyhow::Result<Opened<Self>> {
        Self::opening(path, Kept::Unasked, Some(hook))
    }

    fn opening(
        path: &Path,
        kept: Kept,
        #[cfg(test)] hook: Option<Hook>,
    ) -> anyhow::Result<Opened<Self>> {
        use anyhow::Context;
        let shown = path.display();
        durable::waiting(|| {
            let flags = OFlags::RDONLY
                .union(OFlags::DIRECTORY)
                .union(OFlags::CLOEXEC);
            let dir = rustix::fs::open(path, flags, Mode::empty())
                .map_err(io::Error::from)
                .with_context(|| format!("the state directory {shown}"))?;
            // Test builds only: once no child of the test binary holds a
            // copy of a descriptor a test has just closed, and the lock
            // with it (`crate::test_children::until_no_child_holds`). A
            // server starts no child.
            #[cfg(test)]
            crate::test_children::until_no_child_holds(&dir);
            rustix::fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
                .map_err(io::Error::from)
                .with_context(|| {
                    format!(
                        "the state directory {shown} is held by another server (flock): one \
                         directory serves one server at a time"
                    )
                })?;
            let cannot = |why| anyhow::anyhow!("The state directory {shown} cannot be used: {why}");
            let mut warnings: Vec<String> = match kept {
                Kept::Required => super::local::kept_across_restart(dir.as_fd())
                    .map_err(cannot)?
                    .into_iter()
                    .collect(),
                Kept::Unasked => Vec::new(),
            };
            warnings.extend(super::local::journal_required(dir.as_fd()).map_err(cannot)?);
            let dir = Arc::new(dir);
            let verifier = Arc::new(WriteVerifier::drawn()?);
            let canary = Canary::in_dir(Arc::clone(&dir), verifier);
            canary
                .make_now()
                .with_context(|| format!("the state directory {shown}: its canary"))?;
            let clients =
                directory_in(dir.as_fd(), "clients").with_context(|| format!("{shown}/clients"))?;
            let damaged_dir =
                directory_in(dir.as_fd(), "damaged").with_context(|| format!("{shown}/damaged"))?;
            let inner = Arc::new(Inner {
                _dir: Arc::clone(&dir),
                clients,
                canary,
                next_temp: AtomicU64::new(0),
                #[cfg(test)]
                hook: std::sync::Mutex::new(hook),
            });
            let (records, damaged) = Self::loaded(&inner, &damaged_dir)
                .with_context(|| format!("reading {shown}/clients"))?;
            let (found, number) = match read_all(dir.as_fd(), "state") {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    (Number::Absent, StateNumber::drawn()?)
                }
                Err(error) => (Number::Unreadable(error.to_string()), StateNumber::drawn()?),
                Ok(bytes) => number_after(&bytes)?,
            };
            let dir_file = fs::File::from(dir.try_clone()?);
            // Left by a start that stopped while it wrote the number.
            unlinked(&dir_file, ".state-tmp")?;
            Self::written(
                &inner,
                &dir_file,
                "state",
                ".state-tmp",
                &state_encoded(number),
            )
            .with_context(|| format!("writing the server's state number to {shown}/state"))?;
            Ok(Opened {
                store: StateDir {
                    inner,
                    writers: Arc::new(tokio::sync::Semaphore::new(WRITERS)),
                },
                number,
                found,
                records,
                damaged,
                warnings,
            })
        })
    }

    /// The records of `clients/`: temporary files removed (never answered
    /// written), records that read back whole, and the others moved to
    /// `damaged`, each with why. Names are the bytes they are: one that
    /// is not ours, UTF-8 or not, is moved aside like a record that does
    /// not read back.
    fn loaded(inner: &Inner, damaged_dir: &fs::File) -> io::Result<(Vec<Record>, Vec<String>)> {
        let (mut records, mut damaged) = (Vec::new(), Vec::new());
        for name in listed(&inner.clients)? {
            if name.starts_with(TEMP.as_bytes()) {
                unlinked(&inner.clients, name.as_slice())?;
                continue;
            }
            let read = read_all(&inner.clients, name.as_slice())
                .map_err(|error| error.to_string())
                .and_then(|bytes| Record::decoded(&bytes));
            let why = match read {
                Ok(record) if record.file_name().as_bytes() == name.as_slice() => {
                    records.push(record);
                    continue;
                }
                Ok(_) => "not the name of what it holds".to_string(),
                Err(why) => why,
            };
            // Under a name of its own: an earlier start may have moved
            // one of the same name aside.
            let aside = format!("{:016x}", drawn_u64()?);
            rustix::fs::renameat(&inner.clients, name.as_slice(), damaged_dir, aside.as_str())?;
            damaged.push(format!(
                "{} (now damaged/{aside}): {why}",
                shown_name(&name)
            ));
        }
        Ok((records, damaged))
    }

    /// `bytes` as the file `name` of `dir`: written as `temp`, synced,
    /// renamed, the directory synced, and the two syncs confirmed. The
    /// temporary file is removed if a step fails.
    fn written(
        inner: &Inner,
        dir: &fs::File,
        name: &str,
        temp: &str,
        bytes: &[u8],
    ) -> io::Result<()> {
        let done = (|| {
            let flags = OFlags::WRONLY.union(OFlags::CREATE).union(OFlags::EXCL);
            let mut file = fs::File::from(opened_at(dir, temp, flags)?);
            file.write_all(bytes)?;
            inner.at(Step::Written)?;
            let _file = inner.canary.fsync(&file)?;
            inner.at(Step::FileSynced)?;
            rustix::fs::renameat(dir, temp, dir, name)?;
            inner.at(Step::Renamed)?;
            let synced = inner.canary.fsync(dir)?;
            inner.at(Step::DirSynced)?;
            // What the record's `Ok` is answered from: no `Durable` is
            // made of it, the store answering no client's change.
            let _confirmed = inner.canary.confirm(synced)?;
            inner.at(Step::Confirmed)
        })();
        if done.is_err() {
            let _gone = unlinked(dir, temp);
        }
        done
    }

    /// For tests: `hook` at each step of the next records' writes.
    #[cfg(test)]
    pub(crate) fn hook(&self, hook: Option<Hook>) {
        *self.inner.hook.lock().unwrap() = hook;
    }

    /// For tests: how many confirmations the directory's canary has given.
    #[cfg(test)]
    pub(crate) fn confirms(&self) -> u64 {
        self.inner.canary.confirms()
    }
}

#[async_trait]
impl RecordStore for StateDir {
    /// Written by the rules at the top of this file. The next write after
    /// one that failed goes through a new file: a failed sync's descriptor
    /// is never synced again and its 0 believed (`super::durable`, "The
    /// write verifier").
    async fn record(&self, record: &Record) -> Result<(), NotRecorded> {
        let bytes = record
            .encoded()
            .ok_or_else(|| io::Error::other("a record longer than a record may be"))?;
        let _writer = self
            .writers
            .acquire()
            .await
            .map_err(|_| io::Error::other("the store is closed"))?;
        let inner = Arc::clone(&self.inner);
        let name = record.file_name();
        let n = inner.next_temp.fetch_add(1, Ordering::SeqCst);
        tokio::task::spawn_blocking(move || {
            durable::waiting(|| {
                let temp = format!("{TEMP}{name}-{n}");
                Self::written(&inner, &inner.clients, &name, &temp, &bytes)
            })
        })
        .await
        .map_err(|_| io::Error::other("the write of a record did not end"))??;
        Ok(())
    }

    /// Unlinked, with nothing synced: the record may be back after a crash
    /// before the next sync of the directory.
    async fn forget(&self, record: &Record) -> io::Result<()> {
        let inner = Arc::clone(&self.inner);
        let name = record.file_name();
        tokio::task::spawn_blocking(move || unlinked(&inner.clients, &name))
            .await
            .map_err(|_| io::Error::other("the removal of a record did not end"))?
    }

    /// Always: its `flock` is held until this is dropped.
    fn is_ours(&self) -> bool {
        true
    }

    /// Never: zero, a `Duration`'s default.
    fn not_ours_for(&self) -> Duration {
        Default::default()
    }

    /// Nothing to write: the directory is held until this is dropped, and
    /// its `flock` with it.
    async fn give_back(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The number for a start whose store holds `stored`, a state file's
/// bytes, and what they said.
fn number_after(stored: &[u8]) -> io::Result<(Number, StateNumber)> {
    Ok(match state_decoded(stored) {
        Ok(stored) => (Number::Kept, StateNumber::after(stored)),
        Err(why) => (Number::Unreadable(why), StateNumber::drawn()?),
    })
}

fn state_encoded(number: StateNumber) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9 + DIGEST);
    bytes.extend_from_slice(STATE_MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&number.0.to_be_bytes());
    let digest = Sha256::digest(&bytes);
    bytes.extend_from_slice(&digest);
    bytes
}

fn state_decoded(bytes: &[u8]) -> Result<u32, String> {
    let (body, digest) = bytes.split_at(bytes.len().saturating_sub(DIGEST));
    if bytes.len() != 9 + DIGEST || Sha256::digest(body).as_slice() != digest {
        return Err("it is not a whole state number (torn or changed)".into());
    }
    match body {
        [m0, m1, m2, m3, version, n0, n1, n2, n3] if [*m0, *m1, *m2, *m3] == *STATE_MAGIC => {
            if *version != VERSION {
                return Err(format!(
                    "of version {version}, which this server does not read"
                ));
            }
            Ok(u32::from_be_bytes([*n0, *n1, *n2, *n3]))
        }
        _ => Err("not a state number".into()),
    }
}

/// Eight bytes from the kernel's random numbers.
fn drawn_u64() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    let filled = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
    if filled != bytes.len() {
        return Err(io::Error::other("getrandom gave fewer bytes than asked"));
    }
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests;
