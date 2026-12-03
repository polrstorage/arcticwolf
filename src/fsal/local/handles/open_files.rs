// The files kept open
//
// READ, WRITE and COMMIT do their I/O through a descriptor of the file
// that is kept from one request to the next ([`OpenFiles`]), where each
// request used to open the file again from its handle and close it. One
// descriptor for an object, opened as the server and shared by every
// caller, as NFS-Ganesha keeps one for an object (its "global fd",
// src/FSAL/commonlib.c, V15.13); who may read or write is checked for each
// request as before (`crate::nfs::access_check`), not by the open. Linux
// nfsd keys its cache by the caller's credentials too, because it opens as
// the caller (fs/nfsd/filecache.c).
//
// Why a descriptor is kept, beyond the open and the close it saves: the
// kernel reports a failed writeback to the descriptors that were open when
// it happened (`errseq_check_and_advance`, lib/errseq.c), and to one
// opened later only if nobody has seen the failure yet. So what is synced
// for a client has to be the descriptor its data went in through
// (`crate::fsal::durable`, "the first line").
//
// The rule that follows, and the reason this table exists: a descriptor
// through which data was written and not yet synced (a WRITE answered
// UNSTABLE) is never closed without an fsync of it, and if that fsync
// fails the write verifier changes. And it is synced where it is, as the
// table's file for its object: a file leaves the table only with nothing
// unsynced and in no request's hands, both seen under the table's lock,
// which every lease is taken under, so nothing is written through it
// after. That holds for a file giving its place to another
// ([`OpenFiles::open`]), for the sweep, and for the files of an export
// that is removed ([`OpenFiles::retire`]). Were it taken out first and
// synced after, a COMMIT of the same file in between would find no
// descriptor, open one, be answered 0 by its `fsync` (the kernel tells
// the old descriptor, not the new) and answer the verifier of before,
// while the old descriptor's sync was failing: a client told its data is
// committed, and the data lost. In the table, the COMMIT finds the very
// descriptor being synced and waits for it ([`OpenFile::sync`]).
//
// What is left to the file itself ([`OpenFile`]'s `Drop`) is a
// descriptor that never was the table's or no longer is anybody's: a
// request's own, when the table had no place for it, and every file when
// the table itself goes, at the end of the process. A sync that fails
// there still changes the verifier. The one exception to the rule is a
// file with no name left, whose data nobody can read again
// ([`OpenFiles::discard`]). Linux nfsd closes a cached file a few seconds
// after its last use whether or not it has unsynced data, after looking
// once for an error (`nfsd_file_free`, fs/nfsd/filecache.c, v6.12), and
// NFS-Ganesha closes with `close(2)` alone (`vfs_close_my_fd`, V15.13): a
// writeback that fails after that is reported to nobody.
//
// A sync can take as long as the device does, so none is made on a thread
// that runs the server's tasks (`crate::fsal::durable::waiting`). The
// table's files are used, and let go, on the blocking pool: a [`Lease`]
// cannot leave the thread that took it. Where the last reference to a
// file with unsynced data is dropped anywhere else (the table itself
// dropped by a task, an export removed by an admin connection), the file
// is handed to a thread started for it, which needs no runtime and so
// works while one shuts down.
//
// The key is the object's identity (`st_dev`, `st_ino`), read from the
// descriptor the handle scheme holds the object by: one entry for every
// handle and every name of the object, across renames and hard links, and
// through two exports of one filesystem. A number is given to another
// object only once the first is gone, which it is not while its entry
// holds it.
//
// What is never kept: a file with no name left. A descriptor would keep
// its handle answering (`open_by_handle_at` opens an unlinked file for as
// long as someone holds it: measured on ext4, XFS and btrfs, Linux 6.8)
// and its blocks taken. REMOVE and RENAME let the entry go when they take
// the last name ([`OpenFiles::discard`]), and a request that finds the
// link count at zero uses a descriptor of its own. nfsd does the same
// (`nfsd_file_do_acquire` unhashes a file whose `i_nlink` is 0, and closes
// the cached files of an inode when its last link goes,
// `nfsd_file_fsnotify_handle_event`, fs/nfsd/filecache.c).
//
// How many: [`OpenFiles::bound`], which the connection budget counts
// (`crate::startup`). At the bound a file gives its place, by the clock
// ([`Table::victim`]: each file has a place of its own and one mark, the
// hand goes round the places; no list to keep in order on every use):
// the first the hand comes to that is in no request's hands and has not
// been used since the hand last passed it. Files that are not used again
// leave in the order they came. When that file has unsynced data, one
// that has none and is as little used goes in its place; with none such,
// the file is synced where it is, by the request that wants its place and
// on that request's thread (one fsync of a file nobody used lately, which
// the kernel has most likely written out by then), and then gives it.
// One sync for a place: if the file was used again meanwhile, or when
// every file is in a request's hands, the newcomer is not kept: its
// request has a descriptor of its own, closed with the request, which
// `DESCRIPTORS_PER_REQUEST` has room for; a WRITE through such a
// descriptor is synced before it is answered, whatever was asked.
//
// What that costs when the table is full of files with unsynced data,
// which writers to more files than it has places make it:
// - the hand rests on a file with unsynced data, and every newcomer
//   looks through the places from the first, under the table's lock, for
//   a file with none that is as little used: up to 4096 entries a miss,
//   and what it finds is usually the newcomer before it, so the files
//   that are written keep their places and the ones read take turns;
// - with none to find, each newcomer syncs the oldest file itself: one
//   fsync on its own thread before it has its file. If that file was
//   used again meanwhile, the newcomer has paid for a sync that was
//   another's and has a descriptor of its own all the same.
// The table has at most 4096 places and the connection budget can be
// more (a server given the descriptors and more than about 34 GiB): then
// more requests at once than places is reachable, each of the ones
// beyond with a descriptor of its own.
//
// What it costs a request: the table's lock, once, for a lookup (never
// held across a system call; all requests share it, for some tens of
// nanoseconds); a WRITE answered unsynced adds one atomic read (the
// verifier) and one atomic add (what makes its file unsynced), and takes
// no lock of the file's own. Only syncs of one file wait for each other:
// a WRITE asked to be stable holds the file's syncs apart across its
// `fsync`, so the stable writers of one file are synced one after
// another, each with an fsync of its own.
//
// What nobody uses any more is seen to by a sweep ([`OpenFiles::sweep`],
// every [`SWEEP_EVERY`]), for a file unused for [`UNUSED_SWEEPS`] of them:
//
// - unsynced data nobody commits (a client that died, or wrote and went
//   away) is synced. That is the same fsync a COMMIT would have made, of
//   data the kernel has by then written out by itself (its own
//   `dirty_expire_centisecs` is 30 seconds), and when it works the file
//   is clean and the verifier as it was; when it fails the verifier
//   changes. Without it such a file would stay unsynced, and open, until
//   the table is full.
// - a file open for writing is closed. While the server holds it open for
//   writing nobody can execute it on the server (`execve` fails,
//   ETXTBSY), and a descriptor pins its inode. nfsd closes a cached file
//   some two seconds after its last use (`NFSD_LAUNDRETTE_DELAY`); here it
//   is kept longer, because closing one with unsynced data costs its
//   fsync first, and opening it again costs an open for each burst of
//   writes.
// - a file with no name left, whose last name went outside the server, is
//   let go, unsynced: at the next sweep, whatever it was last used for.
// - a file of an export that is removed, which was in a request's hands
//   when the export went, is synced and closed: at the next sweep that
//   finds it in nobody's, however lately it was used.
//
// A file open for reading only stays until its place is wanted: it keeps
// nobody from executing or writing the file, and what it pins is counted
// in the bound.
//
// A file opened to be read is kept open for reading; the first WRITE
// opens it again for reading and writing and that descriptor takes the
// entry's place (Ganesha reopens with the wider mode the same way). So
// there is one descriptor an object in the table, and for a moment a
// second in the hands of the requests still reading through the old one.
//
// NFSv4: an entry is where what NFSv4 keeps for an open file would hang
// (share reservations, byte-range locks, a delegation), and a stateid
// would hold its entry in place of looking it up. Entries held by such
// state cannot give their place, so NFSv4's opens need a count of their
// own against the bound. A file whose last name goes while a client has
// it open cannot be discarded: NFSv4 keeps it readable and writable until
// the last CLOSE, so its descriptor stays, and what was written to it
// unsynced is still somebody's to read. And the guard of a write
// answered as synced ([`OpenFile::write_synced`]) has to hold for WRITE4
// as it does here.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::ops::Deref;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tracing::error;

use super::proc_fd::{self, Access};
use super::{ObjectId, Pinned, ftype_of};
use crate::fsal::durable::{self, Canary, Synced, SyncsFailed, WriteSynced};
use crate::fsal::{FileAttributes, Requires, Written};

/// How often the files kept open are swept ([`OpenFiles::sweep`]): the
/// kernel's own interval between two rounds of writing out what is old
/// (`dirty_writeback_centisecs`, 5 seconds). A sweep takes the table's
/// lock twice for each file kept, and asks each file not in a request's
/// hands for its link count (`fstat`): some milliseconds for a full table
/// of 4096.
pub(in crate::fsal::local) const SWEEP_EVERY: std::time::Duration =
    std::time::Duration::from_secs(5);

/// How many sweeps a file goes unused before its unsynced data is synced
/// and, when it is open for writing, it is closed: six, 30 to 35 seconds,
/// which is how old the kernel lets unwritten data get before it writes it
/// out (`dirty_expire_centisecs`). The top of this file has the trade.
pub(in crate::fsal::local) const UNUSED_SWEEPS: u64 = 6;

/// The export a file is kept open for: what its syncs are confirmed by,
/// and whether the export is still served.
pub(in crate::fsal::local) struct Export {
    canary: Arc<Canary>,
    /// Set once the export is removed ([`OpenFiles::retire`]): no file of
    /// it is kept from then on.
    retired: AtomicBool,
    /// For tests: what to do between a write and its answer.
    #[cfg(test)]
    after_write: Mutex<Option<Box<dyn FnMut() + Send>>>,
    /// For tests: what to do inside each sync of a file.
    #[cfg(test)]
    in_sync: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Export {
    /// The export whose filesystem `canary` confirms the syncs of.
    pub(in crate::fsal::local) fn of(canary: Arc<Canary>) -> Self {
        Self {
            canary,
            retired: AtomicBool::new(false),
            #[cfg(test)]
            after_write: Mutex::new(None),
            #[cfg(test)]
            in_sync: Mutex::new(None),
        }
    }

    /// For tests: from now on, do `hook` right after each write of a file
    /// of this export has gone in, before it is answered.
    #[cfg(test)]
    pub(in crate::fsal::local) fn after_each_write(&self, hook: impl FnMut() + Send + 'static) {
        *self.after_write.lock().unwrap() = Some(Box::new(hook));
    }

    /// For tests: from now on, do `hook` inside each sync of a file of
    /// this export: once its `fsync` has answered and been confirmed,
    /// before the sync lets the next one of the descriptor start.
    #[cfg(test)]
    pub(in crate::fsal::local) fn in_each_sync(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.in_sync.lock().unwrap() = Some(Arc::new(hook));
    }
}

/// A regular file, open: what READ, WRITE and COMMIT do their I/O through.
/// It hands out no descriptor, so no other call can be made on the object
/// through it, and it is only ever opened on a regular file
/// ([`OpenFiles::open`] makes sure of that before it opens anything).
pub(in crate::fsal::local) struct OpenFile {
    id: ObjectId,
    /// The descriptor: there until the file is dropped, which may hand it
    /// on to be synced.
    file: Option<fs::File>,
    /// Whether it is open for writing as well as for reading.
    writable: bool,
    export: Arc<Export>,
    /// The clock's mark: used since the hand last passed.
    used: AtomicBool,
    /// Held from a sync to the verifier its answer carries
    /// ([`sync`](Self::sync)).
    syncing: Mutex<()>,
    /// How many syncs of this descriptor have failed: what a write asked
    /// to be stable holds its own sync against
    /// ([`write_synced`](Self::write_synced)).
    failed: SyncsFailed,
    /// How many writes have gone in through this descriptor: counted once
    /// a write has returned, so that a sync which reads the count before
    /// it starts has every write counted in what it syncs.
    written: AtomicU64,
    /// The count of writes as the last sync found it, whether the sync
    /// worked or not: one that fails has changed the write verifier, which
    /// is what the writers of those writes are told.
    synced: AtomicU64,
    /// Set when the file has no name left ([`OpenFiles::discard`]): what
    /// is unsynced of it then is nobody's to read, and is not synced.
    discarded: AtomicBool,
    /// The sweep during which a request last took it ([`OpenFiles::sweep`]).
    last_used: AtomicU64,
}

impl OpenFile {
    /// The regular file `held` holds, opened for `access`.
    fn opened(held: &Pinned, access: Access, export: &Arc<Export>) -> io::Result<Self> {
        Ok(Self {
            id: held.id(),
            file: Some(proc_fd::reopen(held, access)?),
            writable: matches!(access, Access::Write),
            export: Arc::clone(export),
            used: AtomicBool::new(false),
            syncing: Mutex::new(()),
            failed: SyncsFailed::default(),
            written: AtomicU64::new(0),
            synced: AtomicU64::new(0),
            // A file opened with no name left never has one again.
            discarded: AtomicBool::new(held.meta().nlink() == 0),
            last_used: AtomicU64::new(0),
        })
    }

    /// The descriptor, which is there for as long as anyone can ask.
    fn file(&self) -> io::Result<&fs::File> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
    }

    /// Whether writes have gone in that no sync has been made after.
    fn unsynced(&self) -> bool {
        self.written.load(Ordering::SeqCst) != self.synced.load(Ordering::SeqCst)
    }

    /// Whether a request that needs `access` can use it.
    fn serves(&self, access: Access) -> bool {
        self.writable || matches!(access, Access::Read)
    }

    /// Up to `count` bytes from `offset`, read to after what `into`
    /// holds: one `pread(2)`, into room that is made for them and not
    /// filled first (zeroing a megabyte the kernel is about to write over
    /// costs as much as copying it). How many bytes were read.
    ///
    /// The kernel is given `count` bytes of that room and no more,
    /// whatever room `into` has beyond them: the caller's, for what it
    /// puts after the data (a reply's padding), which then takes no
    /// second allocation. A read is of `count` bytes exactly besides: one
    /// that reached past `limits::MAX_FILE_SIZE` would be refused, EINVAL.
    pub(in crate::fsal::local) fn read_into(
        &self,
        into: &mut Vec<u8>,
        count: usize,
        offset: u64,
    ) -> io::Result<usize> {
        let held = into.len();
        into.reserve(count);
        let room = into.spare_capacity_mut();
        let room = room.get_mut(..count).unwrap_or_default();
        let (read, _) = rustix::io::pread(self.file()?, room, offset)?;
        let read = read.len();
        // SAFETY: `pread` wrote the first `read` bytes of the room after
        // the `held` bytes the buffer has, and `read` is at most `count`,
        // which the buffer has capacity for: its first `held + read`
        // bytes are initialized.
        unsafe { into.set_len(held + read) };
        Ok(read)
    }

    /// `data` at `offset`, as much of it as one `pwrite(2)` takes, into
    /// the file's cache: unsynced from here on, until a sync.
    fn put(&self, data: &[u8], offset: u64) -> io::Result<usize> {
        let file = self.file()?;
        let written = file.write_at(data, offset)?;
        self.written.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        {
            durable::record::changed_file(file);
            if let Some(hook) = self.export.after_write.lock().unwrap().as_mut() {
                hook();
            }
        }
        Ok(written)
    }

    /// `data` written at `offset` and synced: how many bytes one
    /// `pwrite(2)` took, and what the sync of the file after it came to,
    /// which is what a write asked to be stable is answered from. A write
    /// that fails changes nothing a client was told, and leaves the write
    /// verifier as it is (nfsd changes its own for any failed write but
    /// EAGAIN and ESTALE, `commit_reset_write_verifier`, fs/nfsd/vfs.c: on
    /// a full filesystem, with every one).
    ///
    /// Two calls, and the sync is of the whole file, where nfsd makes one
    /// call that syncs the range written (`RWF_SYNC`, `nfsd_vfs_write`):
    /// the one call answers one error for both, and a write that failed
    /// could not be told from a sync that failed.
    ///
    /// The sync's 0 is not enough to answer from. Between the `pwrite`
    /// and it, another sync of this descriptor may have written the data
    /// out, lost it, and been told so in this write's place: another
    /// request's (a COMMIT, a write asked to be stable), the sweep's, or
    /// that of a request that wants this file's place. So the count of
    /// this descriptor's failed syncs is read before the data goes in and
    /// compared once the sync has worked, with the next sync of the
    /// descriptor still held off (`crate::fsal::durable::SyncsFailed`
    /// says the rest: what the write is answered then, and why a second
    /// descriptor of the file changes nothing).
    pub(in crate::fsal::local) fn write_synced(
        &self,
        data: &[u8],
        offset: u64,
    ) -> io::Result<(usize, io::Result<WriteSynced>)> {
        let before = self.failed.before_write();
        let written = self.put(data, offset)?;
        let one_at_a_time = self.one_sync_at_a_time();
        let synced = self
            .sync_held(&one_at_a_time)
            .and_then(|synced| self.failed.none_since(before, synced));
        Ok((written, synced))
    }

    /// `data` written at `offset` and not synced: what a write sent
    /// UNSTABLE is answered. The verifier its answer carries is read
    /// before the data goes in (`crate::fsal::durable` says why).
    pub(in crate::fsal::local) fn write_unsynced(
        &self,
        data: &[u8],
        offset: u64,
    ) -> io::Result<Written> {
        let before = self.export.canary.before_write();
        let written = self.put(data, offset)?;
        Ok(Written::unsynced(
            written as u32,
            self.attributes()?,
            before,
        ))
    }

    /// The file's attributes as they are now, asked of this descriptor
    /// (`fstat(2)`): what READ and WRITE answer with their data, about the
    /// very file the data came from or went to.
    pub(in crate::fsal::local) fn attributes(&self) -> io::Result<FileAttributes> {
        let meta = self.file()?.metadata()?;
        Ok(crate::fsal::local::LocalFilesystem::metadata_to_attr(&meta))
    }

    /// Its data and attributes to stable storage: `fsync(2)` of this
    /// descriptor, confirmed by the export's canary. What a WRITE asked
    /// to be stable, and COMMIT, answer from.
    ///
    /// One sync of a descriptor at a time, from the `fsync` to the
    /// verifier the answer carries: the kernel reports a failed writeback
    /// to a descriptor once, so of two syncs of this descriptor the second
    /// may answer 0 for data the first was told is lost, and it must not
    /// read the write verifier before the first has changed it (which the
    /// canary does before the failure leaves it). nfsd reads its verifier
    /// after `vfs_fsync_range` with nothing held (`nfsd_commit`,
    /// fs/nfsd/vfs.c), which leaves that window open.
    pub(in crate::fsal::local) fn sync(&self) -> io::Result<Synced> {
        let one_at_a_time = self.one_sync_at_a_time();
        self.sync_held(&one_at_a_time)
    }

    /// What holds the syncs of this descriptor apart.
    fn one_sync_at_a_time(&self) -> MutexGuard<'_, ()> {
        self.syncing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`sync`](Self::sync), by whoever holds the syncs of this
    /// descriptor apart: one that fails is counted before the next can
    /// start ([`write_synced`](Self::write_synced)).
    fn sync_held(&self, _one_at_a_time: &MutexGuard<'_, ()>) -> io::Result<Synced> {
        let canary = &self.export.canary;
        // Every write counted here has returned, so its data is in what
        // the sync writes out; one that returns later leaves the file
        // unsynced again.
        let written = self.written.load(Ordering::SeqCst);
        // With the daemon's own credentials (`calls::sync`).
        let synced = canary
            .fsync(self.file()?)
            .and_then(|answered| canary.confirm(answered));
        #[cfg(test)]
        {
            let hook = self.export.in_sync.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.synced.store(written, Ordering::SeqCst);
        if synced.is_err() {
            self.failed.one_more();
        }
        synced
    }
}

impl Drop for OpenFile {
    /// The descriptor is closed: synced first, when writes went in through
    /// it that no sync was made after and the file still has a name. On
    /// this thread when it may wait for a disk, which is where the table's
    /// files are let go; otherwise on a thread started for it.
    fn drop(&mut self) {
        let Some(file) = self.file.take() else {
            return;
        };
        if !self.unsynced() || self.discarded.load(Ordering::SeqCst) {
            return;
        }
        // Its last name may have gone with nobody telling: then what is
        // unsynced is nobody's to read.
        if file.metadata().is_ok_and(|meta| meta.nlink() == 0) {
            return;
        }
        settle(vec![Unsynced {
            file,
            id: self.id,
            canary: Arc::clone(&self.export.canary),
        }]);
    }
}

/// A descriptor with unsynced data and no file to belong to any more: it
/// is synced when it is dropped, which is the last thing done with it.
struct Unsynced {
    file: fs::File,
    id: ObjectId,
    canary: Arc<Canary>,
}

impl Drop for Unsynced {
    fn drop(&mut self) {
        let canary = &self.canary;
        let synced = canary
            .fsync(&self.file)
            .and_then(|answered| canary.confirm(answered));
        if let Err(failed) = synced {
            // The canary has changed the write verifier: every client
            // that wrote unsynced to this filesystem writes again.
            error!(
                "Unsynced data of {} could not be synced before its descriptor was closed \
                 ({failed}); the write verifier of its filesystem has changed",
                self.id
            );
        }
    }
}

/// Sync and close `leaving`: here, when this thread may wait for a disk;
/// on a thread started for them otherwise. Not a task of the runtime's
/// blocking pool: none can be started once the runtime shuts down. If no
/// thread can be started they are synced here after all, which is the
/// lesser harm: a descriptor is never closed unsynced.
fn settle(leaving: Vec<Unsynced>) {
    if leaving.is_empty() || durable::may_wait() {
        return drop(leaving);
    }
    let started = std::thread::Builder::new()
        .name("arcticwolf-sync".to_string())
        .spawn(move || durable::waiting(|| drop(leaving)));
    if let Err(refused) = started {
        // The thread's closure, and what it held, was dropped by the
        // attempt: synced here.
        error!(
            "No thread could be started to sync files being closed ({refused}): synced in place"
        );
    }
}

/// Let go of `files`, which may have unsynced data, wherever this is: the
/// descriptors that have to be synced first are, here or on one thread
/// started for all of them ([`settle`]).
fn let_go(files: Vec<Arc<OpenFile>>) {
    if durable::may_wait() || !files.iter().any(|file| file.unsynced()) {
        return drop(files);
    }
    let started = std::thread::Builder::new()
        .name("arcticwolf-sync".to_string())
        .spawn(move || durable::waiting(|| drop(files)));
    if let Err(refused) = started {
        error!(
            "No thread could be started to sync files being closed ({refused}): synced in place"
        );
    }
}

/// An open file in a request's hands, for as long as the request uses it:
/// while one is out its file keeps its place in the table. It cannot leave
/// the thread that took it, so it is let go where it was taken, on the
/// blocking pool, and never by a task on a runtime worker.
pub(in crate::fsal::local) struct Lease {
    file: Arc<OpenFile>,
    /// Whether the file is kept in the table.
    kept: bool,
    here: PhantomData<*const ()>,
}

impl Lease {
    fn of(file: Arc<OpenFile>, kept: bool) -> Self {
        Self {
            file,
            kept,
            here: PhantomData,
        }
    }

    /// Whether the file is kept open after this request: only then may a
    /// write through it be answered unsynced. One that is not kept is
    /// closed with the request, so a write through it is synced first, and
    /// may as well say so.
    pub(in crate::fsal::local) fn kept(&self) -> bool {
        self.kept
    }
}

impl Deref for Lease {
    type Target = OpenFile;

    fn deref(&self) -> &OpenFile {
        &self.file
    }
}

/// The files kept, each in a place that is its own for as long as it is
/// kept, and the clock whose hand goes round the places and says which
/// file gives its place.
#[derive(Default)]
struct Table {
    /// The places: as many as were ever taken at once, the bound at most.
    places: Vec<Option<Arc<OpenFile>>>,
    /// Which place each file kept has.
    place_of: HashMap<ObjectId, usize>,
    /// The places nobody has, the one given up last first.
    free: Vec<usize>,
    /// The place the clock's hand is at.
    hand: usize,
}

/// The file the clock says gives its place ([`Table::victim`]).
enum Leaving {
    /// Taken out of the table: it has nothing unsynced, and is closed.
    Clean(Arc<OpenFile>),
    /// Still the table's: it has unsynced data, and is synced where it
    /// is before it can leave.
    Unsynced(Arc<OpenFile>),
}

impl Table {
    /// How many files are kept.
    fn kept(&self) -> usize {
        self.place_of.len()
    }

    /// The files kept, in the order of their places.
    fn files(&self) -> impl Iterator<Item = &Arc<OpenFile>> {
        self.places.iter().flatten()
    }

    fn get(&self, id: ObjectId) -> Option<&Arc<OpenFile>> {
        let place = self.place_of.get(&id)?;
        self.places.get(*place)?.as_ref()
    }

    /// `file` takes a place: the one given up last, or a new one. When
    /// that is where the hand is, the hand goes on: a newcomer is the
    /// last the clock comes to.
    fn insert(&mut self, file: Arc<OpenFile>) {
        let place = self.free.pop().unwrap_or(self.places.len());
        if place == self.places.len() {
            self.places.push(None);
        }
        self.place_of.insert(file.id, place);
        if let Some(taken) = self.places.get_mut(place) {
            *taken = Some(file);
        }
        if place == self.hand {
            self.hand += 1;
        }
    }

    fn take(&mut self, id: ObjectId) -> Option<Arc<OpenFile>> {
        let place = self.place_of.remove(&id)?;
        let taken = self.places.get_mut(place)?.take();
        self.free.push(place);
        taken
    }

    /// The file that gives its place, by the clock: the hand goes round
    /// the places, passes a file that is in a request's hands, and passes
    /// once a file used since it last came by, taking that mark from it
    /// (its second chance). The first file it comes to that is neither is
    /// the one, and the hand stays at its place, which the newcomer
    /// takes. Twice around at most; `None` when every file is in a
    /// request's hands.
    ///
    /// When the one the clock comes to has unsynced data, a file that the
    /// clock would not pass either (in no request's hands, not used
    /// since the hand last passed it) and has nothing unsynced goes in its
    /// place, which spares the newcomer a sync; the hand and the marks
    /// stay as they are. With none such, the file stays the table's and
    /// is handed to whoever asked, to be synced where it is
    /// ([`Leaving::Unsynced`]).
    fn victim(&mut self) -> Option<Leaving> {
        // Counted under the table's lock, which every lease is taken
        // under: one reference is the table's own.
        let idle = |file: &Arc<OpenFile>| Arc::strong_count(file) == 1;
        let unmarked = |file: &Arc<OpenFile>| !file.used.load(Ordering::Relaxed);
        let mut found = None;
        for _ in 0..self.places.len().saturating_mul(2) {
            if self.hand >= self.places.len() {
                self.hand = 0;
            }
            if let Some(Some(file)) = self.places.get(self.hand)
                && idle(file)
                && !file.used.swap(false, Ordering::Relaxed)
            {
                found = Some(file.id);
                break;
            }
            self.hand += 1;
        }
        let found = found?;
        let unsynced = |file: &&Arc<OpenFile>| file.unsynced();
        let unsynced = self.get(found).filter(unsynced).map(Arc::clone);
        let Some(unsynced) = unsynced else {
            return self.take(found).map(Leaving::Clean);
        };
        // One reference more now, the one just taken: it is not idle,
        // and has unsynced data besides.
        let spared = |file: &&Arc<OpenFile>| idle(file) && unmarked(file) && !file.unsynced();
        let clean = self.files().find(spared).map(|file| file.id);
        match clean {
            Some(clean) => self.take(clean).map(Leaving::Clean),
            None => Some(Leaving::Unsynced(unsynced)),
        }
    }
}

/// What became of a file just opened ([`OpenFiles::keep`]).
enum Kept {
    /// The file to use, whether it is kept, and one to close, if any.
    Settled(Arc<OpenFile>, bool, Option<Arc<OpenFile>>),
    /// Nothing yet: the file just opened, and the file whose place it
    /// wants, which has unsynced data and is still the table's.
    SyncFirst(Arc<OpenFile>, Arc<OpenFile>),
}

/// The open files of a server, all exports together: see the top of this
/// file.
pub(in crate::fsal::local) struct OpenFiles {
    table: Mutex<Table>,
    bound: usize,
    /// How many sweeps there have been: the clock a file's last use is
    /// read from, which costs a request one atomic read and one write.
    sweeps: AtomicU64,
}

impl OpenFiles {
    /// A table that keeps at most `bound` files open.
    pub(in crate::fsal::local) fn holding(bound: usize) -> Self {
        Self {
            table: Mutex::new(Table::default()),
            bound,
            sweeps: AtomicU64::new(0),
        }
    }

    /// A request takes `file`: marked for the clock, and for the sweep.
    fn used(&self, file: &OpenFile) {
        file.used.store(true, Ordering::Relaxed);
        self.kept_since_now(file);
    }

    /// `file` is used, or kept, as of this sweep.
    fn kept_since_now(&self, file: &OpenFile) {
        let now = self.sweeps.load(Ordering::Relaxed);
        file.last_used.store(now, Ordering::Relaxed);
    }

    /// The most files kept open: descriptors the connection budget counts
    /// as taken, whether or not they are open yet.
    pub(in crate::fsal::local) fn bound(&self) -> usize {
        self.bound
    }

    /// Never held across a system call: a lookup, an insert or a removal.
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The regular file `held` holds, open for `access`, for a request of
    /// `export`: the descriptor kept for it, or one opened now and kept.
    /// Anything but a regular file is refused before anything is opened,
    /// with the kind [`Requires::check`] gives (`IsADirectory`,
    /// `InvalidInput`): a FIFO opened would wait for its other end, a
    /// device would be acted on.
    ///
    /// Not kept, and closed with the request: a file with no name left, a
    /// file of an export that is removed, and a newcomer when every place
    /// is in a request's hands.
    pub(in crate::fsal::local) fn open(
        &self,
        held: &Pinned,
        access: Access,
        export: &Arc<Export>,
    ) -> io::Result<Lease> {
        Requires::RegularFile.check(ftype_of(held.meta().file_type()))?;
        let id = held.id();
        if held.meta().nlink() == 0 {
            // Its last name went outside the server, or between two
            // requests of it: let go of what is kept.
            self.discard(id);
            let unkept = OpenFile::opened(held, access, export)?;
            return Ok(Lease::of(Arc::new(unkept), false));
        }
        if let Some(kept) = self.kept(id, access) {
            return Ok(Lease::of(kept, true));
        }
        let mut opened = Arc::new(OpenFile::opened(held, access, export)?);
        let mut may_sync = true;
        loop {
            match self.keep(opened, access, may_sync) {
                Kept::Settled(file, kept, closing) => {
                    // Closed here, the table's lock let go; it has
                    // nothing unsynced.
                    drop(closing);
                    return Ok(Lease::of(file, kept));
                }
                // The file whose place is wanted has unsynced data: it is
                // synced where it is, in the table, where a COMMIT of it
                // finds this very descriptor and waits for this sync. So
                // a failure has changed the write verifier before any
                // other descriptor of the file can be synced and answer
                // the verifier of before. On this thread, which may wait
                // for a disk: one fsync of a file nobody used lately.
                Kept::SyncFirst(back, leaving) => {
                    if let Err(failed) = leaving.sync() {
                        error!(
                            "Unsynced data of {} could not be synced before its file gave \
                             its place ({failed}); the write verifier of its filesystem has \
                             changed",
                            leaving.id
                        );
                    }
                    drop(leaving);
                    opened = back;
                    // One sync for a place: if the file has been used or
                    // written to again by the time this comes back, the
                    // newcomer is not kept.
                    may_sync = false;
                }
            }
        }
    }

    /// The file kept for `id`, if it serves `access`.
    fn kept(&self, id: ObjectId, access: Access) -> Option<Arc<OpenFile>> {
        let table = self.table();
        let kept = table.get(id).filter(|file| file.serves(access))?;
        self.used(kept);
        Some(Arc::clone(kept))
    }

    /// Put `opened`, just opened for `access`, in the table: the file to
    /// use, whether it is kept, and one to close, if any. Another request
    /// may have opened the same file meanwhile: then its descriptor is the
    /// one to use, and `opened` the one to close.
    ///
    /// A file leaves the table for a newcomer only with nothing unsynced
    /// and in no request's hands, both seen under the table's lock, which
    /// every lease is taken under: nothing can be written through it
    /// after. When the one whose place is wanted has unsynced data and
    /// `may_sync`, nothing is changed and both come back, for the file to
    /// be synced first ([`Kept::SyncFirst`]).
    fn keep(&self, opened: Arc<OpenFile>, access: Access, may_sync: bool) -> Kept {
        let mut table = self.table();
        let kept = table.get(opened.id).map(|file| {
            file.serves(access).then(|| {
                self.used(file);
                Arc::clone(file)
            })
        });
        // The file the table has for the object is the one to use,
        // whichever export asks and whether or not that export is still
        // served: data goes in, and is synced, through one descriptor an
        // object. A late request of a removed export with a descriptor of
        // its own beside the table's could have its COMMIT answered from
        // a sync that was told nothing of what the table's lost.
        if let Some(Some(kept)) = kept {
            return Kept::Settled(kept, true, Some(opened));
        }
        // Asked under the lock `retire` sweeps under, after it has set
        // this: a file of a removed export is either swept or not kept.
        if opened.export.retired.load(Ordering::SeqCst) {
            return Kept::Settled(opened, false, None);
        }
        self.kept_since_now(&opened);
        match kept {
            // Kept for reading, and wanted for writing: `opened` takes its
            // place. What is open for reading has nothing unsynced.
            Some(_) => {
                let narrower = table.take(opened.id);
                table.insert(Arc::clone(&opened));
                Kept::Settled(opened, true, narrower)
            }
            None if table.kept() < self.bound => {
                table.insert(Arc::clone(&opened));
                Kept::Settled(opened, true, None)
            }
            None => match table.victim() {
                Some(Leaving::Clean(leaving)) => {
                    table.insert(Arc::clone(&opened));
                    Kept::Settled(opened, true, Some(leaving))
                }
                Some(Leaving::Unsynced(leaving)) if may_sync => Kept::SyncFirst(opened, leaving),
                Some(Leaving::Unsynced(_)) | None => Kept::Settled(opened, false, None),
            },
        }
    }

    /// The object `id` has no name left: its file is kept no longer, and
    /// is closed once the requests using it are done, without a sync of
    /// what was written to it and not synced: nobody can read it again,
    /// and writing it out would only keep its blocks taken for longer.
    pub(in crate::fsal::local) fn discard(&self, id: ObjectId) {
        let gone = self.table().take(id);
        if let Some(gone) = &gone {
            gone.discarded.store(true, Ordering::SeqCst);
        }
        drop(gone);
    }

    /// One sweep of the files kept, on a thread that may wait for a disk
    /// (the top of this file says what for, and at what cost). Of the
    /// files in no request's hands:
    ///
    /// - one with no name left is let go, unsynced;
    /// - one unused for [`UNUSED_SWEEPS`] sweeps is synced if it has
    ///   unsynced data, and then, if it is open for writing, closed;
    /// - one of an export that is removed is synced if it has unsynced
    ///   data, and closed, however lately it was used: what was in a
    ///   request's hands when the export went ([`retire`](Self::retire)).
    ///
    /// One file at a time is taken out of the table's lock, so a sweep
    /// keeps no place from being given up.
    pub(in crate::fsal::local) fn sweep(&self) {
        let now = self.sweeps.fetch_add(1, Ordering::Relaxed) + 1;
        let ids: Vec<ObjectId> = self.table().files().map(|file| file.id).collect();
        for id in ids {
            // Two references: the table's and this one. A third is a
            // request's.
            let Some(file) = self.table().get(id).map(Arc::clone) else {
                continue;
            };
            if Arc::strong_count(&file) > 2 {
                continue;
            }
            if file
                .file()
                .and_then(fs::File::metadata)
                .is_ok_and(|meta| meta.nlink() == 0)
            {
                self.discard(id);
                continue;
            }
            let last_used = file.last_used.load(Ordering::Relaxed);
            let retired = file.export.retired.load(Ordering::SeqCst);
            if !retired && now.saturating_sub(last_used) < UNUSED_SWEEPS {
                continue;
            }
            self.sync_and_close(file, last_used, Closing(retired));
        }
    }

    /// Sync `file`, which this holds beside the table, if it has unsynced
    /// data; then close it, if it is open for writing or `closing` says
    /// so whatever it is open for, unless a request took it meanwhile, or
    /// wrote to it. It is synced where it is, as the table's file, and
    /// leaves the table only with nothing unsynced
    /// ([`still_unused`]).
    fn sync_and_close(&self, file: Arc<OpenFile>, last_used: u64, closing: Closing) {
        let id = file.id;
        // Asked once. A write that comes after this is the next sync's,
        // and keeps the file from being closed below.
        if file.unsynced() {
            // Never on a thread that must not wait for a disk, which is
            // where an export with nothing to sync is removed
            // ([`retire`](Self::retire)): a file written to since is left
            // as it is, for the sweep.
            if !durable::may_wait() {
                return;
            }
            if let Err(failed) = file.sync() {
                error!(
                    "Unsynced data of {id} could not be synced before its file was closed \
                     ({failed}); the write verifier of its filesystem has changed"
                );
            }
        }
        if !file.writable && !closing.0 {
            return;
        }
        let mut table = self.table();
        let closed = if still_unused(&table, &file, last_used) {
            table.take(id)
        } else {
            None
        };
        drop(table);
        drop((closed, file));
    }

    /// Sync every file kept that has unsynced data, as the server shuts
    /// down: how many could not be synced. On a thread that may wait for a
    /// disk. Not what keeps a client's data: a server that starts again
    /// answers another write verifier, and its clients write again what
    /// they had not committed.
    pub(in crate::fsal::local) fn sync_all(&self) -> usize {
        let files: Vec<Arc<OpenFile>> = self.table().files().cloned().collect();
        let unsynced = files.iter().filter(|file| file.unsynced());
        let failed = unsynced.filter(|file| file.sync().is_err()).count();
        let_go(files);
        failed
    }

    /// `export` is removed: none of its files is kept from now on, and
    /// those kept are closed, each synced first, where it is, if it has
    /// unsynced data ([`sync_and_close`](Self::sync_and_close)), so that nothing of the
    /// server holds its filesystem once the requests it was serving are
    /// done. A file in a request's hands at this moment stays until the
    /// next sweep finds it in nobody's.
    ///
    /// The syncs can take as long as the device does: all of them are
    /// made on this thread when it may wait for a disk, and otherwise on
    /// one thread started for the export, which syncs and closes its
    /// files one after another. If none can be started, the sweep closes
    /// them. With nothing to sync the files are closed here, wherever
    /// this is.
    pub(in crate::fsal::local) fn retire(self: &Arc<Self>, export: &Arc<Export>) {
        export.retired.store(true, Ordering::SeqCst);
        let unsynced = |file: &Arc<OpenFile>| Arc::ptr_eq(&file.export, export) && file.unsynced();
        let any_unsynced = self.table().files().any(unsynced);
        if durable::may_wait() || !any_unsynced {
            return self.close_files_of(export);
        }
        let (files, of) = (Arc::clone(self), Arc::clone(export));
        let started = std::thread::Builder::new()
            .name("arcticwolf-sync".to_string())
            .spawn(move || durable::waiting(|| files.close_files_of(&of)));
        if let Err(refused) = started {
            error!(
                "No thread could be started to close the files of a removed export \
                 ({refused}): the next sweep closes them"
            );
        }
    }

    /// Sync and close the files kept for `export`, which is removed, one
    /// at a time: a second descriptor is never opened for any of them,
    /// and none is out of the table before it is synced.
    fn close_files_of(&self, export: &Arc<Export>) {
        let of_export = |file: &&Arc<OpenFile>| Arc::ptr_eq(&file.export, export);
        let ids: Vec<ObjectId> = {
            let table = self.table();
            table
                .files()
                .filter(of_export)
                .map(|file| file.id)
                .collect()
        };
        for id in ids {
            let Some(file) = self.table().get(id).filter(of_export).map(Arc::clone) else {
                continue;
            };
            let last_used = file.last_used.load(Ordering::Relaxed);
            self.sync_and_close(file, last_used, Closing(true));
        }
    }

    /// For tests: whether the file kept for `id` has unsynced data.
    #[cfg(test)]
    pub(in crate::fsal::local) fn unsynced(&self, id: ObjectId) -> Option<bool> {
        self.table().get(id).map(|file| file.unsynced())
    }

    /// For tests: how many files are kept.
    #[cfg(test)]
    pub(in crate::fsal::local) fn kept_now(&self) -> usize {
        self.table().kept()
    }
}

/// Whether a file is closed once synced whatever it is open for
/// ([`OpenFiles::sync_and_close`]): one of an export that is removed is.
struct Closing(bool);

/// Whether `file`, which the sweep holds and found unused since the
/// sweep `last_used`, can be closed: it is still the table's file for its
/// object, in no request's hands (two references: the table's and the
/// sweep's), has not been used since, and has nothing unsynced. Asked
/// under the table's lock, after the sweep's own sync of it, during which
/// a request may have taken it, written to it, or had it replaced.
fn still_unused(table: &Table, file: &Arc<OpenFile>, last_used: u64) -> bool {
    table
        .get(file.id)
        .is_some_and(|kept| Arc::ptr_eq(kept, file))
        && Arc::strong_count(file) == 2
        && file.last_used.load(Ordering::Relaxed) == last_used
        && !file.unsynced()
}

impl Drop for OpenFiles {
    /// The server's table goes, at the end of a test or of the process:
    /// what it keeps is let go as anywhere else.
    fn drop(&mut self) {
        let files: Vec<Arc<OpenFile>> = self.table().places.drain(..).flatten().collect();
        let_go(files);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::{Access, Export, Lease, OpenFiles};
    use crate::fsal::durable::record::{self, Identity};
    use crate::fsal::durable::{self, Canary, Event, How, WriteVerifier};
    use crate::fsal::local::handles::Pinned;
    use crate::fsal::{Durable, Requires, Stability, Written};

    /// An export of `dir` with its canary, whose verifier starts at 1.
    fn export_and_canary(dir: &Path) -> (Arc<Export>, Arc<Canary>) {
        let root = std::os::fd::OwnedFd::from(std::fs::File::open(dir).unwrap());
        let verifier = Arc::new(WriteVerifier::starting_at(1));
        let canary = Arc::new(Canary::in_dir(Arc::new(root), verifier));
        canary.make_now().unwrap();
        (Arc::new(Export::of(Arc::clone(&canary))), canary)
    }

    /// The identity of the file `name` of `dir`, as the record of syncs
    /// has it.
    fn identity(dir: &Path, name: &str) -> Identity {
        record::at(&dir.join(name))
    }

    /// What was done to the files `named` of `dir` since `mark`, as
    /// `(name, event)`.
    fn done_since(mark: usize, dir: &Path, named: &[&'static str]) -> Vec<(&'static str, Event)> {
        let ids: Vec<Identity> = named.iter().map(|name| identity(dir, name)).collect();
        record::since(mark, &ids)
            .into_iter()
            .map(|(id, event)| {
                (
                    named[ids.iter().position(|each| *each == id).unwrap()],
                    event,
                )
            })
            .collect()
    }

    /// The write verifier now, as a sync that works answers it.
    fn verifier_now(file: &Lease) -> [u8; 8] {
        Durable::committed(file.sync().unwrap()).bytes()
    }

    const SYNCED: Event = Event::Synced(How::Fsync);

    /// A write answered unsynced makes no sync, and carries the verifier
    /// as it was before the data went in: a sync that fails right after
    /// the data is in (and so may have lost it) changes the verifier, and
    /// the answer has the one from before, which no later sync answers.
    /// The file is unsynced until a sync, which a write asked to be
    /// stable makes after its data is in, answering the verifier after it.
    #[test]
    fn a_write_answered_unsynced_carries_the_verifier_from_before_it() {
        let dir = files(1);
        let (of, canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        let file = open(&table, dir.path(), "0", Access::Write, &of);
        let id = held(dir.path(), "0").id();
        assert_eq!(table.unsynced(id), Some(false));

        let mark = record::mark();
        let written = file.write_unsynced(b"unsynced", 0).unwrap();
        assert_eq!(
            (written.count(), written.committed()),
            (8, Stability::Unstable)
        );
        assert_eq!(written.verifier().bytes(), 1u64.to_be_bytes());
        assert_eq!(
            done_since(mark, dir.path(), &["0"]),
            [("0", Event::Changed)]
        );
        assert_eq!(table.unsynced(id), Some(true));

        // A sync fails once the next write's data is in.
        let (root, path) = (
            std::fs::File::open(dir.path()).unwrap(),
            dir.path().to_path_buf(),
        );
        let once = std::sync::atomic::AtomicBool::new(true);
        of.after_each_write(move || {
            if once.swap(false, std::sync::atomic::Ordering::SeqCst) {
                let _failing = record::fail_syncs_of(record::at(&path));
                assert!(canary.fsync(&root).is_err());
            }
        });
        let written = file.write_unsynced(b"lost?", 0).unwrap();
        assert_eq!(
            written.verifier().bytes(),
            1u64.to_be_bytes(),
            "from before"
        );
        assert_eq!(verifier_now(&file), 2u64.to_be_bytes());
        assert_eq!(table.unsynced(id), Some(false));

        let mark = record::mark();
        let (count, synced) = file.write_synced(b"stable", 0).unwrap();
        let after = file.attributes().unwrap();
        assert_eq!((after.size, written.after().size), (8, 8));
        let written = Written::synced(count as u32, after, synced.unwrap());
        assert_eq!(
            (written.count(), written.committed()),
            (6, Stability::FileSync)
        );
        assert_eq!(written.verifier().bytes(), 2u64.to_be_bytes());
        assert_eq!(
            done_since(mark, dir.path(), &["0"]),
            [("0", Event::Changed), ("0", SYNCED)]
        );
        assert_eq!(table.unsynced(id), Some(false));
    }

    /// A descriptor that data went through unsynced is synced before it is
    /// closed, whoever lets go of it last, and a sync that fails then
    /// changes the write verifier: here a descriptor that was not kept
    /// (every place in use), closed with its request, on a thread that
    /// may wait for a disk, as the blocking pool's are.
    #[test]
    fn a_descriptor_with_unsynced_data_is_synced_before_it_is_closed() {
        let dir = files(3);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(1);
        durable::waiting(|| {
            let in_use = open(&table, dir.path(), "0", Access::Write, &of);
            let before = verifier_now(&in_use);
            for (name, fails) in [("1", false), ("2", true)] {
                let unkept = open(&table, dir.path(), name, Access::Write, &of);
                assert!(!unkept.kept());
                let mark = record::mark();
                unkept.write_unsynced(b"unsynced", 0).unwrap();
                let failing = fails.then(|| record::fail_syncs_of(identity(dir.path(), name)));
                drop(unkept);
                let expected: &[(&str, Event)] = if fails {
                    &[("2", Event::Changed)]
                } else {
                    &[("1", Event::Changed), ("1", SYNCED)]
                };
                assert_eq!(done_since(mark, dir.path(), &["1", "2"]), expected);
                drop(failing);
                assert_eq!(verifier_now(&in_use) != before, fails, "{name}");
            }
        });
    }

    /// Where the last reference to a file with unsynced data is dropped
    /// on a thread that must not wait for a disk (one that runs a
    /// runtime's tasks, here; the sync functions fail a test that syncs
    /// on one), the sync is made all the same, on a thread of its own.
    #[tokio::test]
    async fn unsynced_data_let_go_on_a_runtime_thread_is_synced_on_another() {
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        let mark = record::mark();
        for name in ["0", "1"] {
            let file = table
                .open(&held(dir.path(), name), Access::Write, &of)
                .unwrap();
            file.write_unsynced(b"unsynced", 0).unwrap();
            assert!(file.kept());
            // Still the table's: nothing to sync yet.
            drop(file);
        }
        assert!(!durable::may_wait());
        drop(table);
        let synced = || {
            done_since(mark, dir.path(), &["0", "1"])
                .iter()
                .filter(|(_, event)| *event == SYNCED)
                .count()
        };
        let waited = std::time::Instant::now();
        while synced() < 2 && waited.elapsed() < std::time::Duration::from_secs(20) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(synced(), 2, "both, by the thread started for them");
        // One thread for all the table kept, and not this one.
        let ids = [identity(dir.path(), "0"), identity(dir.path(), "1")];
        let threads = record::synced_on(mark, &ids);
        assert_eq!(threads.len(), 2);
        assert_eq!(threads[0], threads[1]);
        assert_ne!(threads[0], std::thread::current().id());
    }

    /// A table that goes on a thread that may wait for a disk has its
    /// unsynced files synced there, and no thread started for them.
    #[test]
    fn unsynced_data_let_go_on_a_thread_that_may_wait_is_synced_there() {
        let dir = files(1);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        let mark = record::mark();
        durable::waiting(|| {
            let file = open(&table, dir.path(), "0", Access::Write, &of);
            file.write_unsynced(b"unsynced", 0).unwrap();
            drop(file);
            drop(table);
        });
        let threads = record::synced_on(mark, &[identity(dir.path(), "0")]);
        assert_eq!(threads, [std::thread::current().id()]);
    }

    /// A descriptor of a request's own (no place in the table for it) that
    /// is let go on a thread that runs a runtime's tasks, with unsynced
    /// data, is synced on a thread started for it: by itself, with no
    /// table to see to it.
    #[tokio::test]
    async fn an_unkept_descriptor_let_go_on_a_runtime_thread_is_synced_on_another() {
        let dir = files(1);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(0);
        let mark = record::mark();
        let unkept = table
            .open(&held(dir.path(), "0"), Access::Write, &of)
            .unwrap();
        assert!(!unkept.kept());
        unkept.write_unsynced(b"unsynced", 0).unwrap();
        drop(unkept);
        let id = [identity(dir.path(), "0")];
        let waited = std::time::Instant::now();
        while record::synced_on(mark, &id).is_empty()
            && waited.elapsed() < std::time::Duration::from_secs(20)
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let threads = record::synced_on(mark, &id);
        assert_eq!(threads.len(), 1);
        assert_ne!(threads[0], std::thread::current().id());
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A file that is kept is used as it is: a request of it opens
    /// nothing. With no descriptor left to open, a file kept is served,
    /// and one that is not kept cannot be.
    fn a_file_kept_is_served_without_a_descriptor_of_its_own(_alone) {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let dir = files(2);
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        drop(open(&table, dir.path(), "0", Access::Write, &of));
        let (kept, other) = (held(dir.path(), "0"), held(dir.path(), "1"));
        // The limit is the lowest number no descriptor has: none can be
        // opened from here on.
        // SAFETY: F_GETFD only asks whether a descriptor is open.
        let is_open = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
        let lowest_free = (0..).find(|fd| !is_open(*fd)).unwrap();
        let was = getrlimit(Resource::Nofile);
        let none_left = Rlimit {
            current: Some(lowest_free as u64),
            maximum: was.maximum,
        };
        setrlimit(Resource::Nofile, none_left).unwrap();
        let served = table.open(&kept, Access::Read, &of).map(|file| text(&file));
        let refused = table.open(&other, Access::Read, &of).map(|_| ());
        setrlimit(Resource::Nofile, was).unwrap();
        assert_eq!(served.unwrap(), "0");
        assert_eq!(
            refused.err().and_then(|error| error.raw_os_error()),
            Some(libc::EMFILE)
        );
    }
    }

    /// The sweep closes a file only if nothing happened to it while the
    /// sweep looked away to sync it: not one a request has taken, nor one
    /// used since, nor one written to since, nor one that is no longer the
    /// table's file for its object.
    #[test]
    fn the_sweep_closes_only_what_is_still_unused() {
        use super::still_unused;
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        // As the sweep holds a file: one reference beside the table's.
        let swept =
            |name: &str| Arc::clone(&open(&table, dir.path(), name, Access::Write, &of).file);
        let last_used =
            |file: &Arc<super::OpenFile>| file.last_used.load(std::sync::atomic::Ordering::Relaxed);
        let file = swept("0");
        let seen = last_used(&file);
        assert!(still_unused(&table.table(), &file, seen));

        let in_a_requests_hands = Arc::clone(&file);
        assert!(!still_unused(&table.table(), &file, seen));
        drop(in_a_requests_hands);
        assert!(still_unused(&table.table(), &file, seen));

        // Used during a later sweep than the one it was seen at.
        table.sweep();
        drop(open(&table, dir.path(), "0", Access::Read, &of));
        assert_ne!(last_used(&file), seen);
        assert!(!still_unused(&table.table(), &file, seen));
        let seen = last_used(&file);
        assert!(still_unused(&table.table(), &file, seen));

        durable::waiting(|| {
            file.write_unsynced(b"unsynced", 0).unwrap();
            assert!(!still_unused(&table.table(), &file, seen));
            assert!(file.sync().is_ok());
            assert!(still_unused(&table.table(), &file, seen));

            // No longer the table's: let go of, and another file's place.
            table.discard(file.id);
            assert!(!still_unused(&table.table(), &file, seen));
            let other = swept("1");
            assert!(!still_unused(&table.table(), &file, seen));
            assert!(still_unused(&table.table(), &other, last_used(&other)));
        });
    }

    /// At the bound, when the file the clock comes to has unsynced data,
    /// one with nothing unsynced gives its place before it, which spares
    /// a sync: but not one used since the hand last passed, nor one in a
    /// request's hands. With none to spare it, the file the clock came to
    /// is synced where it is, then gives its place, and the newcomer's
    /// write is answered unsynced like the others.
    #[test]
    fn a_full_table_of_unsynced_files_still_takes_a_newcomer() {
        let dir = files(7);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(2);
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        durable::waiting(|| {
            let mark = record::mark();
            let unsynced = |name: &str| {
                let file = open(&table, dir.path(), name, Access::Write, &of);
                assert!(file.kept(), "{name}");
                let written = file.write_unsynced(b"unsynced", 0).unwrap();
                assert_eq!(written.committed(), Stability::Unstable, "{name}");
            };
            let events = |from: usize| {
                let all = ["0", "1", "2", "3", "4", "5", "6"];
                done_since(mark, dir.path(), &all).split_off(from)
            };
            unsynced("0");
            drop(open(&table, dir.path(), "1", Access::Read, &of));
            // The clock comes to "0", the older: "1" has nothing unsynced
            // and goes in its place, with no sync.
            unsynced("2");
            assert!(kept("0") && kept("2") && !kept("1"));
            assert_eq!(events(0), [("0", Event::Changed), ("2", Event::Changed)]);
            // Both unsynced: the one the clock comes to is synced, and
            // leaves.
            unsynced("3");
            assert!(kept("2") && kept("3") && !kept("0"));
            assert_eq!(events(2), [("0", SYNCED), ("3", Event::Changed)]);
            // "3" is synced as a COMMIT would, and used since the hand
            // passed: it is not what spares "2" its sync.
            let three = open(&table, dir.path(), "3", Access::Read, &of);
            assert!(three.sync().is_ok());
            drop(three);
            unsynced("4");
            assert!(kept("3") && kept("4") && !kept("2"));
            assert_eq!(
                events(4),
                [("3", SYNCED), ("2", SYNCED), ("4", Event::Changed)]
            );
            // Nor is a file in a request's hands, with nothing unsynced
            // and not used since: "5" takes the place of "3", then "4"
            // is the one the clock comes to.
            let in_hand = open(&table, dir.path(), "5", Access::Read, &of);
            assert!(kept("4") && kept("5") && !kept("3"));
            unsynced("6");
            assert!(kept("5") && kept("6") && !kept("4"));
            assert_eq!(events(7), [("4", SYNCED), ("6", Event::Changed)]);
            drop(in_hand);
        });
    }

    /// When every file kept has unsynced data they give their places in
    /// the order they came, each synced before it leaves: the clock's
    /// hand goes on from where it stopped, and a newcomer is the last it
    /// comes to.
    #[test]
    fn files_with_unsynced_data_give_their_places_in_the_order_they_came() {
        let names = ["0", "1", "2", "3", "4", "5", "6", "7"];
        let dir = files(8);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(3);
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        durable::waiting(|| {
            let mark = record::mark();
            let mut expected = Vec::new();
            for (at, name) in names.into_iter().enumerate() {
                let file = open(&table, dir.path(), name, Access::Write, &of);
                file.write_unsynced(b"u", 0).unwrap();
                drop(file);
                let now: Vec<&str> = names.into_iter().filter(|name| kept(name)).collect();
                let first = at.saturating_sub(2);
                assert_eq!(now, names[first..=at], "after {name}");
                if let Some(gone) = at.checked_sub(3) {
                    expected.push((names[gone], SYNCED));
                }
                expected.push((name, Event::Changed));
            }
            assert_eq!(done_since(mark, dir.path(), &names), expected);
        });
    }

    /// A write that goes in while its file is being synced leaves the
    /// file unsynced: the sync covers the writes that had returned when
    /// it began, and no more.
    #[test]
    fn a_write_made_during_a_sync_leaves_the_file_unsynced() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = files(1);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        let id = held(dir.path(), "0").id();
        durable::waiting(|| {
            let file = open(&table, dir.path(), "0", Access::Write, &of);
            file.write_unsynced(b"before", 0).unwrap();
            let (again, once) = (Arc::clone(&file.file), AtomicBool::new(true));
            of.in_each_sync(move || {
                if once.swap(false, Ordering::SeqCst) {
                    again.write_unsynced(b"during", 0).unwrap();
                }
            });
            assert!(file.sync().is_ok());
            assert_eq!(table.unsynced(id), Some(true));
            assert!(file.sync().is_ok());
            assert_eq!(table.unsynced(id), Some(false));
            of.in_each_sync(|| {});
        });
    }

    /// A file that gives its place is synced where it is, in the table:
    /// when that sync fails, a COMMIT of the file finds the same
    /// descriptor and waits, and answers the verifier as the failure
    /// changed it. Taken out first, the file would be opened again by the
    /// COMMIT, whose sync of the new descriptor answers 0 (the kernel has
    /// told the old one), and could answer the verifier of before: the
    /// failure is held here between its `fsync` and the change it makes.
    #[test]
    fn a_commit_waits_for_the_sync_of_a_file_that_gives_its_place() {
        use std::sync::mpsc;
        let dir = files(2);
        let (of, canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(1));
        let written = durable::waiting(|| {
            let file = open(&table, dir.path(), "0", Access::Write, &of);
            file.write_unsynced(b"unsynced", 0).unwrap()
        });
        let (told, was_told) = mpsc::channel::<()>();
        let (go_on, gone_on) = mpsc::channel::<()>();
        canary.before_the_next_change(move || {
            told.send(()).unwrap();
            gone_on.recv().unwrap();
        });
        let failing = record::fail_syncs_of(identity(dir.path(), "0"));
        let (files, export, path) = (Arc::clone(&table), Arc::clone(&of), dir.path().to_owned());
        let newcomer = std::thread::spawn(move || {
            durable::waiting(|| open(&files, &path, "1", Access::Write, &export).kept())
        });
        // (Not for ever: with no sync made, nobody would tell.)
        let a_while = std::time::Duration::from_secs(20);
        was_told
            .recv_timeout(a_while)
            .expect("the file is synced before it gives its place");
        // The kernel tells a descriptor once: a sync of the file answers
        // 0 from here on.
        drop(failing);
        let (answered, was_answered) = mpsc::channel::<()>();
        let (files, export, path) = (Arc::clone(&table), Arc::clone(&of), dir.path().to_owned());
        let commit = std::thread::spawn(move || {
            let verifier = durable::waiting(|| {
                let file = open(&files, &path, "0", Access::Read, &export);
                verifier_now(&file)
            });
            answered.send(()).unwrap();
            verifier
        });
        let waited = was_answered.recv_timeout(std::time::Duration::from_millis(300));
        assert!(waited.is_err(), "answered before the verifier changed");
        go_on.send(()).unwrap();
        let committed = commit.join().unwrap();
        assert_ne!(committed, written.verifier().bytes());
        assert_eq!(committed, 2u64.to_be_bytes());
        // (Whether the newcomer has the place by now depends on which was
        // done first, the COMMIT or the newcomer's second look.)
        newcomer.join().unwrap();
    }

    /// One sync for a place: a file that is used and written to again
    /// while it is synced to give its place keeps it, and the newcomer has
    /// a descriptor of its own.
    #[test]
    fn a_file_written_to_while_it_is_synced_keeps_its_place() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(1));
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        durable::waiting(|| {
            let file = open(&table, dir.path(), "0", Access::Write, &of);
            file.write_unsynced(b"unsynced", 0).unwrap();
            drop(file);
            let (files, export, path) =
                (Arc::clone(&table), Arc::clone(&of), dir.path().to_owned());
            let once = AtomicBool::new(true);
            of.in_each_sync(move || {
                if once.swap(false, Ordering::SeqCst) {
                    let file = open(&files, &path, "0", Access::Write, &export);
                    file.write_unsynced(b"again", 0).unwrap();
                }
            });
            let mark = record::mark();
            let newcomer = open(&table, dir.path(), "1", Access::Write, &of);
            of.in_each_sync(|| {});
            assert!(!newcomer.kept());
            assert!(kept("0") && !kept("1"));
            assert_eq!(
                done_since(mark, dir.path(), &["0", "1"]),
                [("0", SYNCED), ("0", Event::Changed)]
            );
        });
    }

    /// The files of an export that is removed from a thread that must
    /// not wait for a disk are synced and closed on one thread started
    /// for the export, however many they are.
    #[tokio::test]
    async fn the_files_of_a_removed_export_are_synced_on_one_thread() {
        let names: Vec<String> = (0..16).map(|name| name.to_string()).collect();
        let dir = files(names.len());
        let (of, _canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(32));
        let mark = record::mark();
        let ids: Vec<Identity> = names
            .iter()
            .map(|name| identity(dir.path(), name))
            .collect();
        durable::waiting(|| {
            for name in &names {
                let file = open(&table, dir.path(), name, Access::Write, &of);
                file.write_unsynced(b"unsynced", 0).unwrap();
            }
        });
        assert!(!durable::may_wait());
        table.retire(&of);
        let waited = std::time::Instant::now();
        while table.kept_now() > 0 && waited.elapsed() < std::time::Duration::from_secs(20) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(table.kept_now(), 0);
        let threads = record::synced_on(mark, &ids);
        assert_eq!(threads.len(), names.len(), "each file synced");
        assert!(threads.iter().all(|thread| *thread == threads[0]));
        assert_ne!(threads[0], std::thread::current().id());
    }

    /// With nothing to sync, the files of a removed export are closed
    /// where the export is removed, a thread that runs a runtime's tasks
    /// or not; and no sync is ever made there: a file written to since
    /// the export was found to have nothing unsynced is left to the sweep.
    #[tokio::test]
    async fn the_files_of_a_removed_export_are_closed_in_place_when_none_is_unsynced() {
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(8));
        let mark = record::mark();
        durable::waiting(|| {
            drop(open(&table, dir.path(), "0", Access::Write, &of));
            drop(open(&table, dir.path(), "1", Access::Read, &of));
        });
        table.retire(&of);
        assert_eq!(table.kept_now(), 0);

        let (late, _canary) = export_and_canary(dir.path());
        durable::waiting(|| {
            let file = open(&table, dir.path(), "0", Access::Write, &late);
            file.write_unsynced(b"unsynced", 0).unwrap();
            drop(open(&table, dir.path(), "1", Access::Read, &late));
        });
        table.close_files_of(&late);
        assert_eq!(table.kept_now(), 1, "the one with unsynced data stays");
        assert_eq!(
            done_since(mark, dir.path(), &["0", "1"]),
            [("0", Event::Changed)]
        );
        durable::waiting(|| table.close_files_of(&late));
        assert_eq!(table.kept_now(), 0);
    }

    /// A file of a removed export that is in a request's hands when the
    /// export goes is synced then, and stays the table's: what the request
    /// still writes through it is synced by the next sweep, which closes
    /// the file however lately it was used, with the others of its export.
    #[test]
    fn a_file_in_use_when_its_export_is_removed_is_closed_by_the_sweep() {
        let dir = files(3);
        let (removed, _its_canary) = export_and_canary(dir.path());
        let (served, _canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(8));
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        durable::waiting(|| {
            let mark = record::mark();
            let in_hand = open(&table, dir.path(), "0", Access::Write, &removed);
            in_hand.write_unsynced(b"unsynced", 0).unwrap();
            drop(open(&table, dir.path(), "1", Access::Read, &removed));
            drop(open(&table, dir.path(), "2", Access::Read, &served));
            table.retire(&removed);
            assert!(kept("0") && !kept("1") && kept("2"));
            in_hand.write_unsynced(b"once more", 0).unwrap();
            table.sweep();
            assert!(kept("0"), "in a request's hands");
            drop(in_hand);
            table.sweep();
            assert!(!kept("0") && kept("2"));
            assert_eq!(
                done_since(mark, dir.path(), &["0", "1", "2"]),
                [
                    ("0", Event::Changed),
                    ("0", SYNCED),
                    ("0", Event::Changed),
                    ("0", SYNCED)
                ]
            );
        });
    }

    /// What was written unsynced to a file that then lost its last name is
    /// not synced when its descriptor is closed: nobody can read it. Nor
    /// is a file whose last name went with nobody telling.
    #[test]
    fn unsynced_data_of_a_file_with_no_name_left_is_not_synced() {
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(4);
        durable::waiting(|| {
            let ids = [identity(dir.path(), "0"), identity(dir.path(), "1")];
            let mark = record::mark();
            for name in ["0", "1"] {
                let file = open(&table, dir.path(), name, Access::Write, &of);
                file.write_unsynced(b"unsynced", 0).unwrap();
            }
            let told = held(dir.path(), "0").id();
            std::fs::remove_file(dir.path().join("0")).unwrap();
            table.discard(told);
            std::fs::remove_file(dir.path().join("1")).unwrap();
            drop(table);
            let events: Vec<Event> = record::since(mark, &ids).into_iter().map(|e| e.1).collect();
            assert_eq!(events, [Event::Changed, Event::Changed]);
        });
    }

    /// What nobody commits is synced by the sweep once it has gone unused
    /// for `UNUSED_SWEEPS` sweeps, and no sooner; the verifier stays as it
    /// is when the sync works, and changes when it fails. A file open for
    /// writing and unused that long is closed, one open for reading
    /// stays, and one a request has in its hands is left alone.
    #[test]
    fn the_sweep_syncs_and_closes_what_nobody_uses_any_more() {
        use super::UNUSED_SWEEPS;
        let dir = files(5);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(8);
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        let unsynced = |name: &str| table.unsynced(held(dir.path(), name).id());
        durable::waiting(|| {
            let mark = record::mark();
            let synced = |named: &[&'static str]| -> Vec<&str> {
                let events = done_since(mark, dir.path(), named).into_iter();
                let synced = events.filter(|(_, event)| *event == SYNCED);
                synced.map(|(name, _)| name).collect()
            };
            // Unsynced; unsynced and its sync to fail; written and synced;
            // read; and unsynced in a request's hands.
            let before = {
                let file = open(&table, dir.path(), "0", Access::Write, &of);
                file.write_unsynced(b"unsynced", 0).unwrap();
                file.write_unsynced(b"unsynced", 0).unwrap().verifier()
            };
            open(&table, dir.path(), "1", Access::Write, &of)
                .write_unsynced(b"unsynced", 0)
                .unwrap();
            drop(open(&table, dir.path(), "2", Access::Write, &of));
            drop(open(&table, dir.path(), "3", Access::Read, &of));
            let in_hand = open(&table, dir.path(), "4", Access::Write, &of);
            in_hand.write_unsynced(b"unsynced", 0).unwrap();

            for _ in 1..UNUSED_SWEEPS {
                table.sweep();
            }
            assert_eq!(table.kept_now(), 5, "not yet");
            assert_eq!((unsynced("0"), unsynced("1")), (Some(true), Some(true)));
            assert!(synced(&["0", "1", "2", "3", "4"]).is_empty());
            // Used again: its time starts again.
            drop(open(&table, dir.path(), "2", Access::Read, &of));

            let failing = record::fail_syncs_of(identity(dir.path(), "1"));
            table.sweep();
            drop(failing);
            assert_eq!(synced(&["0", "1", "2", "3", "4"]), ["0"]);
            assert!(!kept("0") && !kept("1"), "written, unused: closed");
            assert!(kept("2") && kept("3") && kept("4"));
            assert_eq!(unsynced("4"), Some(true), "in a request's hands");
            let after = in_hand.write_unsynced(b"unsynced", 0).unwrap().verifier();
            assert_ne!(after, before, "a sync failed: the verifier changed");
            assert_eq!(after.bytes(), 2u64.to_be_bytes(), "once: only that sync");

            for _ in 0..UNUSED_SWEEPS {
                table.sweep();
            }
            assert!(!kept("2"), "written, unused since: closed");
            assert!(kept("3"), "open for reading: stays");
            assert_eq!(unsynced("4"), Some(true));
            drop(in_hand);
            for _ in 0..UNUSED_SWEEPS + 1 {
                table.sweep();
            }
            assert_eq!(synced(&["0", "1", "2", "3", "4"]), ["0", "4"]);
            assert!(!kept("4") && kept("3"));
            assert_eq!(table.kept_now(), 1);
        });
    }

    /// A file whose last name went outside the server is let go at the
    /// next sweep, however lately it was used, and what was unsynced of
    /// it is not written out.
    #[test]
    fn the_sweep_lets_go_of_a_file_with_no_name_left() {
        let dir = files(2);
        let (of, _canary) = export_and_canary(dir.path());
        let table = OpenFiles::holding(8);
        durable::waiting(|| {
            let id = identity(dir.path(), "0");
            let mark = record::mark();
            open(&table, dir.path(), "0", Access::Write, &of)
                .write_unsynced(b"unsynced", 0)
                .unwrap();
            drop(open(&table, dir.path(), "1", Access::Read, &of));
            std::fs::remove_file(dir.path().join("0")).unwrap();
            table.sweep();
            assert_eq!(table.kept_now(), 1);
            let events: Vec<Event> = record::since(mark, &[id])
                .into_iter()
                .map(|e| e.1)
                .collect();
            assert_eq!(events, [Event::Changed]);
        });
    }

    /// Shutting down, and removing an export, sync what is unsynced: all
    /// of it, saying how many files could not be.
    #[test]
    fn what_is_unsynced_is_synced_at_shutdown_and_when_an_export_goes() {
        let dir = files(4);
        let (of, _canary) = export_and_canary(dir.path());
        let (leaving, _its_canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(8));
        durable::waiting(|| {
            let mark = record::mark();
            for (name, export) in [("0", &of), ("1", &of), ("2", &leaving), ("3", &of)] {
                let file = open(&table, dir.path(), name, Access::Write, export);
                if name != "3" {
                    file.write_unsynced(b"unsynced", 0).unwrap();
                }
            }
            table.retire(&leaving);
            let synced = |named: &[&'static str]| -> Vec<&str> {
                let events = done_since(mark, dir.path(), named).into_iter();
                let synced = events.filter(|(_, event)| *event == SYNCED);
                synced.map(|(name, _)| name).collect()
            };
            assert_eq!(synced(&["0", "1", "2", "3"]), ["2"]);
            assert_eq!(table.kept_now(), 3);

            let failing = record::fail_syncs_of(identity(dir.path(), "1"));
            assert_eq!(table.sync_all(), 1, "the one whose sync fails");
            drop(failing);
            assert_eq!(synced(&["0", "1", "3"]), ["0"], "and nothing clean");
            assert_eq!(table.sync_all(), 0, "nothing left unsynced");
            assert_eq!(synced(&["0", "1", "3"]), ["0"]);
        });
    }

    /// An export of `dir`, as the table knows one.
    fn export(dir: &Path) -> Arc<Export> {
        let root = std::os::fd::OwnedFd::from(std::fs::File::open(dir).unwrap());
        let verifier = Arc::new(WriteVerifier::starting_at(1));
        let canary = Canary::in_dir(Arc::new(root), verifier);
        // Made now, as an export's is: not by a test's first sync, which
        // would count its descriptor.
        canary.make_now().unwrap();
        Arc::new(Export::of(Arc::new(canary)))
    }

    /// A directory of files `0` to `count - 1`, each holding its name.
    fn files(count: usize) -> TempDir {
        let dir = TempDir::new().unwrap();
        for name in 0..count {
            std::fs::write(dir.path().join(name.to_string()), name.to_string()).unwrap();
        }
        dir
    }

    fn held(dir: &Path, name: &str) -> Pinned {
        Pinned::open_for_test(&dir.join(name), Requires::Any).unwrap()
    }

    fn open(table: &OpenFiles, dir: &Path, name: &str, access: Access, of: &Arc<Export>) -> Lease {
        table.open(&held(dir, name), access, of).unwrap()
    }

    /// What `lease` reads from the start of its file.
    fn text(lease: &Lease) -> String {
        let mut buffer = Vec::new();
        lease.read_into(&mut buffer, 16, 0).unwrap();
        String::from_utf8_lossy(&buffer).into_owned()
    }

    fn descriptors() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    /// One descriptor for an object, whatever name or handle it is
    /// reached by, and through a rename: the second request, the request
    /// by a second name and the one after a rename all get the descriptor
    /// the first opened.
    #[test]
    fn an_object_has_one_descriptor_whatever_it_is_reached_by() {
        let dir = files(1);
        let (table, of) = (OpenFiles::holding(8), export(dir.path()));
        let first = open(&table, dir.path(), "0", Access::Read, &of);
        std::fs::hard_link(dir.path().join("0"), dir.path().join("second")).unwrap();
        let by_second_name = open(&table, dir.path(), "second", Access::Read, &of);
        std::fs::rename(dir.path().join("0"), dir.path().join("moved")).unwrap();
        let after_rename = open(&table, dir.path(), "moved", Access::Read, &of);
        assert!(Arc::ptr_eq(&first.file, &by_second_name.file));
        assert!(Arc::ptr_eq(&first.file, &after_rename.file));
        assert_eq!(table.kept_now(), 1);
        assert_eq!(text(&after_rename), "0");
    }

    /// A read is put after what the buffer holds, and is never longer
    /// than was asked for, however much room the buffer has; one of no
    /// bytes, or from the end of the file, adds nothing.
    #[test]
    fn a_read_goes_after_what_the_buffer_holds_and_is_no_longer_than_asked() {
        let dir = files(1);
        std::fs::write(dir.path().join("0"), b"0123456789").unwrap();
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        let file = open(&table, dir.path(), "0", Access::Read, &of);
        // More room than the read is to fill: the room stays the
        // buffer's, for what its owner puts after.
        let mut into = Vec::with_capacity(64);
        into.extend_from_slice(b"held:");
        assert_eq!(file.read_into(&mut into, 4, 2).unwrap(), 4);
        assert_eq!(into, b"held:2345");
        assert_eq!(into.capacity(), 64);
        assert_eq!(file.read_into(&mut into, 0, 0).unwrap(), 0);
        assert_eq!(file.read_into(&mut into, 8, 8).unwrap(), 2);
        assert_eq!(into, b"held:234589");
        let mut none = Vec::new();
        assert_eq!(file.read_into(&mut none, 0, 0).unwrap(), 0);
        assert_eq!(file.read_into(&mut none, 4, 10).unwrap(), 0);
        assert!(none.is_empty());
    }

    /// Never more files kept than the bound, however many are opened; at
    /// the bound the file that gives its place is the first the clock's
    /// hand comes to that has not been used since the hand last passed
    /// it, and never one in a request's hands.
    #[test]
    fn at_the_bound_a_file_not_used_lately_gives_its_place() {
        let dir = files(8);
        let (table, of) = (OpenFiles::holding(3), export(dir.path()));
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        let now = || -> Vec<&str> {
            let names = ["0", "1", "2", "3", "4", "5", "6", "7"];
            names.into_iter().filter(|name| kept(name)).collect()
        };
        for name in ["0", "1", "2"] {
            assert_eq!(
                text(&open(&table, dir.path(), name, Access::Read, &of)),
                name
            );
        }
        // "0" is used again: the hand passes it once, taking its mark,
        // and "1" is the first it comes to after.
        drop(open(&table, dir.path(), "0", Access::Read, &of));
        drop(open(&table, dir.path(), "3", Access::Read, &of));
        assert_eq!(now(), ["0", "2", "3"]);
        // "2", the next, is in a request's hands: the hand passes it and
        // comes round to "0", whose mark it took.
        let in_hand = open(&table, dir.path(), "2", Access::Read, &of);
        drop(open(&table, dir.path(), "4", Access::Read, &of));
        assert_eq!(now(), ["2", "3", "4"]);
        // The hand goes on from where it stopped, and a newcomer is the
        // last it comes to: "3", then "4", never "2".
        drop(open(&table, dir.path(), "5", Access::Read, &of));
        assert_eq!(now(), ["2", "4", "5"]);
        drop(open(&table, dir.path(), "6", Access::Read, &of));
        assert_eq!(now(), ["2", "5", "6"]);
        for name in ["7", "0", "1", "7", "0"] {
            assert_eq!(
                text(&open(&table, dir.path(), name, Access::Read, &of)),
                name
            );
            assert_eq!(table.kept_now(), 3);
            assert!(kept("2"), "in a request's hands");
        }
        drop(in_hand);
    }

    /// The files kept give their places in the order they came, when
    /// none is used again: a place given up is the newcomer's, and the
    /// hand goes on to the next.
    #[test]
    fn files_give_their_places_in_the_order_they_came() {
        let names = ["0", "1", "2", "3", "4", "5", "6", "7"];
        let dir = files(8);
        let (table, of) = (OpenFiles::holding(3), export(dir.path()));
        let kept = |name: &str| table.table().get(held(dir.path(), name).id()).is_some();
        for (at, name) in names.into_iter().enumerate() {
            drop(open(&table, dir.path(), name, Access::Read, &of));
            let now: Vec<&str> = names.into_iter().filter(|name| kept(name)).collect();
            assert_eq!(now, names[at.saturating_sub(2)..=at], "after {name}");
        }
    }

    /// The syncs of one descriptor wait for each other: the second does
    /// not start while the first is between its `fsync` and its answer.
    #[test]
    fn the_syncs_of_one_descriptor_wait_for_each_other() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Mutex, mpsc};
        let dir = files(1);
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        let file = Arc::clone(&open(&table, dir.path(), "0", Access::Write, &of).file);
        let (inside, is_inside) = mpsc::channel::<()>();
        let (go_on, gone_on) = mpsc::channel::<()>();
        let (gone_on, first) = (Mutex::new(gone_on), AtomicBool::new(true));
        of.in_each_sync(move || {
            if first.swap(false, Ordering::SeqCst) {
                inside.send(()).unwrap();
                gone_on.lock().unwrap().recv().unwrap();
            }
        });
        let sync = |file: Arc<super::OpenFile>, done: mpsc::Sender<()>| {
            std::thread::spawn(move || {
                let synced = file.sync().is_ok();
                done.send(()).unwrap();
                synced
            })
        };
        let (done, is_done) = mpsc::channel::<()>();
        let one = sync(Arc::clone(&file), done.clone());
        let a_while = std::time::Duration::from_secs(20);
        is_inside.recv_timeout(a_while).expect("a sync was made");
        let two = sync(Arc::clone(&file), done);
        let waited = is_done.recv_timeout(std::time::Duration::from_millis(300));
        assert!(waited.is_err(), "a second sync while the first is not done");
        go_on.send(()).unwrap();
        assert!(one.join().unwrap() && two.join().unwrap());
        of.in_each_sync(|| {});
    }

    /// A write asked to be stable is not answered as synced when another
    /// sync of its descriptor failed after its data went in: that sync
    /// may have been told of the loss of this write's data, and the
    /// write's own `fsync` then answers 0. The next write of the file,
    /// with no failure since its data went in, is answered synced.
    #[test]
    fn a_write_is_not_answered_synced_once_another_sync_of_its_descriptor_failed() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = files(1);
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        let file = open(&table, dir.path(), "0", Access::Write, &of);
        let id = record::at(&dir.path().join("0"));
        let (other, once) = (Arc::clone(&file.file), AtomicBool::new(true));
        of.after_each_write(move || {
            if once.swap(false, Ordering::SeqCst) {
                // Another request's sync of the file, told of a failure.
                let _failing = record::fail_syncs_of(id);
                assert!(other.sync().is_err());
            }
        });
        let mark = record::mark();
        let (count, synced) = file.write_synced(b"lost?", 0).unwrap();
        let events: Vec<Event> = record::since(mark, &[id])
            .into_iter()
            .map(|(_, event)| event)
            .collect();
        assert_eq!(events, [Event::Changed, SYNCED], "its own fsync answered");
        assert_eq!(count, 5);
        assert_eq!(synced.unwrap_err().kind(), std::io::ErrorKind::Other);

        let (count, synced) = file.write_synced(b"kept", 0).unwrap();
        assert_eq!(count, 4);
        assert!(synced.is_ok());
        of.after_each_write(|| {});
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// When every place is in a request's hands a newcomer is served by a
    /// descriptor of its own, closed with its request.
    fn a_newcomer_is_served_when_every_place_is_in_use(_alone) {
        let dir = files(3);
        let (table, of) = (OpenFiles::holding(2), export(dir.path()));
        let _one = open(&table, dir.path(), "0", Access::Read, &of);
        let _two = open(&table, dir.path(), "1", Access::Read, &of);
        let before = descriptors();
        let newcomer = open(&table, dir.path(), "2", Access::Write, &of);
        assert_eq!(text(&newcomer), "2");
        assert_eq!(newcomer.write_unsynced(b"written", 0).unwrap().count(), 7);
        assert!(!newcomer.kept());
        assert_eq!(table.kept_now(), 2);
        assert_eq!(descriptors(), before + 1);
        // On a thread that may wait for a disk, as a request's is: what
        // it wrote unsynced is synced there, before the close.
        durable::waiting(|| drop(newcomer));
        assert_eq!(descriptors(), before, "closed with its request");
        assert_eq!(std::fs::read(dir.path().join("2")).unwrap(), b"written");
    }
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A file kept open for reading is opened again for the first write,
    /// and that descriptor takes its place: readers after it use it, and
    /// one who had the old descriptor goes on reading through it.
    fn a_file_kept_for_reading_is_opened_again_to_be_written(_alone) {
        let dir = files(1);
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        let reader = open(&table, dir.path(), "0", Access::Read, &of);
        assert!(reader.write_unsynced(b"refused", 0).is_err(), "open for reading");
        let before = descriptors();
        let writer = open(&table, dir.path(), "0", Access::Write, &of);
        assert!(!Arc::ptr_eq(&reader.file, &writer.file));
        assert_eq!(writer.write_synced(b"W", 0).unwrap().0, 1);
        assert!(writer.sync().is_ok());
        assert_eq!((table.kept_now(), descriptors()), (1, before + 1));
        let later = open(&table, dir.path(), "0", Access::Read, &of);
        assert!(Arc::ptr_eq(&later.file, &writer.file));
        assert_eq!((text(&reader), text(&later)), ("W".into(), "W".into()));
        drop(reader);
        assert_eq!(descriptors(), before, "the narrower one is closed");
        // And is not opened a third time.
        drop(open(&table, dir.path(), "0", Access::Write, &of));
        assert_eq!(descriptors(), before);
    }
    }

    /// Only a regular file is opened: a directory and a FIFO are refused
    /// with the kind that says what they are, unopened.
    #[test]
    fn only_a_regular_file_is_opened() {
        let dir = files(1);
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &dir.path().join("fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        for (name, kind) in [
            ("sub", std::io::ErrorKind::IsADirectory),
            ("fifo", std::io::ErrorKind::InvalidInput),
        ] {
            let refused = table.open(&held(dir.path(), name), Access::Read, &of);
            assert_eq!(
                refused.err().map(|error| error.kind()),
                Some(kind),
                "{name}"
            );
        }
        assert_eq!(table.kept_now(), 0);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A file with no name left is not kept: what was kept of it is let
    /// go, by the request that finds it so, and by `discard`.
    fn a_file_with_no_name_left_is_not_kept(_alone) {
        let dir = files(2);
        let (table, of) = (OpenFiles::holding(4), export(dir.path()));
        drop(open(&table, dir.path(), "0", Access::Write, &of));
        drop(open(&table, dir.path(), "1", Access::Write, &of));
        let before = descriptors();

        let zero = held(dir.path(), "0").id();
        std::fs::remove_file(dir.path().join("0")).unwrap();
        table.discard(zero);
        assert_eq!((table.kept_now(), descriptors()), (1, before - 1));

        // Held anew once the name is gone, so that its link count reads 0.
        let one = {
            let named = held(dir.path(), "1");
            std::fs::remove_file(dir.path().join("1")).unwrap();
            Pinned::from_fd(named.fd().try_clone_to_owned().unwrap()).unwrap()
        };
        let unkept = table.open(&one, Access::Read, &of).unwrap();
        assert_eq!(text(&unkept), "1");
        assert_eq!(table.kept_now(), 0);
        drop((unkept, one));
        assert_eq!(descriptors(), before - 2);
    }
    }

    /// A request of an export that is removed uses the file the table has
    /// for its object, when it has one, and never a descriptor of its own
    /// beside it: here the table comes to have the file, through an
    /// export still served, between the late request's look and its
    /// placing of the file it opened.
    #[test]
    fn a_request_of_a_removed_export_uses_the_file_the_table_has() {
        let dir = files(1);
        let (removed, _its_canary) = export_and_canary(dir.path());
        let (served, _canary) = export_and_canary(dir.path());
        let table = Arc::new(OpenFiles::holding(4));
        durable::waiting(|| {
            table.retire(&removed);
            let object = held(dir.path(), "0");
            let own = super::OpenFile::opened(&object, Access::Write, &removed).unwrap();
            let theirs = open(&table, dir.path(), "0", Access::Write, &served);
            let placed = table.keep(Arc::new(own), Access::Write, true);
            let super::Kept::Settled(file, kept, closing) = placed else {
                panic!("nothing was to be synced");
            };
            assert!(kept && Arc::ptr_eq(&file, &theirs.file));
            assert!(closing.is_some(), "the descriptor it opened is closed");
        });
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The files of an export that is removed are let go, and none of it
    /// is kept after; another export's stay.
    fn the_files_of_a_removed_export_are_not_kept(_alone) {
        let dir = files(3);
        let table = Arc::new(OpenFiles::holding(4));
        let (removed, served) = (export(dir.path()), export(dir.path()));
        drop(open(&table, dir.path(), "0", Access::Write, &removed));
        drop(open(&table, dir.path(), "1", Access::Read, &removed));
        drop(open(&table, dir.path(), "2", Access::Read, &served));
        let before = descriptors();
        durable::waiting(|| table.retire(&removed));
        assert_eq!((table.kept_now(), descriptors()), (1, before - 2));
        // A request of it still being served gets a descriptor of its own.
        let late = open(&table, dir.path(), "0", Access::Read, &removed);
        assert_eq!((text(&late), table.kept_now()), ("0".into(), 1));
        drop(late);
        assert_eq!(descriptors(), before - 2);
    }
    }
}
