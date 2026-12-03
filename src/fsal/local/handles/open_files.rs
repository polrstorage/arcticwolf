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
// leave in the order they came. When every file is in a request's hands
// the newcomer is not kept: its request has a descriptor of its own,
// closed with the request, which `DESCRIPTORS_PER_REQUEST` has room for.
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
// own against the bound.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::ops::Deref;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::proc_fd::{self, Access};
use super::{ObjectId, Pinned, ftype_of};
use crate::fsal::Requires;
use crate::fsal::durable::{Canary, Synced, SyncsFailed, WriteSynced};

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
    file: fs::File,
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
}

impl OpenFile {
    /// The regular file `held` holds, opened for `access`.
    fn opened(held: &Pinned, access: Access, export: &Arc<Export>) -> io::Result<Self> {
        Ok(Self {
            id: held.id(),
            file: proc_fd::reopen(held, access)?,
            writable: matches!(access, Access::Write),
            export: Arc::clone(export),
            used: AtomicBool::new(false),
            syncing: Mutex::new(()),
            failed: SyncsFailed::default(),
        })
    }

    /// Whether a request that needs `access` can use it.
    fn serves(&self, access: Access) -> bool {
        self.writable || matches!(access, Access::Read)
    }

    /// Up to `buffer.len()` bytes from `offset`: one `pread(2)`.
    pub(in crate::fsal::local) fn read_at(
        &self,
        buffer: &mut [u8],
        offset: u64,
    ) -> io::Result<usize> {
        self.file.read_at(buffer, offset)
    }

    /// `data` at `offset`, as much of it as one `pwrite(2)` takes.
    fn put(&self, data: &[u8], offset: u64) -> io::Result<usize> {
        let written = self.file.write_at(data, offset)?;
        #[cfg(test)]
        {
            crate::fsal::durable::record::changed_file(&self.file);
            if let Some(hook) = self.export.after_write.lock().unwrap().as_mut() {
                hook();
            }
        }
        Ok(written)
    }

    /// `data` written at `offset` and synced: how many bytes one
    /// `pwrite(2)` took, and what the sync of the file after it came to,
    /// which is what a write is answered from.
    ///
    /// The sync's 0 is not enough to answer from. Between the `pwrite`
    /// and it, another request's sync of this descriptor (a COMMIT, a
    /// second WRITE) may have written the data out, lost it, and been
    /// told so in this write's place. So the count of this descriptor's
    /// failed syncs is read before the data goes in and compared once the
    /// sync has worked, with the next sync of the descriptor still held
    /// off (`crate::fsal::durable::SyncsFailed` says the rest: what the
    /// write is answered then, and why a second descriptor of the file
    /// changes nothing).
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

    /// Its data and attributes to stable storage: `fsync(2)` of this
    /// descriptor, confirmed by the export's canary. What WRITE, which
    /// answers FILE_SYNC, and COMMIT answer from.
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
        // With the daemon's own credentials (`calls::sync`).
        let synced = canary
            .fsync(&self.file)
            .and_then(|answered| canary.confirm(answered));
        #[cfg(test)]
        {
            let hook = self.export.in_sync.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        if synced.is_err() {
            self.failed.one_more();
        }
        synced
    }
}

/// An open file in a request's hands, for as long as the request uses it:
/// while one is out its file keeps its place in the table. It cannot leave
/// the thread that took it, so it is let go where it was taken, on the
/// blocking pool, and never by a task on a runtime worker.
pub(in crate::fsal::local) struct Lease {
    file: Arc<OpenFile>,
    here: PhantomData<*const ()>,
}

impl Lease {
    fn of(file: Arc<OpenFile>) -> Self {
        Self {
            file,
            here: PhantomData,
        }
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
    /// the one: its place is the newcomer's, and the hand goes on from
    /// there. Twice around at most; `None` when every file is in a
    /// request's hands.
    fn victim(&mut self) -> Option<Arc<OpenFile>> {
        // Counted under the table's lock, which every lease is taken
        // under: one reference is the table's own.
        let idle = |file: &Arc<OpenFile>| Arc::strong_count(file) == 1;
        for _ in 0..self.places.len().saturating_mul(2) {
            if self.hand >= self.places.len() {
                self.hand = 0;
            }
            if let Some(Some(file)) = self.places.get(self.hand)
                && idle(file)
                && !file.used.swap(false, Ordering::Relaxed)
            {
                let found = file.id;
                return self.take(found);
            }
            self.hand += 1;
        }
        None
    }
}

/// The open files of a server, all exports together: see the top of this
/// file.
pub(in crate::fsal::local) struct OpenFiles {
    table: Mutex<Table>,
    bound: usize,
}

impl OpenFiles {
    /// A table that keeps at most `bound` files open.
    pub(in crate::fsal::local) fn holding(bound: usize) -> Self {
        Self {
            table: Mutex::new(Table::default()),
            bound,
        }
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
            return OpenFile::opened(held, access, export).map(|file| Lease::of(Arc::new(file)));
        }
        if let Some(kept) = self.kept(id, access) {
            return Ok(Lease::of(kept));
        }
        let opened = Arc::new(OpenFile::opened(held, access, export)?);
        let (file, leaving) = self.keep(opened, access);
        // Closed here, the table's lock let go.
        drop(leaving);
        Ok(Lease::of(file))
    }

    /// The file kept for `id`, if it serves `access`.
    fn kept(&self, id: ObjectId, access: Access) -> Option<Arc<OpenFile>> {
        let table = self.table();
        let kept = table.get(id).filter(|file| file.serves(access))?;
        kept.used.store(true, Ordering::Relaxed);
        Some(Arc::clone(kept))
    }

    /// Put `opened`, just opened for `access`, in the table: the file to
    /// use, and one to close, if any. Another request may have opened the
    /// same file meanwhile: then its descriptor is the one to use, and
    /// `opened` the one to close.
    fn keep(
        &self,
        opened: Arc<OpenFile>,
        access: Access,
    ) -> (Arc<OpenFile>, Option<Arc<OpenFile>>) {
        let mut table = self.table();
        // Asked under the lock `retire` sweeps under, after it has set
        // this: a file of a removed export is either swept or not kept.
        if opened.export.retired.load(Ordering::SeqCst) {
            return (opened, None);
        }
        let kept = table.get(opened.id).map(|file| {
            file.serves(access).then(|| {
                file.used.store(true, Ordering::Relaxed);
                Arc::clone(file)
            })
        });
        match kept {
            Some(Some(kept)) => (kept, Some(opened)),
            // Kept for reading, and wanted for writing: `opened` takes its
            // place.
            Some(None) => {
                let narrower = table.take(opened.id);
                table.insert(Arc::clone(&opened));
                (opened, narrower)
            }
            None if table.kept() < self.bound => {
                table.insert(Arc::clone(&opened));
                (opened, None)
            }
            None => match table.victim() {
                Some(victim) => {
                    table.insert(Arc::clone(&opened));
                    (opened, Some(victim))
                }
                None => (opened, None),
            },
        }
    }

    /// The object `id` has no name left: its file is kept no longer, and
    /// is closed once the requests using it are done.
    pub(in crate::fsal::local) fn discard(&self, id: ObjectId) {
        let gone = self.table().take(id);
        drop(gone);
    }

    /// `export` is removed: none of its files is kept from now on, so that
    /// nothing of the server holds its filesystem once the requests it was
    /// serving are done. One file at a time, so that the files leaving are
    /// never many descriptors beside the table's.
    pub(in crate::fsal::local) fn retire(&self, export: &Arc<Export>) {
        export.retired.store(true, Ordering::SeqCst);
        let of_export = |file: &&Arc<OpenFile>| Arc::ptr_eq(&file.export, export);
        let ids: Vec<ObjectId> = {
            let table = self.table();
            let its = table.files().filter(of_export);
            its.map(|file| file.id).collect()
        };
        for id in ids {
            let mut table = self.table();
            let leaving = match table.get(id).filter(of_export) {
                Some(_) => table.take(id),
                None => None,
            };
            drop(table);
            drop(leaving);
        }
    }

    /// For tests: how many files are kept.
    #[cfg(test)]
    pub(in crate::fsal::local) fn kept_now(&self) -> usize {
        self.table().kept()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::{Access, Export, Lease, OpenFiles};
    use crate::fsal::Requires;
    use crate::fsal::durable::record;
    use crate::fsal::durable::{Canary, Event, How, WriteVerifier};
    use crate::fsal::local::handles::Pinned;

    const SYNCED: Event = Event::Synced(How::Fsync);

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
        let mut buffer = [0u8; 16];
        let length = lease.read_at(&mut buffer, 0).unwrap();
        String::from_utf8_lossy(&buffer[..length]).into_owned()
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
        assert_eq!(newcomer.put(b"written", 0).unwrap(), 7);
        assert_eq!(table.kept_now(), 2);
        assert_eq!(descriptors(), before + 1);
        drop(newcomer);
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
        assert!(reader.put(b"refused", 0).is_err(), "open for reading");
        let before = descriptors();
        let writer = open(&table, dir.path(), "0", Access::Write, &of);
        assert!(!Arc::ptr_eq(&reader.file, &writer.file));
        assert_eq!(writer.put(b"W", 0).unwrap(), 1);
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

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// The files of an export that is removed are let go, and none of it
    /// is kept after; another export's stay.
    fn the_files_of_a_removed_export_are_not_kept(_alone) {
        let dir = files(3);
        let table = OpenFiles::holding(4);
        let (removed, served) = (export(dir.path()), export(dir.path()));
        drop(open(&table, dir.path(), "0", Access::Write, &removed));
        drop(open(&table, dir.path(), "1", Access::Read, &removed));
        drop(open(&table, dir.path(), "2", Access::Read, &served));
        let before = descriptors();
        table.retire(&removed);
        assert_eq!((table.kept_now(), descriptors()), (1, before - 2));
        // A request of it still being served gets a descriptor of its own.
        let late = open(&table, dir.path(), "0", Access::Read, &removed);
        assert_eq!((text(&late), table.kept_now()), ("0".into(), 1));
        drop(late);
        assert_eq!(descriptors(), before - 2);
    }
    }
}
