// The blocking pool, the one way of the local backend onto it, and the
// door of its read-only calls past it.
//
// Every call on a descriptor, and every call of the handle scheme but
// `root`, is made on a thread of tokio's blocking pool, but for the
// read-only calls the door below lets run on the worker that asks. A trip there costs
// a request two changes of thread and a wake-up, which for a short call
// (a 4 KiB READ, a GETATTR) is a large part of what it costs: a trace of
// 2026-12-04 put the three trips of a 4 KiB READ at about 189 of its 381
// microseconds, and taking the backend's two down to one cut the server's
// CPU per READ from 113 to 87 microseconds (4 KiB at queue depth 1, ext4,
// kernel 6.8, measured 2026-12-08).
//
// So a backend call goes there once ([`LocalFilesystem::on_pool`]): its
// objects are opened by their handles and the work done on them in the
// same closure. What holds that:
//
// - Opening by handle is a method of the [`Opener`], which is made here,
//   on the thread of the pool, inside the closure, and lent to it.
// - What it opens (`handles::Pinned`) cannot leave the thread it was
//   opened on (it is neither `Send` nor `Sync`): it cannot be opened on a
//   runtime's thread and moved into a trip, nor handed out of one to be
//   used on a runtime's thread or by a second trip.
// - Each trip goes through one function ([`trip`]), which a test counts
//   (`trips_of`): a backend call that came to make a second trip fails
//   `every_backend_call_makes_one_trip_to_the_pool`. The counter is the
//   task's own, so a trip made on another task, or waited for from inside
//   a trip, is not counted there; the architecture test
//   `the_local_backend_reaches_the_blocking_pool_in_one_place` holds those
//   by the source: one `on_pool` a `Filesystem` method, `blocking` only for
//   the sweep and the shutdown sync, no `block_on`.
//
// The read-only calls have a second door ([`LocalFilesystem::on_worker`]):
// on the daemon's runtime ([`daemon_runtime`]) they run on the worker that
// asks, at most one fewer at once than there are workers, and take the
// pool as above when no place is free. Measured on kernel 6.8 (the
// throwaway of 2026-12-09, the same system calls on the same threads): a
// 4 KiB READ from 52 to 32 microseconds of server CPU, a LOOKUP from 59 to
// 36. What a call there may not do (sync, take a section) is refused by
// `durable::on_a_worker`; what it may still wait for, and what bounds
// that, is at [`daemon_runtime`].
//
// What the type does not hold: `HandleScheme::open` is a plain method of
// the scheme, which startup calls for the export root; code of this
// backend that called it on a runtime's thread would make a blocking call
// there (the tests' hook sees an open made off the pool only through the
// `Opener`). What makes no trip at all yet: the handle scheme's `root`,
// and what the backend works out from a handle without the kernel
// (`check`).

use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};

use super::handles::{HandleScheme, Pinned};
use super::{LocalFilesystem, unopened};
use crate::fsal::handle::FileHandle;
use crate::fsal::{Fsid, Requires, durable};
use crate::metrics::WorkerCalls;

/// What a backend call's work opens objects by their handles with: made
/// where the work runs (a thread of the blocking pool, or the worker of the
/// door) and lent to the work [`LocalFilesystem::on_pool`] and
/// [`LocalFilesystem::on_worker`] run, and to nothing else.
pub(super) struct Opener {
    handles: Arc<dyn HandleScheme>,
    /// For tests: what to do the moment an object is held
    /// ([`LocalFilesystem::when_pinned`]).
    #[cfg(test)]
    pinned_hook: Arc<std::sync::Mutex<Option<super::PinnedHook>>>,
}

impl Opener {
    /// The object `handle` names, held open: the one way from a handle to
    /// what an operation acts on. `requires` is the kind of object the
    /// operation takes for this handle. An object of another kind is
    /// refused here, before anything is done with it, with the OS error
    /// kind [`Requires::check`] names (`NotADirectory`, `IsADirectory`,
    /// `InvalidInput`).
    ///
    /// A handle that reaches no object fails with a
    /// [`HandleError`](crate::fsal::handle::HandleError) that says why
    /// ([`unopened`]): malformed, not ours (in the backend's words,
    /// [`NEVER_ISSUED`](super::NEVER_ISSUED), with no OS error in it, which
    /// handlers would answer by its kind), or its object gone. Any other
    /// failure keeps its kind, as the OS gave it.
    pub(super) fn open(&self, handle: &FileHandle, requires: Requires) -> Result<Pinned> {
        let pinned = self.handles.open(handle, requires).map_err(unopened)?;

        #[cfg(test)]
        self.just_pinned(&pinned);

        Ok(pinned)
    }

    /// For tests: the hook a test set, called with what was just held.
    #[cfg(test)]
    fn just_pinned(&self, pinned: &Pinned) {
        let mut hook = self
            .pinned_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hook) = hook.as_mut() {
            hook(pinned.id());
        }
    }

    /// [`open`](Self::open), and the `fsid` of the object held, which on
    /// btrfs can take a system call (`handles::fsid`).
    pub(super) fn open_with_fsid(
        &self,
        handle: &FileHandle,
        requires: Requires,
    ) -> Result<(Pinned, Fsid)> {
        let pinned = self.open(handle, requires)?;
        let fsid = self.handles.fsids().of(&pinned)?;
        Ok((pinned, fsid))
    }

    /// The handle scheme, for the rest of the work: what an entry reached
    /// is held as, the handle of an object, a change to tell.
    pub(super) fn scheme(&self) -> &dyn HandleScheme {
        &*self.handles
    }
}

impl LocalFilesystem {
    /// The [`Opener`] a call's work opens its objects with, made where the
    /// work runs.
    fn opener(&self) -> impl FnOnce() -> Opener + Send + 'static {
        let handles = Arc::clone(&self.handles);
        #[cfg(test)]
        let pinned_hook = Arc::clone(&self.pinned_hook);
        move || Opener {
            handles,
            #[cfg(test)]
            pinned_hook,
        }
    }

    /// Run `work` on the blocking pool, in one trip ([`trip`]), with the
    /// [`Opener`] its objects are opened by: what every backend call of a
    /// handle does, its objects opened and the work done on them on one
    /// thread, and every descriptor it opened closed there too.
    pub(super) async fn on_pool<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Opener) -> T + Send + 'static,
    ) -> Result<T> {
        let opener = self.opener();
        trip(move || work(&opener())).await
    }

    /// The door of the read-only calls: `work` on the runtime worker that
    /// asks, when the runtime is the daemon's ([`daemon_runtime`]) and one
    /// of its places is free ([`Place`]); on the blocking pool, in one trip
    /// as [`on_pool`](Self::on_pool), otherwise. `state` is what the work
    /// acts on, given to it whole each time it runs.
    ///
    /// On a worker the work runs as a call that must not wait for a sync
    /// (`durable::on_a_worker`: a sync, its confirmation, the wait for a
    /// kept file's turn to sync and a section are refused there), and it
    /// may hand itself to the pool ([`Reading::ToThePool`]), with its state
    /// back, once: READ, when the kernel cannot answer it from memory. The
    /// place is given back before that trip.
    ///
    /// Only the methods of `Filesystem` that change nothing use it, and not
    /// `readdir`, whose listing has no bound (`tests/test_architecture.rs`
    /// holds both). What it may still wait for on a worker, and what bounds
    /// that, is at [`daemon_runtime`].
    pub(super) async fn on_worker<S: Send + 'static, T: Send + 'static>(
        &self,
        state: S,
        work: fn(&Opener, S, Here<'_>) -> Reading<T, S>,
    ) -> Result<T> {
        let state = match Place::take() {
            Some(place) => {
                let opener = (self.opener())();
                // A panic in the work is answered as one on the pool is
                // (`trip`: the task's error), not let through the request's
                // task, which would close its connection; the place and
                // the mark of a call on a worker are given back as the
                // unwind passes them.
                let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    durable::on_a_worker(|| {
                        place.places.before_work();
                        work(&opener, state, Here::Worker(&place))
                    })
                }));
                match done {
                    Ok(Reading::Done(done)) => return Ok(done),
                    Ok(Reading::ToThePool(state, Declined(()))) => {
                        let counted = &place.places.counted.fell_back_total;
                        counted.fetch_add(1, Ordering::Relaxed);
                        state
                    }
                    Err(_) => return Err(anyhow::anyhow!("a backend call panicked on a worker")),
                }
            }
            None => state,
        };
        let opener = self.opener();
        trip(move || match work(&opener(), state, Here::Pool) {
            Reading::Done(done) => Ok(done),
            Reading::ToThePool(..) => Err(anyhow::anyhow!(
                "a call on the blocking pool asked for the blocking pool"
            )),
        })
        .await?
    }
}

/// The answer of `work`, as a call of the door that is done wherever it
/// runs.
pub(super) fn done<T, S>(work: impl FnOnce() -> T) -> Reading<T, S> {
    Reading::Done(work())
}

/// Where a call of the door ([`LocalFilesystem::on_worker`]) runs.
pub(super) enum Here<'a> {
    /// On the runtime worker that asked, in the place it holds.
    Worker(&'a Place),
    /// On a thread of the blocking pool.
    Pool,
}

/// What a call of the door came to.
pub(super) enum Reading<T, S> {
    /// Its answer.
    Done(T),
    /// Its state, untouched, for the same work on the pool: only a call on
    /// a worker can say so, with the [`Declined`] its place gives.
    ToThePool(S, Declined),
}

/// A call on a worker gives its place back for the pool: made only by
/// [`Place::decline`], so work running on the pool has none to give.
pub(super) struct Declined(());

/// The places of one runtime: how many backend calls may run on its
/// workers at once, how many do, and what they are counted in.
pub(crate) struct Places {
    limit: usize,
    taken: AtomicUsize,
    counted: Arc<WorkerCalls>,
    /// For tests: what to do on the worker before each call's work.
    #[cfg(test)]
    before: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Places {
    fn new(limit: usize, counted: Arc<WorkerCalls>) -> Self {
        Self {
            limit,
            taken: AtomicUsize::new(0),
            counted,
            #[cfg(test)]
            before: std::sync::Mutex::new(None),
        }
    }

    #[cfg(not(test))]
    fn before_work(&self) {}

    /// For tests: the hook a test set, called outside its lock.
    #[cfg(test)]
    fn before_work(&self) {
        let hook = self.before.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

thread_local! {
    /// The places of the runtime this thread is one of, when that is the
    /// daemon's ([`daemon_runtime`] puts them on each thread it starts):
    /// the door is open on its threads and closed everywhere else.
    static DOOR: std::cell::RefCell<Option<Arc<Places>>> = const { std::cell::RefCell::new(None) };
}

/// One of the places of a runtime, held by a call on a worker for as long
/// as its work runs: taken without waiting, given back when it is dropped,
/// whatever the work came to (an error, a panic). Neither `Send` nor
/// `Sync`: it cannot be held across an `.await` of a request, whose future
/// is `Send`.
pub(super) struct Place {
    places: Arc<Places>,
    _here: PhantomData<*const ()>,
}

impl Place {
    /// A place of this thread's runtime, if the door is open here and one
    /// is free. Never on a thread that may wait for a disk (the pool's
    /// threads are the runtime's too). A call on a worker never asks for
    /// another: its work is a plain `fn`, and the door is `async`.
    fn take() -> Option<Self> {
        if durable::may_wait() {
            return None;
        }
        let places = DOOR.with(|door| door.borrow().clone())?;
        if places.taken.fetch_add(1, Ordering::AcqRel) < places.limit {
            places
                .counted
                .on_worker_total
                .fetch_add(1, Ordering::Relaxed);
            Some(Self {
                places,
                _here: PhantomData,
            })
        } else {
            places.taken.fetch_sub(1, Ordering::AcqRel);
            places
                .counted
                .no_place_total
                .fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// This call hands itself to the pool ([`Reading::ToThePool`]).
    pub(super) fn decline(&self) -> Declined {
        Declined(())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.taken.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How many workers the daemon's runtime has on a machine of `cpus` CPUs:
/// one a CPU, as tokio's default, and two at least, so that a worker is
/// left when every place waits ([`places_for`]).
pub fn workers_for(cpus: usize) -> usize {
    cpus.max(2)
}

/// How many backend calls may run on the workers at once: one fewer than
/// there are workers. The invariant is that a worker is left when every
/// place waits for a disk: tokio's hand-off below gives the watch of the
/// sockets to a parked worker, and a worker that does not wait is one that
/// parks.
///
/// Measured (2026-12-12, kernel 6.8, 4 CPUs shared with the client, three
/// interleaved passes; B reads what is in memory, one 4 KiB read in flight;
/// medians of reads a second, server CPU per read in µs, p99 and p99.99 in
/// µs):
///
/// | cell | 8 workers, 4 places | 4, 3 | 5, 4 |
/// |---|---|---|---|
/// | one read in flight | 11,673; 31.4; 99; 375 | 11,633; 31.7; 100; 408 | 11,720; 31.2; 99; 395 |
/// | sixteen connections | 107,360; 12.1; 561; 6,259 | 115,083; 12.0; 395; 2,834 | 112,763; 12.0; 440; 3,457 |
/// | eight GETATTRs of another connection wait 2.3 ms each | 8,163; 75.2; 155; 618 | 9,160; 53.6; 146; 758 | 9,160; 53.9; 151; 553 |
/// | eight GETATTRs of another wait for a device that answers nothing | 7,965; 62.7; 138; 717 | 9,091; 40.9; 129; 545 | 9,082; 41.0; 129; 618 |
///
/// A NULL on a new connection was answered in every run of the last row.
/// Eight workers cost more where the places are all held, and did not buy
/// more where they are not.
pub fn places_for(workers: usize) -> usize {
    workers.saturating_sub(1)
}

/// The runtime the daemon runs on, made in this one place: as
/// `#[tokio::main]` makes one, with [`workers_for`] workers, at most
/// `blocking` threads for blocking calls, and the door of the read-only
/// calls open on its threads, [`places_for`] of them at once, counted in
/// `counted`.
///
/// The door cannot be open without the hand-over of the watch of the
/// sockets, which is made here too: tokio lets one parked worker watch
/// them (`park.rs:143`, 1.52.3: the driver is a try-lock, taken by the
/// worker that parks while it is free), and one that wakes to run a task
/// gives it up. Unless someone else parks, nobody watches until it parks
/// again: a call that waits for a disk there would leave every connection
/// unanswered for as long (measured: none in 9 s, a new connection not
/// answered). `enable_eager_driver_handoff` (`builder.rs:453`) has a worker
/// that comes from the driver wake a parked one as it starts its first
/// task (`worker.rs:650-660`, `notify_parked_local`), and that one parks
/// on the driver; with fewer places than workers, a worker that does not
/// wait is always left to. The method exists only under
/// `--cfg tokio_unstable` (.cargo/config.toml): a build without it fails
/// here.
///
/// What a call on a worker may still wait for, and what bounds it:
///
/// - the device, where a read-only call reads what is not in memory: an
///   inode by its handle (GETATTR, LOOKUP, ACCESS), a directory's entries
///   for a LOOKUP of a name not in the dentry cache;
/// - a LOOKUP of a name not in memory takes its directory's lock shared
///   (`lookup_slow`), so it waits behind a change on the pool that holds
///   that lock across a wait for the journal (a CREATE, a REMOVE, a
///   RENAME in that directory);
/// - for a READ answered from memory, the atime its read sets:
///   `filemap_read` ends with `file_accessed` (mm/filemap.c:2671, v6.8),
///   which calls `touch_atime` (include/linux/fs.h:2433), and on ext4 that
///   takes a handle of the journal, which waits while the journal has no
///   room. With `relatime`, about once a day a file, or after it was
///   written;
/// - the `close(2)` of a descriptor a READ opened for itself, when the
///   table of kept files had no place for it (`handles::open_files`);
/// - on Linux 7.0 and later, the read-ahead a READ's attempt without
///   waiting starts on the worker for a page not in memory, and the reads
///   of the filesystem's own metadata that mapping it may take
///   (`RWF_NOWAIT` no longer implies `IOCB_NOIO` there:
///   `OpenFile::read_into_now`). On 6.8 the attempt starts no read.
///
/// Bounded by the places: at most [`places_for`] workers wait at once, a
/// further call takes the pool, and the watch of the sockets is never
/// theirs.
pub fn daemon_runtime(
    cpus: usize,
    blocking: usize,
    counted: Arc<WorkerCalls>,
) -> io::Result<tokio::runtime::Runtime> {
    let workers = workers_for(cpus);
    let places = Arc::new(Places::new(places_for(workers), counted));
    daemon_builder(workers, blocking, places).build()
}

/// [`daemon_runtime`]'s builder, with `places` for its door.
fn daemon_builder(workers: usize, blocking: usize, places: Arc<Places>) -> tokio::runtime::Builder {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .enable_all()
        .worker_threads(workers)
        .max_blocking_threads(blocking)
        .enable_eager_driver_handoff()
        .on_thread_start(move || {
            DOOR.with(|door| *door.borrow_mut() = Some(Arc::clone(&places)));
        });
    builder
}

/// Run `work` on the blocking pool, for work that opens nothing by a
/// handle (the sweep of the files kept open, their sync at shutdown).
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    trip(work).await
}

/// One trip to the blocking pool, where every call on a descriptor and
/// every call of the handle scheme but `root` is made. Whatever `work`
/// holds stays open for every call it makes.
///
/// It is a thread that may wait for a disk (`durable::waiting`): where
/// the syncs of a change are made, and where a file kept open is let go,
/// synced first when it has to be.
///
/// `work` runs to its end whether or not its request still waits for the
/// answer: a request whose future is dropped drops the handle of the
/// task, which leaves the task where it is, and one that has started
/// cannot be stopped (`tokio::task::spawn_blocking`, 1.52: "cannot be
/// aborted", and the runtime waits for those started as it shuts down).
/// So a change begun is made and synced, and a sync of a file that other
/// requests wait for ends and answers them (`handles::open_files`,
/// `Turns`).
///
/// A trip dropped while it still waits for a thread of the pool is not
/// dropped either: it runs once a thread is free, and since the objects
/// are opened in the same work, that is the whole call. Before calls took
/// one trip, only the open was queued then and the work never started
/// (measured with a pool of one thread: a MKDIR whose future was dropped
/// while queued is made now, and was not). No request is dropped so
/// today: the server runs each request as a task of its own that it never
/// stops, whatever becomes of its connection (`rpc::server`, "never
/// stopped"), and no handler races a request against a timeout. A front
/// end that drops a request's future (an NFSv4 COMPOUND given up part-way)
/// would have its call made whole, as if it had been waited for.
async fn trip<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    #[cfg(test)]
    let _ = TRIPS.try_with(|trips| trips.set(trips.get() + 1));
    tokio::task::spawn_blocking(move || durable::waiting(work))
        .await
        .context("spawn_blocking failed")
}

#[cfg(test)]
tokio::task_local! {
    /// The trips the task in [`trips_of`] has made.
    static TRIPS: std::cell::Cell<usize>;
}

/// For tests: what `call` comes to, and how many trips to the blocking
/// pool it made: a call of the backend, or a whole request
/// (`crate::nfs::trips`).
#[cfg(test)]
pub(crate) async fn trips_of<F: Future>(call: F) -> (F::Output, usize) {
    TRIPS
        .scope(std::cell::Cell::new(0), async {
            let output = call.await;
            (output, TRIPS.with(std::cell::Cell::get))
        })
        .await
}

#[cfg(test)]
pub(crate) use tests::{daemons_runtime_for_test, on_a_worker_of};

#[cfg(test)]
mod tests {
    use super::*;

    /// For tests: a runtime made as the daemon's ([`daemon_builder`]), with
    /// `workers` workers and `places` places of its own, which the test holds.
    pub(crate) fn daemons_runtime_for_test(
        workers: usize,
        places: usize,
    ) -> (tokio::runtime::Runtime, Arc<Places>) {
        let places = Arc::new(Places::new(places, Arc::default()));
        let runtime = daemon_builder(workers, 64, Arc::clone(&places))
            .build()
            .unwrap();
        (runtime, places)
    }

    /// For tests: what `future` comes to, run as a task of `runtime` (on one of
    /// its workers, not on the thread that waits for it); a panic in it is
    /// this caller's.
    pub(crate) fn on_a_worker_of<F>(runtime: &tokio::runtime::Runtime, future: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        match runtime.block_on(runtime.spawn(future)) {
            Ok(output) => output,
            Err(failed) => std::panic::resume_unwind(failed.into_panic()),
        }
    }

    impl Places {
        /// How many places are taken now.
        pub(crate) fn taken(&self) -> usize {
            self.taken.load(Ordering::SeqCst)
        }

        /// The counters of this runtime's calls.
        pub(crate) fn counted(&self) -> &WorkerCalls {
            &self.counted
        }

        /// Every place of this runtime held until the value is dropped: as
        /// if as many calls were waiting on workers.
        pub(crate) fn every_place_held(self: &Arc<Self>) -> EveryPlaceHeld {
            self.taken.fetch_add(self.limit, Ordering::AcqRel);
            EveryPlaceHeld(Arc::clone(self))
        }

        /// From now on, do `hook` on the worker before each call's work, its
        /// place held.
        pub(crate) fn before_each(&self, hook: impl Fn() + Send + Sync + 'static) {
            *self.before.lock().unwrap() = Some(Arc::new(hook));
        }
    }

    /// What [`Places::every_place_held`] holds: given back when dropped.
    pub(crate) struct EveryPlaceHeld(Arc<Places>);

    impl Drop for EveryPlaceHeld {
        fn drop(&mut self) {
            self.0.taken.fetch_sub(self.0.limit, Ordering::AcqRel);
        }
    }

    /// The runtime the daemon runs on has one place fewer than workers,
    /// as many as can be taken at once on one of its workers: one on one
    /// CPU and on two, three on four.
    #[test]
    fn the_daemons_runtime_has_a_place_fewer_than_it_has_workers() {
        for cpus in [1, 2, 4] {
            let runtime = daemon_runtime(cpus, 8, Arc::default()).unwrap();
            let held = on_a_worker_of(&runtime, async {
                let mut held = Vec::new();
                while let Some(place) = Place::take() {
                    held.push(place);
                    assert!(held.len() <= 64, "places without end");
                }
                held.len()
            });
            assert_eq!(held, cpus.max(2) - 1, "{cpus} CPUs");
        }
    }

    /// A worker is left when every place is held, whatever the CPUs: one
    /// worker a CPU, two at least, and one place fewer.
    #[test]
    fn a_worker_is_left_when_every_place_is_held() {
        for cpus in 0..=1024 {
            let workers = workers_for(cpus);
            let places = places_for(workers);
            assert_eq!(workers, cpus.max(2), "{cpus} CPUs");
            assert_eq!(places + 1, workers, "{cpus} CPUs");
            assert!(places >= 1, "{cpus} CPUs: a place at least");
        }
    }

    /// The daemon's runtime hands the watch of the sockets over before a
    /// worker runs a task (tokio's `Debug` of its builder says so), and
    /// has the workers it was asked for.
    #[test]
    fn the_daemons_runtime_hands_the_watch_over() {
        let places = Arc::new(Places::new(3, Arc::default()));
        let shown = format!("{:?}", daemon_builder(4, 8, places));
        assert!(
            shown.contains("enable_eager_driver_handoff: true"),
            "{shown}"
        );
        assert!(shown.contains("worker_threads: Some(4)"), "{shown}");
        assert!(shown.contains("max_blocking_threads: 8"), "{shown}");
    }

    /// No place outside the daemon's runtime: on a test's runtime of
    /// either kind, and on a thread that may wait for a disk.
    #[test]
    fn no_place_on_a_runtime_not_the_daemons() {
        let current = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(current.block_on(async { Place::take().is_none() }));
        let (runtime, places) = daemons_runtime_for_test(2, 1);
        let taken = on_a_worker_of(&runtime, async {
            let on_worker = Place::take().is_some();
            let on_pool = blocking(|| Place::take().is_some()).await.unwrap();
            (on_worker, on_pool)
        });
        assert_eq!(taken, (true, false));
        assert_eq!(places.taken(), 0);
        // Its own thread, which waits for the task, is not a worker.
        assert!(runtime.block_on(async { Place::take().is_none() }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_place_on_a_multi_thread_runtime_not_the_daemons() {
        let none = tokio::spawn(async { Place::take().is_none() }).await;
        assert!(none.unwrap());
    }

    /// Places are taken without waiting, as many as there are and no
    /// more, each counted; a place is given back when it is dropped, a
    /// panic unwinding through it included; and the places of one runtime
    /// are not another's.
    #[test]
    fn places_are_taken_without_waiting_and_given_back() {
        let (runtime, places) = daemons_runtime_for_test(4, 2);
        let (other, others) = daemons_runtime_for_test(2, 1);
        let held = on_a_worker_of(&runtime, async {
            let first = Place::take();
            let second = Place::take();
            let third = Place::take();
            let held = (first.is_some(), second.is_some(), third.is_some());
            drop(first);
            let again = Place::take().is_some();
            (held, again)
        });
        assert_eq!(held, ((true, true, false), true));
        assert_eq!(places.taken(), 0);
        let counted = places.counted();
        assert_eq!(counted.on_worker_total.load(Ordering::SeqCst), 3);
        assert_eq!(counted.no_place_total.load(Ordering::SeqCst), 1);
        assert_eq!(others.counted().on_worker_total.load(Ordering::SeqCst), 0);

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            on_a_worker_of(&other, async {
                let _place = Place::take().unwrap();
                panic!("in the work");
            })
        }));
        assert!(unwound.is_err());
        assert_eq!(others.taken(), 0);
        assert_eq!(places.taken(), 0);
    }
}
