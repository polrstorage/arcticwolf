// The blocking pool, and the one way of the local backend onto it.
//
// Every call on a descriptor, and every call of the handle scheme but
// `root`, is made on a thread of tokio's blocking pool. A trip there costs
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
// What the type does not hold: `HandleScheme::open` is a plain method of
// the scheme, which startup calls for the export root; code of this
// backend that called it on a runtime's thread would make a blocking call
// there (the tests' hook sees an open made off the pool only through the
// `Opener`). What makes no trip at all yet: the handle scheme's `root`,
// and what the backend works out from a handle without the kernel
// (`check`).

use std::sync::Arc;

use anyhow::{Context, Result};

use super::handles::{HandleScheme, Pinned};
use super::{LocalFilesystem, unopened};
use crate::fsal::handle::FileHandle;
use crate::fsal::{Fsid, Requires, durable};

/// What work on the blocking pool opens objects by their handles with:
/// lent to the work [`LocalFilesystem::on_pool`] runs, and to nothing else.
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
    /// Run `work` on the blocking pool, in one trip ([`trip`]), with the
    /// [`Opener`] its objects are opened by: what every backend call of a
    /// handle does, its objects opened and the work done on them on one
    /// thread, and every descriptor it opened closed there too.
    pub(super) async fn on_pool<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Opener) -> T + Send + 'static,
    ) -> Result<T> {
        let handles = Arc::clone(&self.handles);
        #[cfg(test)]
        let pinned_hook = Arc::clone(&self.pinned_hook);
        trip(move || {
            let opener = Opener {
                handles,
                #[cfg(test)]
                pinned_hook,
            };
            work(&opener)
        })
        .await
    }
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
