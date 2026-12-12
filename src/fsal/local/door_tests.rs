// The door of the read-only calls (`pool`, `LocalFilesystem::on_worker`),
// on a runtime made as the daemon's: what a call does with a place. What
// the rest of the server sees while every place waits is
// `crate::rpc::door_canary`.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::pool::Places;
use super::*;
use crate::fsal::name::checked_lookup;

/// An export with a file `f`, and the backend serving it.
fn export() -> (tempfile::TempDir, Arc<LocalFilesystem>) {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("f"), b"data").unwrap();
    let fs = LocalFilesystem::new(dir.path(), 1, crate::fsal::HandleKey::for_test()).unwrap();
    (dir, Arc::new(fs))
}

/// A call on a worker that fails gives its place back, as one that
/// answers does: the next call has it.
#[test]
fn a_call_that_fails_gives_its_place_back() {
    let (dir, fs) = export();
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let trips = on_a_worker_of(&runtime, async move {
        let root = fs.root_file_handle();
        let file = fs.lookup(&root, &checked_lookup("f")).await.unwrap();
        std::fs::remove_file(dir.path().join("f")).unwrap();
        let (gone, gone_trips) = pool::trips_of(fs.getattr(&file)).await;
        assert!(gone.is_err());
        let (again, again_trips) = pool::trips_of(fs.getattr(&root)).await;
        assert!(again.is_ok());
        (gone_trips, again_trips)
    });
    assert_eq!(trips, (0, 0));
    assert_eq!(places.taken(), 0);
    assert_eq!(places.counted().on_worker_total.load(Ordering::SeqCst), 3);
    assert_eq!(places.counted().no_place_total.load(Ordering::SeqCst), 0);
}

/// What a READ of `count` bytes at `offset` of `handle` answers, run on a
/// worker of `runtime`, and the trips to the pool it made.
fn read_on_a_worker(
    runtime: &tokio::runtime::Runtime,
    fs: &Arc<LocalFilesystem>,
    handle: &FileHandle,
    offset: u64,
    count: u32,
) -> (Vec<u8>, usize) {
    let (fs, handle) = (Arc::clone(fs), handle.clone());
    on_a_worker_of(runtime, async move {
        let range = ReadRange::clamped(offset, count);
        let (read, trips) = pool::trips_of(fs.read(&handle, range, Vec::new())).await;
        (read.unwrap().0, trips)
    })
}

/// The handle of `name` in the export root of `fs`, looked up on a worker
/// of `runtime`.
fn handle_of(
    runtime: &tokio::runtime::Runtime,
    fs: &Arc<LocalFilesystem>,
    name: &'static str,
) -> FileHandle {
    let fs = Arc::clone(fs);
    on_a_worker_of(runtime, async move {
        let root = fs.root_file_handle();
        fs.lookup(&root, &checked_lookup(name)).await.unwrap()
    })
}

/// The three counters of the calls on workers (`metrics::WorkerCalls`),
/// as `(on a worker, no place, fell back)`.
fn counted(places: &Places) -> (u64, u64, u64) {
    let calls = places.counted();
    (
        calls.on_worker_total.load(Ordering::SeqCst),
        calls.no_place_total.load(Ordering::SeqCst),
        calls.fell_back_total.load(Ordering::SeqCst),
    )
}

/// A call that finds every place held goes to the pool at once: counted
/// as that, and as neither a call on a worker nor a fallback; with a place
/// free again, a call is made on a worker, and counted there alone.
#[test]
fn a_call_with_no_place_is_counted_as_that_alone() {
    let (_dir, fs) = export();
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let getattr = |fs: &Arc<LocalFilesystem>| {
        let fs = Arc::clone(fs);
        on_a_worker_of(&runtime, async move {
            let root = fs.root_file_handle();
            let (done, trips) = pool::trips_of(fs.getattr(&root)).await;
            (done.is_ok(), trips)
        })
    };
    let held = places.every_place_held();
    assert_eq!(getattr(&fs), (true, 1));
    assert_eq!(counted(&places), (0, 1, 0));
    drop(held);
    assert_eq!(getattr(&fs), (true, 0));
    assert_eq!(counted(&places), (1, 1, 0));
}

/// A READ on a worker that finds the table of kept files full of files
/// with unsynced data, none to spare, would have one of them synced to
/// take its place: it hands itself to the pool instead, where that sync
/// is made (one, of the file the clock comes to) and its file is kept,
/// as a READ always did there. Counted as a call on a worker that fell
/// back. Nothing is synced on the worker.
#[test]
fn a_read_that_would_sync_a_kept_file_goes_to_the_pool() {
    use crate::fsal::durable::{Event, How, record};
    use crate::fsal::{Stability, WriteAt};
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("a"), b"a").unwrap();
    std::fs::write(dir.path().join("b"), b"bee").unwrap();
    let shared = Shared::keeping(1);
    let fs = LocalFilesystem::sharing(dir.path(), 1, crate::fsal::HandleKey::for_test(), &shared);
    let fs = Arc::new(fs.unwrap());
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let (a, b) = (handle_of(&runtime, &fs, "a"), handle_of(&runtime, &fs, "b"));
    let writing = Arc::clone(&fs);
    let unsynced = on_a_worker_of(&runtime, async move {
        let at = WriteAt::new(0, b"A").unwrap().asking(Stability::Unstable);
        writing.write(&a, at).await.unwrap().committed()
    });
    assert_eq!(unsynced, Stability::Unstable);
    let a_is = record::at(&dir.path().join("a"));
    let (mark, before) = (record::mark(), counted(&places));
    let (read, trips) = read_on_a_worker(&runtime, &fs, &b, 0, 4096);
    assert_eq!((read.as_slice(), trips), (&b"bee"[..], 1));
    assert_eq!(
        record::since(mark, &[a_is]),
        [(a_is, Event::Synced(How::Fsync))]
    );
    let after = counted(&places);
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2 - before.2),
        (1, 0, 1)
    );
    assert_eq!(places.taken(), 0);
}
