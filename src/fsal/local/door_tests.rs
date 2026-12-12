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

/// On a filesystem that takes no read without waiting (tmpfs, which sets
/// no `FMODE_NOWAIT`, mm/shmem.c in v6.8 and v7.0), the first READ on a
/// worker tries once, is refused, and is made on the pool; every READ
/// after it, of any file of the export, goes to the pool with no attempt.
/// Both answer what the file holds, each counted as fallen back.
#[test]
fn a_filesystem_that_refuses_a_read_without_waiting_is_not_asked_again() {
    let (dir, fs) = export();
    std::fs::write(dir.path().join("g"), b"other").unwrap();
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let (f, g) = (handle_of(&runtime, &fs, "f"), handle_of(&runtime, &fs, "g"));
    assert!(!fs.export.reads_wait());
    let before = counted(&places);
    assert_eq!(
        read_on_a_worker(&runtime, &fs, &f, 0, 4096),
        (b"data".to_vec(), 1)
    );
    // One call on a worker, which fell back; none with no place.
    let after = counted(&places);
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2 - before.2),
        (1, 0, 1)
    );
    assert_eq!(fs.export.tried_now(), 1);
    assert!(fs.export.reads_wait());
    assert_eq!(
        read_on_a_worker(&runtime, &fs, &f, 1, 4096),
        (b"ata".to_vec(), 1)
    );
    assert_eq!(
        read_on_a_worker(&runtime, &fs, &g, 0, 4096),
        (b"other".to_vec(), 1)
    );
    assert_eq!(fs.export.tried_now(), 1, "no attempt after the refusal");
    let counted = places.counted();
    assert_eq!(counted.fell_back_total.load(Ordering::SeqCst), 3);
    assert_eq!(places.taken(), 0);
}

/// What each of the two READs of the backend, `read` and `read_checked`
/// (the one the server's READ makes, `crate::nfs::read`), answers for
/// `count` bytes at `offset` of `handle`, each run on a worker of `runtime`
/// after `before`: the bytes, whether they end at the end of the file (by
/// the size the answer carries, as the handler tells `eof`), and the trips
/// to the pool it made.
fn both_reads(
    runtime: &tokio::runtime::Runtime,
    fs: &Arc<LocalFilesystem>,
    handle: &FileHandle,
    (offset, count): (u64, u32),
    before: &dyn Fn(),
) -> [(Vec<u8>, bool, usize); 2] {
    let answer = move |(data, after): (Vec<u8>, FileAttributes)| {
        let eof = offset.saturating_add(data.len() as u64) >= after.size;
        (data, eof)
    };
    before();
    let (fs_one, one) = (Arc::clone(fs), handle.clone());
    let read = on_a_worker_of(runtime, async move {
        let range = ReadRange::clamped(offset, count);
        let (read, trips) = pool::trips_of(fs_one.read(&one, range, Vec::new())).await;
        (answer(read.unwrap()), trips)
    });
    before();
    let (fs_two, two) = (Arc::clone(fs), handle.clone());
    let checked = on_a_worker_of(runtime, async move {
        let range = ReadRange::clamped(offset, count);
        let gate = crate::fsal::any_file();
        let call = fs_two.read_checked(&two, gate, range, Vec::new());
        let (read, trips) = pool::trips_of(call).await;
        let read = read.map_err(|_| "stopped").unwrap();
        (answer(read.unwrap()), trips)
    });
    [read, checked].map(|((data, eof), trips)| (data, eof, trips))
}

crate::test_volumes::volume_test! {
/// On ext4, which takes a read without waiting, through both READs of the
/// backend (`read`, and `read_checked`, which the server's READ makes): a
/// READ on a worker is answered from memory when every byte asked for, or
/// every byte to the end of the file, is in the page cache, with no trip;
/// otherwise it is made again whole on the pool, from its own offset, and
/// answers what the file holds, its count and its end as the pool's read
/// does: when the first page is not in memory (`EAGAIN`), and when only
/// the first pages are (a short count, with the file going on). Each
/// fallback is counted, as a call on a worker that fell back.
fn a_read_on_a_worker_is_answered_from_memory_or_made_on_the_pool() {
    use std::os::unix::fs::FileExt;
    let base = tempfile::TempDir::with_prefix("nowait-").unwrap();
    let volume = crate::test_volumes::Volume::make("ext4", base.path(), "ext4");
    let page = 4096usize;
    // Every page different, and every byte of it.
    let bytes: Vec<u8> = (0..16 * page).map(|at| (at / page * 31 + at % 251) as u8).collect();
    std::fs::write(volume.at.join("f"), &bytes).unwrap();
    std::fs::write(volume.at.join("short"), &bytes[..5000]).unwrap();
    let open = |name: &str| std::fs::File::open(volume.at.join(name)).unwrap();
    // Out of the page cache: written out, then dropped.
    let evict = |name: &str| {
        let file = open(name);
        file.sync_all().unwrap();
        rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed).unwrap();
    };
    // The pages `pages` of `name` into the page cache, and no other: read
    // through a descriptor with readahead off.
    let warm = |name: &str, pages: std::ops::Range<usize>| {
        let file = open(name);
        rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::Random).unwrap();
        for at in pages {
            file.read_at(&mut vec![0; page], (at * page) as u64).unwrap();
        }
    };
    let fs = Arc::new(
        LocalFilesystem::new(&volume.at, 1, crate::fsal::HandleKey::for_test()).unwrap(),
    );
    let (runtime, places) = daemons_runtime_for_test(2, 1);
    let (f, short) = (handle_of(&runtime, &fs, "f"), handle_of(&runtime, &fs, "short"));
    let part = |from: usize, to: usize| bytes[from..to].to_vec();
    let page_at = |at: usize| (at * page) as u64;
    let mut seen = counted(&places);
    let mut moved = || {
        let now = counted(&places);
        let delta = (now.0 - seen.0, now.1 - seen.1, now.2 - seen.2);
        seen = now;
        delta
    };

    // Not in memory: EAGAIN, made on the pool, from its offset; the count
    // asked for, and not the end.
    let cold = || evict("f");
    let read = both_reads(&runtime, &fs, &f, (page_at(3), page as u32), &cold);
    let made = (part(3 * page, 4 * page), false, 1);
    assert_eq!(read, [made.clone(), made]);
    assert_eq!(moved(), (2, 0, 2), "two calls on a worker, both fell back");

    // In memory, all of it: answered on the worker.
    let warmed = || {
        evict("f");
        warm("f", 0..4);
    };
    let read = both_reads(&runtime, &fs, &f, (0, 4 * page as u32), &warmed);
    let made = (part(0, 4 * page), false, 0);
    assert_eq!(read, [made.clone(), made]);
    assert_eq!(moved(), (2, 0, 0));

    // Only its first two pages in memory, the file going on: the short
    // count is not the end of the file; made whole on the pool.
    let half = || {
        evict("f");
        warm("f", 0..2);
    };
    let read = both_reads(&runtime, &fs, &f, (0, 4 * page as u32), &half);
    let made = (part(0, 4 * page), false, 1);
    assert_eq!(read, [made.clone(), made]);
    assert_eq!(moved(), (2, 0, 2));

    // The end of the file in memory: a short count that is the end; and
    // nothing, at the end.
    let end = || {
        evict("short");
        warm("short", 0..2);
    };
    let read = both_reads(&runtime, &fs, &short, (0, 2 * page as u32), &end);
    let made = (part(0, 5000), true, 0);
    assert_eq!(read, [made.clone(), made]);
    let read = both_reads(&runtime, &fs, &short, (5000, page as u32), &end);
    let made = (Vec::new(), true, 0);
    assert_eq!(read, [made.clone(), made]);
    assert_eq!(moved(), (4, 0, 0));
    assert!(!fs.export.reads_wait());
    assert_eq!(places.taken(), 0);
}
}
