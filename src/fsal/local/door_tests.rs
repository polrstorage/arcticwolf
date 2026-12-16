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

/// The pages of the file at `path` the page cache holds up to date, asked
/// of the kernel: `mincore(2)` of a shared mapping of it, which brings no
/// page in.
///
/// It does not see a page whose read has not finished (`mincore_page`,
/// mm/mincore.c, v6.8 and v7.0, answers `folio_test_uptodate`). None is
/// left here: each read the worker's attempt starts is waited for by the
/// pool's read of the same READ (`filemap_update_page`, mm/filemap.c).
/// `cachestat(2)`, which would see one, is a raw system call, which
/// tests/test_architecture.rs keeps to one file.
fn in_memory(path: &std::path::Path) -> Vec<usize> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).unwrap();
    let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    assert!(len > 0, "{}: an empty file has no pages", path.display());
    let mut held = vec![0u8; len.div_ceil(4096)];
    // SAFETY: a read-only mapping of `len` bytes of an open file, which
    // nothing reads through; `held` has a byte for each of its pages,
    // which is what mincore writes; the mapping is undone before return.
    unsafe {
        let none = std::ptr::null_mut();
        let fd = file.as_raw_fd();
        let at = libc::mmap(none, len, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
        assert_ne!(at, libc::MAP_FAILED, "mmap {}", path.display());
        let asked = libc::mincore(at, len, held.as_mut_ptr());
        assert_eq!(libc::munmap(at, len), 0);
        assert_eq!(asked, 0, "mincore {}", path.display());
    }
    (0..held.len()).filter(|&at| held[at] & 1 == 1).collect()
}

/// The first `pages` pages of a file kept in memory for as long as this
/// lives: a shared mapping of them, locked (`mlock(2)`). Reclaim passes
/// over a locked page (`folio_evictable`, mm/internal.h, v6.8 and v7.0),
/// and it takes a page it read once and never again first: under load it
/// took a page `warm` had just read before the READ after it came
/// (2026-12-17, by its shadow entry, `cachestat(2)` in a throwaway).
struct Locked {
    at: *mut libc::c_void,
    len: usize,
}

impl Locked {
    fn pages(file: &std::fs::File, pages: usize) -> Self {
        use std::os::fd::AsRawFd;
        let len = pages * 4096;
        // SAFETY: a read-only shared mapping of `len` bytes of an open
        // file, which nothing reads through; it is undone on drop.
        let at = unsafe {
            let none = std::ptr::null_mut();
            let fd = file.as_raw_fd();
            libc::mmap(none, len, libc::PROT_READ, libc::MAP_SHARED, fd, 0)
        };
        let said = std::io::Error::last_os_error();
        assert_ne!(at, libc::MAP_FAILED, "mmap: {said}");
        let locked = Self { at, len };
        // Should a page have gone already, the fault that brings it back
        // reads it alone, without read-ahead around it (`VM_RAND_READ`,
        // `do_sync_mmap_readahead`, mm/filemap.c).
        // SAFETY: the mapping made above, of `len` bytes.
        let asked = unsafe { libc::madvise(at, len, libc::MADV_RANDOM) };
        assert_eq!(asked, 0, "madvise: {}", std::io::Error::last_os_error());
        // SAFETY: the same mapping.
        let asked = unsafe { libc::mlock(at, len) };
        assert_eq!(asked, 0, "mlock: {}", std::io::Error::last_os_error());
        locked
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: the mapping `pages` made, of `len` bytes, undone once.
        unsafe { libc::munmap(self.at, self.len) };
    }
}

/// How long `evict` and `warm` ask the kernel again before they fail.
const SETTLED: std::time::Duration = std::time::Duration::from_secs(5);

/// What every read of the test volume's device waits for, in
/// milliseconds: see the test below.
const SLOW_READS_MS: u32 = 50;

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
///
/// The volume's device is slow to read (`SLOW_READS_MS`, a dm-delay
/// target under it): "not in memory" has to mean "not readable without
/// waiting", and a loop device on a tmpfs is read in microseconds. On
/// Linux v6.8 `RWF_NOWAIT` sets `IOCB_NOIO` (include/linux/fs.h,
/// `kiocb_set_rw_flags`), and `filemap_get_pages` (mm/filemap.c) answers
/// `EAGAIN` for a page not in memory before it reads anything. On v7.0 it
/// sets it no longer: `filemap_get_pages` starts the read-ahead of that
/// page on the worker (`page_cache_sync_ra`) and looks again, and a read
/// that has finished by then is answered, with no trip. On the fast device
/// that was about one cold read in a thousand under load (2026-12-16), and
/// this test failed; on the slow one the worker would have to be off its
/// CPU for longer than the delay between the two.
fn a_read_on_a_worker_is_answered_from_memory_or_made_on_the_pool() {
    use std::os::unix::fs::FileExt;
    let base = tempfile::TempDir::with_prefix("nowait-").unwrap();
    let volume = crate::test_volumes::Flakey::make("ext4", base.path(), "ext4");
    let page = 4096usize;
    // Every page different, and every byte of it.
    let bytes: Vec<u8> = (0..16 * page).map(|at| (at / page * 31 + at % 251) as u8).collect();
    std::fs::write(volume.at.join("f"), &bytes).unwrap();
    std::fs::write(volume.at.join("short"), &bytes[..5000]).unwrap();
    volume.slow_reads(SLOW_READS_MS);
    let open = |name: &str| std::fs::File::open(volume.at.join(name)).unwrap();
    // What `warm` keeps in memory, until the next `evict`.
    let locked = std::cell::RefCell::new(None::<Locked>);
    // Out of the page cache: let go of what `warm` kept, written out, then
    // dropped, until the kernel says no page of it is left. `DONTNEED`
    // passes over a page it cannot drop at once: locked, or held by
    // someone else (`mapping_try_invalidate`, mm/truncate.c).
    let evict = |name: &str| {
        locked.borrow_mut().take();
        let file = open(name);
        file.sync_all().unwrap();
        let until = std::time::Instant::now() + SETTLED;
        loop {
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed).unwrap();
            let kept = in_memory(&volume.at.join(name));
            if kept.is_empty() {
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "the kernel kept the pages {kept:?} of {name} for {SETTLED:?} of DONTNEED"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };
    // The first pages `pages` of `name` into the page cache, and no other,
    // kept there until the next `evict` ([`Locked`]): read through a
    // descriptor with readahead off, then locked, until the kernel says
    // they are all there, and no other is.
    let warm = |name: &str, pages: std::ops::Range<usize>| {
        assert_eq!(pages.start, 0, "warm keeps the first pages of a file");
        let file = open(name);
        rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::Random).unwrap();
        let until = std::time::Instant::now() + SETTLED;
        loop {
            for at in pages.clone() {
                file.read_at(&mut vec![0; page], (at * page) as u64).unwrap();
            }
            *locked.borrow_mut() = Some(Locked::pages(&file, pages.end));
            let held = in_memory(&volume.at.join(name));
            let other: Vec<_> = held.iter().filter(|at| !pages.contains(at)).collect();
            assert!(other.is_empty(), "reading {pages:?} of {name} brought {other:?} too");
            if held.len() == pages.len() {
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "the kernel held {held:?} of {name} for {SETTLED:?}, not all of {pages:?}"
            );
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
