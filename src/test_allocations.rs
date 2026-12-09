//! The largest allocation a piece of code makes, and the bytes the whole
//! process holds, for the tests that hold a request, or a client, to what
//! it may make the server allocate
//!
//! The test binary's allocator is the system's, behind a wrapper that,
//! on a thread that asks it to, keeps the largest size it was asked for,
//! and keeps the sum of what is allocated and not yet freed. It changes
//! nothing else; the shipped binaries do not have it. The sum is the
//! whole process's: a test that reads it runs alone (`alone_test!`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering};

/// Bytes allocated and not yet freed, by every thread.
static LIVE: AtomicIsize = AtomicIsize::new(0);

fn live_add(size: usize, grows: bool) {
    let size = isize::try_from(size).unwrap_or(isize::MAX);
    let delta = if grows { size } else { -size };
    let now = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

/// The most [`LIVE`] has been since [`peak_reset`].
static PEAK: AtomicIsize = AtomicIsize::new(0);

/// Starts measuring the most the process holds from what it holds now.
pub(crate) fn peak_reset() {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}

/// The most the process has held, all threads together, since
/// [`peak_reset`].
pub(crate) fn peak_bytes() -> isize {
    PEAK.load(Ordering::Relaxed)
}

/// Bytes the process has allocated and not freed, all threads together.
pub(crate) fn live_bytes() -> isize {
    LIVE.load(Ordering::Relaxed)
}

struct Measuring;

thread_local! {
    /// The largest size asked for on this thread since
    /// [`largest_allocation_in`] began, while it runs; `None` otherwise.
    static LARGEST: Cell<Option<usize>> = const { Cell::new(None) };
}

fn note(size: usize) {
    // `try_with`: the thread may be going, its locals with it.
    let _ = LARGEST.try_with(|largest| {
        if let Some(so_far) = largest.get() {
            largest.set(Some(so_far.max(size)));
        }
    });
}

// SAFETY: every call is passed on to the system allocator unchanged; the
// wrapper only reads the sizes asked for.
unsafe impl GlobalAlloc for Measuring {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's guarantees for `alloc`, passed on.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            live_add(layout.size(), true);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's guarantees for `alloc_zeroed`, passed on.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            live_add(layout.size(), true);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: the caller's guarantees for `realloc`, passed on.
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            live_add(layout.size(), false);
            live_add(new_size, true);
        }
        moved
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        live_add(layout.size(), false);
        // SAFETY: the caller's guarantees for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Measuring = Measuring;

/// What `f` gives, and the largest allocation it made on this thread.
pub(crate) fn largest_allocation_in<T>(f: impl FnOnce() -> T) -> (T, usize) {
    LARGEST.with(|largest| largest.set(Some(0)));
    let given = f();
    let largest = LARGEST.with(|largest| largest.replace(None)).unwrap_or(0);
    (given, largest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_sees_the_largest_allocation() {
        let (len, largest) = largest_allocation_in(|| {
            let small = vec![0u8; 10];
            let big = Vec::<u8>::with_capacity(1 << 20);
            small.len() + big.capacity()
        });
        assert!(len >= 1 << 20);
        assert_eq!(largest, 1 << 20);
        let ((), largest) = largest_allocation_in(|| {});
        assert_eq!(largest, 0);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// In a process of its own, as every test that reads the sum runs:
    /// the sum is the whole process's. While this test shared its process
    /// with the others, one of them freeing 72 bytes between the reading
    /// of `base` and the allocation left the peak that far short of the
    /// 32 MiB then held, and the test failed (seen once, 2026-12-09).
    fn it_counts_what_is_held(_alone) {
        // Twice what is asked for is held each time: what else the
        // process allocates or frees meanwhile (the test harness's own
        // threads) leaves the rise a lower bound, not an exact figure.
        let before = live_bytes();
        let held = vec![1u8; 64 << 20];
        assert!(
            live_bytes() - before >= (32 << 20),
            "{}",
            live_bytes() - before
        );
        drop(held);
        // The peak keeps what was held.
        peak_reset();
        let base = live_bytes();
        drop(std::hint::black_box(vec![1u8; 64 << 20]));
        assert!(peak_bytes() - base >= (32 << 20), "{}", peak_bytes() - base);
    }
    }
}
