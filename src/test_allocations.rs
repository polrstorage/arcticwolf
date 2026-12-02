//! The largest allocation a piece of code makes, for the tests that hold
//! a request to what it may make the server allocate
//!
//! The test binary's allocator is the system's, behind a wrapper that,
//! on a thread that asks it to, keeps the largest size it was asked for.
//! It changes nothing else; the shipped binaries do not have it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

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
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's guarantees for `alloc_zeroed`, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: the caller's guarantees for `realloc`, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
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
}
