//! One system call refused to the real backend, with an errno of the
//! test's choice
//!
//! Some failures cannot be made to happen on demand under the local
//! backend: the system's table of open files full (ENFILE), a kernel short
//! of memory (ENOMEM). [`refused`] runs a piece of work on a thread, and on
//! a runtime of its own, that a seccomp filter answers for one call; the
//! runtime's blocking pool, where the backend makes its calls, starts from
//! that thread and has the filter too. Nothing else of the test binary
//! does: a filter is a thread's own, and goes with it.

use std::future::Future;

/// The call that is refused; every other goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    /// An `openat(2)` with `O_PATH`: how the local backend holds an entry
    /// of a directory by its name.
    Hold,
    /// `open_by_handle_at(2)`: what a handle names, held.
    OpenByHandle,
    /// `getdents64(2)`: a directory read.
    ReadDirectory,
    /// `readlinkat(2)`: the text of a link held.
    ReadLink,
}

/// What `work` came to with `call` refused as `errno`. What the work uses
/// is made before, by a thread nothing is refused to.
pub(crate) fn refused<T, F, W>(call: Call, errno: i32, work: W) -> T
where
    T: Send,
    F: Future<Output = T>,
    W: FnOnce() -> F + Send,
{
    std::thread::scope(|scope| {
        let filtered = scope.spawn(move || {
            refuse(call, errno);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(work())
        });
        filtered.join().unwrap()
    })
}

/// Refuse `call` to this thread and to those it starts, for good.
fn refuse(call: Call, errno: i32) {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let load = |offset: u32| libc::sock_filter {
        code: (BPF_LD | BPF_W | BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    };
    // On to the next when what was loaded is `value` (`BPF_JEQ`), or has a
    // bit of it (`BPF_JSET`); over `skipped` more when not.
    let test = |how: u32, value: u32, skipped: u8| libc::sock_filter {
        code: (BPF_JMP | how | BPF_K) as u16,
        jt: 0,
        jf: skipped,
        k: value,
    };
    let answer = |answer: u32| libc::sock_filter {
        code: (BPF_RET | BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: answer,
    };
    let number = match call {
        Call::Hold => libc::SYS_openat,
        Call::OpenByHandle => libc::SYS_open_by_handle_at,
        Call::ReadDirectory => libc::SYS_getdents64,
        Call::ReadLink => libc::SYS_readlinkat,
    } as u32;
    // `struct seccomp_data` (linux/seccomp.h): the call's number at 0, and
    // its third argument, `openat`'s flags, at 32, low half first.
    let mut filter = vec![load(0)];
    if call == Call::Hold {
        let path = test(BPF_JSET, libc::O_PATH as u32, 1);
        filter.extend([test(BPF_JEQ, number, 3), load(32), path]);
    } else {
        filter.push(test(BPF_JEQ, number, 1));
    }
    filter.push(answer(libc::SECCOMP_RET_ERRNO | errno as u32));
    filter.push(answer(libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prctl` reads its arguments alone here, and changes this
    // thread only; it asks for no privilege to be gained by an exec,
    // which a filter set without `CAP_SYS_ADMIN` needs.
    let set = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: `program` and the filter it points at live over the call,
    // which copies them.
    let set = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const program,
        )
    };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
}
