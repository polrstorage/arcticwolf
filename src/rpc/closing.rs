//! How a connection of the lock manager ends: with a reset, not a FIN,
//! when the server goes; with a FIN, as every other listener's, when the
//! server closes it and goes on.
//!
//! # Why a reset
//!
//! For a server behind a Kubernetes Service, started again at a new
//! address. The node keeps an entry of each connection and where it goes,
//! and a Linux client connects again from the same port
//! (fs/lockd/host.c, `nlm_bind_host`: RPC_CLNT_CREATE_REUSEPORT), within
//! 10 ms of the notice, when the Service may still name the server that is
//! gone. After a FIN that SYN replaces the old entry at once by a wrong
//! one, and every SYN sent again follows it, for up to two minutes. After
//! a reset the old entry stays for 10 s, the SYNs follow it nowhere, and
//! the first one after that makes an entry that is right
//! (net/netfilter/nf_conntrack_proto_tcp.c, `nf_conntrack_tcp_packet`,
//! "Attempt to reopen": a connection is replaced once either side sent a
//! FIN; `tcp_timeouts`; measured on Linux 7.0). So no FIN may go before
//! the reset either.
//!
//! # Each way one ends
//!
//! - **The server is killed**: a reset, by the kernel, as [`resets`] asked
//!   at the accept. What the client has not acknowledged is lost.
//! - **The server stops** (the drain): a reset. It throws away what the
//!   client has not acknowledged (net/ipv4/tcp.c, `tcp_disconnect`:
//!   `tcp_write_queue_purge`), so the send queue is waited for first,
//!   [`ACKNOWLEDGED_WITHIN`] at most ([`close`]).
//! - **The server closes it and goes on** (idle, over a limit, a record
//!   that is none, a request that panicked), or the client did: a FIN.
//!   A Linux client whose connection is reset connects again with no
//!   delay, and after a FIN not sooner than 3 s after it last did, then 6
//!   s, ... (net/sunrpc/xprtsock.c, `xs_tcp_state_change`, `xs_connect`):
//!   a client the server refuses would come back in a loop. (Where bytes
//!   of the client were not read, the kernel makes it a reset, on any
//!   socket: net/ipv4/tcp.c, `__tcp_close`.)
//! - **Refused at the accept**: a FIN; [`resets`] is asked once it has its
//!   place.
//!
//! # A reply that is lost all the same
//!
//! One that a killed server had written and the client had not
//! acknowledged; one not acknowledged within the wait; and one the client
//! acknowledged and had not read when it handled the reset
//! (`xs_tcp_state_change`: TCP_CLOSE wakes the worker that takes the socket
//! down). The client sends the call again (`nlm_bind_host`: hard calls),
//! and NLM keeps no replies to answer it from (`super::reply_cache` is
//! NFS's), as a copy does no harm: a LOCK of what its owner holds is
//! granted again, an UNLOCK of what is gone is granted. A LOCK granted just
//! before the server stopped goes with its reply: the client does not know
//! to reclaim it, its copy is a new LOCK, and another client may be first.
//!
//! A reset is sent once, a FIN until it is acknowledged. Where one is lost
//! the client finds out at its next call.

use std::io;
use std::os::fd::AsFd;
use std::time::Duration;

use rustix::ioctl::{Getter, Opcode, ioctl};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::debug;

/// How long a server that stops waits for a client to acknowledge the last
/// reply. A Linux client does in 40 ms, 200 ms at most (`TCP_DELACK_MAX`,
/// include/net/tcp.h). Every connection waits at once, within the drain.
pub(crate) const ACKNOWLEDGED_WITHIN: Duration = Duration::from_secs(1);

/// Between two looks at the send queue: nothing says when it is empty.
const LOOK_EVERY: Duration = Duration::from_millis(5);

/// SIOCOUTQ (tcp(7)): the bytes the peer has not acknowledged. TIOCOUTQ's
/// number, of include/uapi/asm-generic/ioctls.h.
const SIOCOUTQ: Opcode = 0x5411;

/// `stream` ends with a reset from now on, whoever closes it, the end of
/// the process included.
pub(crate) fn resets(stream: &TcpStream) -> io::Result<()> {
    stream.set_zero_linger()
}

/// Closes `stream`, of which [`resets`] was asked, as the module's doc
/// says: with a reset when the server is `stopping`.
pub(crate) async fn close(stream: TcpStream, stopping: bool) {
    let done = if stopping {
        acknowledged(&stream, ACKNOWLEDGED_WITHIN).await
    } else {
        rustix::net::sockopt::set_socket_linger(&stream, None).map(|()| true)
    };
    match done {
        Ok(true) => {}
        Ok(false) => debug!("Reset with a reply not acknowledged in {ACKNOWLEDGED_WITHIN:?}"),
        Err(error) => debug!("Closed with a reset: {error}"),
    }
}

/// Whether the peer acknowledged all that was written to `stream`, waited
/// for for `within` at most.
async fn acknowledged(stream: &TcpStream, within: Duration) -> rustix::io::Result<bool> {
    let end = Instant::now() + within;
    while unacknowledged(stream)? > 0 {
        if Instant::now() >= end {
            return Ok(false);
        }
        tokio::time::sleep(LOOK_EVERY).await;
    }
    Ok(true)
}

/// The bytes written to `stream` that its peer has not acknowledged.
fn unacknowledged(stream: &TcpStream) -> rustix::io::Result<i32> {
    // SAFETY: SIOCOUTQ takes a pointer to an int and writes one there,
    // which is what this `Getter` gives it.
    unsafe { ioctl(stream.as_fd(), Getter::<SIOCOUTQ, i32>::new()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// What the peer has not taken is waited for, and no longer than
    /// asked: with the socket's buffers full and a peer that reads nothing,
    /// to the end of the wait; once the peer reads, until all of it is
    /// acknowledged. A connection nothing was written on is not waited for.
    #[tokio::test]
    async fn what_is_not_acknowledged_is_waited_for_and_no_longer_than_asked() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        assert_eq!(acknowledged(&server, Duration::ZERO).await, Ok(true));

        // Until neither the peer's buffer nor the server's has room.
        let pause = Duration::from_millis(200);
        while let Ok(written) = tokio::time::timeout(pause, server.writable()).await {
            written.unwrap();
            let _full = server.try_write(&[0; 65_536]);
        }
        let short = Duration::from_millis(50);
        assert_eq!(acknowledged(&server, short).await, Ok(false));

        let reading = tokio::spawn(async move {
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
        });
        let long = Duration::from_secs(20);
        assert_eq!(acknowledged(&server, long).await, Ok(true));
        assert_eq!(unacknowledged(&server), Ok(0));
        drop(server);
        reading.await.unwrap();
    }
}
