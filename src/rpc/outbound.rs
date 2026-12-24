//! The server's calls out: the one place in the server that opens a
//! socket towards a client's host (`tests/test_architecture.rs`,
//! `only_the_outbound_client_connects_out`; the other connection out is
//! the Kubernetes API's, `crate::fsal::state::kubernetes::api`). Its
//! callers are the lock manager's: the probe of a client before its first
//! lock (design D1), the notices of a restart (`crate::nlm::reach`,
//! `crate::nlm::notify`), the question before those whether its own name
//! leads here, and GRANTED to a client whose lock came free
//! (`crate::nlm::grant`).
//!
//! # Whom it calls
//!
//! A [`Callee`] is a host's address and the server address to call it
//! from. Both come from a connection the host made to this server, or
//! from the record kept of one (`crate::nlm::reach` makes them, and
//! nowhere else does: the architecture test names it): never from a name
//! resolved, but the server's own `[locks] notify_name`, which the
//! operator gives (`crate::nlm::routed`); never from bytes in a request's body (`caller_name` is the
//! client's to choose). The port is asked of the host's own portmapper
//! (PMAP version 2 GETPORT, RFC 1833 section 3.2, whose answer is a port
//! and nothing else) and called on the same address: a host chooses its
//! ports, on its own address only. rpcbind's versions 3 and 4, whose
//! GETADDR answers a universal address that could name another host, are
//! never used.
//!
//! # How
//!
//! TCP only. A Linux client's rpcbind and rpc.statd answer over TCP
//! (design 1.3, measured: GETPORT over TCP, SM_NOTIFY over TCP). nfs-utils'
//! own `sm-notify` uses UDP (utils/statd/sm-notify.c, `smn_create_socket`:
//! a datagram socket), which this server would need a second socket kind,
//! retransmission of its own, and no quick refusal from a closed port for.
//!
//! - From the address the host reached: the socket is bound to it, port 0
//!   (an unprivileged port), before it connects. Neither the client's
//!   statd nor its rpcbind asks for a reserved port of these calls
//!   (`sm_notify_1_svc`, nfs-utils utils/statd/callback.c, looks at no
//!   port; measured, design 1.3: SM_NOTIFY and GRANTED taken from an
//!   unprivileged one), and statd matches a notice by its sender's address
//!   as well as by its `mon_name`. An address that is no longer the
//!   server's (a pod's, after it was started again) cannot be bound: the
//!   call goes out from the address the kernel picks, said once in the
//!   log.
//! - Closed with a reset, not a FIN ([`Line`]). The side that closes first
//!   keeps the port in TIME_WAIT for a minute, and 28,000 connections (10 s
//!   of GRANTEDs, measured) left this host none. After a reply nothing is
//!   lost by it; of a call given up on, what was not received is sent no
//!   more.
//! - What this host itself lacks (a local port, a descriptor, memory) is
//!   [`CallError::Own`], said once in the log.
//! - One call to a connection, closed after its reply: one descriptor at
//!   a time for each call in flight, and nothing kept between calls. How
//!   many calls are in flight at once is the callers' (their bounds are
//!   counted in `crate::nlm::reach::DESCRIPTORS`).
//! - Within a deadline the caller gives, for the whole of it (GETPORT and
//!   the call, connects included).
//! - In one step ([`call_registered`]), or in two for a caller that must
//!   know whether its call can have been read: [`registered`], after
//!   whose failure no byte of the call was sent, then [`Registered::call`],
//!   after which any may have been.
//! - A reply record of at most [`MOST_REPLY_BYTES`]: RFC 5531's verifier
//!   is at most 400 bytes, and the replies asked for here are a header of
//!   six words and a result of one at most. A longer record is refused
//!   once its length is read, and nothing more of it is read.
//! - AUTH_NONE, as `sm-notify` calls.
//!
//! # Whether an address is still the server's
//!
//! [`owned`] asks the question the bind above asks: a socket bound to the
//! address, port 0, and closed. Only "not this machine's"
//! (EADDRNOTAVAIL) says [`Owned::Gone`]; any other error says nothing
//! ([`Owned::Unknown`]). The answer is the kernel's at that instant:
//! - an IPv6 address is gone while its link is down (the kernel deletes
//!   it), and while duplicate address detection runs after it is added
//!   again (`ipv6_chk_addr` leaves out a tentative one: net/ipv6/
//!   af_inet6.c, `__inet6_bind`, v7.0). Measured for the link down, read
//!   for detection. An IPv4 address on a link that is down is still
//!   bound (measured);
//! - a network namespace with no address at all, its loopback down, binds
//!   any IPv4 address (measured, Linux 7.0; read: no local table yet, so
//!   `__inet_dev_addr_type` answers RTN_BROADCAST, fib_frontend.c), so
//!   every one reads [`Owned::Ours`];
//! - with `net.ipv4.ip_nonlocal_bind` (or its IPv6 twin) 1 every bind
//!   succeeds (measured), and every address reads ours.
//!
//! Questions are asked one at a time: one descriptor, for microseconds.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;
use tracing::warn;

use crate::protocol::v3::portmap::{IPPROTO_TCP, PMAP_PORT, PortmapMessage, mapping};
use crate::protocol::v3::rpc::{
    deserialize_reply, msg_type, reply_body, reply_data, serialize_call,
};

/// The most bytes of a reply record read (the module's doc).
pub const MOST_REPLY_BYTES: usize = 1024;

/// The portmapper's program, version and GETPORT procedure (RFC 1833).
const PMAP_PROGRAM: u32 = 100_000;
const PMAP_VERSION: u32 = 2;
const PMAPPROC_GETPORT: u32 = 3;

/// The last fragment's bit of a record mark (RFC 5531 section 11).
const LAST_FRAGMENT: u32 = 0x8000_0000;

/// A host to call, and the server address to call it from. See the
/// module's doc for who may make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Callee {
    address: IpAddr,
    from: Option<IpAddr>,
    /// Where its portmapper listens: port 111, but in tests.
    portmapper: u16,
}

impl Callee {
    /// The host at `address`, called from `from` when that is an address
    /// of the same family and not the unspecified one.
    pub fn new(address: IpAddr, from: IpAddr) -> Self {
        let address = address.to_canonical();
        let from = from.to_canonical();
        let usable = !from.is_unspecified() && from.is_ipv4() == address.is_ipv4();
        Self {
            address,
            from: usable.then_some(from),
            portmapper: u16::try_from(PMAP_PORT).unwrap_or(111),
        }
    }

    /// The same host, its portmapper at `port`: for tests, whose stand-ins
    /// cannot listen on 111.
    #[cfg(test)]
    pub fn with_portmapper(self, port: u16) -> Self {
        Self {
            portmapper: port,
            ..self
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }
}

/// Why a call came to nothing.
#[derive(Debug)]
pub enum CallError {
    /// No connection: refused, or no route.
    Unreachable(io::Error),
    /// No connection, for want of something of this host's.
    Own(io::Error),
    /// The deadline passed.
    Timeout,
    /// The host's portmapper has no port for the program (GETPORT
    /// answered 0).
    NotRegistered,
    /// Connected, and the answer was not one: the connection failed
    /// after it was made, the reply was too long, of another xid, did not
    /// decode, or was SYSTEM_ERR.
    Refused(String),
    /// Answered, and not executed: the call was denied, or its program,
    /// version, procedure or arguments not taken (RFC 5531 section 9).
    Rejected(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unreachable(error) => write!(f, "could not connect: {error}"),
            CallError::Own(error) => write!(f, "this server could not call out: {error}"),
            CallError::Timeout => write!(f, "no answer in time"),
            CallError::NotRegistered => write!(f, "its portmapper has no port for the program"),
            CallError::Refused(why) | CallError::Rejected(why) => write!(f, "{why}"),
        }
    }
}

/// The xid of the next call: each call has a connection of its own, so
/// this only has to differ from the last one on it.
static NEXT_XID: AtomicU32 = AtomicU32::new(1);

/// Whether a source address that could not be bound has been said.
static UNBOUND_SAID: AtomicBool = AtomicBool::new(false);

/// Whether a call that failed on this host has been said.
static OWN_SAID: AtomicBool = AtomicBool::new(false);

/// Procedure `procedure` of `program` `version` on `callee`, with `args`
/// encoded: the port asked of its portmapper, then the call, all before
/// `deadline`. The result's bytes on SUCCESS.
pub async fn call_registered(
    callee: &Callee,
    (program, version, procedure): (u32, u32, u32),
    args: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, CallError> {
    let called = async {
        let mut stream = connected_to(callee, (program, version)).await?;
        exchange(&mut stream, (program, version, procedure), args).await
    };
    tokio::time::timeout_at(deadline, called)
        .await
        .unwrap_or(Err(CallError::Timeout))
}

/// A connection to a program of a host, on which nothing was sent yet.
pub struct Registered {
    stream: Line,
    program: (u32, u32),
}

/// `program`, version `version`, on `callee`, connected to at the port its
/// portmapper answers, before `deadline`.
pub async fn registered(
    callee: &Callee,
    (program, version): (u32, u32),
    deadline: Instant,
) -> Result<Registered, CallError> {
    let stream = tokio::time::timeout_at(deadline, connected_to(callee, (program, version)))
        .await
        .unwrap_or(Err(CallError::Timeout))?;
    Ok(Registered {
        stream,
        program: (program, version),
    })
}

impl Registered {
    /// Its `procedure`, called with `args` encoded, answered before
    /// `deadline`: the result's bytes on SUCCESS.
    pub async fn call(
        mut self,
        procedure: u32,
        args: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, CallError> {
        let (program, version) = self.program;
        let called = exchange(&mut self.stream, (program, version, procedure), args);
        tokio::time::timeout_at(deadline, called)
            .await
            .unwrap_or(Err(CallError::Timeout))
    }
}

/// A connection to `program` on `callee`, at the port its portmapper
/// answers.
async fn connected_to(callee: &Callee, (program, version): (u32, u32)) -> Result<Line, CallError> {
    let asked = PortmapMessage::serialize_mapping(&mapping {
        prog: program,
        vers: version,
        prot: IPPROTO_TCP as u32,
        port: 0,
    })
    .map_err(|error| CallError::Refused(error.to_string()))?;
    let getport = (PMAP_PROGRAM, PMAP_VERSION, PMAPPROC_GETPORT);
    let answer = {
        let mut stream = connected(callee, callee.portmapper).await?;
        exchange(&mut stream, getport, &asked).await?
    };
    let port = PortmapMessage::deserialize_port(&answer)
        .map_err(|error| CallError::Refused(format!("GETPORT's answer: {error}")))?;
    match u16::try_from(port) {
        Ok(0) => Err(CallError::NotRegistered),
        Ok(port) => connected(callee, port).await,
        Err(_) => Err(CallError::Refused(format!("GETPORT answered {port}"))),
    }
}

/// The connection of one call, closed with a reset. That is asked for here
/// and nowhere before, for it discards what the socket has not sent yet:
/// [`exchange`] borrows the line until the reply is read whole, or the call
/// is given up on.
struct Line(TcpStream);

impl Drop for Line {
    fn drop(&mut self) {
        let _closed_with_a_fin = self.0.set_zero_linger();
    }
}

/// One call on a line, and its reply.
async fn exchange(
    Line(stream): &mut Line,
    (program, version, procedure): (u32, u32, u32),
    args: &[u8],
) -> Result<Vec<u8>, CallError> {
    let xid = NEXT_XID.fetch_add(1, Ordering::Relaxed);
    let mut body = serialize_call(xid, program, version, procedure)
        .map_err(|error| CallError::Refused(error.to_string()))?;
    body.extend_from_slice(args);
    let length = u32::try_from(body.len())
        .ok()
        .filter(|length| *length < LAST_FRAGMENT)
        .ok_or_else(|| CallError::Refused("a call too long".into()))?;
    let mut record = Vec::with_capacity(body.len() + 4);
    record.extend_from_slice(&(LAST_FRAGMENT | length).to_be_bytes());
    record.extend_from_slice(&body);
    let lost = |error: io::Error| CallError::Refused(format!("the connection failed: {error}"));
    stream.write_all(&record).await.map_err(lost)?;
    let reply = read_reply(stream).await?;
    results_of(&reply, xid)
}

/// A connection to `callee` at `port`, from its source address when that
/// can be bound (the module's doc).
async fn connected(callee: &Callee, port: u16) -> Result<Line, CallError> {
    let to = SocketAddr::new(callee.address, port);
    let mut socket = unbound(to).map_err(own)?;
    if let Some(from) = callee.from
        && let Err(error) = socket.bind(SocketAddr::new(from, 0))
    {
        if owned_of(Err(error.kind().into())) != Owned::Gone {
            return Err(own(error));
        }
        if !UNBOUND_SAID.swap(true, Ordering::Relaxed) {
            warn!(
                "a call to {} could not go out from {from} ({error}): it goes from the \
                 address the kernel picks, and so may every later one whose address is \
                 gone (said once)",
                callee.address
            );
        }
        socket = unbound(to).map_err(own)?;
    }
    socket.connect(to).await.map(Line).map_err(not_connected)
}

/// What a connect's error says: that this host has no free local port
/// (net/ipv4/inet_hashtables.c, `__inet_hash_connect`, v7.0) or no memory,
/// or something of the host called.
fn not_connected(error: io::Error) -> CallError {
    match error.kind() {
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::OutOfMemory => own(error),
        _ => CallError::Unreachable(error),
    }
}

fn own(error: io::Error) -> CallError {
    if !OWN_SAID.swap(true, Ordering::Relaxed) {
        warn!("this server could not call out to a client: {error} (said once)");
    }
    CallError::Own(error)
}

/// Whether an address is still this machine's (the module's doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owned {
    Ours,
    /// The kernel says it is not this machine's (EADDRNOTAVAIL).
    Gone,
    /// Any other answer: taken as nothing said.
    Unknown,
}

/// Held while a question is asked: one at a time.
static ASKING: Mutex<()> = Mutex::new(());

/// Whether `address` can be bound now (the module's doc).
pub fn owned(address: IpAddr) -> Owned {
    let _one = ASKING.lock().unwrap_or_else(PoisonError::into_inner);
    let at = SocketAddr::new(address.to_canonical(), 0);
    owned_of(unbound(at).and_then(|socket| socket.bind(at)))
}

/// What a bind's result says of its address.
fn owned_of(bound: io::Result<()>) -> Owned {
    match bound {
        Ok(()) => Owned::Ours,
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => Owned::Gone,
        Err(_) => Owned::Unknown,
    }
}

/// A new socket for `to`, unbound.
fn unbound(to: SocketAddr) -> io::Result<TcpSocket> {
    match to {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
}

/// The reply record on `stream`, its fragments joined; refused once its
/// length passes [`MOST_REPLY_BYTES`], before more of it is read.
async fn read_reply(stream: &mut TcpStream) -> Result<Vec<u8>, CallError> {
    let lost = |error: io::Error| CallError::Refused(format!("the reply did not come: {error}"));
    let mut record = Vec::new();
    loop {
        let mark = stream.read_u32().await.map_err(lost)?;
        let length = usize::try_from(mark & !LAST_FRAGMENT).unwrap_or(usize::MAX);
        let total = record.len().saturating_add(length);
        if total > MOST_REPLY_BYTES {
            return Err(CallError::Refused(format!(
                "a reply of more than {MOST_REPLY_BYTES} bytes ({total} said)"
            )));
        }
        let start = record.len();
        record.resize(total, 0);
        let fragment = record.get_mut(start..).unwrap_or_default();
        stream.read_exact(fragment).await.map_err(lost)?;
        if mark & LAST_FRAGMENT != 0 {
            return Ok(record);
        }
    }
}

/// The results in `reply` to the call `xid`: refused unless it is a reply
/// to that call, accepted, SUCCESS.
fn results_of(reply: &[u8], xid: u32) -> Result<Vec<u8>, CallError> {
    let reply = deserialize_reply(reply).map_err(|error| CallError::Refused(error.to_string()))?;
    if reply.header.xid != xid || reply.header.mtype != msg_type::REPLY {
        return Err(CallError::Refused(format!(
            "a reply to xid {} where {xid} was asked",
            reply.header.xid
        )));
    }
    match reply.header.body {
        reply_body::MSG_ACCEPTED(accepted) => match accepted.reply_data {
            reply_data::SUCCESS => Ok(reply.results),
            // Whether it was executed is not said.
            reply_data::SYSTEM_ERR => Err(CallError::Refused("answered SYSTEM_ERR".into())),
            other => Err(CallError::Rejected(format!("answered {}", stat_of(&other)))),
        },
        reply_body::MSG_DENIED(_) => Err(CallError::Rejected("the call was denied".into())),
    }
}

/// The name of an accepted reply's `accept_stat`.
fn stat_of(data: &reply_data) -> &'static str {
    match data {
        reply_data::SUCCESS => "SUCCESS",
        reply_data::PROG_UNAVAIL => "PROG_UNAVAIL",
        reply_data::PROG_MISMATCH(_) => "PROG_MISMATCH",
        reply_data::PROC_UNAVAIL => "PROC_UNAVAIL",
        reply_data::GARBAGE_ARGS => "GARBAGE_ARGS",
        reply_data::SYSTEM_ERR => "SYSTEM_ERR",
    }
}

#[cfg(test)]
pub(crate) mod tests;
