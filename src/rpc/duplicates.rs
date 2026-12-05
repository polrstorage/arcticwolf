//! Retransmissions on the connection their original came on
//!
//! A Linux client that has had no reply to an NFSv3 call for its `timeo`
//! (60 seconds by default over TCP: `NFS_DEF_TCP_TIMEO`, 600 tenths,
//! include/uapi/linux/nfs_fs.h; fs/nfs/client.c, `nfs_init_timeout_values`)
//! sends the call again, with the same xid, on the connection it is still
//! connected by (net/sunrpc/clnt.c, `rpc_task_need_encode`: only a task
//! flagged `RPC_TASK_NO_RETRANS_TIMEOUT` waits for a reconnect instead,
//! and only NFSv4 sets that, fs/nfs/nfs4client.c; v6.12). It does so when
//! the server is slow, which is when its original is still being
//! executed, or has just been answered.
//!
//! While a connection was served one request at a time, the copy waited
//! behind its original and was executed after it, before anything the
//! client sent later. With several requests of a connection in flight
//! the copy could be executed beside its original, or beside a later
//! WRITE of the same bytes of the file, and put the older data back. So
//! a connection filters them, for the procedures that are not
//! idempotent: the ten whose replies nfsd keeps in its duplicate reply
//! cache (`pc_cachetype = RC_REPLBUFF` in fs/nfsd/nfs3proc.c: SETATTR,
//! WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME, LINK).
//!
//! - A record that is the copy of one **in flight** is dropped,
//!   unanswered: the original's reply answers it. nfsd drops a request
//!   whose cache entry is `RC_INPROG` the same way (fs/nfsd/nfscache.c,
//!   `nfsd_cache_lookup`: `RC_DROPIT`).
//! - A record that is the copy of one **answered on this connection** in
//!   the last [`REMEMBERED_FOR`] is dropped as well, unanswered, where
//!   nfsd sends the reply it kept again (`nfsd_cache_lookup`:
//!   `RC_REPLY`). Here no reply is kept, so there is none to send, and
//!   that is a lack: see "What a copy dropped costs" below. Answered:
//!   with a status of the procedure, whatever the status, as nfsd keeps
//!   the reply whatever its status (`nfsd_cache_update`). A request
//!   refused before its procedure (GARBAGE_ARGS and the like) is not
//!   remembered, as nfsd's is not (fs/nfsd/nfssvc.c, `nfsd_dispatch`: it
//!   decodes before it looks the cache up); nothing was executed, and
//!   its copy is refused again.
//!
//! A copy is told by its xid, its length and a hash of its first
//! [`COMPARED`] bytes, as nfsd tells one by xid, length and a checksum of
//! the first `RC_CSUMLEN` (256) bytes, among other things
//! (fs/nfsd/nfscache.c, `nfsd_cache_key_cmp`; fs/nfsd/cache.h).
//!
//! ## What a copy dropped costs
//!
//! The reply to the original is in the connection's stream, and that
//! does not always answer the copy. While the Linux client encodes a
//! retransmission it takes the request off the queue of those it awaits
//! a reply for, and puts it back when the copy is encoded
//! (net/sunrpc/clnt.c, `call_encode`: `xprt_request_dequeue_xprt`, then
//! `xprt_request_enqueue_receive`; net/sunrpc/xprt.c). A reply that
//! comes in between finds no request of its xid and is thrown away
//! (net/sunrpc/xprtsock.c, `xs_read_stream_reply`; v6.8 and v7.0). The
//! client then has only its copy to be answered:
//!
//! - of a request still **in flight** here, the reply comes after the
//!   copy and answers it: nothing is lost;
//! - of a request **answered** just before, nothing comes. nfsd would
//!   send the kept reply; this server drops the copy, and the client
//!   waits for its next retransmission, a `timeo` more than the last
//!   after it (`nfs_init_timeout_values`: `to_increment`), 120 seconds
//!   by default. By then the request is forgotten ([`REMEMBERED_FOR`])
//!   and the call is executed again: what happened before requests were
//!   served at once, and a stall of two minutes before it. On a `soft`
//!   mount with a `timeo` so short that all its retransmissions fall
//!   within [`REMEMBERED_FOR`], every one is dropped, and a call that
//!   succeeded can end in EIO.
//!
//! The window is the time the client takes to encode one call, each
//! `timeo`: narrow, and it has not been seen. The cure is a reply cache,
//! which answers a retransmitted request with the reply it kept
//! (polrstorage/arcticwolf#66) and which this change does not add; the
//! copies dropped are told apart by kind ([`CopyOf`]) and counted each
//! under its own name (`crate::metrics::ServerMetrics`), so that the
//! second can be seen by whoever runs the server.
//!
//! This is no duplicate reply cache: a call sent again after a
//! reconnect, on another connection, is executed again, as it was before
//! requests were served at once, and so is every idempotent call.
//!
//! NFSv4: a 4.1 session does this by itself, and exactly (a slot's
//! sequence number tells a retransmission, whose reply the slot keeps),
//! so its calls would skip this filter; 4.0 has no sessions, its client
//! retransmits only after a reconnect, and it needs a reply cache for
//! that, which this is not.

use std::collections::HashMap;
use std::hash::Hasher;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// How long a request is remembered after its reply was written: the
/// Linux client's default `timeo` over TCP, 60 seconds.
///
/// What it has to cover. A copy that arrives after its original was
/// answered was sent before the client had the reply: it arrives no
/// later than the reply takes to reach the client, plus the copy takes
/// to be read here, behind whatever was ahead of it in the stream and
/// not yet read. That is the time to keep an entry, and no clock here
/// knows it; what is known is that the client sends one copy each
/// `timeo` and no sooner. Kept for one `timeo`, an entry is there for
/// every copy but one whose two ways together took longer than the
/// client waits between copies: on such a connection the next copy is
/// already on its way, and it is executed again, as every copy was
/// before. A client mounted with a longer `timeo` sends its copies
/// later, not across a longer window; one with a shorter `timeo` is
/// covered for longer than it needs. A shorter time would do for a fast
/// link and frees nothing: what bounds the memory is
/// [`REMEMBERED_AT_LEAST`]. nfsd keeps a reply 120 seconds (`RC_EXPIRE`,
/// fs/nfsd/cache.h), for retransmissions on any connection.
pub(crate) const REMEMBERED_FOR: Duration = Duration::from_secs(60);

/// How many answered requests one connection remembers at least, the
/// latest: 2048, and at most twice as many. Past that the older 2048
/// are forgotten early, whatever their age, as nfsd prunes its cache
/// past `max_drc_entries` (fs/nfsd/nfscache.c,
/// `nfsd_prune_bucket_locked`). So a busy connection remembers its last
/// 2048 such requests at least: for the time it takes to answer that
/// many, when that is less than [`REMEMBERED_FOR`].
///
/// What it has to cover: the requests answered between an original's
/// reply and the reading of its copy, which are those that lay ahead of
/// the copy in the stream. Most of them at once is what the connection's
/// buffers hold on both hosts while the server reads no more (the
/// client's send buffer, at most 4 MiB by Linux's default `tcp_wmem`,
/// and this server's receive buffer). In WRITEs of 4 KiB that is about a
/// thousand requests; 2048 covers requests of 2 KiB and more. Forgotten
/// early, a copy is executed again, as all were before; the memory is
/// counted in what a connection costs ([`MEMORY`]).
pub(crate) const REMEMBERED_AT_LEAST: usize = 2048;

/// How many bytes of a record, from its start, tell it from another of
/// the same xid and length: nfsd's `RC_CSUMLEN` (fs/nfsd/cache.h). They
/// hold the call's header, its credential, and of a WRITE the handle,
/// the offset and the count.
pub(crate) const COMPARED: usize = 256;

/// What one connection's filter holds at most, in bytes: two tables of
/// [`REMEMBERED_AT_LEAST`] entries, made when the first request is
/// remembered and never grown (270,368 bytes, measured:
/// `the_filter_holds_what_a_connection_is_counted_for`).
pub(crate) const MEMORY: usize = 288 * 1024;

/// What tells a record from every other but its copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    xid: u32,
    length: u32,
    start: u64,
}

impl Key {
    /// The key of `record`, if it is a call of one of the procedures
    /// filtered: an NFSv3 call (`programs::nfs3_procedure_of`: the whole
    /// header, version included) of SETATTR, WRITE, CREATE, MKDIR,
    /// SYMLINK, MKNOD, REMOVE, RMDIR, RENAME or LINK.
    pub(crate) fn of(record: &[u8]) -> Option<Self> {
        let word = |at: usize| {
            let bytes = record.get(at..at + 4)?;
            Some(u32::from_be_bytes(bytes.try_into().ok()?))
        };
        use crate::nfs::Procedure::{
            Create, Link, Mkdir, Mknod, Remove, Rename, Rmdir, Setattr, Symlink, Write,
        };
        let procedure = crate::rpc::programs::nfs3_procedure_of(record)?;
        let filtered = matches!(
            procedure,
            Setattr | Write | Create | Mkdir | Symlink | Mknod | Remove | Rmdir | Rename | Link
        );
        if !filtered {
            return None;
        }
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        hasher.write(record.get(..COMPARED).unwrap_or(record));
        Some(Self {
            xid: word(0)?,
            length: u32::try_from(record.len()).ok()?,
            start: hasher.finish(),
        })
    }
}

/// Whether `reply` answers its call with a status of the procedure: an
/// accepted reply whose `accept_stat` is SUCCESS, with the empty
/// AUTH_NONE verifier the server sends. Any other (GARBAGE_ARGS,
/// PROG_UNAVAIL, a call denied) was made before the procedure ran.
pub(crate) fn has_a_status(reply: &[u8]) -> bool {
    let word = |at: usize| {
        let bytes = reply.get(at..at + 4)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    };
    // xid, REPLY, MSG_ACCEPTED, verifier flavor and empty body, SUCCESS,
    // then the procedure's status.
    word(4) == Some(1)
        && word(8) == Some(0)
        && word(16) == Some(0)
        && word(20) == Some(0)
        && word(24).is_some()
}

/// What a connection knows of the requests it must not execute twice.
#[derive(Debug, Default)]
struct Known {
    /// Those in flight: at most as many as a connection has at once.
    in_flight: Vec<Key>,
    /// Those answered, each with when its reply was written: the latest,
    /// at most [`REMEMBERED_AT_LEAST`], and the [`REMEMBERED_AT_LEAST`]
    /// before them. Nothing is taken out of either one by one, so
    /// neither table ever has to grow or to be made again: when the
    /// first is full it becomes the second, and the second, emptied, the
    /// first.
    newer: HashMap<Key, Instant>,
    older: HashMap<Key, Instant>,
}

impl Known {
    /// Whether `key` is of a request answered less than
    /// [`REMEMBERED_FOR`] before `now`, and not forgotten.
    fn remembers(&self, key: &Key, now: Instant) -> bool {
        let written = self.newer.get(key).or_else(|| self.older.get(key));
        written.is_some_and(|written| now.duration_since(*written) < REMEMBERED_FOR)
    }

    /// Remembers `key`, answered at `now`.
    fn remember(&mut self, key: Key, now: Instant) {
        if self.newer.capacity() == 0 {
            // Made once, at the size they stay.
            self.newer.reserve(REMEMBERED_AT_LEAST);
            self.older.reserve(REMEMBERED_AT_LEAST);
        }
        if self.newer.len() >= REMEMBERED_AT_LEAST {
            std::mem::swap(&mut self.newer, &mut self.older);
            self.newer.clear();
        }
        self.newer.insert(key, now);
    }
}

/// One connection's filter of retransmissions; the reader and the writer
/// of the connection share it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Duplicates(Arc<Mutex<Known>>);

/// Whether a record is to be executed.
#[derive(Debug)]
pub(crate) enum Seen {
    /// Not one of the procedures filtered.
    Unfiltered,
    /// For the first time: it is in flight until the [`Original`] is
    /// dropped or [answered](Original::answered).
    First(Original),
    /// Before: it is the copy of a request in flight, or of one answered
    /// not long ago, and is dropped.
    Copy(CopyOf),
}

/// What a record dropped is the copy of: the two are told apart because
/// they cost a client differently ("What a copy dropped costs", above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopyOf {
    /// A request in flight: its reply, still to come, answers the copy.
    InFlight,
    /// A request answered within [`REMEMBERED_FOR`]: nothing more comes
    /// for it, where nfsd would send the reply again.
    Answered,
}

impl Duplicates {
    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says whether `record`, read at `now`, is to be executed, and notes
    /// it in flight when it is one of the procedures filtered.
    pub(crate) fn seen(&self, record: &[u8], now: Instant) -> Seen {
        let Some(key) = Key::of(record) else {
            return Seen::Unfiltered;
        };
        let mut known = self.known();
        if known.in_flight.contains(&key) {
            return Seen::Copy(CopyOf::InFlight);
        }
        if known.remembers(&key, now) {
            return Seen::Copy(CopyOf::Answered);
        }
        known.in_flight.push(key);
        Seen::First(Original {
            of: self.clone(),
            key,
        })
    }
}

/// A request of a filtered procedure, in flight: its copies are dropped
/// for as long as this lives, and after it, for [`REMEMBERED_FOR`], once
/// it was [answered](Self::answered).
#[derive(Debug)]
pub(crate) struct Original {
    of: Duplicates,
    key: Key,
}

impl Original {
    /// Notes that `reply`, the request's, was written whole at `now`: the
    /// request is remembered from then, if the reply has a status of the
    /// procedure ([`has_a_status`]).
    pub(crate) fn answered(self, reply: &[u8], now: Instant) {
        if has_a_status(reply) {
            self.of.known().remember(self.key, now);
        }
        // Dropped here: no longer in flight.
    }
}

impl Drop for Original {
    fn drop(&mut self) {
        let mut known = self.of.known();
        if let Some(at) = known.in_flight.iter().position(|key| *key == self.key) {
            known.in_flight.swap_remove(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An NFSv3 call of `procedure` with `xid`, and `more` after its
    /// header.
    fn call(xid: u32, procedure: u32, more: &[u8]) -> Vec<u8> {
        let mut call: Vec<u8> = [xid, 0, 2, 100003, 3, procedure, 0, 0, 0, 0]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        call.extend_from_slice(more);
        call
    }

    /// A reply accepted with `accept_stat` and, after it, `status`.
    fn reply(accept_stat: u32, status: u32) -> Vec<u8> {
        [9, 1, 0, 0, 0, accept_stat, status]
            .iter()
            .flat_map(|word: &u32| word.to_be_bytes())
            .collect()
    }

    /// A reply of NFS3_OK.
    fn ok() -> Vec<u8> {
        reply(0, 0)
    }

    fn first(seen: Seen) -> Original {
        match seen {
            Seen::First(original) => original,
            other => panic!("{other:?}"),
        }
    }

    /// The ten procedures nfsd caches the replies of are filtered, and
    /// no other: not an idempotent procedure, not another program or
    /// version, not a reply, not a record too short to say.
    #[test]
    fn the_procedures_that_are_not_idempotent_are_filtered_and_no_other() {
        for procedure in 0..=22 {
            let filtered = [2, 7, 8, 9, 10, 11, 12, 13, 14, 15].contains(&procedure);
            assert_eq!(
                Key::of(&call(1, procedure, b"")).is_some(),
                filtered,
                "{procedure}"
            );
        }
        let write = call(1, 7, b"abcd");
        let with = |at: usize, word: u32| {
            let mut other = write.clone();
            other[at..at + 4].copy_from_slice(&word.to_be_bytes());
            other
        };
        assert!(Key::of(&write).is_some());
        assert!(Key::of(&with(4, 1)).is_none(), "a reply");
        assert!(Key::of(&with(12, 100005)).is_none(), "MOUNT");
        assert!(Key::of(&with(16, 4)).is_none(), "version 4");
        assert!(Key::of(&with(8, 3)).is_none(), "RPC version 3");
        assert!(Key::of(&write[..23]).is_none(), "cut short");
        assert!(Key::of(&write[..24]).is_some());
    }

    /// A copy has the xid, the length and the first 256 bytes of its
    /// original; a record that differs in any is another request, and
    /// one that differs only after them is taken for a copy, as nfsd
    /// takes it.
    #[test]
    fn a_copy_is_told_by_xid_length_and_its_first_bytes() {
        assert_eq!(COMPARED, 256);
        let body = vec![7u8; 400];
        let original = Key::of(&call(5, 7, &body)).unwrap();
        assert_eq!(Key::of(&call(5, 7, &body)), Some(original));
        assert_ne!(Key::of(&call(6, 7, &body)), Some(original), "the xid");
        let shorter = Key::of(&call(5, 7, &body[..399]));
        assert_ne!(shorter, Some(original), "the length");
        let mut early = body.clone();
        early[COMPARED - 40 - 1] = 8;
        assert_ne!(Key::of(&call(5, 7, &early)), Some(original), "byte 255");
        let mut late = body.clone();
        late[COMPARED - 40] = 8;
        assert_eq!(Key::of(&call(5, 7, &late)), Some(original), "byte 256");
        let create = Key::of(&call(5, 8, &body));
        assert_ne!(create, Some(original), "the procedure");
        // A record shorter than what is compared is compared whole.
        let short = Key::of(&call(5, 7, b"abcd")).unwrap();
        assert_ne!(Key::of(&call(5, 7, b"abce")), Some(short));
    }

    /// A reply has a status of its procedure when it is accepted with
    /// SUCCESS, whatever the status; a call refused before its procedure
    /// has none.
    #[test]
    fn a_reply_accepted_with_success_has_a_status() {
        assert!(has_a_status(&ok()));
        assert!(has_a_status(&reply(0, 5)), "NFS3ERR_IO is a status");
        assert!(!has_a_status(&reply(4, 0)), "GARBAGE_ARGS");
        assert!(!has_a_status(&reply(1, 0)), "PROG_UNAVAIL");
        assert!(!has_a_status(&ok()[..24]), "no status after SUCCESS");
        let with = |at: usize, word: u32| {
            let mut other = ok();
            other[at..at + 4].copy_from_slice(&word.to_be_bytes());
            other
        };
        assert!(!has_a_status(&with(4, 0)), "a call");
        assert!(!has_a_status(&with(8, 1)), "MSG_DENIED");
        assert!(!has_a_status(&with(16, 4)), "a verifier with a body");
    }

    /// The copy of a request in flight is dropped; once the original is
    /// done with and nothing of it is remembered (its reply dropped, or
    /// made before its procedure ran), the next is executed again.
    #[tokio::test(start_paused = true)]
    async fn a_copy_of_a_request_in_flight_is_dropped() {
        let filter = Duplicates::default();
        let now = Instant::now();
        let (write, other) = (call(1, 7, b"abcd"), call(2, 7, b"abcd"));
        let original = first(filter.seen(&write, now));
        assert!(matches!(
            filter.seen(&write, now),
            Seen::Copy(CopyOf::InFlight)
        ));
        let another = first(filter.seen(&other, now));
        let getattr = filter.seen(&call(1, 1, b""), now);
        assert!(matches!(getattr, Seen::Unfiltered));

        // Its reply dropped unwritten.
        drop(original);
        // Answered GARBAGE_ARGS: nothing was executed, nothing is
        // remembered.
        let again = first(filter.seen(&write, now));
        again.answered(&reply(4, 0), now);
        assert!(filter.known().newer.is_empty());
        drop(first(filter.seen(&write, now)));
        assert!(matches!(
            filter.seen(&other, now),
            Seen::Copy(CopyOf::InFlight)
        ));
        drop(another);
        assert!(filter.known().in_flight.is_empty());
    }

    /// The copy of a request answered, with whatever status, is dropped
    /// for 60 seconds from when the reply was written, and executed
    /// after.
    #[tokio::test(start_paused = true)]
    async fn a_copy_of_a_request_answered_is_dropped_for_a_time() {
        assert_eq!(REMEMBERED_FOR, Duration::from_secs(60));
        let filter = Duplicates::default();
        let start = Instant::now();
        let written = start + Duration::from_secs(5);
        for (xid, answer) in [(1, ok()), (2, reply(0, 5))] {
            let write = call(xid, 7, b"abcd");
            first(filter.seen(&write, start)).answered(&answer, written);
            assert!(filter.known().in_flight.is_empty());
            for after in [0, 1, 59_999] {
                let now = written + Duration::from_millis(after);
                let seen = filter.seen(&write, now);
                assert!(matches!(seen, Seen::Copy(CopyOf::Answered)), "{after}");
            }
            let later = written + REMEMBERED_FOR;
            let again = first(filter.seen(&write, later));
            // Answered again, it is remembered from then.
            again.answered(&answer, later);
            let now = later + Duration::from_secs(59);
            let seen = filter.seen(&write, now);
            assert!(matches!(seen, Seen::Copy(CopyOf::Answered)));
            // Forgotten and in flight again, its copy is the copy of a
            // request in flight.
            let again = first(filter.seen(&write, later + REMEMBERED_FOR));
            let seen = filter.seen(&write, later + REMEMBERED_FOR);
            assert!(matches!(seen, Seen::Copy(CopyOf::InFlight)));
            drop(again);
        }
    }

    /// A connection remembers its latest 2048 answered requests at
    /// least, and 4096 at most: when it would remember more, it forgets
    /// the older 2048 early; the later ones are still dropped.
    #[tokio::test(start_paused = true)]
    async fn the_older_requests_are_forgotten_early_past_what_is_remembered() {
        assert_eq!(REMEMBERED_AT_LEAST, 2048);
        let half = REMEMBERED_AT_LEAST as u32;
        let filter = Duplicates::default();
        let now = Instant::now();
        let write = |xid: u32| call(xid, 7, b"abcd");
        let answer = |xid: u32| first(filter.seen(&write(xid), now)).answered(&ok(), now);
        let copy = |xid: u32| {
            let seen = filter.seen(&write(xid), now);
            matches!(seen, Seen::Copy(CopyOf::Answered))
        };
        // 4096: nothing is forgotten.
        (0..2 * half).for_each(answer);
        for xid in [0, 1, half - 1, half, 2 * half - 1] {
            assert!(copy(xid), "{xid}");
        }
        // One more: the first 2048 go.
        answer(2 * half);
        for xid in [0, 1, half - 1] {
            drop(first(filter.seen(&write(xid), now)));
        }
        for xid in [half, 2 * half - 1, 2 * half] {
            assert!(copy(xid), "{xid}");
        }
        // The next 2048 go in their turn, and no sooner.
        (2 * half + 1..3 * half).for_each(answer);
        assert!(copy(half) && copy(2 * half - 1));
        answer(3 * half);
        drop(first(filter.seen(&write(half), now)));
        drop(first(filter.seen(&write(2 * half - 1), now)));
        assert!(copy(2 * half) && copy(3 * half));
        let known = filter.known();
        assert_eq!((known.newer.len(), known.older.len()), (1, half as usize));
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// What a connection's filter holds, measured as what the process
    /// holds: nothing until a request is remembered, then no more than
    /// `MEMORY`, which a connection is counted for, however many it has
    /// remembered and forgotten (its tables are made once, not grown).
    fn the_filter_holds_what_a_connection_is_counted_for(_alone) {
        use crate::test_allocations::{live_bytes, peak_bytes, peak_reset};
        let now = Instant::now();
        let base = live_bytes();
        peak_reset();
        let filter = Duplicates::default();
        let write = call(1, 7, b"abcd");
        drop(first(filter.seen(&write, now)));
        let idle = usize::try_from(live_bytes() - base).unwrap();
        assert!(idle < 1024, "{idle} bytes before anything is remembered");
        let answer = ok();
        for xid in 0..16 * REMEMBERED_AT_LEAST as u32 {
            first(filter.seen(&call(xid, 7, b"abcd"), now)).answered(&answer, now);
        }
        let (held, peak) = (live_bytes() - base, peak_bytes() - base);
        println!("a full filter: {held} bytes held, {peak} at most");
        let peak = usize::try_from(peak).unwrap();
        assert!((MEMORY * 3 / 4..=MEMORY).contains(&peak), "{peak}");
        drop(filter);
    }
    }
}
