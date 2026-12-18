//! The replies kept for the requests that must not be executed twice
//!
//! A Linux client that has had no reply to an NFSv3 call sends it again,
//! with the same xid: on the same connection after its `timeo` (60
//! seconds by default over TCP: `NFS_DEF_TCP_TIMEO`, fs/nfs/client.c
//! `nfs_init_timeout_values`), and on a new connection as soon as it has
//! one after the old one broke (net/sunrpc/xprt.c,
//! `xprt_request_retransmit_after_disconnect`: the connect cookie has
//! changed; v6.12). For ten procedures a copy executed again is answered
//! differently from its original, or undoes what came after it: SETATTR,
//! WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME and LINK,
//! the ten whose replies nfsd keeps (`pc_cachetype = RC_REPLBUFF`,
//! fs/nfsd/nfs3proc.c). Measured on kernels 6.8 and 7.0, a REMOVE whose
//! reply was lost to a reset connection failed with ENOENT, its copy
//! having been executed again.
//!
//! So the server keeps the reply of each such request, and answers a
//! copy as nfsd does (fs/nfsd/nfscache.c, `nfsd_cache_lookup`, v6.8 to
//! v7.0):
//!
//! - a copy of a request **in flight** is dropped, unanswered (nfsd's
//!   `RC_INPROG`, then `RC_DROPIT`): the original's reply answers it;
//! - a copy of a request **answered** in the last [`KEPT_FOR`] is
//!   answered with the reply kept, byte for byte, and not executed
//!   (`RC_REPLY`), on whichever connection it comes;
//! - anything else is executed.
//!
//! One cache serves the whole server, the NFS listener's connections
//! together, and a copy is told by who sent it, as nfsd tells one
//! ([`Ident`], [`Payload`]; `nfsd_cache_key_cmp` compares the client's
//! address with its port, the xid, the procedure, the length and a
//! checksum of the arguments). The Linux client reconnects from the port
//! it had: an NFSv2 or v3 mount asks it (fs/nfs/client.c,
//! `nfs_init_server`: `NFS_CS_REUSEPORT`), and the transport binds the
//! port again (net/sunrpc/xprtsock.c, `xs_bind`, `xs_set_srcport`),
//! with or without `noresvport`. Measured: one port across every
//! reconnect, with and without `noresvport`.
//!
//! The reply is kept when it is made, before it is written, as nfsd
//! fills its entry before it sends (`nfsd_dispatch`: `nfsd_cache_update`,
//! then the reply goes out): a reply lost with its connection answers the
//! copy sent on the next. A request refused before its procedure ran
//! (GARBAGE_ARGS, AUTH_ERROR, PROG_UNAVAIL) keeps nothing, as nfsd keeps
//! nothing for one ([`has_a_status`]); its copy is refused again.
//!
//! ## What it does not do
//!
//! - **Survive a restart**: nothing is kept on disk, as nfsd keeps
//!   nothing. A copy that reaches the restarted server is executed again:
//!   REMOVE answers NOENT, MKDIR EXIST.
//! - **Follow a client to another port**: a NAT that maps the new
//!   connection to another port than the old one, or a client that could
//!   not bind its port again (`xs_bind`: EADDRINUSE), sends a copy that
//!   is another client's call here, and it is executed again.
//! - **Keep a reply past [`KEPT_FOR`]**, or past the [`PER_SHARD`] kept
//!   after it in its shard (below; `reply_cache_evicted_early_total`
//!   counts those): a copy that comes later is executed again.
//! - **Answer the copy of a request in flight on a connection since
//!   dead**: the copy is dropped, as nfsd drops it, and the client is
//!   answered from the cache when it sends the call again, a `timeo`
//!   later. That is a stall, not a wrong answer.
//! - **Keep a reply longer than [`REPLY_ROOM`]**: none of the ten is
//!   (`the_largest_reply_of_each_procedure_fits_its_slot`), and one that
//!   were would not be kept, cut short or otherwise, and would be counted
//!   (`reply_cache_not_kept_total`).
//! - **Ask the exports' rules again**: a copy is sent what its original
//!   was sent, though its host has been taken off every export's list
//!   since. nfsd asks first (net/sunrpc/svc.c, `svc_process_common`:
//!   `pg_authenticate` comes before the dispatch that looks the cache
//!   up). Nothing is executed for it, and it learns nothing new.
//!
//! ## How much it holds
//!
//! [`ENTRIES`] replies at most, in [`SHARDS`] shards by xid, each of
//! [`PER_SHARD`] slots of one size, made as replies are kept and then
//! taken again oldest first ([`MEMORY`] in all at the most, measured,
//! taken from the connections' share of the memory at startup:
//! `crate::startup::connection_budget`).
//!
//! An entry is pushed out by the [`PER_SHARD`], 1024, kept after it in
//! its shard. A shard takes a 64th of the requests, within a quarter
//! (`the_xids_of_one_client_fill_the_shards_evenly`), so at `R` such
//! requests a second an entry is kept `1024 / (R / 64 x 5/4)` seconds at
//! least, `52,428 / R`, and never more than [`KEPT_FOR`]: the whole 120
//! seconds up to 436 requests a second, 3 seconds up to 17,476, one
//! second up to 52,428. What it has to cover is the time a client takes
//! to connect again: none when its connection had been up for a while
//! (measured: the copy came a millisecond after the reset), and what is
//! left of `reestablish_timeout` otherwise, 3 seconds at first
//! (net/sunrpc/xprtsock.c, `xs_connect`; net/sunrpc/xprt.c,
//! `xprt_reconnect_delay`), or as long as the network is down. nfsd
//! keeps as many at 4 GiB of memory (`nfsd_cache_size_limit`), bounded
//! less strictly (its pruning frees a few entries of a bucket at a time,
//! `nfsd_prune_bucket_locked`).
//!
//! ## NFSv4
//!
//! A 4.0 COMPOUND needs this cache as a v3 call does: nfsd keeps its
//! reply when one of its operations would (fs/nfsd/nfs4xdr.c,
//! `nfsd4_decode_compound`: `cachethis`), with no sessions to tell a
//! copy otherwise; it would take a key of its program and version, and
//! room for a reply that can be far longer. A 4.1 session keeps the
//! reply of each slot itself and tells a copy by the slot's sequence
//! number (`nfsd4_decode_compound`: "Sessions make the DRC
//! unnecessary"): its calls skip this cache, and its slots are kept
//! apart, sized as the session's negotiation says.

use std::collections::BTreeMap;
use std::hash::Hasher;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use tokio::time::Instant;

use crate::metrics::Metrics;
use crate::rpc::peer::Peer;

/// How long a reply is kept after it was made: nfsd's `RC_EXPIRE`, 120
/// seconds (fs/nfsd/cache.h). An answer from the cache does not extend
/// it, as from v7.0 it does not in nfsd (`nfsd_cache_insert` no longer
/// moves the entry found to the end of its LRU).
pub(crate) const KEPT_FOR: Duration = Duration::from_secs(120);

/// How many replies are kept at most, all clients together: what nfsd
/// keeps on a host of 4 GiB (fs/nfsd/nfscache.c, `nfsd_cache_size_limit`).
pub(crate) const ENTRIES: usize = 65_536;

/// How many shards the entries are kept in, each under a lock of its own,
/// as nfsd keeps them in buckets by xid (`nfsd_cache_bucket_find`).
pub(crate) const SHARDS: usize = 64;

/// The entries of one shard, and how many answered after an entry, in
/// its shard, push it out.
pub(crate) const PER_SHARD: usize = ENTRIES / SHARDS;

/// How many bytes of a call's arguments, from their start, tell it from
/// another of the same client, xid, procedure and length: nfsd's
/// `RC_CSUMLEN`, of the arguments alone (`nfsd_dispatch` takes their
/// start after the credential and verifier are read, `nfsd_cache_csum`
/// sums from there). They hold the handle, and of a WRITE its offset and
/// count.
pub(crate) const COMPARED: usize = 256;

/// The longest reply kept: that of CREATE, MKDIR, SYMLINK or MKNOD with
/// a handle of 64 bytes and every optional part there, 304 bytes with
/// its RPC header (`the_largest_reply_of_each_procedure_fits_its_slot`).
/// nfsd keeps no reply whose result passes 256 bytes
/// (`nfsd_cache_update`); this server's handles can be longer than
/// nfsd's, and a CREATE answered with one would then not be kept.
pub(crate) const REPLY_ROOM: usize = 304;

/// What the cache holds at most, in bytes: [`ENTRIES`] slots of 376
/// bytes, 23.5 MiB, and the trees that find them, 6.4 MiB with every
/// node at its emptiest (five of eleven entries a node), 29.9 MiB in
/// all. Measured full of one client's consecutive xids, which leave the
/// trees about so: 27.9 MiB (`the_cache_holds_what_it_is_counted_for`).
/// It grows to that as replies are kept, and is not given back. The
/// requests in flight are counted with each request
/// (`rpc::connections::REQUEST_MEMORY`, whose margin holds the key one
/// takes here).
pub(crate) const MEMORY: usize = 32 * 1024 * 1024;

/// Which call it is, and who sent it: the xid and the procedure, the
/// client's port and address. Two calls of one [`Ident`] are a call and
/// its copy, or a client that used an xid again ([`Payload`] tells).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Ident {
    xid: u32,
    procedure: u32,
    port: u16,
    address: std::net::IpAddr,
}

/// What a call carries: its length and a hash of the first [`COMPARED`]
/// bytes of its arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Payload {
    length: u32,
    arguments: u64,
}

/// What tells a call from every other but its copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    ident: Ident,
    payload: Payload,
}

impl Key {
    /// The key of `record`, from `client`, if it is a call of one of the
    /// ten procedures whose replies are kept: an NFSv3 call
    /// (`programs::nfs3_procedure_of`: the whole header, version
    /// included) of SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD,
    /// REMOVE, RMDIR, RENAME or LINK.
    fn of(record: &[u8], client: Peer) -> Option<Self> {
        use crate::nfs::Procedure::{
            Create, Link, Mkdir, Mknod, Remove, Rename, Rmdir, Setattr, Symlink, Write,
        };
        let procedure = crate::rpc::programs::nfs3_procedure_of(record)?;
        let kept = matches!(
            procedure,
            Setattr | Write | Create | Mkdir | Symlink | Mknod | Remove | Rmdir | Rename | Link
        );
        if !kept {
            return None;
        }
        let word = |at: usize| {
            let bytes = record.get(at..at.checked_add(4)?)?;
            Some(u32::from_be_bytes(bytes.try_into().ok()?))
        };
        let padded = |length: u32| (length as usize).checked_next_multiple_of(4);
        // xid, CALL, RPC version, program, version, procedure (24
        // bytes), the credential's flavor and length, its body, the
        // verifier's flavor and length, its body: then the arguments,
        // as `nfsd_dispatch` finds them once the header is read. A
        // record too short for its own header hashes no arguments; it
        // will be refused, and keeps nothing.
        let arguments = (|| {
            let verifier = 32usize.checked_add(padded(word(28)?)?)?;
            let at = verifier
                .checked_add(8)?
                .checked_add(padded(word(verifier + 4)?)?)?;
            record.get(at..)
        })()
        .unwrap_or_default();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        hasher.write(arguments.get(..COMPARED).unwrap_or(arguments));
        Some(Self {
            ident: Ident {
                xid: word(0)?,
                procedure: procedure as u32,
                port: client.port(),
                address: client.address(),
            },
            payload: Payload {
                length: u32::try_from(record.len()).ok()?,
                arguments: hasher.finish(),
            },
        })
    }

    /// The shard the key is kept in, by its xid alone, so that a copy
    /// finds its original's: the top bits of the xid multiplied by
    /// 2^32 over the golden ratio (Knuth, 6.4, multiplicative hashing).
    /// A Linux client's xids step by one in the byte order of its host
    /// (net/sunrpc/xprt.c, `xprt_alloc_xid`: `xprt->xid++`), so on the
    /// wire either the low or the high byte steps, and either way the
    /// shards are filled evenly
    /// (`the_xids_of_one_client_fill_the_shards_evenly`).
    fn shard(&self) -> usize {
        let mixed = self.ident.xid.wrapping_mul(0x9e37_79b9);
        (mixed >> (u32::BITS - SHARDS.trailing_zeros())) as usize
    }
}

/// Whether `reply` answers its call with a status of the procedure: an
/// accepted reply whose `accept_stat` is SUCCESS, with the empty
/// AUTH_NONE verifier the server sends. Any other (GARBAGE_ARGS,
/// PROG_UNAVAIL, a call denied) was made before the procedure ran, and
/// is not kept, as nfsd keeps none: it decodes before it looks its cache
/// up, and answers GARBAGE_ARGS without it (`nfsd_dispatch`).
fn has_a_status(reply: &[u8]) -> bool {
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

/// A reply kept, in a slot of the size of the longest: a reply that does
/// not fit is not kept ([`REPLY_ROOM`]).
struct Slot {
    key: Key,
    made: Instant,
    length: u16,
    reply: [u8; REPLY_ROOM],
}

/// One shard of the cache. Its two indexes are trees, which hold no more
/// than their entries need: a hash table that has had entries taken out
/// can grow to twice its size before it is cleared of them, which no
/// count of the cache's memory could then hold.
#[derive(Default)]
struct Shard {
    /// The requests in flight, by who sent them, with what they carry.
    in_flight: BTreeMap<Ident, Payload>,
    /// The replies kept, by who sent their request: the slot each is in.
    kept: BTreeMap<Ident, usize>,
    /// [`PER_SHARD`] at most: made as replies are kept, then taken
    /// again, oldest first.
    slots: Vec<Slot>,
    /// The slot taken next: one more while they are being made, then
    /// the oldest.
    next: usize,
}

impl Shard {
    /// Forgets the reply kept for `ident`: its slot holds it until taken
    /// again, and is no longer found.
    fn forget(&mut self, ident: &Ident, metrics: &Metrics) {
        self.kept.remove(ident);
        metrics.server.reply_cache_entries.fetch_sub(1, Relaxed);
    }

    /// A slot for a reply made at `now`, the next in turn: one still to
    /// be made while there are fewer than [`PER_SHARD`], and after that
    /// the oldest, whose reply is forgotten (counted when it had not had
    /// its [`KEPT_FOR`]) if it is still the one found for its client: a
    /// reply forgotten since is not forgotten again, the reply since
    /// kept for that client's call being in another slot.
    fn slot(&mut self, now: Instant, metrics: &Metrics) -> usize {
        let at = self.next;
        self.next = (at + 1) % PER_SHARD;
        let oldest = self.slots.get(at).map(|slot| (slot.key.ident, slot.made));
        let found = |(ident, _): &(Ident, Instant)| self.kept.get(ident) == Some(&at);
        if let Some((ident, made)) = oldest.filter(found) {
            if now.duration_since(made) < KEPT_FOR {
                metrics
                    .server
                    .reply_cache_evicted_early_total
                    .fetch_add(1, Relaxed);
            }
            self.forget(&ident, metrics);
        }
        at
    }
}

/// The server's replies kept, and its requests in flight, of the ten
/// procedures that are not idempotent. Its counters are the server's
/// (`reply_cache_*` in `crate::metrics::ServerMetrics`).
pub(crate) struct ReplyCache {
    shards: Vec<Mutex<Shard>>,
    metrics: Arc<Metrics>,
}

/// What became of a record looked up.
#[derive(Debug)]
pub(crate) enum Seen {
    /// Not one of the ten procedures: executed, nothing kept.
    Unkept,
    /// To be executed, its reply kept ([`Pending::made`]).
    First(Pending),
    /// The copy of a request in flight: dropped, unanswered.
    InFlight,
    /// The copy of a request answered: this is its reply.
    Answered(BytesMut),
    /// A call of the same client, xid and procedure as one in flight,
    /// carrying something else: a client that used an xid again, or a
    /// copy that changed. Executed, nothing kept: it cannot be told from
    /// the other once answered.
    Other,
}

impl ReplyCache {
    /// An empty cache, which counts in `metrics`: it holds what it keeps,
    /// and nothing of its size before.
    pub(crate) fn new(metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            metrics,
        })
    }

    fn shard(&self, at: usize) -> Option<MutexGuard<'_, Shard>> {
        let shard = self.shards.get(at)?;
        Some(shard.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Says what to do with `record`, from `client`, read at `now`, and
    /// notes it in flight when it is to be executed and kept.
    pub(crate) fn seen(self: &Arc<Self>, record: &[u8], client: Peer, now: Instant) -> Seen {
        let Some(key) = Key::of(record, client) else {
            return Seen::Unkept;
        };
        let counters = &self.metrics.server;
        let Some(mut shard) = self.shard(key.shard()) else {
            return Seen::Unkept;
        };
        if let Some(payload) = shard.in_flight.get(&key.ident) {
            if *payload == key.payload {
                counters
                    .reply_cache_dropped_in_flight_total
                    .fetch_add(1, Relaxed);
                return Seen::InFlight;
            }
            counters
                .reply_cache_payload_mismatches_total
                .fetch_add(1, Relaxed);
            return Seen::Other;
        }
        if let Some(&at) = shard.kept.get(&key.ident) {
            let found = shard.slots.get(at).map(|slot| {
                let fresh = now.duration_since(slot.made) < KEPT_FOR;
                let reply = slot.reply.get(..usize::from(slot.length));
                (
                    fresh,
                    slot.key.payload == key.payload,
                    reply.map(BytesMut::from),
                )
            });
            match found {
                Some((true, true, Some(reply))) => {
                    counters.reply_cache_answered_total.fetch_add(1, Relaxed);
                    return Seen::Answered(reply);
                }
                Some((true, false, _)) => {
                    counters
                        .reply_cache_payload_mismatches_total
                        .fetch_add(1, Relaxed);
                }
                _ => {}
            }
            // Out of its time, or of another call: forgotten, and this
            // one is executed and kept in its place.
            shard.forget(&key.ident, &self.metrics);
        }
        shard.in_flight.insert(key.ident, key.payload);
        Seen::First(Pending {
            cache: Some(Arc::clone(self)),
            key,
        })
    }
}

/// A request to be executed whose reply is to be kept: in flight, its
/// copies dropped, until its reply is [made](Self::made) or it is
/// dropped without one. Only one lives for a key at a time: a lookup that
/// finds the key in flight makes none.
#[derive(Debug)]
pub(crate) struct Pending {
    /// `None` once its reply was made.
    cache: Option<Arc<ReplyCache>>,
    key: Key,
}

/// Its name, not what it holds: a [`Pending`] printed says which request
/// it is, without the 65,536 replies behind it.
impl std::fmt::Debug for ReplyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReplyCache")
    }
}

impl Pending {
    /// Keeps `reply`, the request's, made at `now`: if it has a status of
    /// the procedure ([`has_a_status`]) and fits its slot ([`REPLY_ROOM`];
    /// one that does not is counted, and not kept). Either way the
    /// request is no longer in flight.
    pub(crate) fn made(mut self, reply: &[u8], now: Instant) {
        let Some(cache) = self.cache.take() else {
            return;
        };
        let metrics = &cache.metrics;
        let Some(mut shard) = cache.shard(self.key.shard()) else {
            return;
        };
        shard.in_flight.remove(&self.key.ident);
        if has_a_status(reply) {
            keep(&mut shard, self.key, reply, now, metrics);
        }
    }
}

/// Keeps `reply` for `key` in `shard`, if it fits a slot; one that does
/// not is counted, and not kept, whole or cut short.
fn keep(shard: &mut Shard, key: Key, reply: &[u8], now: Instant, metrics: &Metrics) {
    let mut room = [0u8; REPLY_ROOM];
    let (Some(into), Ok(length)) = (room.get_mut(..reply.len()), u16::try_from(reply.len())) else {
        metrics
            .server
            .reply_cache_not_kept_total
            .fetch_add(1, Relaxed);
        return;
    };
    into.copy_from_slice(reply);
    let at = shard.slot(now, metrics);
    let slot = Slot {
        key,
        made: now,
        length,
        reply: room,
    };
    match shard.slots.get_mut(at) {
        Some(taken) => *taken = slot,
        None => shard.slots.push(slot),
    }
    shard.kept.insert(key.ident, at);
    metrics.server.reply_cache_entries.fetch_add(1, Relaxed);
}

impl Drop for Pending {
    fn drop(&mut self) {
        // Dropped without a reply: no longer in flight, nothing kept.
        if let Some(cache) = self.cache.take()
            && let Some(mut shard) = cache.shard(self.key.shard())
        {
            shard.in_flight.remove(&self.key.ident);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    /// The client most tests call from.
    fn client() -> Peer {
        Peer::new("192.0.2.1:800".parse().unwrap())
    }

    /// An NFSv3 call of `procedure` with `xid`, an AUTH_SYS credential of
    /// `uid`, and `arguments`.
    fn call_as(xid: u32, procedure: u32, uid: u32, arguments: &[u8]) -> Vec<u8> {
        // AUTH_SYS: stamp, machine name "c", uid, gid, no more gids.
        let credential = [0, 1, u32::from_be_bytes(*b"c\0\0\0"), uid, 100, 0];
        let mut call: Vec<u8> = [xid, 0, 2, 100003, 3, procedure, 1, 24]
            .into_iter()
            .chain(credential)
            .chain([0, 0])
            .flat_map(u32::to_be_bytes)
            .collect();
        call.extend_from_slice(arguments);
        call
    }

    fn call(xid: u32, procedure: u32, arguments: &[u8]) -> Vec<u8> {
        call_as(xid, procedure, 1000, arguments)
    }

    /// Where a call's arguments start: after its 24 bytes of header, the
    /// credential (8 and 24) and the verifier (8).
    const ARGUMENTS: usize = 24 + 8 + 24 + 8;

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

    fn first(seen: Seen) -> Pending {
        match seen {
            Seen::First(pending) => pending,
            other => panic!("{other:?}"),
        }
    }

    fn answered(seen: Seen) -> Vec<u8> {
        match seen {
            Seen::Answered(reply) => reply.to_vec(),
            other => panic!("{other:?}"),
        }
    }

    fn counter(cache: &ReplyCache, of: fn(&ServerCounters) -> &AtomicU64) -> u64 {
        of(&cache.metrics.server).load(Relaxed)
    }

    type ServerCounters = crate::metrics::ServerMetrics;

    fn cache() -> Arc<ReplyCache> {
        ReplyCache::new(Arc::new(Metrics::new()))
    }

    /// The ten procedures nfsd keeps the replies of are kept, and no
    /// other: not an idempotent procedure, not another program or
    /// version, not a reply, not a record too short to say.
    #[test]
    fn the_procedures_that_are_not_idempotent_are_kept_and_no_other() {
        for procedure in 0..=22 {
            let kept = [2, 7, 8, 9, 10, 11, 12, 13, 14, 15].contains(&procedure);
            let key = Key::of(&call(1, procedure, b""), client());
            assert_eq!(key.is_some(), kept, "{procedure}");
        }
        let write = call(1, 7, b"abcd");
        let with = |at: usize, word: u32| {
            let mut other = write.clone();
            other[at..at + 4].copy_from_slice(&word.to_be_bytes());
            other
        };
        assert!(Key::of(&with(4, 1), client()).is_none(), "a reply");
        assert!(Key::of(&with(12, 100005), client()).is_none(), "MOUNT");
        assert!(Key::of(&with(16, 4), client()).is_none(), "version 4");
        assert!(Key::of(&with(8, 3), client()).is_none(), "RPC version 3");
        assert!(Key::of(&write[..23], client()).is_none(), "cut short");
        assert!(Key::of(&write[..24], client()).is_some());
    }

    /// A copy has its original's client (address and port), xid,
    /// procedure, length and first 256 bytes of arguments; a call that
    /// differs in any is another. Its credential and verifier are not
    /// looked at, as nfsd sums the arguments alone: a copy sent with
    /// another credential of the same length is still a copy.
    #[test]
    fn a_copy_is_told_by_client_xid_procedure_length_and_arguments() {
        let arguments = vec![7u8; 400];
        let here = "192.0.2.1:800";
        let key =
            |record: &[u8], from: &str| Key::of(record, Peer::new(from.parse().unwrap())).unwrap();
        let with = |at: usize| {
            let mut other = arguments.clone();
            other[at] = 8;
            key(&call(5, 7, &other), here)
        };
        let original = key(&call(5, 7, &arguments), here);
        let others = [
            ("the port", key(&call(5, 7, &arguments), "192.0.2.1:801")),
            ("the address", key(&call(5, 7, &arguments), "192.0.2.2:800")),
            ("the xid", key(&call(6, 7, &arguments), here)),
            ("the procedure", key(&call(5, 8, &arguments), here)),
            ("the length", key(&call(5, 7, &arguments[..399]), here)),
            ("the first byte", with(0)),
            ("byte 255", with(COMPARED - 1)),
        ];
        for (what, other) in others {
            assert_ne!(other, original, "{what}");
        }
        let mut flavor = call(5, 7, &arguments);
        flavor[ARGUMENTS - 8..ARGUMENTS - 4].copy_from_slice(&1u32.to_be_bytes());
        let copies = [
            ("the same", key(&call(5, 7, &arguments), here)),
            ("byte 256", with(COMPARED)),
            (
                "the credential",
                key(&call_as(5, 7, 2000, &arguments), here),
            ),
            ("the verifier's flavor", key(&flavor, here)),
            // An IPv4 client mapped into IPv6 is the IPv4 client.
            (
                "mapped",
                key(&call(5, 7, &arguments), "[::ffff:192.0.2.1]:800"),
            ),
        ];
        for (what, copy) in copies {
            assert_eq!(copy, original, "{what}");
        }
        // The arguments are found after a verifier of any length.
        let verified = |body: [u8; 8]| {
            let mut record = call(5, 7, &arguments);
            record[ARGUMENTS - 4..ARGUMENTS].copy_from_slice(&8u32.to_be_bytes());
            record.splice(ARGUMENTS..ARGUMENTS, body);
            key(&record, here)
        };
        assert_eq!(verified([1; 8]), verified([2; 8]), "a verifier's body");
        assert_ne!(verified([1; 8]).payload, original.payload, "its length");
        // A record shorter than what is compared is compared whole.
        assert_ne!(
            key(&call(5, 7, b"abcd"), here),
            key(&call(5, 7, b"abce"), here)
        );
        // A record whose credential claims more than it holds hashes no
        // arguments, and is still told by the rest.
        let mut cut = call(5, 7, b"abcd");
        cut[28..32].copy_from_slice(&4000u32.to_be_bytes());
        assert_eq!(key(&cut, here).ident, key(&call(5, 7, b"abcd"), here).ident);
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

    /// The copy of a request in flight is dropped; once the request is
    /// answered, its copy gets the reply kept, byte for byte. A request
    /// dropped without a reply, or answered before its procedure ran,
    /// keeps nothing, and its next copy is executed.
    #[tokio::test(start_paused = true)]
    async fn a_copy_in_flight_is_dropped_and_one_answered_gets_the_reply_kept() {
        let cache = cache();
        let now = Instant::now();
        let (write, other) = (call(1, 7, b"abcd"), call(2, 7, b"abcd"));
        let original = first(cache.seen(&write, client(), now));
        assert!(format!("{original:?}").contains("cache: Some(ReplyCache)"));
        assert!(matches!(cache.seen(&write, client(), now), Seen::InFlight));
        let another = first(cache.seen(&other, client(), now));
        let getattr = cache.seen(&call(1, 1, b""), client(), now);
        assert!(matches!(getattr, Seen::Unkept));
        assert_eq!(
            counter(&cache, |c| &c.reply_cache_dropped_in_flight_total),
            1
        );

        let made = reply(0, 13);
        original.made(&made, now);
        assert_eq!(answered(cache.seen(&write, client(), now)), made);
        assert_eq!(answered(cache.seen(&write, client(), now)), made);
        assert_eq!(counter(&cache, |c| &c.reply_cache_answered_total), 2);

        // Dropped without a reply: forgotten, executed again.
        drop(another);
        let again = first(cache.seen(&other, client(), now));
        // Answered GARBAGE_ARGS: nothing kept.
        again.made(&reply(4, 0), now);
        drop(first(cache.seen(&other, client(), now)));
        assert_eq!(counter(&cache, |c| &c.reply_cache_entries), 1);
        assert!(
            cache
                .shards
                .iter()
                .all(|shard| shard.lock().unwrap().in_flight.is_empty())
        );
    }

    /// A call of the client, xid and procedure of one in flight that
    /// carries something else is executed and keeps nothing; of one
    /// answered, it is executed and kept in its place. Each is counted.
    #[tokio::test(start_paused = true)]
    async fn a_call_that_differs_from_its_original_is_executed() {
        let cache = cache();
        let now = Instant::now();
        let (write, changed) = (call(1, 7, b"abcd"), call(1, 7, b"abce"));
        let original = first(cache.seen(&write, client(), now));
        assert!(matches!(cache.seen(&changed, client(), now), Seen::Other));
        original.made(&ok(), now);
        let instead = first(cache.seen(&changed, client(), now));
        assert_eq!(
            counter(&cache, |c| &c.reply_cache_payload_mismatches_total),
            2
        );
        instead.made(&reply(0, 17), now);
        assert_eq!(answered(cache.seen(&changed, client(), now)), reply(0, 17));
        assert!(matches!(cache.seen(&write, client(), now), Seen::First(_)));
        assert_eq!(counter(&cache, |c| &c.reply_cache_entries), 0);
    }

    /// A reply is kept 120 seconds from when it was made, and its answers
    /// from the cache do not extend that; then its copy is executed.
    #[tokio::test(start_paused = true)]
    async fn a_reply_is_kept_for_its_time_from_when_it_was_made() {
        assert_eq!(KEPT_FOR, Duration::from_secs(120));
        let cache = cache();
        let made = Instant::now() + Duration::from_secs(5);
        let write = call(1, 7, b"abcd");
        first(cache.seen(&write, client(), made)).made(&ok(), made);
        for after in [0, 1, 60_000, 119_999] {
            let now = made + Duration::from_millis(after);
            assert_eq!(answered(cache.seen(&write, client(), now)), ok(), "{after}");
        }
        let later = made + KEPT_FOR;
        let again = first(cache.seen(&write, client(), later));
        assert_eq!(counter(&cache, |c| &c.reply_cache_entries), 0);
        // Answered again, it is kept from then.
        again.made(&ok(), later);
        let now = later + KEPT_FOR - Duration::from_millis(1);
        assert_eq!(answered(cache.seen(&write, client(), now)), ok());
    }

    /// `count` xids whose calls are all kept in one shard: among the
    /// first `256 * count`, of which a 64th are of any one shard (a
    /// search with no end would hang where the shards are not filled).
    fn of_one_shard(count: usize) -> Vec<u32> {
        let shard = |xid: u32| Key::of(&call(xid, 7, b""), client()).unwrap().shard();
        let one = shard(0);
        let of_it = (0..256 * count as u32).filter(|xid| shard(*xid) == one);
        let found: Vec<u32> = of_it.take(count).collect();
        assert_eq!(found.len(), count, "of shard {one}");
        found
    }

    /// A shard keeps its latest `PER_SHARD` replies: the next takes the
    /// slot of the oldest, which is forgotten and counted when it was
    /// forgotten before its time. A request in flight is never pushed
    /// out, however many are kept after it; nor is a reply with the slot
    /// its client's call was answered from before.
    #[tokio::test(start_paused = true)]
    async fn the_oldest_reply_of_a_shard_is_pushed_out_first() {
        assert_eq!((ENTRIES, SHARDS, PER_SHARD), (65_536, 64, 1024));
        assert_eq!(std::mem::size_of::<Slot>(), 376);
        let cache = cache();
        let start = Instant::now();
        let xids = of_one_shard(PER_SHARD + 6);
        let write = |xid: u32| call(xid, 7, b"abcd");
        // Those pushed out early, and those kept.
        let counted = || {
            let early = counter(&cache, |c| &c.reply_cache_evicted_early_total);
            (early, counter(&cache, |c| &c.reply_cache_entries))
        };
        let in_flight = first(cache.seen(&write(xids[0]), client(), start));
        for (n, xid) in xids[1..PER_SHARD + 3].iter().enumerate() {
            let at = start + Duration::from_millis(n as u64);
            first(cache.seen(&write(*xid), client(), at)).made(&ok(), at);
        }
        let now = start + Duration::from_secs(10);
        let seen = |xid: u32| cache.seen(&write(xid), client(), now);
        // Kept: PER_SHARD + 2, of which the two oldest are gone.
        assert!(matches!(seen(xids[0]), Seen::InFlight), "never pushed out");
        for xid in &xids[3..PER_SHARD + 3] {
            assert_eq!(answered(seen(*xid)), ok(), "{xid}");
        }
        assert_eq!(counted(), (2, PER_SHARD as u64));
        drop(first(seen(xids[1])));
        drop(first(seen(xids[2])));
        drop(in_flight);
        // The call of xids[4], carrying something else, is executed, and
        // its reply takes the next slot, that of xids[3]. The slot after
        // it still holds what xids[4] was answered before: the reply
        // that takes that one pushes nothing out with it.
        let changed = call(xids[4], 7, b"abce");
        first(cache.seen(&changed, client(), now)).made(&reply(0, 5), now);
        first(seen(xids[PER_SHARD + 3])).made(&ok(), now);
        assert_eq!(answered(cache.seen(&changed, client(), now)), reply(0, 5));
        assert_eq!(counted(), (3, PER_SHARD as u64));
        // The next two take the slots of the replies made 4 and 5 ms
        // after the start, 120 seconds after the first of them was made:
        // that one has had its time and is not counted, the other is.
        let late = start + Duration::from_millis(4) + KEPT_FOR;
        for (xid, early) in [(xids[PER_SHARD + 4], 3), (xids[PER_SHARD + 5], 4)] {
            first(cache.seen(&write(xid), client(), late)).made(&ok(), late);
            assert_eq!(counted(), (early, PER_SHARD as u64));
        }
    }

    /// The xids of one Linux client step by one in the byte order of its
    /// host, so on the wire its low byte or its high byte steps: either
    /// way they fill every shard alike, within a quarter of its share.
    #[test]
    fn the_xids_of_one_client_fill_the_shards_evenly() {
        let orders: [fn(u32) -> u32; 2] = [std::convert::identity, u32::swap_bytes];
        for order in orders {
            let mut filled = [0usize; SHARDS];
            for step in 0..ENTRIES as u32 {
                let xid = order(0x1234_5678u32.wrapping_add(step));
                filled[Key::of(&call(xid, 7, b""), client()).unwrap().shard()] += 1;
            }
            let (least, most) = (filled.iter().min().unwrap(), filled.iter().max().unwrap());
            assert!(
                *least >= PER_SHARD * 3 / 4 && *most <= PER_SHARD * 5 / 4,
                "{filled:?}"
            );
        }
    }

    /// A reply that fits its slot is kept whole; one a byte longer is not
    /// kept at all, cut short or otherwise, and is counted.
    #[tokio::test(start_paused = true)]
    async fn a_reply_longer_than_a_slot_is_not_kept() {
        let cache = cache();
        let now = Instant::now();
        for (xid, length) in [(1, REPLY_ROOM), (2, REPLY_ROOM + 1)] {
            let mut made = ok();
            made.resize(length, 0xab);
            let write = call(xid, 7, b"abcd");
            first(cache.seen(&write, client(), now)).made(&made, now);
            match cache.seen(&write, client(), now) {
                Seen::Answered(kept) => assert_eq!(kept.to_vec(), made, "{length}"),
                Seen::First(_) => assert_eq!(length, REPLY_ROOM + 1),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(counter(&cache, |c| &c.reply_cache_not_kept_total), 1);
        assert_eq!(counter(&cache, |c| &c.reply_cache_entries), 1);
    }

    /// The largest reply of each of the ten procedures, encoded as the
    /// server encodes it, with a handle of 64 bytes and every optional
    /// part there, fits a slot; the largest of all fills it.
    #[test]
    fn the_largest_reply_of_each_procedure_fits_its_slot() {
        use crate::protocol::v3::nfs::{fattr3, ftype3, nfsstat3, nfstime3};
        use crate::protocol::v3::reply::*;
        let time = |seconds| nfstime3 {
            seconds,
            nseconds: 0,
        };
        let attributes = fattr3 {
            type_: ftype3::NF3REG,
            mode: 0o644,
            nlink: 1,
            uid: 10,
            gid: 20,
            size: 4096,
            used: 4096,
            rdev: 0,
            fsid: 7,
            fileid: 8,
            atime: time(1),
            mtime: time(2),
            ctime: time(3),
        };
        let wcc = || WccData {
            before: Some(WccAttr {
                size: 4096,
                mtime: time(2),
                ctime: time(3),
            }),
            after: Some(attributes.clone()),
        };
        let ok = nfsstat3::NFS3_OK;
        let length = |reply: &dyn Fn(&mut Vec<u8>)| {
            let mut body = Vec::new();
            reply(&mut body);
            let whole = crate::protocol::v3::rpc::RpcMessage::create_success_reply_with_data(
                1,
                BytesMut::from(body.as_slice()),
            );
            whole.unwrap().len()
        };
        let encoded = |reply: &dyn NfsReply| length(&|out| reply.encode(out).unwrap());
        let made = MadeReply {
            status: ok,
            obj: Some(vec![0xfe; 64]),
            obj_attributes: Some(attributes.clone()),
            dir_wcc: wcc(),
        };
        let lengths = [
            (
                "SETATTR",
                encoded(&SetattrReply {
                    status: ok,
                    obj_wcc: wcc(),
                }),
            ),
            // WRITE3resok (RFC 1813 3.3.7): its wcc_data, count, committed
            // and the 8 bytes of its verifier.
            (
                "WRITE",
                length(&|out| {
                    SetattrReply {
                        status: ok,
                        obj_wcc: wcc(),
                    }
                    .encode(out)
                    .unwrap();
                    out.extend_from_slice(&[0; 16]);
                }),
            ),
            ("CREATE, MKDIR, SYMLINK, MKNOD", encoded(&made)),
            (
                "REMOVE",
                encoded(&RemoveReply {
                    status: ok,
                    dir_wcc: wcc(),
                }),
            ),
            (
                "RMDIR",
                encoded(&RmdirReply {
                    status: ok,
                    dir_wcc: wcc(),
                }),
            ),
            (
                "RENAME",
                encoded(&RenameReply {
                    status: ok,
                    fromdir_wcc: wcc(),
                    todir_wcc: wcc(),
                }),
            ),
            (
                "LINK",
                encoded(&LinkReply {
                    status: ok,
                    file_attributes: Some(attributes.clone()),
                    linkdir_wcc: wcc(),
                }),
            ),
        ];
        for (procedure, length) in lengths {
            assert!(length <= REPLY_ROOM, "{procedure}: {length}");
        }
        let largest = lengths.iter().map(|(_, length)| *length).max();
        assert_eq!(largest, Some(REPLY_ROOM));
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// What the cache holds, measured as what the process holds: next to
    /// nothing until a reply is kept, and full no more than `MEMORY`,
    /// which the budget keeps for it, however many it has kept and
    /// pushed out since.
    fn the_cache_holds_what_it_is_counted_for(_alone) {
        use crate::test_allocations::{live_bytes, peak_bytes, peak_reset};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let now = Instant::now();
            let base = live_bytes();
            peak_reset();
            let cache = cache();
            drop(first(cache.seen(&call(1, 7, b"abcd"), client(), now)));
            let idle = usize::try_from(live_bytes() - base).unwrap();
            assert!(idle < 64 * 1024, "{idle} bytes before anything is kept");
            let mut made = vec![0u8; REPLY_ROOM];
            made[..ok().len()].copy_from_slice(&ok());
            for xid in 0..4 * ENTRIES as u32 {
                first(cache.seen(&call(xid, 7, b"abcd"), client(), now)).made(&made, now);
            }
            assert_eq!(counter(&cache, |c| &c.reply_cache_entries), ENTRIES as u64);
            let (held, peak) = (live_bytes() - base, peak_bytes() - base);
            println!("a full cache: {held} bytes held, {peak} at most");
            let peak = usize::try_from(peak).unwrap();
            assert!((MEMORY * 3 / 4..=MEMORY).contains(&peak), "{peak}");
            drop(cache);
        });
    }
    }
}
