//! The sizes a request may claim, each with its basis: what the server
//! enforces and what FSINFO advertises are these constants, read from
//! here and nowhere else.
//!
//! The rule for each: RFC 1813 (NFSv3) or RFC 5531 (RPC) where it says;
//! where it is silent, what Linux nfsd does (v6.12 sources cited). The
//! wire maxima live in the XDR specifications (`xdr/v3/*.x`), because the
//! decoder is what enforces them, before it allocates (a name's by
//! reading past one longer, `protocol::v3::filename`); the
//! constants below are read from the generated code, so a change there is
//! a change here.
//!
//! | Kind | Value | When a request exceeds it |
//! |------|-------|---------------------------|
//! | record | [`MAX_RECORD`] | the connection is closed |
//! | WRITE's data | [`MAX_RECORD`] | decode failure |
//! | a name | [`MAX_NAME`] | NFS3ERR_NAMETOOLONG |
//! | a SYMLINK's target | [`MAX_PATH`] | NFS3ERR_NAMETOOLONG |
//! | READ count | [`MAX_DATA`] | a short read |
//! | WRITE data | [`MAX_DATA`] | a short write |
//! | WRITE `count` other than the data's length | - | decode failure |
//! | offset + length | [`MAX_FILE_SIZE`] | WRITE: NFS3ERR_FBIG; READ: a short read |
//! | READDIR `count`, READDIRPLUS `maxcount` | [`MAX_DIR_REPLY`] | a shorter reply |
//!
//! "Decode failure" is GARBAGE_ARGS, what the server answers for
//! arguments it cannot decode (`protocol::v3::rpc::GarbageArgs`), and
//! nfsd's answer to each of these.
//!
//! Fields RFC 1813 and RFC 5531 give a maximum of their own keep it: a
//! file handle (64 bytes), a credential or verifier body (400), the
//! AUTH_SYS machine name (255) and group list (16), a MOUNT path (1024).
//!
//! ## What a hostile host can and cannot do
//!
//! A connection holds at most one record being read, or read whole and
//! waiting to be executed ([`MAX_RECORD`]). Its requests in flight, one
//! for a connection whose peer has proven nothing and up to
//! `rpc::connections::MOST_IN_FLIGHT` for a proven one, each hold their
//! record while they are executed; then the record is let go, and the
//! reply, for a READ about [`MAX_DATA`], is held, once, until the peer
//! takes it, or until its socket has taken no more of it for 30 seconds,
//! which closes the connection (`rpc::connections::REPLY_STALL` says
//! what a socket's taking is). No request is in flight without a permit,
//! of which there are as many as the budget below counts. While a
//! READ, a WRITE or a SYMLINK executes, its data is held once and not
//! copied (`rpc::server`'s tests
//! `what_one_executing_request_holds_at_most` and
//! `what_one_connection_holds_at_most` measure it: one record and less
//! than 256 KiB). A request that names an entry holds no more: a name
//! over [`MAX_NAME`] is read past and never kept. The memory budget
//! counts a request in flight at that
//! (`rpc::connections::REQUEST_MEMORY`), a connection at its one request
//! and the record it reads, which is `CONNECTION_MEMORY`, and the replies
//! the server keeps so as not to execute a retransmission again, once for
//! all connections (`rpc::reply_cache::MEMORY`). That is what the server
//! holds for its connections, not what the kernel does: "What the budget
//! does not count", below. A
//! connection told to close ends
//! at once, but one with requests being executed, which finishes them
//! first; the reply of each that succeeded is still written, abandoned
//! only when the peer does not take it within five seconds of the close
//! (`crate::rpc::connections`). So:
//!
//! - **Unproven connections** (whose peer has made no NFS call answered
//!   NFS3_OK): at most 64 a listener (`MAX_UNPROVEN_CONNECTIONS`); about
//!   64 MiB a listener, measured (`what_unproven_connections_hold_is_bounded`).
//! - **All connections**, proven or not, of all listeners together: at
//!   most the budget `crate::startup::connection_budget` sets, each with
//!   one request in flight, and as many requests more in flight, shared
//!   among them (`rpc::connections::Permits`). The connections are the
//!   smaller of what the descriptor limit allows (keeping the four
//!   descriptors a request can hold in the backend,
//!   `fsal::local::DESCRIPTORS_PER_REQUEST`, for each connection's own
//!   request and for each shared one) and what half the memory the
//!   process may use allows at `CONNECTION_MEMORY` a connection and
//!   `REQUEST_MEMORY` a shared request, the eight spare connections
//!   counted as connections in both (`crate::startup::by_descriptors`,
//!   `by_memory`), or
//!   `[server] max_connections`;
//!   `[server] max_shared_requests` replaces the number of shared
//!   requests. What the reply cache holds (`rpc::reply_cache::MEMORY`)
//!   is taken from that half first. At 1024 descriptors and plenty of
//!   memory that is 77 connections and 77 shared requests (a quarter of
//!   the descriptors being the files kept open,
//!   `fsal::local::open_files_for`); in a pod limited to 512 MiB, 58 and
//!   58; in the deployment's pod (2 GiB, 1,048,576 descriptors), 277 and
//!   277, what the memory allows. An export
//!   added at run time lowers the connections by what its descriptors
//!   take (`crate::startup::ConnectionPlan`). At the budget a
//!   newcomer takes the place of the oldest unproven connection of any
//!   listener, which closes at once; it is refused, counted and logged
//!   when every open connection is proven, or when the spare places are
//!   taken by connections still finishing a request. The backend never
//!   runs out of descriptors because of connections, and the server
//!   holds at most half the memory for them and their requests (unless
//!   `max_connections` says more, which startup warns of), beside what
//!   the kernel holds. The memory read is the process's own cgroup's
//!   limit (and the machine's): a lower limit set on a cgroup above it is
//!   not seen, and the budget is then too high for it.
//! - **Over UDP**, on a server with locks on (`crate::rpc::datagram`): one
//!   datagram of at most 2 KiB at a time on each of two sockets, and
//!   eight notices being seen to (`MOST_NOTICES`). The sockets are bound
//!   before the budget counts the descriptors startup has opened, so
//!   they are among them.
//!
//! What a hostile host still can do: a host that can prove connections
//! (any host that reaches MOUNT and NFS can: MNT checks no client address
//! here, and a GETATTR of the root it returns proves the connection) can
//! take every place in the budget and so keep new clients out, holding up
//! to `CONNECTION_MEMORY` in each, and can hold every shared permit for
//! as long as it likes, with requests it sends and replies it takes
//! slowly: `REPLY_STALL` closes a connection whose socket takes nothing
//! more of a reply for 30 seconds, not one that takes little, and each
//! such connection holds up to `MOST_IN_FLIGHT` less one of them. The
//! other connections are then served one request at a time, each with
//! the permit of its own, as all were before requests of a connection
//! were served at once, and no worse. Measured (2026-12-04, Linux 6.8,
//! 17 shared permits, all held by three connections that took their
//! READ replies at 8 KiB/s): a client on one connection did 7,697 reads
//! of 4 KiB a second at a queue depth of 32, where alone it did 78,787
//! and before this change 4,067 to 8,185. A host that proves nothing
//! cannot: at the budget its connections make room for newcomers, and
//! it has no shared permit. Neither can take descriptors from the
//! backend nor cut off clients already connected. A limit per address,
//! or lists of clients, would stop the first, and a limit on what one
//! connection may take of the shared permits the second; none is here.
//! And a host with as many connections as the budget, writing on all of
//! them at once, can fill a pod's memory through what the kernel holds
//! in their sockets, which the budget does not count, and have the
//! kernel kill the server: measured, in "What the budget does not
//! count", below.
//!
//! A request executing in the backend keeps its connection's place until
//! the backend returns. READDIR and READDIRPLUS, whatever count they ask
//! for and however large the directory, read no more of it than one reply
//! holds ([`MAX_DIR_REPLY`]) and one read ahead (64 KiB of entries): at
//! most 37,445 entries a READDIR (28 bytes each at the least), and at
//! most 29,124 a READDIRPLUS (36 bytes at the least), each of which it
//! looks at once, at four system calls a look. One kind of entry is
//! outside that count: a name that cannot be sent (longer than 255 bytes
//! once what is not UTF-8 in it is replaced, `crate::nfs::dir_reply`) is
//! left out and takes no room in the reply, so a run of such names is
//! read through by the one request that comes to it, however long the
//! run. Its time grows with the run and its memory does not (nothing is
//! kept of an entry left out), and such names are made by someone on the
//! server: a name that comes through NFS is text. The reply is written
//! into one buffer of the size the request allows, at most
//! [`MAX_DIR_REPLY`] bytes and the reply's header
//! (`crate::nfs::dir_reply`), measured with the rest
//! (`what_one_executing_request_holds_at_most`).
//!
//! ## What the budget does not count
//!
//! The budget is of what the server itself holds. What the kernel holds
//! for it is charged to the same cgroup, so a pod's memory limit counts
//! both, and is the kernel's to keep within it:
//!
//! - **A socket's two buffers.** The server sets them no size, and the
//!   kernel sizes each by its traffic, up to the maxima of
//!   `net.ipv4.tcp_rmem` and `tcp_wmem`: unless set, 6 MiB to receive in
//!   Linux 6.8 and 32 MiB in 7.0, and 4 MiB to send (net/ipv4/tcp.c,
//!   `tcp_init`). Measured (2026-12-04, Linux 6.8, a pod limited to
//!   512 MiB): 16 connections receiving WRITEs of 1 MiB had 77.7 MiB in
//!   them (`sock` in the cgroup's `memory.stat`), 4.9 MiB each, and
//!   nothing was killed.
//!
//!   That is what was measured, not a bound, and the budget has none
//!   for it. The buffers of the budget's connections, each at its most,
//!   come to more than a small pod has: some sixty connections in a pod
//!   of 512 MiB, at 10 MiB each and more. A receive buffer fills only
//!   while the server does not read its connection (which has all the
//!   requests in flight it may, or waits for a permit), and a send
//!   buffer only while the peer is slow to take its replies; a host
//!   with proven connections can bring about both. What the kernel then
//!   does for a cgroup short of memory (read at v6.8 and at v7.0, which
//!   has `mem_cgroup_charge_skmem` as `mem_cgroup_sk_charge` and
//!   `mem_cgroup_under_socket_pressure` as
//!   `mem_cgroup_sk_under_memory_pressure`):
//!   - socket memory is charged to the cgroup as the rest of the pod's
//!     is (mm/memcontrol.c, `mem_cgroup_charge_skmem`). At the limit, a
//!     charge made within a call of the server's (a reply being
//!     written) first reclaims the pod's pages, its page cache before
//!     all (`try_charge_memcg`: `try_to_free_mem_cgroup_pages`): socket
//!     memory takes the place of cached pages of files first;
//!   - data that arrives is charged as it arrives, for the most part in
//!     the network's soft interrupt, where nothing can be reclaimed: it
//!     is charged all the same, past the limit (include/net/sock.h,
//!     `gfp_memcg_charge`: `GFP_ATOMIC`; `try_charge_memcg`: forced for
//!     `__GFP_HIGH`). So the pod can read above its limit for a time,
//!     until a charge that can reclaim does;
//!   - while reclaim in the pod frees little of what it scans, the
//!     pod's sockets are under memory pressure, a second at a time
//!     (mm/vmpressure.c, `vmpressure`; include/linux/memcontrol.h,
//!     `mem_cgroup_under_socket_pressure`; include/net/tcp.h,
//!     `tcp_under_memory_pressure`). Then neither their windows nor
//!     their buffers grow (net/ipv4/tcp_input.c, `tcp_grow_window`,
//!     `tcp_clamp_window`, `tcp_should_expand_sndbuf`), and a
//!     connection whose receive buffer is more than half full offers
//!     its peer a window of four segments at the most
//!     (net/ipv4/tcp_output.c, `__tcp_select_window`:
//!     `tcp_adjust_rcv_ssthresh`);
//!   - with nothing left to reclaim, a charge that may wait calls the
//!     cgroup's OOM killer, whatever it is a charge for
//!     (`try_charge_memcg`: `mem_cgroup_oom`). The pressure above slows
//!     what comes in and gives back nothing already held, so socket
//!     memory can be what fills the pod.
//!
//!   Startup says what the buffers could come to at the budget it has
//!   worked out (the connections that may be open, each at both
//!   maxima), and warns when that and what the server counts for itself
//!   are more than the memory (`crate::startup::Budget::sockets`,
//!   `sockets_warning`). The budget stays as it was worked out:
//!   `[server] max_connections` is what lowers it.
//!
//!   Measured (2026-12-05, Linux 6.8 and 7.0, a pod limited to 512 MiB,
//!   one Linux client on the server's machine with as many connections
//!   as the server takes, on every one of them more WRITEs of 1 MiB
//!   outstanding than it may have in flight, 30 seconds a run):
//!   - with `[server] max_connections = 48`, and as many shared
//!     requests, the server held in five runs of five on each kernel,
//!     at 204 to 241 MiB of its own (`anon`) and 125 to 238 MiB in
//!     socket buffers (`sock`), the page cache giving way to both;
//!   - with 56 the kernel killed it, in three runs of four on 6.8 and
//!     three of three on 7.0, at 210 to 261 MiB of its own and 186 to
//!     295 MiB in socket buffers. The 62 connections the budget worked
//!     out for that pod then (58 since the reply cache) are past that,
//!     and the one run made at them, on 6.8, was killed as well;
//!   - READs of 1 MiB the same way killed nothing: at 62, five runs of
//!     five on each kernel, 158 to 190 MiB of its own and 10 MiB at the
//!     most in socket buffers;
//!   - the server as it was before requests of a connection were served
//!     at once, at the 60 connections it worked out for that pod, held
//!     under the same WRITEs in six runs of six: 90 to 105 MiB of its
//!     own, 104 to 261 MiB in socket buffers. The buffers are no more
//!     now than they were. What is new is the server's own part, which
//!     with a request in flight for every permit comes to the half of
//!     the memory the budget gives it, and at times a little over
//!     (thread stacks and the allocator's own are in `anon` and not in
//!     the count).
//!
//!   So a pod sized near its budget does not survive clients that all
//!   write at once, and what is set against that is
//!   `[server] max_connections`: `arcticwolf.example.toml` says how to
//!   choose it.
//!
//!   Why no size is set all the same: a buffer given a size is tuned no
//!   more, and the window a connection offers is clamped to it
//!   (net/core/sock.c, `__sock_set_rcvbuf`: `SOCK_RCVBUF_LOCK`;
//!   net/ipv4/tcp_minisocks.c, `tcp_openreq_init_rwin`). Measured
//!   (2026-12-04, Linux 6.8, one connection, 1 MiB at a queue depth of
//!   8, 1 ms of delay each way): with both set to 208 KiB, READs fell
//!   from 1361 to 173 MiB/s and WRITEs from 338 to 99. A size small
//!   enough to count costs a link with any delay that much, so the
//!   buffers are left to the kernel and out of the count. nfsd sets
//!   none for TCP either (only for UDP, net/sunrpc/svcsock.c,
//!   `svc_udp_init`).
//! - **Pages of the files** it reads and writes, those written and not
//!   yet on disk among them: the kernel's cache, which it reclaims and
//!   writes out. Measured in the same pod: 122 to 131 MiB dirty at the
//!   most under buffered WRITEs of 1 MiB, and nothing was killed.
//!
//! NFSv4: the rule of the bounds test (`tests/test_xdr_bounds.rs`, every
//! variable-length field bounded by a record) is not enough for an array
//! of structures: the decoder reserves its maximum times the element's
//! size, and a COMPOUND's `nfs_argop4 argarray<>` bounded by a record
//! would reserve a million operations. nfsd caps a COMPOUND at
//! `NFSD_MAX_OPS_PER_COMPOUND`, 50 operations (fs/nfsd/nfsd.h); an
//! array's maximum must count elements, sized for what it holds. Replies
//! need bounds too: a 4.1 session negotiates `ca_maxresponsesize` (and
//! `ca_maxrequestsize`, which must not pass [`MAX_RECORD`]).

use crate::protocol::v3::{nfs, rpc};

/// The longest RPC record the server reads, all fragments together
/// (RFC 5531 section 11, record marking), 1 MiB + 4 KiB. A record that
/// would be longer closes the connection once its fragment header says
/// so, before anything is allocated for it.
///
/// RFC 5531 sets no maximum. nfsd: a service reads records up to
/// `sv_max_mesg`, which is `roundup(sv_max_payload + PAGE_SIZE,
/// PAGE_SIZE)` (net/sunrpc/svc.c, `__svc_create`); a fragment header that
/// would take the record past it closes the connection
/// (net/sunrpc/svcsock.c, `svc_tcp_read_marker`: "RPC fragment too
/// large", `svc_xprt_deferred_close`). Closing, not a reply: the rest of
/// the record would have to be read to find the next one.
///
/// It is also the maximum of every variable-length request field RFC 1813
/// gives none of its own but a link's text, which has [`MAX_PATH`], and a
/// name, which has [`MAX_NAME`]: WRITE's data. No field is longer than
/// the record that carries it. nfsd checks each claimed
/// length against the bytes of the record it holds (`xdr_inline_decode`);
/// the generated decoder here reserves a claimed length before reading
/// it, so it is the claim that is bounded.
pub const MAX_RECORD: usize = rpc::RPC_MAXRECORD as usize;

/// The most bytes one READ returns and one WRITE writes, 1 MiB: FSINFO's
/// `rtmax` and `wtmax`.
///
/// RFC 1813 sections 3.3.6, 3.3.7 and 3.3.19: a READ or WRITE of more
/// than `rtmax` / `wtmax` "will result in a short read" or "short write"
/// of at most that many bytes, which is what the server answers; the
/// buffer for a READ is never larger. nfsd: `NFSSVC_MAXBLKSIZE`
/// (`RPCSVC_MAXPAYLOAD`, 1 MiB, fs/nfsd/nfsd.h), the default payload on
/// a machine of 4 GiB or more (fs/nfsd/nfssvc.c,
/// `nfsd_get_default_max_blksize`); READ clamps its count to it
/// (fs/nfsd/nfs3proc.c, `nfsd3_proc_read`) and the WRITE decoder its data
/// (fs/nfsd/nfs3xdr.c, `nfs3svc_decode_writeargs`).
pub const MAX_DATA: u32 = nfs::NFS3_MAXDATA as u32;

/// The longest text of a symbolic link a SYMLINK may ask for, in bytes:
/// 4096, nfsd's `NFS3_MAXPATHLEN` (`PATH_MAX`, include/uapi/linux/nfs3.h).
///
/// RFC 1813 gives `nfspath3` no maximum and SYMLINK the status
/// NFS3ERR_NAMETOOLONG (section 3.3.10). nfsd answers that status to a
/// target longer than this before it copies it, and NFS3ERR_INVAL to one
/// of no length (fs/nfsd/nfs3proc.c, `nfsd3_proc_symlink`: `tlen`); so does
/// the SYMLINK handler, from the length the arguments claim
/// (`NfsMessage::symlink3_target_length`), before anything is decoded. It
/// is also `nfspath3`'s maximum in xdr/v3/nfs.x, so the generated decoder
/// reserves no more for one, whoever asks it. A target of exactly this
/// length is one byte more than Linux stores (`PATH_MAX` counts the
/// terminating NUL): the filesystem answers it, NFS3ERR_NAMETOOLONG too.
pub const MAX_PATH: u32 = nfs::NFS3_MAXPATHLEN as u32;

/// The longest name of an entry a request may give, in bytes: 255,
/// nfsd's `NFS3_MAXNAMLEN` (`NAME_MAX`, include/uapi/linux/nfs3.h), the
/// most ext4, XFS and btrfs take, and the most PATHCONF's `name_max`
/// says.
///
/// RFC 1813 gives `filename3` no maximum, and every procedure that takes
/// a name the status NFS3ERR_NAMETOOLONG (section 3.2, item 4). A name
/// that claims more is read past without being kept, and the procedure
/// answers NFS3ERR_NAMETOOLONG with its failure body
/// (`protocol::v3::filename`); nfsd refuses it while decoding, as
/// garbage (fs/nfsd/nfs3xdr.c, `svcxdr_decode_filename3`). A name within
/// it that the filesystem will not take is NFS3ERR_NAMETOOLONG from the
/// filesystem.
pub const MAX_NAME: usize = nfs::NFS3_MAXNAMLEN as usize;

/// The largest offset the server reads or writes to, and FSINFO's
/// `maxfilesize`: `i64::MAX`, the largest file offset (`off_t`) the
/// kernel takes.
///
/// RFC 1813 section 3.3.7: a WRITE that would make a file grow past the
/// server's limit is NFS3ERR_FBIG. nfsd: WRITE past `OFFSET_MAX`
/// (`LLONG_MAX`) is `nfserr_fbig`, and READ clamps its offset and count
/// to end there (fs/nfsd/nfs3proc.c, `nfsd3_proc_write`,
/// `nfsd3_proc_read`).
pub const MAX_FILE_SIZE: u64 = i64::MAX as u64;

/// The most bytes of a READDIR's or a READDIRPLUS's result the server
/// sends, whatever `count` or `maxcount` asks for: 1 MiB, as much as a
/// READ returns, and FSINFO's `dtpref`.
///
/// RFC 1813 sections 3.3.16 and 3.3.17: the two are "the maximum size of
/// the READDIR3resok structure, in bytes" (and of the READDIRPLUS3resok),
/// and "the server is free to return less than count bytes of data". nfsd
/// clamps them to the largest payload of the transport, `svc_max_payload`,
/// which is `NFSSVC_MAXBLKSIZE` at most (fs/nfsd/nfs3proc.c,
/// `nfsd3_init_dirlist_pages`). The reply is written into one buffer of
/// at most this size (`crate::nfs::dir_reply`), so it is also the most a
/// listing makes the server allocate for its reply.
pub const MAX_DIR_REPLY: u32 = MAX_DATA;

// The XDR specifications hold the record maximum twice, once in each file
// that needs it (xdrgen has no shared constants): they must agree, and the
// casts above must not have changed a value.
const _: () = assert!(nfs::RPC_MAXRECORD == rpc::RPC_MAXRECORD);
const _: () = assert!(MAX_RECORD as i64 == rpc::RPC_MAXRECORD);
const _: () = assert!(MAX_DATA as i64 == nfs::NFS3_MAXDATA);
const _: () = assert!(MAX_PATH as i64 == nfs::NFS3_MAXPATHLEN);
const _: () = assert!(MAX_NAME as i64 == nfs::NFS3_MAXNAMLEN);

/// The longest a WRITE call can be before its data: the RPC call header
/// (six words), a credential and a verifier of the largest body
/// (RFC 5531: 400 bytes each, after flavor and length), then WRITE3args
/// up to the data (a handle of 64 bytes with its length, offset, count,
/// stable, and the data's length).
const LONGEST_WRITE_HEADER: usize = 6 * 4 + 2 * (4 + 4 + 400) + (4 + 64) + 8 + 4 + 4 + 4;

// A listing's result of MAX_DIR_REPLY bytes, after the RPC reply header
// (six words) and its status, fits in one record.
const _: () = assert!(6 * 4 + 4 + MAX_DIR_REPLY as usize <= MAX_RECORD);

// A WRITE of MAX_DATA bytes, padded, fits in one record: the record limit
// never refuses a WRITE that FSINFO says the server takes.
const _: () = assert!(LONGEST_WRITE_HEADER + MAX_DATA as usize + 3 <= MAX_RECORD);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::{MountMessage, NfsMessage, RpcMessage};
    use crate::test_allocations::largest_allocation_in;

    /// The words and bytes of a request, in order.
    fn request(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn word(value: u32) -> [u8; 4] {
        value.to_be_bytes()
    }

    /// A request of some forty bytes whose one variable-length field, of
    /// each kind there is, claims 4 GiB (2^32 - 1 bytes) is refused by
    /// the decoder before it allocates more than a record: the claim is
    /// checked against the field's maximum first, and a name's, being
    /// over it, is read past until the request ends.
    #[test]
    fn a_field_claiming_4_gib_is_refused_before_it_is_allocated() {
        let claim = word(u32::MAX);
        let handle: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 1];
        let no_attributes = [0u8; 24];
        type Decode = fn(&[u8]) -> bool;
        let cases: [(&str, Vec<u8>, Decode); 6] = [
            (
                "filename3 (LOOKUP's name)",
                request(&[handle, &claim, b"abcd"]),
                |bytes| NfsMessage::deserialize_lookup3args(bytes).is_err(),
            ),
            (
                "nfspath3 (SYMLINK's target)",
                request(&[
                    handle,
                    &word(1),
                    b"a\0\0\0",
                    &no_attributes,
                    &claim,
                    b"abcd",
                ]),
                |bytes| NfsMessage::deserialize_symlink3args(bytes).is_err(),
            ),
            (
                "WRITE's data",
                request(&[handle, &[0; 8], &word(4), &word(2), &claim, b"abcd"]),
                |bytes| {
                    let record = bytes::Bytes::copy_from_slice(bytes);
                    NfsMessage::deserialize_write3args(&record).is_err()
                },
            ),
            (
                "fhandle3 (GETATTR's object)",
                request(&[&claim, b"abcdefgh"]),
                |bytes| NfsMessage::deserialize_getattr3args(bytes).is_err(),
            ),
            (
                "dirpath (MNT's path)",
                request(&[&claim, b"/data"]),
                |bytes| MountMessage::deserialize_dirpath(bytes).is_err(),
            ),
            (
                "opaque_auth (the call's credential)",
                request(&[
                    &word(1),
                    &word(0),
                    &word(2),
                    &word(100003),
                    &word(3),
                    &word(0),
                    &word(1),
                    &claim,
                    b"abcd",
                ]),
                |bytes| RpcMessage::deserialize_call(bytes).is_err(),
            ),
        ];
        for (field, bytes, refused) in cases {
            assert!(bytes.len() <= 48, "{field}: {} bytes", bytes.len());
            let (was_refused, largest) = largest_allocation_in(|| refused(&bytes));
            assert!(
                largest <= MAX_RECORD,
                "{field}: {largest} bytes allocated for a {}-byte request",
                bytes.len()
            );
            // The request ends long before the claim: refused for that
            // too, were the maximum not checked first.
            assert!(was_refused, "{field}");
        }
    }

    #[test]
    fn the_limits_are_the_numbers_their_basis_gives() {
        // nfsd: sv_max_mesg = roundup(1 MiB + PAGE_SIZE, PAGE_SIZE).
        assert_eq!(MAX_RECORD, 1024 * 1024 + 4096);
        assert_eq!(MAX_DATA, 1024 * 1024);
        // PATH_MAX.
        assert_eq!(MAX_PATH, 4096);
        // NAME_MAX.
        assert_eq!(MAX_NAME, 255);
        assert_eq!(MAX_FILE_SIZE, 0x7fff_ffff_ffff_ffff);
        assert_eq!(LONGEST_WRITE_HEADER, 928);
    }
}
