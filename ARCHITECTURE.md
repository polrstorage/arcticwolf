# Arctic Wolf: architecture

Arctic Wolf is an NFSv3 server for Linux. One process serves four RPC
programs over TCP: the portmapper (100000 v2, port 111), MOUNT (100005
v3, a port the kernel chooses unless `mount_port` says), NFS (100003 v3,
port 2049) and the lock manager (NLM, 100021 v4, port 4045); with locks
on, also the portmapper and a status monitor (NSM, 100024 v1, port 4046)
over UDP. What a user can rely on, and what not, is in `docs/support.md`; the configuration and the
rules a change follows are in `CLAUDE.md`. This document says where
things are and which check holds each rule. The details live in the
module docs it names: read those, not a copy here.

## The layers, and what each may name

From the wire down. A layer names the ones below it, never those above;
the arrows that are not allowed are checked, not trusted.

| Layer | Where | May not name |
|---|---|---|
| XDR specifications | `xdr/v3/*.x` (`build.rs` generates Rust from them) | |
| RPC: connections, records, credentials, programs, calls out | `src/rpc/` | the OS (`std::fs`, `libc`, paths) |
| Protocol middleware: decoding and encoding | `src/protocol/` (`src/protocol/v3/`) | the OS |
| Front ends: one module per procedure | `src/portmap/`, `src/mount/`, `src/nfs/`, `src/nlm/`, `src/nsm/` | the OS; NLM may not name NFS |
| Who a caller is, inside an export | `src/squash.rs`, `src/clients.rs` | |
| Lock books | `src/locks/` | any protocol, the OS |
| FSAL: the backend traits and the local backend | `src/fsal/`, `src/fsal/local/` | any protocol layer, `src/admin/` |

`tests/test_architecture.rs` holds these (`layers_only_reach_what_they_are_allowed_to`),
and that only `src/protocol/` and `src/rpc/auth.rs` decode XDR
(`xdr_is_decoded_only_in_the_protocol_middleware`). `clippy.toml` names
the calls that only one place may make (the umask, a thread's identity,
raw system calls), and `make lint` refuses them elsewhere.

Beside the layers:

- `src/main.rs`: the daemon, which reads the configuration, builds the
  exports and starts the listeners; `src/startup.rs` is what it does
  with the configuration, in the library where tests see it.
- `src/config.rs`: the configuration file and its validation.
- `src/limits.rs`: every size limit, each with its basis in RFC 1813 and
  Linux nfsd.
- `src/admin/` and `src/bin/arcticwolfctl.rs`: the admin socket and its
  client.
- `src/build_info.rs`: the version and commit a build says it is, for
  `--version` and the admin `version` command.
- `src/logging.rs`: the log's way to standard output, which nothing that
  logs waits for.
- `src/metrics.rs`: the counters `arcticwolfctl metrics` shows.
- `src/shutdown.rs`: stopping on a signal, draining what is in flight.
- `src/lib.rs`: the crate's modules.
- `src/measure.rs`: `make measure`, what READ, WRITE and COMMIT cost.
- For tests only: `src/test_allocations.rs`, `src/test_children.rs`,
  `src/test_refused_calls.rs` (a system call refused with an errno),
  `src/test_tracing.rs`, `src/test_volumes.rs` (real filesystems on loop
  devices), `src/test_waits.rs` (deadlines, on a paused clock too).

## Where a request goes

1. `src/rpc/server.rs` accepts the connection, within the budget of
   `src/rpc/connections.rs` (how many connections, requests in flight,
   idle close), and knows the peer and the server address it reached
   (`src/rpc/peer.rs`).
2. `src/rpc/record.rs` reads one record, bounded by `src/limits.rs`.
3. The call's header and credential are decoded
   (`src/protocol/v3/rpc.rs`, `src/rpc/auth.rs`); `src/rpc/programs.rs`
   decides from one table whether the program, version and procedure are
   served, and answers PROG_UNAVAIL, PROG_MISMATCH or PROC_UNAVAIL
   otherwise.
4. A host that no export lists is refused here, before any program's
   code (`src/clients.rs`; `src/rpc/server_client_rules.rs` holds
   nfsd's answers).
5. A copy of a non-idempotent call in flight is dropped, and a copy of
   one answered in the last 120 s is answered with the reply kept, on
   whichever connection of its client it comes
   (`src/rpc/reply_cache.rs`, which also says what it does not do).
6. The program's dispatcher: `src/nfs/dispatcher.rs`, and the
   `handle_*_call` of `src/portmap/mod.rs`, `src/mount/mod.rs` and
   `src/nlm/mod.rs`. Each matches the procedure type of its version with
   no catch-all arm.
7. The handler (`src/nfs/<procedure>.rs` and the like) decodes its
   arguments through the middleware, checks the names it was given
   (`src/fsal/name.rs`), takes the caller as the export squashes it
   (`src/squash.rs`), and asks the FSAL, which routes by the export in
   the handle (`src/fsal/multi_export.rs`) and judges the caller
   (`src/fsal/access.rs`).
8. The reply: a status of NFS3ERR_STALE or NFS3ERR_BADHANDLE where a
   handle the client sent reached nothing (`src/nfs/stale.rs`); success
   only from a change that is on stable storage (next section).

## Durability

A change answered as made is on stable storage before the reply. The
type says it: a backend method that changes something returns a
`Durable` (`src/fsal/durable.rs`), and a handler answers success only
from one (`tests/test_architecture.rs`,
`a_modifying_procedure_answers_success_only_from_a_durable_change` and
`every_method_of_the_backend_is_classified_and_a_change_answers_durable`).
The local backend syncs what it changed (`src/fsal/local/handles/calls.rs`)
and confirms through an unnamed file of the export that the filesystem
still commits (`Canary`, in `durable.rs`).

- What each procedure syncs: the table in `CLAUDE.md`, "Every export is
  synchronous"; `src/fsal/local/sync_tests.rs` holds it by operation.
- A failed sync is answered by its error, and the change stays made
  (`src/nfs/durability.rs`, `src/nfs/error.rs`).
- WRITE sent UNSTABLE, COMMIT, the write verifier and the files kept
  open: `src/fsal/local/handles/open_files.rs`.
- Power cuts: `src/fsal/local/crash_tests.rs` cuts the power under ext4,
  XFS and btrfs after each modifying operation (`dm-flakey`, loaded by
  `ci/dm-flakey.sh`).

## File handles

A handle is the kernel's handle of the object (`name_to_handle_at(2)`)
behind the export's uid, signed with the server's key over the
filesystem's identity and the export root's own handle.

- The handle as the FSAL sees it: `src/fsal/handle.rs`.
- Its layout and its signature: `src/fsal/local/handles/fh.rs`,
  `kernel.rs`, `wire.rs`.
- The filesystem's identity, and which filesystems are served:
  `src/fsal/local/handles/volume.rs`, `fsid.rs`, `journal.rs`,
  `startup.rs` (the checks an export passes when it is built).
- What is done to an object held by its descriptor, never by a path:
  `proc_fd.rs`.
- What survives what: `CLAUDE.md`, "`[server]`: file handles".
- What a handle promises for each kind of object:
  `src/nfs/handle_promises.rs`, `tests/handle-object-types/`.

## Callers and access

- The credential: `src/rpc/auth.rs` (`AUTH_SYS`, `AUTH_NONE`).
- Hosts and ports an export takes: `src/clients.rs`.
- The caller inside an export (`squash`, `anonuid`): `src/squash.rs`.
- Permission, as the kernel's `generic_permission` decides it, ACLs
  included: `src/fsal/access.rs`, asked through the gate of each
  procedure (`src/nfs/perm.rs`, `src/nfs/permission_table.rs`).
- Objects made, and renames, as the caller: one system call each,
  `src/fsal/local/handles/as_caller.rs`
  (`a_thread_is_given_another_identity_in_one_place`).
- Names are bytes, checked once at the edge (`src/fsal/name.rs`,
  `src/nfs/entry_names.rs`, `tests/entry-names/`;
  `a_name_is_never_turned_into_text_below_the_edge`).

## Locks

- `src/startup/locks.rs`: locks on or off, from `[server] state_dir` or
  `state_secret`: the state directory checked and opened, or the Secret
  claimed, before any listener is bound, the lock service given to the
  NLM listener, what the connection budget keeps for it, and, once the
  lock manager is registered, the notices, the sweep of idle records and
  their end at shutdown.
- `src/nlm/`: the NLM front end. With locks on, TEST, LOCK, CANCEL and
  UNLOCK are decided by the lock service of `src/nlm/service.rs`; with
  locks off (no state kept) a lock is answered "no locks
  available" (`src/nlm/arbiter.rs`).
- `src/locks/`: the lock books, who holds and who waits, for NLM and
  for NFSv4, with no protocol type and no system call. `records.rs`,
  `grace.rs` and `restart.rs`: the clients recorded on stable storage,
  each with the server addresses it reached (four at most, each asked
  of a `Probe` before it is recorded), the grace period that follows
  from them, and a start from them. `frozen.rs`: nothing is granted while
  the state may be another server's. `operator.rs`: the books listed, and
  one client cleared with its record, for the admin socket.
- `src/rpc/outbound.rs`: the server's calls out to a client, over TCP,
  to the port the client's own portmapper answers, within a deadline.
  The one place that connects to another host
  (`only_the_outbound_client_connects_out`), but for the Kubernetes API,
  below; only a server with locks on
  calls it.
- `src/rpc/datagram.rs`: the one place that listens on UDP, on a server
  with locks on: the portmapper's GETPORT and the status monitor, for a
  client that restarted. No reply is longer than its request.
- `src/nsm/`: the status monitor a client that restarted tells so, who
  may tell it, and the release of what the client held (`notify.rs`).
- `src/nlm/reach.rs`: the probe: before a client is recorded at a
  server address, its status monitor is asked for from that address,
  and a client that does not answer gets no lock. The calls are NSM's
  (`xdr/v3/nsm.x`, `src/protocol/v3/nsm.rs`).
- `src/nlm/notify.rs`: the notices of a restart, SM_NOTIFY to each
  recorded client at each address it reached, on `sm-notify`'s
  schedule. `src/locks/grace.rs`: until when each is waited for, told and
  its locks reclaimed, or 20 s gone, and 5 s more; the grace period ends
  with the last, 45 s after the start at the latest.
- `src/nlm/grant.rs`: GRANTED, called on the client a freed lock is
  offered to, what its answer makes of the offer, and which clients are
  not told (`nlm_grants` in the metrics).
- `src/fsal/locks.rs`: the arbiter, the backend's answer to whether a
  range is free; `src/fsal/state.rs`: the server's state directory
  (`[server] state_dir`), where the books keep what lasts a restart,
  refused on a filesystem a restart loses.
- `src/fsal/state/kubernetes.rs`: the same state in one Kubernetes Secret
  (`[server] state_secret`), every write conditional on the version it was
  made from, and how one server at a time holds it;
  `src/fsal/state/kubernetes/api.rs`: its two requests of the API, from
  inside a pod.
- What a restart came to is counted in `src/metrics.rs`
  (`nlm_restart`: clients told and given up on, reclaims, probes
  refused).

## Operating

`src/admin/` serves a Unix socket of JSON requests (off by default),
listed in `src/admin/request.rs`; `src/admin/audit.rs` logs them.
`src/startup.rs` says at startup what each export is bound to, and
refuses what cannot be served, saying why.

## The checks

| Check | What it holds |
|---|---|
| `make lint` | rustfmt, clippy, and the lints of `Cargo.toml` and `clippy.toml`: no panic in what ships, one place for each dangerous call |
| `tests/test_architecture.rs` | the layers above, and the single places named in this document |
| `tests/test_rfc1813_coverage.rs`, `tests/rfc1813/` | every status RFC 1813 lists for a procedure, against that handler's tests |
| `tests/test_nlm4_coverage.rs`, `tests/nlm4/` | the same for NLM v4's lock procedures |
| `tests/test_xdr_bounds.rs` | every variable-length XDR field has a maximum |
| `tests/test_docs.rs` | the paths and tests the documents name exist, the links they make lead to a file and heading, this one names every module, the ports and suites they name are the real ones |
| `tests/test_server_binary.rs`, `tests/test_admin_*.rs`, `tests/test_graceful_shutdown.rs` | the daemon itself, its admin socket, its shutdown |
| `make mutants` (`ci/mutants.sh`, `.cargo/mutants.toml`) | each changed line is noticed by a unit test, the server binary's test, or the architecture or RFC 1813 coverage test |
| `make guards` (`ci/guards.sh`) | what a change does to the checks themselves |
| `ci/nfstest.sh` (`make verify`, CI) | a Linux client: `verify`, then nfstest_posix, cthon04 and pjdfstest, each held to its known failures (`ci/known-failures-check.py`) |
| `.github/workflows/xfstests-nightly.yml` | xfstests' `auto` group, nightly |

## NFSv4 (plans)

What is written here is intended, not built.

- One more row of `PROGRAMS` in `src/rpc/programs.rs` (version 4 of
  program 100003, NULL and COMPOUND) and a dispatcher for it; the RPC
  layer stays as it is.
- Shared as they are: the FSAL's types (`EntryName`, `Caller`,
  `DirCookie`, the write verifier, `Durable`), the permission decision of
  `src/fsal/access.rs`, the lock books of `src/locks/` (their records
  already have a kind for an NFSv4 client), the server's kept state, and
  `src/rpc/outbound.rs` for NFSv4.0's callbacks (4.1's go back on the
  client's own connection).
- To change: `src/nfs/stale.rs` rewrites NFSv3 statuses by place, which
  NFSv4's results do not allow; `src/rpc/reply_cache.rs` keeps replies
  of NFSv3's size, where NFSv4.0's COMPOUND needs room for longer ones
  and NFSv4.1's sessions keep their own.

## References

- [RFC 5531](https://www.rfc-editor.org/rfc/rfc5531): RPC version 2
- [RFC 4506](https://www.rfc-editor.org/rfc/rfc4506): XDR
- [RFC 1813](https://www.rfc-editor.org/rfc/rfc1813): NFS version 3, MOUNT v3, NLM v4
- [RFC 1833](https://www.rfc-editor.org/rfc/rfc1833): the portmapper
- [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) and [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881): NFSv4.0 and 4.1
