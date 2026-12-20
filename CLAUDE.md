# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Arctic Wolf is a Rust-based NFSv3 server implementing RFC 1813 (NFSv3 and, in its appendices, MOUNT v3 and NLM v4), RFC 5531 (RPC), and RFC 1833 (PORTMAP). It provides a clean, layered architecture with a Filesystem Abstraction Layer (FSAL) for different storage backends.

## Direction: NFSv4

The server implements NFSv3 today; the goal is to support NFSv4 as well.
A design decision, in particular anything about file handles, the FSAL
trait, exports, identity or state the server keeps, says how it stands
with NFSv4 (RFC 7530, RFC 8881): what carries over and what would have
to change. A change that would have to be undone for NFSv4 says so in
its pull request.

## Build Commands

**Important:** Always use `make` commands for building and testing. Do not run `cargo` or `earthly` directly.

```bash
make build    # Build in container (Earthly)
make test     # Run unit tests (Earthly)
make lint     # Run clippy + rustfmt (Earthly)
make verify   # lint + test + ci/nfstest.sh on a Linux host: one verdict per stage
make xfstests # xfstests' auto group over NFSv3, held to ci/xfstests.known-failures (nightly; ~1 h)
make guards   # what the current change does to the checks themselves
make mutants  # changes to the code that no unit test would notice
make measure  # what READ, WRITE, COMMIT and a large listing cost (a measurement, not a check)
make nfstest  # DEPRECATED: NFS integration test on Apple `container`
```

The tests (`make test`, `make verify`, `make mutants`) run in a privileged
Earthly `RUN` (`earthly -P`), and each test binary gets a `TMPDIR` on a tmpfs.
Opening a file by its kernel handle (`open_by_handle_at(2)`) needs
`CAP_DAC_READ_SEARCH`, making an object as its caller `CAP_SETUID` and
`CAP_SETGID`, and the container's overlayfs cannot decode handles.
The server's startup check refuses an export elsewhere, and says why.

The nfstest stage of `make verify` (`ci/nfstest.sh all`, as CI runs it)
mounts the server's exports from the host's own Linux client and checks
what a client sees (`verify`), then runs three suites through it against
`/data`: `nfstest_posix`, Connectathon cthon04 (basic, general, special)
and pjdfstest. Each suite is held to its list of known failures in `ci/`
(`ci/known-failures-check.py`): a failure not on the list fails the
stage, and so does a listed one that passes, whose line goes in the
change that fixes it, and a run of more or less than the floor the list
states. The checker's own tests (`ci/known-failures-tests/`) run first.

### Integration test (Apple `container`)

**Deprecated.** This flow has not been run since the server's file handles
became the kernel's: the server now needs `CAP_DAC_READ_SEARCH` and its
exports on a filesystem that decodes kernel file handles. The flow asks for
the capability (not for a volume: the exports stay on the image's root
filesystem) and makes a handle key when its server container starts,
unverified; whoever runs it repairs it. Every `make nfstest*` target and `nfstest.py` print this notice
first. The supported client-level test is `make verify` on a Linux host
(`ci/nfstest.sh`). `nfstest/client/Dockerfile` is shared with that test and is
not deprecated.

`make nfstest` runs the end-to-end NFSv3 test entirely on Apple's `container`
runtime — no Docker, Earthly, or QEMU. It boots the Arctic Wolf server and an
`nfstest_posix` client as two containers on the default `192.168.64.0/24`
bridge; the client mounts the server's `/data` export and runs the upstream
POSIX read/write suite. Build inputs live under `nfstest/`:

- `nfstest/server/Dockerfile` — server image (`container build`).
- `nfstest/client/Dockerfile` — nfstest client image; CI builds the same one
  with docker in `ci/nfstest.sh`.
- `nfstest/kernel/` — a Linux kernel `Image` rebuilt from Apple's own kernel
  config with `CONFIG_NFS_FS=y` (the default Apple kernel has no NFS client).
  `make nfstest-kernel` builds it once and caches it in `nfstest/kernel/out/`.
- `nfstest/scripts/nfstest.py` — orchestration (build / start-server /
  run-test / stop) driven via the `container` CLI.

Override the POSIX test cases with `make nfstest TESTCASE=read,write`.

## Git Conventions

Every commit must be signed off (Developer Certificate of Origin). Always
create commits with `git commit -s` so a `Signed-off-by:` trailer is added.
When amending, use `git commit --amend -s`.

## Architecture

### Layer Structure

```
XDR Specifications (xdr/v3/*.x)
    ↓ (xdrgen generates Rust types via build.rs)
Protocol Middleware (src/protocol/v3/)
    ↓ (wraps XDR with serialization helpers)
RPC Server (src/rpc/server.rs)
    ↓ (TCP listener, RFC 5531 record marking)
Protocol Dispatchers (src/nfs/dispatcher.rs; src/portmap, src/mount, src/nlm, src/nsm: mod.rs)
    ↓ (routes by program/procedure number)
Protocol Handlers (individual operation files)
    ↓ (business logic per NFS operation)
FSAL (src/fsal/)
    ↓ (filesystem abstraction trait)
```

### Key Patterns

**One Operation Per File**: Each NFS procedure has its own module (e.g., `src/nfs/getattr.rs`, `src/nfs/read.rs`).

**Protocol Middleware**: `src/protocol/v3/nfs.rs` provides `NfsMessage` with serialization helpers and FSAL-to-XDR conversions.

**FSAL Trait**: `src/fsal/mod.rs` defines the `Filesystem` trait. `src/fsal/local/mod.rs` implements the local filesystem backend.

### XDR Code Generation

`build.rs` runs `xdrgen` on `.x` files in `xdr/v3/` to generate Rust types. It post-processes output to remove `Copy` trait from union types containing `Box<T>`.

## Critical Design Note: XDR Unions vs Structs

NFS optional attributes use **unions** not structs:
- **Struct**: Always serializes all fields (fixed size)
- **Union**: Only serializes discriminator + active value (variable size)

Using structs for optional fields causes "failed to fill whole buffer" errors with real Linux NFS clients. See `xdr/v3/nfs.x` for correct patterns (e.g., `set_mode3`, `set_size3`).

## Adding a New NFS Operation

1. Update `xdr/v3/nfs.x` if new types needed
2. Create `src/nfs/<procedure>.rs` with handler
3. Register in `src/nfs/dispatcher.rs` (match proc number)
4. Add FSAL method to `src/fsal/mod.rs` trait if needed. A method that
   changes something answers a `Durable` (`src/fsal/durable.rs`), and the
   handler answers its success only from the last change's
   (`super::durable_ok`). List the method in `READING` or `CHANGING` and
   give it its `fsal::faulty::Op` (`tests/test_architecture.rs` fails
   until it is).
5. Implement in `src/fsal/local/mod.rs`; a change syncs what it changed
   (`handles::calls::sync`). A method that makes an object takes the
   `Caller` it is made as, and makes it through a function of
   `handles::as_caller`, which makes exactly one system call as that
   caller. The operation tables of `sync_tests.rs` and
   `crash_tests.rs` (by `fsal::faulty::Op`) do not compile until they say
   what it syncs and how a power cut tests it.
6. Add tests in the handler's own `#[cfg(test)]` module (run by `make test`);
   behaviour a real client must observe goes in `ci/nfstest.sh verify`

## Configuration Schema

Server configuration is loaded from `/etc/arcticwolf/config.toml` (or `--config <path>`).
The schema is enforced by three layers:

- `#[serde(deny_unknown_fields)]` on the top-level `Config` and on the tagged
  `BackendConfig` enum rejects unknown keys at the outer and backend layers. The
  `ExportConfig` struct itself cannot carry the attribute (it uses
  `#[serde(flatten)]` for `backend`), but typos at the export level still fail
  fast via cascade: serde routes any key not matched by `ExportConfig`'s direct
  fields through the flatten buffer into `BackendConfig`, whose
  `deny_unknown_fields` then errors out.
- `Config::load()` additionally wraps deserialization in `serde_ignored` to
  catch unknown keys in the non-flattened sections (`[server]`, `[logging]`)
  whose structs intentionally allow `#[serde(default)]`-style partial overrides
  and so cannot use `deny_unknown_fields`. `serde_ignored` cannot see flatten
  leftovers, so it complements rather than replaces the cascade above.
- `Config::validate()` then enforces invariants (uid != 0, unique uid, unique
  name, name starts with `/`, `clients` written, local backend path is
  absolute, handle key file path is absolute) before the server starts.

Any of these layers rejecting input causes a fail-fast startup error rather
than silent fallback.

### `[server]`: file handles

Every handle the server issues is the kernel's handle for the object
(`name_to_handle_at(2)`) behind the export's uid, opened again with
`open_by_handle_at(2)`: handles last across renames and restarts. The server
needs `CAP_DAC_READ_SEARCH` (in the initial user namespace) and exports on a
filesystem that decodes handles and has a stable identity (ext4, XFS, btrfs,
tmpfs; not overlayfs). When an export is built its root is named by its
handle and opened again by it, and its filesystem's identity is read (see
`src/fsal/local/handles/volume.rs`); otherwise the export is refused, saying
why (no capability, or only in a user namespace; a filesystem that cannot
decode handles, or that gives no identity, named with what was tried; a
handle too long). At startup each export line shows the identity its
handles are bound to, and which is which: for XFS and btrfs the UUID
`blkid` shows; for ext4 its `statfs` `f_fsid`, 8 bytes the kernel folds
from that UUID, with the UUID beside it where the kernel gives it whole.
The layout is described in `src/fsal/local/handles/kernel.rs`.

What each filesystem needs of the kernel (the one place this is said;
`volume.rs` has the sources): ext4 and tmpfs, nothing beyond `statfs`, so
an ext4 export works on 5.x kernels and keeps its identity, and its
handles, across a kernel upgrade; XFS, nothing (`XFS_IOC_FSGEOMETRY`,
asked as the older request 124 where the kernel predates 5.2: the same
UUID); btrfs, nothing (`BTRFS_IOC_FS_INFO`), and from 6.7 on the
temporary identity below is checked. A call too new for the kernel is
named in the refusal, with the version that has it. What the server does to
an object it holds needs nothing newer either: reading, writing, setting a
mode or times and linking go through `/proc/self/fd`
(`src/fsal/local/handles/proc_fd.rs`), not `fchmodat` (6.6) or
`utimensat` (5.8) with `AT_EMPTY_PATH`; an export is refused at startup
where `/proc` does not lead to its root. An ext4 whose UUID has
two equal halves folds to an identity of zero and is refused, saying so:
give it another UUID (`tune2fs -U random`, unmounted).

Every handle is signed, with one key for the server: 16 bytes of
HMAC-SHA256 over the handle, the identity of the export's filesystem and the
export root's own kernel handle, checked before the kernel is asked anything;
a handle the server did not issue is refused as never issued. There is one format. Why always: with
`CAP_DAC_READ_SEARCH` an unsigned handle would open any object on the
filesystem an export's directory is on, under whichever export's uid the
sender wrote in it, so one export's `read_only` and `squash` would not
protect it from another export on the same filesystem; ext4 and btrfs accept
a generation of 0 for any inode, so no guessing would be needed; and a
Kubernetes `emptyDir`, `hostPath` or `subPath` is a directory of the node's
shared filesystem, not a volume of its own. Linux nfsd and NFS-Ganesha do not
sign by default; they rely on restricting which hosts may mount, which this
server has too (`clients`), and signs besides. (Linux mainline documents an opt-in `sign_fh`
export option for nfsd, after v6.19: `Documentation/filesystems/nfs/exporting.rst`,
"Signed Filehandles"; it is not in v6.19 itself.)

- `handle_key_file` — the key, read at startup: the file's bytes, at least
  32. Default `/etc/arcticwolf/handle.key`. Missing, unreadable, not a
  regular file, too short or larger than 4096 bytes, the server refuses to
  start; readable or writable by anyone but its owner, or owned by another
  user than the server's, it starts and warns on standard error. Make one with `head -c 32 /dev/urandom > /etc/arcticwolf/handle.key`
  and `chmod 0400` it. At startup the server prints which key file is in
  effect (the path, never the key). Key generation and rotation are not the
  server's: there is no fallback.

What clients' handles survive:

- A restart, with the same key: every handle.
- Changing the key: none. Clients have to mount again.
- Changing an export's `path`, or giving its `uid` to another export (two
  exports swapping uids, an export removed and its uid reused): none of that
  export's handles. They are refused as never issued, since the signature
  covers the export's filesystem identity and root kernel handle as well as
  the uid; they are never served under the new export's `read_only` and
  `squash`.
- Replacing the export's root directory (a new directory at the same path,
  even with the same files moved into it): every handle of that export is
  refused as stale at the next start, because the root directory itself is
  under the signature.
- The volume moved to another node, or mounted at another path with the
  export's `path` following it: every handle (the identity and the kernel
  handles travel with the volume).
- The volume replaced by another (a new volume at the same path, another
  filesystem of the same kind whose root has the same kernel handle): none.
  They are refused as stale: the filesystem's identity is under the
  signature.
- The volume restored from a file-level backup into a new filesystem, or
  re-formatted: none (another identity, other inodes).
- The volume cloned or restored at block level (a disk snapshot, `dd`): every
  handle, on the copy as on the original, since the copy keeps the UUID and
  the inodes. On btrfs (Linux 6.7 and later), whichever of the two is
  mounted SECOND runs under a temporary, random identity until it is
  unmounted, even when it is the original: the server refuses to export it,
  saying so (from `/sys/fs/btrfs/<fsid>/temp_fsid`) and naming the device
  mounted first. Where the server cannot read `/sys/fs/btrfs`, it cannot
  tell, serves the export, and says on its export line, and once in a
  warning on standard error, that the check was not made; compare the
  identity there with what `blkid` shows for the device.
- The filesystem's UUID changed by an administrator (`tune2fs -U`,
  `xfs_admin -U`, `btrfstune -u`): none.
- A tmpfs export, remounted: none (everything on it is new anyway).

### `[server]`: connections

- `max_connections` — how many connections all listeners hold together,
  each of which may always have one request in flight.
  Default: worked out at startup and printed:
  min((descriptor limit − descriptors open − files kept open − 8 − 40) / (5 + 4),
  (memory / 2 − 8 × `CONNECTION_MEMORY`) / (`CONNECTION_MEMORY` + `REQUEST_MEMORY`)),
  the soft limit raised to the hard one first (warned of when it cannot
  be). What the kernel holds in a connection's socket buffers is not
  counted, and the server sets them no size (`src/limits.rs`, "What the
  budget does not count"): startup prints what they could come to at the
  budget (`Socket buffers:`) and warns when that and the server's own
  count are more than the memory; lowering `max_connections` is the
  remedy, and `arcticwolf.example.toml` says how to choose it. The files
  kept open are a quarter of the descriptor limit, at most 4096 (see
  "WRITE's `stable`" below): counted as taken from the start, so a full
  table never takes a descriptor a connection was counted on. At 1024
  descriptors that is 256 files and 77 connections. An export added at
  run time lowers it, and is refused only when the result would be below
  the connections open. A value above what memory allows is warned of.
- `max_shared_requests` — how many requests may be in flight beyond the
  one of each connection, all connections together. A connection whose
  client has made an NFS call answered OK may have up to 16 in flight at
  once (`MOST_IN_FLIGHT`): its own and shared ones, replies in the order
  they finish. Default: as many as
  connections, which is what the 4 descriptors and `REQUEST_MEMORY` in the
  arithmetic above are for. Set, the connections are worked out beside
  it; `0` serves every connection one request at a time, and the
  arithmetic is then (… − 8) / 5 − 8 and
  memory / 2 / `CONNECTION_MEMORY` − 8.

### `[server]`: the ports of the lock manager and the status monitor

- `nlm_port` — the port the lock manager (NLM, program 100021 version 4)
  listens on, registered with the portmapper. Default 4045, so that a
  firewall rule can name it; `0` lets the kernel choose, as `mount_port = 0`
  does. Without `state_dir` or `state_secret` it grants no lock: a request
  for a lock is answered "no locks available" (ENOLCK on the client, at
  once), a cancel or an unlock is granted, as nothing is held, and startup
  says locks are off.
- `nsm_port` — the UDP port the status monitor (NSM, program 100024
  version 1, `src/nsm/`) listens on, where a client that restarted says
  so and its old locks are released; registered with the portmapper,
  which then answers over UDP 111 too. Default 4046; `0` lets the kernel
  choose. Refused without `state_dir` or `state_secret`: with locks off no
  UDP port is opened.

No two of 111 (the portmapper), `nfs_port`, `mount_port`, `nlm_port` and,
with locks on, `nsm_port` may be equal (`0` excepted): the server
refuses to start.

### `[server] state_dir`, `state_secret` and `[locks]`: locks between clients

- `state_dir` — the server's own state directory, which turns NLM locks
  on (`src/startup/locks.rs`, `src/fsal/state.rs`): each client is
  recorded there before its first lock is granted, and told of a restart
  from there. `validate()` refuses a relative path, and one inside an
  export's `path` or holding one, as written; startup compares them
  again once resolved, and refuses a directory that does not exist (it
  is never made), one on tmpfs, ramfs or overlayfs, and one another
  server holds (`flock`).
- `state_secret` — in place of `state_dir`, exactly one of the two: the
  name of the Kubernetes Secret the same state is kept in, for a server in
  a pod (`src/fsal/state/kubernetes.rs`). It must exist (it is never
  made), and the pod's service account may `get` and `update` it. Every
  write names the version it was made from. The holder reads it every 5 s
  and shuts down when it is superseded; not shown the holder for 15 s, it
  goes on with its locks frozen (`src/locks/frozen.rs`) until it is. A
  start after an unclean stop, or one while frozen, waits 20 s.
  `validate()` refuses a name Kubernetes would not give.
- `state_namespace` — the namespace of `state_secret`; default the pod's
  own. Refused without `state_secret`.
- `[locks] notify_name` — what the notices of a restart give as
  `mon_name` in place of the address each client reached: needed where
  clients mount an address the server does not own; with it, a client's
  record leaves out addresses no longer the server's (`src/locks/records.rs`,
  `src/rpc/outbound.rs`, `owned`). 1 to 1024 bytes of
  printable ASCII, no space, no `/`; refused without `state_dir` or
  `state_secret` (it would do nothing). `[locks]` carries
  `deny_unknown_fields`.
- `[locks] tell_waiters` — whether a client that waits for a lock is told
  when it comes free (`src/nlm/grant.rs`). Default `true`; `false` calls no
  client, and each finds out at its next ask, up to 30 s later (docs/clients.md,
  "Locks"). `true` is refused without `state_dir` or `state_secret`; left
  out there, it does nothing.

### `[[exports]]`

Each NFS export is one entry in the `exports` array. At least one entry is required.

Required fields:

- `name` — export path advertised to clients (e.g. `"/data"`). Must start with `/` and
  be unique across all exports.
- `uid` — `u32` in the range `1..=u32::MAX` (i.e. non-zero). Must be unique across
  exports. The value is encoded into the first 4 bytes of every file handle this
  export hands out, so collisions would make handles ambiguous. `0` is reserved as an
  invalid sentinel and is rejected.
- `clients` — the hosts that may use the export: IPv4 and IPv6 addresses
  (`"192.0.2.7"`, `"2001:db8::7"`) and prefixes (`"10.0.0.0/8"`, `"fd00::/8"`),
  or `["*"]` for every host (`src/clients.rs`). No host names. Refused at
  startup, each with its own message: the key missing (it says what to write),
  an empty list, `"*"` beside other entries, an entry that is no address, a
  prefix longer than its family, and a prefix with bits set past its length
  (`"10.0.0.7/8"`: the message offers `"10.0.0.0/8"` or `"10.0.0.7"`;
  `exportfs` masks it silently). An IPv4 caller that reaches a dual-stack
  listener as `::ffff:a.b.c.d` is its IPv4 address. What a host is answered,
  as Linux nfsd answers it: one that no export lists, `AUTH_BADCRED` for every
  NFS and NLM call but NULL; a handle of an export that does not list it,
  `NFS3ERR_STALE`; MNT of such an export, `MNT3ERR_ACCES`. EXPORT lists every
  export to every caller, with its clients as groups. The list rides
  `arcticwolfctl exports update --clients` and holds from each client's next
  call.
- `backend` — storage backend discriminator. Currently only `"local"` is supported.
  The field is deserialized as a tagged enum (`#[serde(tag = "backend")]`) so adding
  S3/Ceph/etc. later only requires a new enum variant — the TOML shape stays the same.
- backend-specific keys — sit alongside the keys above. For `backend = "local"`:
  - `path` — absolute path on the server's local filesystem.
  - `handles` — how the export's file handles work: `"kernel"` (the default,
    and for now the only value; see `[server]` above). Anything else is
    rejected.

  The local backend needs `/proc` mounted where the daemon runs: it holds each
  object by a descriptor and reaches it through `/proc/self/fd`, so that a path
  swapped under a request is never followed. It tries this on the export root
  when the export is built, and without `/proc` startup fails saying so.

Optional fields:

- `read_only` — if `true`, deny writes against this export. Defaults to `false`.
- `insecure_ports` — if `true`, take calls from ports of 1024 or more. Defaults
  to `false`, as `exportfs`'s `secure`: such a call is answered `NFS3ERR_PERM`
  (after the list: a host the export does not list is `NFS3ERR_STALE` first),
  its MNT `MNT3ERR_ACCES`. A Linux client mounting as root sends from a
  reserved port unless mounted `noresvport`. Rides `exports update
  --insecure-ports`.
- `squash` — identity mapping applied to every caller, same meaning as in
  `exportfs(8)`: `"root"` (default) maps uid 0 / gid 0 to `anonuid`/`anongid`,
  `"all"` maps every caller, `"none"` trusts the `AUTH_SYS` credential as sent.
  `AUTH_NONE` callers are always anonymous.
  In a world-writable sticky directory (mode 1777) not owned by
  `anonuid`, a squashed caller's `open(O_CREAT)` of a new file on a Linux
  client with `fs.protected_regular` enabled (kernel default 0; systemd's
  and Ubuntu's sysctl defaults enable it, Ubuntu with 2, which also
  covers group-writable sticky directories) makes the file and then
  fails with `EACCES`: since kernel 5.7 the client applies the
  sticky-directory check to the file the open just created, which the
  server gave to `anonuid`. knfsd behaves the same; it is the client's
  check, not the server's. Give the directory to `anonuid` or drop the
  sticky bit.
- `anonuid`, `anongid` — the ids that squashed and anonymous callers act as.
  Default `65534` (`nobody`/`nogroup`). A caller whose uid or gid is
  `4294967295` (`-1`, which is no id) acts as these too, under every
  `squash`, as with Linux nfsd; such a supplementary group is ignored.
  Neither can be `4294967295` itself: an export with one is not decoded,
  from the configuration file or from `arcticwolfctl exports add`.

### Startup validation (fail-fast)

`Config::validate()` rejects:

- empty `exports` list
- any `uid == 0`
- duplicate `uid` across exports
- duplicate `name` across exports
- `name` not starting with `/`
- an export without `clients`, or with a list that is none (above)
- a relative `handle_key_file`
- `server.max_connections` below 3, or above what the descriptor limit allows
- a `state_dir`, a `state_secret`, a `state_namespace`, a `notify_name` or
  a `tell_waiters` as the section on them above says

and the server then refuses to start when the handle key cannot be read, an
export's handles cannot be served, or two exports would report one `fsid`
for two filesystems: a volume and its block-level copy (a disk snapshot,
`dd`), which keep one UUID; the message names both exports and the remedy
(`tune2fs -U random <device>`, `xfs_admin -U generate <device>`). One
filesystem exported twice, or mounted at two places, is not refused. An
export added at run time is refused the same way.

### Every export is synchronous

A change a client is told is made is on stable storage before the reply
goes out, as RFC 1813 has every modifying procedure ("when a data
modifying procedure returns to the client, the client can assume that the
operation has completed and any modified data associated with the request
is now on stable storage", 1.6; 4.7). The server syncs the objects Linux
nfsd commits (`commit_metadata`, fs/nfsd/vfs.c). The one answer made
before a sync is the one the protocol has for it: a WRITE the client sent
UNSTABLE, answered UNSTABLE (next section). There is no `async`: nfsd's
export option of that name (exports(5): it "allows the NFS server to
violate the NFS protocol and reply to requests before any changes made by
that request have been committed to stable storage") is deliberately not
offered, and no answer can say more than was done (`Durable`, `Written`,
`src/fsal/durable.rs`).

Syncs made before the reply:

| Procedure | Syncs |
|---|---|
| CREATE, MKDIR | 2 fsyncs: the new object, then its directory; sent a size or times (CREATE) or times (MKDIR), 3 |
| CREATE EXCLUSIVE | 2 fsyncs, a retransmit too (nfsd: none for a retransmit) |
| CREATE UNCHECKED of a name taken | a regular file: 2 fsyncs, the file then the directory; anything else: none, as nfsd |
| SYMLINK, MKNOD | 1 fsync of the directory; sent times, or an owner by the superuser, 1 `syncfs` of the filesystem more |
| REMOVE, RMDIR | 1 fsync of the directory |
| RENAME | 2 fsyncs, both directories (1 within one directory) |
| LINK | 2 fsyncs, the directory then the file; of a link, FIFO or device: 1 `syncfs` |
| SETATTR | 1 fsync of the object; of a link, FIFO or device: 1 `syncfs` |
| WRITE sent FILE_SYNC or DATA_SYNC, COMMIT | 1 fsync of the file |
| WRITE sent UNSTABLE | none |

After its syncs, every change takes two size changes of an unnamed file
the export holds in its root (`src/fsal/durable.rs`, `Canary`), which fail
once the filesystem can no longer commit. It is made with the export and
kept: one inode per export, which READDIR does not list and the daemon's
quota counts, and one descriptor (an export holds two: its root and this;
the connection budget counts them). An export where it cannot be made,
for anything but a read-only mount or a full filesystem (no `O_TMPFILE`),
is refused at startup or when added. Measured in the Linux 7.0 and 6.8
VMs, loop devices, 2000 confirms: about 2 µs each, uncontended, on ext4,
XFS and btrfs. What one leaves behind (1000 confirms, then one): on ext4 a
transaction, so the next fsync of an otherwise unchanged directory
commits it and flushes the device twice, where it would write nothing; an
fsync of a file whose data is on stable storage costs no more. On XFS a
log write for the next `syncfs` or the log's timer; fsyncs unchanged.
btrfs: not measured.

Which syncs cost a commit: on ext4 and XFS the directory's fsync after the
new object's finds nothing left to write, so a CREATE costs about one
fsync; on btrfs both cost about the same. That held in every run, on both
kernels. One measurement, as ratios (in review, Linux 6.8 Lima VM, images
on loop devices on the VM's virtio disk, median of 150 per request): a
CREATE took about as long as one fsync of the file (ext4 1.07 ms against
0.75, XFS 1.62 against 1.72, btrfs 8.70 against 3.49 plus 5.61 for the
directory); CREATE, WRITE of 4 KiB, COMMIT and SETATTR of a file, what
unpacking an archive does per file, 1.6 times as long as without the
metadata syncs on ext4, 2.1 on XFS, 2.2 on btrfs. Absolute times on the
VMs' disks vary several-fold between runs of the same build (an ext4
CREATE in the 7.0 VM took 0.7-0.9 ms earlier in the day and 3.4-5.0 ms
at night): read them as orders of magnitude, not as figures.

A symbolic link, a FIFO or a device cannot be opened to be synced by
itself. A new one needs no sync of its own: it is made as its caller
(below), so everything of it is in the transaction that makes its entry,
which the directory's fsync puts on stable storage. A change made to one
later (SETATTR; LINK; the times a SYMLINK or MKNOD is sent, or the owner
the superuser sends with one) is another matter: nothing narrower than a
`syncfs` reached it on XFS and btrfs (`src/fsal/local/handles/calls.rs`
says what was tried). A `syncfs` writes out everything dirty on the
filesystem, whoever wrote it. Any client that may change such an object
can ask for that once per request, and nothing bounds how often. What a
`syncfs` writes out includes what the export's own clients wrote UNSTABLE
and have not committed. So **put each export on a filesystem of its
own**: there a `syncfs` finds only its own clients' data to write. On a
filesystem shared with other writers, every such request makes their
dirty data be written out too, at the rate the clients choose, and waits
for it.

Measured through the handlers (in review; Linux 7.0 and 6.8 Lima VMs,
320 MiB images on loop devices, a debug build, medians of 25): with
64 MiB that another process had written to a new file of the same
filesystem and not synced, a SYMLINK that synced its filesystem, as it
did before new objects were made as their caller, took 16 to 35 ms (ext4
30 and 16, XFS 18 and 24, btrfs 23 and 35) and wrote that data out;
synced through its directory it takes 0.6 to 0.9 ms and leaves the data
alone, as a CREATE does. That is what a SETATTR of a link still costs
there. On a quiet filesystem a CREATE and a SYMLINK take what they took
(0.2 to 0.7 ms in either build, within what the VMs' disks vary by
between runs); changing the thread's identity and back is six system
calls, about 6 µs together.

When a sync fails the change stays made, and the reply is the status of
the sync's error, as nfsd answers `nfserrno` of its commit: NFS3ERR_NOSPC,
NFS3ERR_ROFS, NFS3ERR_DQUOT, or NFS3ERR_IO (EIO and anything else), for
every procedure alike (`src/nfs/error.rs`, `not_synced_status`);
`src/fsal/durable.rs` says what a client may assume then. Once a commit
has failed, a sync may answer 0 for what it had nothing left to write
(ext4's fsync of a directory, btrfs's `syncfs` once it is read-only): the
unnamed file above is what answers then, EROFS or EIO. Where it cannot be
made or changed for want of space or quota, that says nothing either way
(a REMOVE on a full filesystem has to be answered): removing an extended
attribute the export root does not have, which needs no room and which
ext4, XFS and btrfs refuse once they cannot commit, answers instead. It
is not the only check because it takes the export root's inode lock
(with 4 threads creating files in the root, a p99 of 5 ms on XFS) and is
refused on a sticky root the caller does not own; for that reason the
checks run with the daemon's own credentials. An export on a read-only
mount makes no such file and takes no change; once it is mounted
read-write again, the next change makes it.

An export on ext4 without a journal (`mkfs.ext4 -O ^has_journal`, or ext2
mounted by the ext4 driver) is refused when it is made, at startup or when
added, saying so: there is no transaction there for a sync to put on
stable storage, so the syncs above do not keep what was answered (after a
power cut a new link, FIFO or device answered made was gone, and link
counts and times were not those answered), and the unnamed file cannot
tell that the filesystem has stopped taking changes. The server reads it
from `/sys/fs/ext4/<device>/journal_task` (`<none>` without a journal; a
journal on another device counts as one), `<device>` from
`/sys/dev/block/<major>:<minor>`: it needs neither the device's node nor
its superblock. Where `/sys` does not say, it serves the export and warns
on standard error that the check was not made
(`src/fsal/local/handles/journal.rs`).

After a device failure, even a passing one, the filesystem stays failed
until it is mounted again: ext4 answers EROFS to every change, btrfs EROFS
or EIO, XFS EIO even to GETATTR. Nothing a client was told is made is
lost. The server does not pick the filesystem up again: it holds the
export root (and the unnamed file) open on the failed mount, which keeps
it from being unmounted. Recovery is: stop the server, unmount, repair,
mount, start the server.

The crash tests (`src/fsal/local/crash_tests.rs`)
cut the power under ext4, XFS and btrfs after each modifying operation,
and with the device failing every write, and check everything a client
was told: they need `dmsetup` (Earthfile `test-env`) and the host
kernel's `dm-flakey` module, which CI loads (`ci/dm-flakey.sh`). The
test of a READ on a runtime worker (`src/fsal/local/door_tests.rs`)
reads its volume through `dm-delay`, which the same script loads.

### A new object is made as the caller that asked for it

CREATE, MKDIR, SYMLINK and MKNOD make their object with the caller's uid,
gid and supplementary groups (after the export's `squash`) on the thread
that makes it, for the one system call that makes it
(`src/fsal/local/handles/as_caller.rs`), as Linux nfsd does for every
request and NFS-Ganesha's VFS backend for these. So the object is the
caller's from the moment it exists, nobody is given it after, and the
filesystem decides for the caller what it decides for any process:

- who may add an entry to the directory, POSIX ACLs included: an ACL that
  denies the caller is obeyed. (The handlers' own check comes first, and
  reads the directory's access ACL as the kernel does,
  `src/fsal/access.rs`, so an ACL that grants more than the mode does is
  granted.) A mode changed between that check and the call is seen;
- the group: the caller's, or the directory's where the directory is
  set-gid or the filesystem is mounted `grpid`; the set-gid bit of a
  directory made in a set-gid directory;
- quota and ext4's reserved blocks, for the creating call and nothing
  else: the new object is the client's from the start, so its inode (and
  the first block of a directory or of a long link) is charged to the
  client, a hard limit of the client's refuses it (NFS3ERR_DQUOT), and the
  blocks ext4 keeps for the superuser are not given to it (NFS3ERR_NOSPC).
  WRITE and SETATTR still run as the server, which is root: ext4 gives it
  the reserve (the default `resuid` is 0), and `CAP_SYS_RESOURCE` passes a
  block quota's hard limit. So the data a client writes can still fill
  the reserve and go past a block quota. Tested: an inode quota on XFS,
  and one MKDIR in ext4's reserve;
- a device node is the superuser's to make (an export with `squash =
  "none"`), but for the whiteout, a character device 0:0, which the
  kernel lets any caller make (fs/namei.c, `vfs_mknod`) and nfsd with it:
  it has no driver, and means something only to overlayfs, were the
  exported tree one of its layers. That is decided, as nfsd has it
  (`src/nfs/mknod.rs` says where it would be refused). The owner a superuser sends with a create is set after,
  the one change of owner a creating procedure makes.

What the server needs for it: to run as root with `CAP_SETUID` and
`CAP_SETGID`, besides `CAP_DAC_READ_SEARCH`. Both are in Docker's and
containerd's default set; a deployment that drops all capabilities has to
add them. An export is refused, saying so, where the server cannot put a
client's identity on a thread, or would keep its own privileges under it
(a server that is not root). A server whose other capabilities were
trimmed (`CAP_DAC_OVERRIDE`) serves, and refuses even an unsquashed root
what a file's mode refuses.

Two things an operator should know. The process stops being dumpable the
first time it acts as a client (when its first export is built): no core
dump is written unless `fs.suid_dumpable` allows one, as for any server
that changes identity. And a thread that cannot take the server's own
identity back after a call (the kernel out of memory for a second, in
eleven tries) ends the process, with a message on standard error: a
thread that is a client must not serve another request. Nothing a client
was told is lost, since every reply follows its sync. It is the one place
a request's path may end the server.

NFSv4: OPEN with CREATE and CREATE make their objects the same way, as the
same caller; a front end maps what it is sent (a principal, `owner` as
`name@domain`) to the numbers first. The other procedures still act as
the server and check the caller themselves (`src/nfs/perm.rs`); they can
follow, one system call at a time.

### WRITE's `stable`, the write verifier, and the files kept open

WRITE honours `stable` (RFC 1813 3.3.7). Sent UNSTABLE, the data goes into
the file's cache and the reply says UNSTABLE: no sync, and no lock another
writer waits for. Sent FILE_SYNC or DATA_SYNC, the file is fsynced before
the reply, which says FILE_SYNC for both (the RFC lets a server implement
DATA_SYNC as FILE_SYNC and answer more than was asked; NFS-Ganesha does
the same; nfsd syncs the range written and answers what was asked; the
Linux client never sends DATA_SYNC). COMMIT fsyncs the whole file,
whatever range it names.

**The write verifier.** One for each filesystem exported (not for the
server, as nfsd has one for a network namespace: a dead or read-only
filesystem, where every sync fails, would otherwise change everybody's
verifier with every request). Two exports of one filesystem share it, by
the filesystem's identity (two btrfs subvolumes are one filesystem). It is
drawn from `getrandom` when the first export on that filesystem is built,
so it differs from every earlier run's, and changes whenever any sync of
anything on that filesystem fails: an fsync of a file or directory, a
`syncfs`, the canary or the witness. A client that wrote UNSTABLE before
the failure then sees another verifier at its COMMIT and writes again. An
UNSTABLE WRITE answers the verifier read before its data went in; a COMMIT
the one read after its sync.

**The files kept open.** READ, WRITE and COMMIT go through a descriptor
kept for the file (`src/fsal/local/handles/open_files.rs`): one an object,
opened as the server, by the object's identity, at most a quarter of the
descriptor limit and at most 4096. The rule it keeps: a descriptor that
data went through unsynced is fsynced before it is ever closed, and if
that fsync fails the verifier changes (the kernel reports a failed
writeback to the descriptors that were open when it happened, once each;
one opened later may never hear of it). And it is synced where it is, as
the file's descriptor in the table, which it leaves only with nothing
unsynced and in no request's hands: a COMMIT that comes meanwhile finds
that descriptor and waits for its sync, where one that had to open the
file anew would be told nothing and could answer the verifier of before.
nfsd closes its cached files a few seconds after their last use, unsynced
data or not (v6.12: `nfsd_file_free`, fs/nfsd/filecache.c, which looks
once for an error as it closes).

**A stable WRITE and somebody else's sync.** A descriptor that is kept is
synced by more than one request, and is told of a failed writeback once.
So a WRITE sent FILE_SYNC could have its data lost in a sync that is not
its own (a COMMIT, another stable WRITE, the sweep, a file giving its
place), which is told in its place, and then get 0 from its own fsync. The
server counts the failed syncs of each descriptor, reads the count before
a stable WRITE's data goes in and again after the WRITE's own sync, and
answers NFS3ERR_IO when it moved (`fsal::durable::SyncsFailed`; nfsd's
`since` in `nfsd_vfs_write`). The type a FILE_SYNC answer is made from
cannot be had without that comparison. The Linux client does not send
such a write again by itself: its application is told at its next `fsync`
or `close`. An UNSTABLE WRITE needs no such guard: the failure changed
the verifier, which its client compares.

**Statuses.** A READ, WRITE or COMMIT the filesystem refuses is answered
by the kind of the error: a full filesystem NFS3ERR_NOSPC, a quota
NFS3ERR_DQUOT, the filesystem's largest file NFS3ERR_FBIG, a filesystem
gone read-only NFS3ERR_ROFS, a failing device NFS3ERR_IO.

What follows for an operator:

- A file a client wrote and never committed is synced by the server
  30 to 35 seconds after its last use (a sweep every 5 seconds), and a
  file open for writing is closed then. Until it is closed nobody can
  `execve` it on the server (ETXTBSY).
- A file removed through the server is let go at once, its unsynced data
  dropped unwritten. One removed behind the server's back keeps its
  blocks until the next sweep.
- `exports remove` syncs and closes the export's files, one after another
  on one thread; its filesystem can be unmounted once those syncs and its
  requests are done. A file that a request was using at that moment is
  closed by the next sweep.
- At shutdown what is unsynced is synced within the drain timeout. Nothing
  depends on it: a server that starts again answers another verifier, and
  its clients write again what they had not committed.
- A WRITE of a file that cannot be kept (every place in a request's hands)
  is synced and answered FILE_SYNC whatever was asked.
- A WRITE runs as the server, through a descriptor the server opened,
  but for a file with the set-user-ID or set-group-ID bit, whose `pwrite`
  is made as the caller, so that the kernel clears those bits as for a
  writer of its own (`as_caller::pwrite`; polrstorage/arcticwolf#55).

Measured through the handlers (`make measure`; Linux 6.8 Lima VM, 4
processors, nothing else running in it or in the host's other VM; no
socket; ext4, XFS and btrfs on loop devices on the VM's virtio disk,
through the build container's overlay). What is measured is the tests'
build, optimized as a release is, with the tests' record of changes and
syncs switched off: no request makes a system call the server would not
(`src/measure.rs` says what is left). Three runs of this tree and three
of the one before this change, when every WRITE was synced whatever it
asked, taken in turn in one session; the least and the most of all runs
and filesystems:

- a READ of 4 KiB: 0.08 to 0.11 ms, against 0.10 to 0.14 ms before. In
  each pair of runs it took about three quarters of what it took before;
- a WRITE of 4 KiB sent UNSTABLE: 0.09 to 0.11 ms, against 0.26 to
  1.57 ms before, when it was synced;
- a WRITE of 4 KiB sent FILE_SYNC: 0.20 to 0.76 ms, against 0.26 to
  0.75 ms before: the disk's time, and alike;
- 256 MiB written in order, 1 MiB a WRITE: 0.15 to 0.44 s sent UNSTABLE
  with one COMMIT at the end, against 0.28 to 0.87 s before; sent
  FILE_SYNC 0.24 to 0.92 s, against 0.29 to 1.33 s before: alike.

The VM's own speed moves by a quarter from one session to the next, also
for requests that wait for no disk (the READ before this change took 0.11
to 0.13 ms in an earlier session, this tree's 0.08 to 0.09), so what
holds from one day to another is the ratio taken within a session, not
the times.

In system calls a request (strace of the same, ext4; before this change in
brackets where it differs):

| request | `open_by_handle_at` | `openat` | `statx` | data | sync | `close` |
|---------|----|----|----|----|----|----|
| READ | 2 (3) | 0 (1) | 3 | `pread64` | | 2 (4) |
| WRITE sent UNSTABLE | 2 (4) | 0 (1) | 3 (4) | `pwrite64` | none (`fsync`, 2 `ftruncate`) | 2 (5) |
| WRITE sent FILE_SYNC | 2 (4) | 0 (1) | 3 (4) | `pwrite64` | `fsync`, 2 `ftruncate` | 2 (5) |
| REMOVE | 3 | 2 | 5 (4) | `unlinkat` | `fsync`, 2 `ftruncate` | 5 |
| RENAME | 5 | 3 | 6 | `renameat` | `fsync`, 2 `ftruncate` | 7 |
| RENAME onto a name that is taken | 5 | 3 | 8 (7) | `renameat` | `fsync`, 2 `ftruncate` | 8 |

The two `ftruncate` are the canary's. REMOVE, and RENAME onto a name that
is taken, ask the entry that lost its name once more whether that was its
last (the one `statx` more), to let go of the descriptor kept for it.

Measured again when READ, WRITE, COMMIT and LOOKUP came to judge their
caller in the trip that acts (`Filesystem::read_checked` and the others;
`make measure`, ext4, Linux 7.0), which ended the GETATTR their handlers
made first: a READ and a WRITE make one `open_by_handle_at`, two `statx`
and one `close`. RENAME by then makes four `open_by_handle_at`, five
`statx` and six `close` (onto a name that is taken: four, seven, seven);
REMOVE is as in the table.

**For NFSv4.** The verifier and its rules carry over as they are (WRITE4
and COMMIT4 answer a `verifier4`), and the guard of a stable WRITE has to
hold for WRITE4 the same. An entry of the table is where an open's state
would hang, which changes two things: an entry held by a stateid cannot
give its place, so NFSv4's opens need a count of their own against the
bound; and a file whose last name goes while a client has it open cannot
be let go unsynced, where the server keeps such a file readable until the
last CLOSE, as a Unix server does.

### The umask the daemon is started under is ignored

The first thing the daemon does is clear its umask (`startup::clear_umask`),
as Linux nfsd's threads do (fs/nfsd/nfssvc.c): a client's new file, directory
or device gets the mode the client asked for (its own umask already applied),
not one cut by the umask of whoever started the server. The audit log is made
`0640` and the admin socket gets `socket_mode`, whatever that umask was. A
umask set before `exec` (as `nfstest/server/Dockerfile` does) still applies to
what the shell makes before it, such as the handle key file. Nothing else sets
the umask: clippy (`clippy.toml`) and `tests/test_architecture.rs` refuse it.

### Removed: `[fsal]`

The single-export `[fsal]` section from earlier versions has been removed. Because the
top-level `Config` carries `#[serde(deny_unknown_fields)]`, a config file that still
contains `[fsal]` will fail to parse with an "unknown field" error rather than being
silently ignored.

### Minimal example

```toml
[server]
bind_address = "0.0.0.0"
nfs_port = 2049
mount_port = 0
handle_key_file = "/etc/arcticwolf/handle.key"

[[exports]]
name = "/data"
uid = 1
clients = ["10.0.0.0/8"]
backend = "local"
path = "/srv/nfs/data"
```

See `arcticwolf.example.toml` for a fuller annotated example.

## Code Quality Guidelines

### Checks that stand in for review comments

`make lint` denies, in everything that ships (library and binaries; test code
is exempt): `unwrap`/`expect`, `panic!`/`unreachable!`/`todo!`, indexing and
slicing that can panic, `unsafe` blocks without a `// SAFETY:` comment, and
`#[allow]`/`#[expect]` without a `reason`; and, by name (`clippy.toml`), the
calls that set the umask, that give a thread or the process another
identity, raw system calls and `abort`, each allowed in the one place that
expects it. Return the error instead: a request
must not be able to take the daemon down. Prefer
`#[expect(lint, reason = "...")]` over `#[allow]`, so the exemption fails the
build once it is no longer needed.

`tests/test_architecture.rs` fails when a protocol layer names the OS directly
or the FSAL imports a protocol layer, and when anything but
`src/fsal/local/handles/as_caller.rs` names a call that changes an
identity (test code too: a test that needs another identity gets a child
with one, `src/test_children.rs`).

`tests/test_rfc1813_coverage.rs` holds every status code RFC 1813 lists for a
procedure (`tests/rfc1813/errors.txt`) against that handler's own tests. A
status with no test is either owed (`known-gaps.txt`) or exempt with a reason
(`exempt.txt`); a new handler test for a listed gap removes its line. The
file formats are in `tests/rfc1813/README.md`. `tests/test_nlm4_coverage.rs`
does the same for NLM v4's lock procedures (`tests/nlm4/`).

`tests/test_xdr_bounds.rs` fails when a variable-length field in any
`xdr/**/*.x` has no maximum or one above `RPC_MAXRECORD`, or when the code
build.rs generates decodes a field without one: the decoder reserves what a
request claims before reading it. Give the field the RFC's maximum, or at most
the record maximum (src/limits.rs says why); an array of structures needs a
count sized for what it holds.

When a review finds a class of mistake, add the lint or test that catches it
rather than another paragraph here.

`make mutants` breaks the lines a change touched, one small edit at a time, and
lists the edits every unit test survives, and the server binary's,
architecture and RFC 1813 coverage tests too; CI runs it on every pull request.
Each line it prints is either a missing test, or an edit that makes no
difference; record the second kind in `.cargo/mutants.toml` with the reason.
An edit that meets the time limit (TIMEOUT) is not counted as missed: it is
run again alone (`ci/mutants-run.sh`), and is then caught, or missed, or
listed as one with which the tests hang, the tests still running named.
A hang fails nothing, but give that wait an exit: a test that waits for
what the edit removed should fail, not wait (`src/test_waits.rs`). One the
shard has no time left to run again (`MUTANTS_BUDGET`, 55 minutes from the
start) fails it, as undecided. It also lists, by function,
the edits that did not build, and names a function none of whose edits
builds: about that one the run says nothing, so its tests are yours to
judge.
CI runs it in eight shards, each mutant in one; `make mutants SHARD=k/n`
(k from 0) runs one shard locally.

A change may also edit the checks themselves: a lint level, a new `#[allow]`,
a line added to `ci/nfstest-posix.known-failures`,
`ci/cthon04.known-failures`, `ci/pjdfstest.known-failures`, `tests/rfc1813/`,
`tests/handle-object-types/known-failures.txt`,
`tests/entry-names/known-failures.txt` or `.cargo/mutants.toml`, a removed
test, a CI script or the client suites' image (`nfstest/client`). That can
be right, but it must not go unseen: run `make guards` and put what it
prints in the pull request description. It lists a test changed in place
too (its body changed, or renamed, under a `#[test]` line the diff leaves
alone), but not a helper function a test calls, changed in place: say so
in the description when a change rewrites one.

### Logging Initialization Order
Do not use `tracing::info!` or other tracing macros before `tracing_subscriber::init()` - messages will be silently dropped. Use `println!` or `eprintln!` for output before tracing is initialized.

### Handle Invalid User Input Explicitly
Avoid silent fallbacks with `.parse().unwrap_or(default)`. Instead, warn users about invalid configuration:
```rust
let value = match input.parse() {
    Ok(v) => v,
    Err(_) => {
        eprintln!("Warning: Invalid value '{}', falling back to default", input);
        default
    }
};
```

### Avoid Redundant Output
Review startup messages to ensure each piece of information is shown only once. Don't print the same value in multiple places.

### Config Fields Must Be Used or Validated
If a config field is displayed but not used to control behavior, users will be misled. Either:
- Remove the field if not needed
- Validate and error on unsupported values
- Actually use the field to control behavior

