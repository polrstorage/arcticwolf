# What is and is not supported

Read this before relying on the server. Each statement says how it is
known: checked with a real client, measured, or read in the source and
not measured. `ARCHITECTURE.md` says where each thing lives in the code.

## Protocols

- NFSv3, MOUNT v3, the portmapper (version 2) and the lock manager (NLM
  version 4), over TCP only. A server with locks on also answers the
  portmapper's NULL and GETPORT over UDP, on port 111, and listens there
  for clients that restarted, as a status monitor (NSM version 1, port
  4046 unless `nsm_port` says otherwise; `src/nsm/`); one with locks off
  listens on no UDP port (`src/rpc/programs.rs`; checked with
  `rpcinfo -p`, [Looking at the server](clients.md#looking-at-the-server)).
- No NFSv4. A mount that names no version is asked for NFSv4 first, is
  told version 3 only, and mounts NFSv3 (checked: `ci/nfstest.sh verify`
  mounts with no `vers=`). NFSv4 is the project's next goal.
- No NFSACL: clients cannot read or set ACLs ([Mounting from a
  Linux client](clients.md#mounting-from-a-linux-client); xfstests' ACL tests do not run, `ci/xfstests.known-failures`).
- Credentials: `AUTH_SYS` and `AUTH_NONE`. Kerberos (`RPCSEC_GSS`) and
  every other flavour are refused, and the client reports "permission
  denied" (`src/rpc/auth.rs`).
- At most 16 supplementary groups count for a caller: `AUTH_SYS` carries
  no more, the Linux client sends a user's first 16 (read in Linux 6.12,
  `net/sunrpc/auth_unix.c`, `unx_marshal`), and the server does not look
  a user's groups up itself. So a permission a user has only through a
  17th group is refused (inferred, not measured).
- File locking between clients, with a state directory or Secret: see
  [Locks](clients.md#locks).

## Mounting

- Only an export itself can be mounted, by its exact name. Mounting a
  subdirectory of it fails, and `mount.nfs` says (checked on Linux 6.8
  and 7.0):

  ```
  $ mount -t nfs -o nfsvers=3,tcp,nolock <server>:/data/sub /mnt/sub
  mount.nfs: mounting <server>:/data/sub failed, reason given by server: No such file or directory
  $ mount -t nfs -o tcp,nolock <server>:/data/sub /mnt/sub
  mount.nfs: Protocol not supported for <server>:/data/sub on /mnt/sub
  ```

  The server answers MOUNT "no such file or directory"
  (MNT3ERR_NOENT, `src/mount/mnt.rs`); with no `vers=` the client's
  wording is misleading. The server's log says which export the path
  lies under. Mount the export (`<server>:/data`) and use the
  subdirectory in it. The kernel server's mountd mounts a subdirectory
  of an export (nfs-utils `get_rootfh`; read in its source, not
  measured), so this is the first difference a reader coming from it
  meets.
- Who may mount, and from which ports: `clients` and `insecure_ports`,
  [Mounting from a Linux client](clients.md#mounting-from-a-linux-client).

## A request sent again

The Linux client sends a request again, with the same transaction id,
when it has had no reply: on the same connection after its `timeo` (60 s
by default), and on a new connection after the old one broke. The server
keeps the reply to each SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD,
REMOVE, RMDIR, RENAME and LINK for 120 s, and answers a copy with it
instead of executing the call again, on whichever connection of the
client the copy comes (`src/rpc/reply_cache.rs`; checked with a Linux
client: `ci/nfstest.sh verify` loses the reply to a REMOVE and to a
MKDIR with `ci/reply-relay.py`, and both calls succeed). A copy of a
call still being executed is dropped: the reply to the first answers it.

Where no reply is kept the copy is executed again, and when the first
one had succeeded the application is told that it failed (measured on
Linux 6.8 and 7.0, against a server that kept no replies): `unlink`,
`rmdir` and `rename` fail with ENOENT, the name being gone already, and
`mkdir`, `symlink`, `link` and `mknod` with EEXIST. `chmod`, a write, and
an `open` with `O_CREAT`, with or without `O_EXCL`, succeed either way.
That is still so:

- after the server restarted: replies are kept in memory only (as
  Linux's own server keeps them);
- when the client comes back from another address or port, which is how
  the server tells whose copy it is. A Linux client connects again from
  the port it had (measured, with and without `noresvport`); a NAT that
  gives the new connection another port was not measured;
- when the copy comes more than 120 s after its reply was made (unit
  tests), or after newer replies have taken its place: 65,536 are kept,
  which under N such calls a second is the last 52,000 / N seconds at
  least (`server.reply_cache_evicted_early_total` in `arcticwolfctl
  metrics` counts the replies that went so).

A copy that comes while the first is still being executed on a
connection that has since broken is dropped as well, and the client
sends it once more after its `timeo`: a wait, not a failure (unit
tests).

## Where the exports live

- One backend: `local`, a directory of the server's own filesystem.
- On ext4, XFS, btrfs or tmpfs. Any other filesystem is refused at
  startup, saying why, and so are a container's overlayfs and an ext4
  without a journal (`src/fsal/local/handles/volume.rs`, `startup.rs`,
  `journal.rs`). The server needs `/proc` and the capabilities of
  [Running in a container](container.md#running-in-a-container).
- The client suites in CI run on ext4. The power-cut tests run on ext4,
  XFS and btrfs (`src/fsal/local/crash_tests.rs`).
- No quotas of the server's own (issues #22 and #24). The filesystem's
  quotas hold for what a client creates, which is made as that client.
  A WRITE, and a SETATTR of the size, run as the server, which is root:
  so a client's data can use the blocks ext4 reserves for root, and, on
  ext4, pass the file owner's block quota hard limit where the server
  holds `CAP_SYS_RESOURCE`, as it does started as root outside a
  container, and not in the deployment of `deploy/k8s/`, which adds
  only `DAC_READ_SEARCH` to the runtime's default set. XFS holds its
  block limits whoever writes. (Read in
  `src/fsal/local/handles/as_caller.rs` and Linux 6.12,
  `fs/quota/dquot.c` `ignore_hardlimit` and `fs/xfs/xfs_trans_dquot.c`
  `xfs_trans_dqresv`; not measured.)

## What is on stable storage

Every export is synchronous: a change the server answers as made
(CREATE, REMOVE, RENAME, SETATTR, a WRITE sent FILE_SYNC or DATA_SYNC,
COMMIT, ...) is on stable storage before the reply goes out. The one
exception is the protocol's own: a WRITE the client sends UNSTABLE is
answered UNSTABLE, and is on stable storage once the client's COMMIT is
answered. The write verifier is drawn anew at each start and changes
after any failed sync, so a client writes again what it had not
committed. There is no `async` option. Held by the power-cut tests
(ext4, XFS, btrfs) and `tests/test_architecture.rs`; what each procedure
syncs is in `ARCHITECTURE.md`, "Durability". Put each export on a
filesystem of its own (`CLAUDE.md`, "Every export is synchronous", says
why).

## Names and file handles

- A name is any bytes but NUL and `/`, up to 255, sent back as they
  were sent; `.` and `..` name no new entry (`src/fsal/name.rs`; checked:
  `ci/nfstest.sh verify` makes every one-byte name and a 255-byte name
  that is not UTF-8 through a mount). A symbolic link's text is up to
  4095 bytes.
- File handles survive a restart of the server with the same handle key.
  They become stale when the key changes, when an export's `path` or
  root directory changes, when its volume is replaced or given another
  UUID, and when the object is removed (`CLAUDE.md`, "file handles", has
  the full list).

## Limits

- READ and WRITE move at most 1 MiB each, and a READDIR reply holds at
  most 1 MiB; a request of more than 1 MiB + 4 KiB closes its
  connection (`src/limits.rs`). Clients need no `rsize` or `wsize`.
- Connections: the server works out how many it can hold from its
  descriptor limit and memory and prints the number at startup
  (`max_connections`; `arcticwolf.example.toml` says how to choose it).
  A connection may have 16 requests in flight; a connection with no
  request for six minutes is closed (`src/rpc/connections.rs`).
- No performance figures are given here.

## Clients and tests

- Linux 7.0 is the client CI tests with: the workflows ask for GitHub's
  `ubuntu-latest` runner, which was Ubuntu 26.04 with a 7.0 kernel
  (7.0.0-1020-azure) in the CI run of 2026-12-17.
  Linux 6.8 is run by hand before a merge, and is not in CI.
- macOS: read in Apple's sources, not measured ([Locks](clients.md#locks)).
  Windows, FreeBSD and other clients: not known.
- What CI runs through a real client (`.github/workflows/nfstest-factory.yml`):
  `ci/nfstest.sh verify`, then nfstest_posix, Connectathon cthon04
  (basic, general, special and lock, on a mount without `nolock`) and
  pjdfstest, each held to its list of known failures in `ci/`, which
  says what fails and why. `verify` checks locks between two clients,
  across a SIGKILL of the server, and with locks off. xfstests' `auto` group runs nightly
  (`.github/workflows/xfstests-nightly.yml`), held to
  `ci/xfstests.known-failures`.

## Operating it

- An admin socket, off by default (`[admin] enabled = true`; at
  `/run/arcticwolf/admin.sock`, mode 0600), driven by `arcticwolfctl`:
  `status`, `version`, `log-level`, `exports` (list, add, remove,
  update), `locks` (list, clear), `config show` and `metrics`.
- At run time an export can be added or removed, its `read_only`,
  `clients` and `insecure_ports` changed, and the log level set. Nothing
  of that is written to the configuration file: a restart starts from
  the file again. Any other change needs a restart; the server reads its
  configuration only at startup.
- Metrics: counters in memory, as JSON from `arcticwolfctl metrics`,
  reset at a restart. No HTTP endpoint.
- The log goes to standard output, and no request waits for whoever
  reads it (a container runtime that was stopped, say). Up to 4 MiB of
  lines wait in memory; past that lines are lost, counted
  (`server.log_lines_lost_total` in `arcticwolfctl metrics`), and one
  line in the log says how many are missing there. An exit waits 2 s at
  the most for the last lines.
- The server stops on SIGTERM or SIGINT, letting requests in flight
  finish for up to `[shutdown] drain_timeout_seconds` (30).
