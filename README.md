# arcticwolf

Arctic Wolf is an NFSv3 server written in Rust. It serves NFSv3 (RFC 1813),
MOUNT v3 and its own portmapper (RFC 1833), all over TCP, for one or more
exports of a local directory. The exports are listed in
`/etc/arcticwolf/config.toml` (or the file given with `--config`); see
`arcticwolf.example.toml`. What it does not do yet, and what a client sees
there, is under "What is and is not supported" below.

## Mounting from a Linux client

Mount with `tcp` and `nolock`:

```sh
mount -t nfs -o tcp,nolock <server>:/data /mnt/data
```

`tcp` because the server serves TCP only, and without it `mount.nfs`
looks the MOUNT service up over UDP first: where UDP is dropped rather
than refused, every mount then waits for that lookup to time out (3
seconds, measured with Ubuntu 26.04's `mount.nfs`).

No `vers=` is needed: `mount.nfs` asks for NFSv4 first, the server
answers that it serves version 3 only, and the client mounts with NFSv3.
`/proc/mounts` then shows `vers=3`. Naming the version
(`-o nfsvers=3,tcp,nolock`) skips that first exchange.

`nolock` is how to mount because the server does not offer file locking
between clients yet. It serves the NLM (Network Lock Manager, on port
4045 unless `nlm_port` says otherwise), but answers every request for a lock
"no locks available", and it serves no NSM (status monitor). Locks
between clients are planned before a release
([issue #3](https://github.com/polrstorage/arcticwolf/issues/3)).

With `nolock`, the client keeps locks to itself. `flock` and `fcntl` locks
work between processes on the same client, but another client never sees
them, so two clients can hold the same lock at once: two clients that
each added to a counter 300 times under an exclusive lock left it below
600. Do not rely on file locks to coordinate work across machines. For
example, do not put a SQLite database on an export and use it from two
machines.

Without `nolock` (checked with `nfsvers=3`), the mount succeeds if the
client runs `rpc.statd`. If it does not, `mount.nfs` refuses and tells
you to use `nolock`. On a mount made without `nolock`, every lock request
fails at once with ENOLCK ("No locks available"): `flock`, and `fcntl`'s
`F_SETLK`, `F_SETLKW` and `F_GETLK`, and the client sends nothing more
for it. A blocking lock request killed before its answer arrives makes
the client cancel it once, and that is answered at once too. A program
that cannot do without its lock stops there rather than going on
unlocked.

macOS clients mount with local locks until the server answers NLM's
asynchronous calls: the macOS lock manager sends only those and waits
for their answer (read in Apple's sources, not measured).

You do not need to set `rsize` or `wsize`: the client uses the transfer
sizes the server advertises.

Each export names the hosts that may mount it (`clients` in the
configuration: addresses, prefixes, or `"*"`), and takes calls from
reserved ports (below 1024) only unless it says `insecure_ports = true`.
A Linux client mounting as root sends from a reserved port unless
mounted `noresvport`; macOS needs `-o resvport`. A host the export does
not list, or one mounting from another port, is refused the mount:
`mount.nfs` says "access denied by server". A host no export lists gets
no answer to any call but NULL other than a refusal of its credential,
which the client reports as "permission denied" (EACCES). A mount whose
host is taken off the list at run time fails from its next call: ESTALE
when another export still lists the host, EACCES when none does.
`showmount -e <server>` lists every export with its clients.

POSIX ACLs set on the server's side of an export are honoured, as the
server's kernel honours them, but clients cannot read or set them: the
server does not serve NFSACL, so `getfacl` on a mount shows the mode alone.

## Looking at the server

`rpcinfo -p <server>` lists the programs the server's portmapper knows:
itself (100000, version 2), NFS (100003, version 3), MOUNT (100005,
version 3) and the lock manager (100021, version 4), all TCP. `rpcinfo -t <server> nfs` (with or without a
version) and `showmount -e <server>` answer as they do against a Linux
NFS server: checked with the Linux tools.

`showmount -a <server>` and `showmount -d <server>` succeed and list no
mount: the server keeps no record of who has mounted what, and its
MOUNT DUMP answers an empty list.

## Running in a container

The server opens the files it serves by their kernel handles
(`open_by_handle_at(2)`), which needs the capability
`CAP_DAC_READ_SEARCH` (Kubernetes: `securityContext.capabilities.add:
[DAC_READ_SEARCH]`; Docker: `--cap-add DAC_READ_SEARCH`) and exports on
a filesystem that decodes handles (a volume, not the container's own
overlayfs). `deploy/k8s/deployment.yaml` has both.

### The AppArmor profile

Run the server under the AppArmor profile `deploy/apparmor/arcticwolf`,
not the container runtime's default (`docker-default`,
`cri-containerd.apparmor.d`, `crio-default`, `containers-default-*`).
The default refuses one thing the server does: a hard link of a file
the server holds by its kernel handle, once the host has dropped the
file from its dentry cache: a cache drop (`drop_caches`), the server
starting on another node, or, inferred and not measured, the host
reclaiming memory (memory pressure inside the server's own cgroup did
not evict it). Such a file has no path, AppArmor names it `/`,
and the default profile's `file,` rule allows no link to `/`. The
client's `ln` then fails with "Permission denied", and the kernel logs
`apparmor="DENIED" operation="link" info="target restricted"
target="/"`. Nothing else is refused (issue #73). The shipped profile
is containerd's default (v2.3.4), with the two network denies
(`alg`, `vsock`) that containerd's and Docker's templates add on their
main branches, plus the one rule that allows that link; it is not
`unconfined`.

Load it on every node that may run the server, before the server
starts, and again after each boot (or copy it to `/etc/apparmor.d/`,
which the apparmor service loads at boot):

```sh
sudo apparmor_parser -r deploy/apparmor/arcticwolf
```

It needs AppArmor 3.0 or later (Ubuntu 22.04, Debian 12 and later).

- **Kubernetes.** The manifest names it in the container's
  `securityContext`: `appArmorProfile: {type: Localhost,
  localhostProfile: arcticwolf}`. The field is there from Kubernetes
  1.30; on an older cluster, annotate the pod template with
  `container.apparmor.security.beta.kubernetes.io/arcticwolf:
  localhost/arcticwolf` instead. On a node where the profile is not
  loaded, the container does not start: the kubelet reports
  `failed to generate apparmor spec opts: apparmor profile not found
  arcticwolf` and tries again. On a node without AppArmor (a
  distribution with SELinux, such as RHEL or Fedora), the kubelet does
  not admit the pod at all (`Cannot enforce AppArmor: AppArmor is not
  enabled on the host`): there, remove the `appArmorProfile` lines, or
  keep the server off such nodes with a `nodeSelector`.
- **Docker.** `docker run --security-opt apparmor=arcticwolf ...`, with
  the profile loaded on the host.

Without it, the server serves everything as before, and the hard links
above fail with EACCES. At startup the server warns, in one line, when
it runs under a runtime's default profile in enforce mode (it never
refuses to start for it), and says at INFO which other profile confines
it; when such a link is refused it says so at WARN, once, with this fix.

Under SELinux the question does not arise: SELinux decides a link by
the labels of the directory and the file (`selinux_inode_link`), not by
a path, so a file held by its handle is linked or refused like any
other.

## What is and is not supported

Read this before relying on the server. Each statement says how it is
known: checked with a real client, measured, or read in the source and
not measured. `ARCHITECTURE.md` says where each thing lives in the code.

### Protocols

- NFSv3, MOUNT v3, the portmapper (version 2) and the lock manager (NLM
  version 4), over TCP only. Nothing listens on UDP, and no service is
  registered for it (`src/rpc/programs.rs`; checked with `rpcinfo -p`,
  above).
- No NFSv4. A mount that names no version is asked for NFSv4 first, is
  told version 3 only, and mounts NFSv3 (checked: `ci/nfstest.sh verify`
  mounts with no `vers=`). NFSv4 is the project's next goal.
- No NFSACL: clients cannot read or set ACLs (above, "Mounting from a
  Linux client"; xfstests' ACL tests do not run, `ci/xfstests.known-failures`).
- Credentials: `AUTH_SYS` and `AUTH_NONE`. Kerberos (`RPCSEC_GSS`) and
  every other flavour are refused, and the client reports "permission
  denied" (`src/rpc/auth.rs`).
- At most 16 supplementary groups count for a caller: `AUTH_SYS` carries
  no more, the Linux client sends a user's first 16 (read in Linux 6.12,
  `net/sunrpc/auth_unix.c`, `unx_marshal`), and the server does not look
  a user's groups up itself. So a permission a user has only through a
  17th group is refused (inferred, not measured).
- File locking between clients: see "Mounting from a Linux client" above.

### Mounting

- Only an export itself can be mounted, by its exact name. Mounting a
  subdirectory of it fails. With no `vers=`, `mount.nfs` says (checked on
  Linux 7.0):

  ```
  $ mount -t nfs -o tcp,nolock <server>:/data/sub /mnt/sub
  mount.nfs: Protocol not supported for <server>:/data/sub on /mnt/sub
  ```

  The server answers MOUNT "no such export" (`src/mount/mnt.rs`); the
  wording is the client's. Mount the export and use the subdirectory
  under it.
- Who may mount, and from which ports: `clients` and `insecure_ports`,
  above.

### A request sent again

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

### Where the exports live

- One backend: `local`, a directory of the server's own filesystem.
- On ext4, XFS, btrfs or tmpfs. Any other filesystem is refused at
  startup, saying why, and so are a container's overlayfs and an ext4
  without a journal (`src/fsal/local/handles/volume.rs`, `startup.rs`,
  `journal.rs`). The server needs `/proc` and the capabilities above.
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

### What is on stable storage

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

### Names and file handles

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

### Limits

- READ and WRITE move at most 1 MiB each, and a READDIR reply holds at
  most 1 MiB; a request of more than 1 MiB + 4 KiB closes its
  connection (`src/limits.rs`). Clients need no `rsize` or `wsize`.
- Connections: the server works out how many it can hold from its
  descriptor limit and memory and prints the number at startup
  (`max_connections`; `arcticwolf.example.toml` says how to choose it).
  A connection may have 16 requests in flight; a connection with no
  request for six minutes is closed (`src/rpc/connections.rs`).
- No performance figures are given here.

### Clients and tests

- Linux 7.0 is the client CI tests with: the workflows ask for GitHub's
  `ubuntu-latest` runner, which was Ubuntu 26.04 with a 7.0 kernel
  (7.0.0-1020-azure) in the CI run of 2026-12-17.
  Linux 6.8 is run by hand before a merge, and is not in CI.
- macOS: read in Apple's sources, not measured (locking, above).
  Windows, FreeBSD and other clients: not known.
- What CI runs through a real client (`.github/workflows/nfstest-factory.yml`):
  `ci/nfstest.sh verify`, then nfstest_posix, Connectathon cthon04
  (basic, general and special; not its lock tests) and pjdfstest, each
  held to its list of known failures in `ci/`, which says what fails
  and why. xfstests' `auto` group runs nightly
  (`.github/workflows/xfstests-nightly.yml`), held to
  `ci/xfstests.known-failures`.

### Operating it

- An admin socket, off by default (`[admin] enabled = true`; at
  `/run/arcticwolf/admin.sock`, mode 0600), driven by `arcticwolfctl`:
  `status`, `version`, `log-level`, `exports` (list, add, remove,
  update), `config show` and `metrics`.
- At run time an export can be added or removed, its `read_only`,
  `clients` and `insecure_ports` changed, and the log level set. Nothing
  of that is written to the configuration file: a restart starts from
  the file again. Any other change needs a restart; the server reads its
  configuration only at startup.
- Metrics: counters in memory, as JSON from `arcticwolfctl metrics`,
  reset at a restart. No HTTP endpoint.
- The server stops on SIGTERM or SIGINT, letting requests in flight
  finish for up to `[shutdown] drain_timeout_seconds` (30).
