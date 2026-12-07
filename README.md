# arcticwolf

Arctic Wolf is an NFSv3 server written in Rust. It serves NFSv3 (RFC 1813),
MOUNT v3 and its own portmapper (RFC 1833), all over TCP, for one or more
exports of a local directory. The exports are listed in
`/etc/arcticwolf/config.toml` (or the file given with `--config`); see
`arcticwolf.example.toml`.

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

## Looking at the server

`rpcinfo -p <server>` lists the programs the server's portmapper knows:
itself (100000, version 2), NFS (100003, version 3), MOUNT (100005,
version 3) and the lock manager (100021, version 4), all TCP. `rpcinfo -t <server> nfs` (with or without a
version) and `showmount -e <server>` answer as they do against a Linux
NFS server: checked with the Linux tools.

`showmount -a <server>` and `showmount -d <server>` succeed and list no
mount: the server keeps no record of who has mounted what, and its
MOUNT DUMP answers an empty list.
