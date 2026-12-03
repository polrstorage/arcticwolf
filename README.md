# arcticwolf

Arctic Wolf is an NFSv3 server written in Rust. It serves NFSv3 (RFC 1813),
MOUNT v3 and its own portmapper (RFC 1833), all over TCP, for one or more
exports of a local directory. The exports are listed in
`/etc/arcticwolf/config.toml` (or the file given with `--config`); see
`arcticwolf.example.toml`.

## Mounting from a Linux client

Mount with these options:

```sh
mount -t nfs -o nfsvers=3,tcp,nolock <server>:/data /mnt/data
```

`nolock` is required because the server does not offer file locking
between clients yet: it serves no NLM (Network Lock Manager) and no NSM
(status monitor). Both are planned before a release
([issue #3](https://github.com/polrstorage/arcticwolf/issues/3)).

With `nolock`, the client keeps locks to itself. `flock` and `fcntl` locks
work between processes on the same client, but another client never sees
them, so two clients can hold the same lock at once. Do not rely on file
locks to coordinate work across machines. For example, do not put a SQLite
database on an export and use it from two machines.

Without `nolock`, the mount succeeds if the client runs `rpc.statd`. If it
does not, `mount.nfs` refuses and tells you to use `nolock`. On a mount
made without `nolock`, every lock request then hangs, a non-blocking one
included: the client keeps asking the server for a lock manager it does
not have, and logs nothing. The process can be killed.

You do not need to set `rsize` or `wsize`: the client uses the transfer
sizes the server advertises.
