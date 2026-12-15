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
