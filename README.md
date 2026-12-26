# arcticwolf

Arctic Wolf is an NFSv3 server written in Rust. It serves NFSv3 (RFC 1813),
MOUNT v3 and its own portmapper (RFC 1833) over TCP, for one or more
exports of a local directory. The exports are listed in
`/etc/arcticwolf/config.toml` (or the file given with `--config`); see
`arcticwolf.example.toml`. What it does not do yet, and what a client sees
there, is under "What is and is not supported" below.

## Mounting from a Linux client

Mount with `tcp`:

```sh
mount -t nfs -o tcp <server>:/data /mnt/data
```

`tcp` because the server serves mounts over TCP only, and without it
`mount.nfs` looks the MOUNT service up over UDP first: where UDP is
dropped rather than refused, every mount then waits for that lookup to
time out (3 seconds, measured with Ubuntu 26.04's `mount.nfs`).

No `vers=` is needed: `mount.nfs` asks for NFSv4 first, the server
answers that it serves version 3 only, and the client mounts with NFSv3.
`/proc/mounts` then shows `vers=3`. Naming the version
(`-o nfsvers=3,tcp`) skips that first exchange.

### Locks

A server that keeps its state, in a directory on a disk of its own
(`[server] state_dir`) or, in Kubernetes, in a Secret (`state_secret`,
below), serves `flock` and `fcntl` locks between clients through its lock
manager (NLM, on port 4045 unless `nlm_port` says otherwise), and keeps
them across a restart of its own (`CLAUDE.md` and
`arcticwolf.example.toml` describe the keys). The client runs `rpcbind` and
`rpc.statd` (Debian and Ubuntu: `nfs-common`); without `rpc.statd`,
`mount.nfs` refuses a mount without `nolock` and says so. What a Linux
client sees (measured with Linux 6.8 and 7.0 clients, and checked by
`ci/nfstest.sh verify`):

- A lock another client holds: `F_SETLK` and `flock(LOCK_NB)` fail
  with EAGAIN; `F_SETLKW` and `flock` wait, and return as soon as it is
  free, in the order asked: the server calls the waiting client ("Waiting
  for a lock", below, says when it cannot).
- The server restarts (it crashed, was upgraded, its pod was deleted):
  each client that held a lock is told, and its kernel takes its locks
  again by itself; the application notices nothing. Until then only
  those are granted: other lock calls wait, the client asking again every
  5 s by itself. That ends 5 s after the last client took its locks
  again. A client is waited for 20 s from when it was told, also one that
  held no lock any more but used one in the last 5 minutes, which the
  server cannot tell: one such client makes it 25 s for all. It ends 45 s
  after the start at the latest, with a client that cannot be told.
- Before a client's first lock the server calls the client's `rpcbind`
  (TCP 111) and `rpc.statd`, the way a notice of a restart takes. A
  client it cannot reach gets ENOLCK ("No locks available") at once,
  and the server says why in its log: open TCP 111 and statd's port to
  the server (pin statd's port, `[statd] port=` in `/etc/nfs.conf`, so
  that a firewall rule can name it), or mount with `nolock`.

Waiting for a lock:

- The server tells a waiting client that its lock came free by a call to
  the client's lock manager (NLM's GRANTED). It must reach the client's
  TCP 111 and the port of that lock manager, which the kernel picks
  (`sysctl fs.nfs.nlm_tcpport`, set before the client's first mount, pins
  it), from the address the client mounted. A client it cannot reach
  still gets its locks, when it next asks: a Linux client does every 30 s.
- One kernel can take a call for another of its containers' waits: Linux
  matches it by the file, the range and the `svid`, a number each client
  counts from 0 for its processes. Of clients that wait alike in all
  three, the server therefore calls one. The others, and one that asks
  within 20 s of such a call, are *asking* waiters: answered "grace
  period", on which Linux asks again every 5 s and the application waits
  on. They keep their place, get the lock in their turn, and lose the
  place after 15 s without an ask.
- That costs time, on separate machines too, whose `svid`s are often
  equal and which the server cannot tell from containers: the lock can lie
  free for up to 5 s at an asking client's turn. Measured (Linux 7.0),
  clients that take one lock in a loop, the `svid`s equal: two that hold
  it 5 ms got it 24 times each in 120 s, and it lay free 98% of the time;
  three that hold it 10 s got it 14 times in 150 s, and it lay free for
  2.8 s. With `svid`s that differ, three that hold it 5 ms got it 7,143
  times each in 120 s.
- Three cases are left in which two containers of one machine that mount
  for themselves could both hold a lock, as they could with Linux's own
  server: a waiting process whose first request ends in a signal or an
  RPC error before the server's first answer, just as another is told;
  one whose first request takes more than 20 s to reach the server, as
  another is told meanwhile; and one that waits across a restart of the
  server. Containers that share the machine's mount (volumes the kubelet
  mounts) are one client, and safe.
- `[locks] tell_waiters = false` calls no client. Each then gets a lock
  when it next asks, up to 30 s after it came free, and another may take
  it first: the same loops got it 1 to 3 times each.

A server with neither a state directory nor a state Secret says so as
it starts, and answers
every lock request "no locks available": on a mount without `nolock`,
`flock` and `fcntl`'s `F_SETLK`, `F_SETLKW` and `F_GETLK` fail at once
with ENOLCK, and the client sends nothing more for it. Mount with
`nolock` there: the client then keeps locks to itself. `flock` and
`fcntl` locks work between processes on the same client, but another
client never sees them, so two clients can hold the same lock at once:
two clients that each added to a counter 300 times under an exclusive
lock left it below 600. Do not rely on such locks to coordinate work
across machines (a SQLite database used from two machines, say).

What the locks do not do:

- Some waiting clients cannot be told. They get the lock when they next
  ask, up to 30 s later, and another client may take it first:
  - every client that mounted an address the server does not own (a
    Kubernetes Service, a NAT). A Linux client takes the call only from
    the address it mounted, and the server's comes from its own: each is
    denied, and the client gets the lock when it asks again, 30 s after it
    last did (measured behind a ClusterIP). The server calls it all the
    same, every few minutes, and says so in its log;
  - one whose lock manager the server cannot reach. The server says so in
    its log, and calls it again after 1 to 5 minutes;
  - clients that share an address (a container behind its host's NAT, and
    the host): a Linux client knows its lock in the call by the server's
    address, a number for the process (`svid`), the file and the range,
    not by the client's name, so one could take the other's for its own;
  - a process that waits to turn a shared lock it holds into an
    exclusive one;
  - every client for the server's first 35 s.
  `arcticwolfctl metrics`, `nlm_grants`, counts the calls and what came
  of them.
- A client that dies holding a lock keeps it until it starts again;
  others wait meanwhile. It says so itself as it starts (its
  `sm-notify`, which `rpc.statd` runs), and its old locks are free at
  once; so they are when it locks again, if the notice did not arrive.
  The notice comes over UDP: open UDP 111 and UDP 4046 (`nsm_port`) to
  the server. It is not authenticated: it is taken from a host some
  export lists and a reserved port, and names the client, as an NFS call
  with `AUTH_SYS` does. Not freed so: the locks of a client that never
  comes back, or comes back with another address or name (until an
  operator clears it, below, or the server restarts); those of one that
  had only locks it kept across the server's upgrade from a build older
  than 0.1.0 and took none since (until it locks twice, is cleared, or
  the server restarts); and those of clients
  that mount an IPv6 address of the server, whose `sm-notify` asks for a
  service the server does not have (read in its source, not measured:
  `src/nsm/mod.rs`): they are freed when the client locks again. What
  became of each notice is counted (`arcticwolfctl metrics`, `nsm`).
- `arcticwolfctl locks list` shows every lock held and waited for: the
  client, the export and the file's inode number, the bytes, and whether
  it is held or waiting. `arcticwolfctl locks clear <address>/<name>`,
  the client as the list shows it, frees all that one client holds and
  waits for; whoever waits behind it gets the locks at once. Use it only
  for a client that is gone for good. A live one is told nothing: its
  applications go on believing they hold their locks while others take
  them, and both write. It can lock again, but if the server then
  restarts, its kernel takes back the cleared locks too, where nobody
  else has taken them back first. A clear is refused in the 45 s after a
  restart (longer if the locks are frozen in them, below).
- A client that cannot be reached when the server restarts is told for
  15 minutes; if it is told after the 45 s, its locks are lost and its
  applications are not told: its kernel logs "lockd: failed to reclaim
  lock". The server logs it and counts it (`arcticwolfctl metrics`,
  `nlm_restart`).
- The locks are the server's own: a process on the server's machine, or
  another server on the same files, does not see them.
- A client registers the server under the address it mounted, and acts
  on a notice of a restart that names that address or comes from it.
  The server sends from the address the client reached and names it,
  which is enough where clients mount the server's own address (a server
  on its host's network, as `deploy/k8s/deployment.yaml` runs it). Where
  they mount an address the server does not own (a Kubernetes Service, a
  NAT, a name), set `[locks] notify_name` to what they mount.
  With it set, a server behind a Service whose pod is started again at
  a new address usually keeps its clients' locks, its state directory
  kept ("Restarts behind a Kubernetes Service", below): a client's record
  follows the pod. When a client first locks at an address its record
  does not name, the addresses of that record which
  the server's kernel says are no longer the server's are left out (as
  judged at that instant: with `net.ipv4.ip_nonlocal_bind` 1 in the
  server's network namespace every address counts as its own, nothing
  is left out and a fifth address is refused; an IPv6 address counts as
  gone while its link is down); one still the server's is always kept, so a
  client that mounts the server's own addresses is told at each of
  them. A directory whose records are full (four addresses, from a
  server before this) is healed at each client's next lock at the new
  pod's address.
- A client behind NAT (a container that mounts for itself behind its
  host's bridge) is seen as the NAT host. If that host answers for no
  status monitor, the client gets ENOLCK; if it runs `rpcbind` and
  `rpc.statd` of its own, the client is granted locks, but the notices of
  a restart go to that host, which ignores them, and the locks are lost
  without a word.
- Restarts behind a Kubernetes Service, with `notify_name` set to its
  address: the locks are usually kept, not always. Measured on one node of
  k3s 1.37 (default kube-proxy, Linux 7.0), the state in a directory:
  - A client on the node itself (a volume the kubelet mounts) kept its locks
    at 50 of 50 kills of the server (SIGKILL) and 15 of 15 deletions of its
    pod; clients in pods at 50 of 50 deletions and, with their last lock
    call 8 to 35 s before, at 100 of 100 kills.
  - Limit: a client in a pod that makes lock calls as the server is killed
    lost its locks at 5 of 100 kills (1 of 20 in a later run): k3s's network
    policy controller lets its connection pass kube-proxy's refusal, and it
    comes back too late. The application is not told, and another client can
    take the lock. The client's kernel logs "lockd: failed to reclaim lock",
    and `arcticwolfctl metrics` counts `reclaims_refused`.
  - Limit: a node that mounts the server through two Services keeps only the
    locks taken through the one `notify_name` names (4 of 4 lost through the
    other), and new locks then waited the full 45 s. This is one node's
    view: its kernel has one lock manager and one name for all its mounts.
  - Cost, clients in pods: new locks wait until 15 to 19 s after the kill or
    the deletion, 28 to 29 s when a client did not take its locks again.
  - Files, with or without locks: calls made as the server ends can hang, at
    19 of 25 restarts from a pod (78 s) and 4 of 25 from the node (71 to
    134 s). Measured from pods, `publishNotReadyAddresses: true` on the
    Service left 4 of 25; with a second container in the server's pod that
    has `lifecycle.preStop.sleep.seconds: 1` (1 s, not more), none of 30.
  - Not kept (not measured): locks when the server's node is lost without a
    word (power, network).
  - Not measured: a client on another node than the server; a Service by
    IPVS or nftables.
- The same with the state in a Secret, by the manifests of
  `deploy/k8s/service/` ("Behind a Kubernetes Service", below), on the same
  k3s and Linux 7.0:
  - Clients in pods kept their locks at 46 of 46 deletions of the pod, 10 of
    10 kills of the server in its pod and 10 of 10 rollouts. At 36 of the
    deletions none of them had a connection to the lock manager, as after 5
    minutes without a lock call (6 waited those out, 30 had it cut); at the
    other restarts one made lock calls all through.
  - The figures from here on are of an earlier server, which told the
    clients of the restart as soon as the Service had led to it once; it now
    has to 16 times in a row. Clients in pods kept their locks at 45 of 45
    kills (and 10 of 10 on Linux 6.8) and 18 of 18 rollouts; a client on the
    node at 15 of 15 kills and 15 of 15 deletions.
  - Limit: a client in a pod that makes lock calls as the server is killed
    and its pod deleted by force lost its locks at 2 of 20 (0 of 10 on
    Linux 6.8). It is the state directory's limit above: for about a second
    the Service leads to no pod.
  - Limit: with the cluster's DNS away during the restart, clients in pods
    lost their locks at 11 of 11 restarts (6 deletions, 5 kills); the client
    on the node kept its locks at all 11. A pod's `rpc.statd` looks names up
    before it takes the notice of a restart, and answers nobody meanwhile:
    it is the client's, and a state directory is no better (inferred). The
    application is not told, another client can take the lock, and the
    client's kernel logs nothing. The server shows it: `arcticwolfctl
    metrics` counts such clients as `pending`, and its log says "not told of
    the restart at ... yet (no answer in time)". After a deletion, new locks
    of the client that asked for them were refused (ENOLCK) until DNS was
    back, and 7 to 17 s more.
  - Cost: new locks wait about 21 s after a deletion or a rollout, 25 to
    31 s after a kill, and up to 67 s with DNS away. File calls, from pods
    and from the node, waited 3 s at each of 25 deletions and 21 s at each
    of 10 kills. After a kill the next server waits 20 s, until the killed
    one's hold on the Secret has run out, and serves nothing before.
- Kubernetes Services, measured in one k3s 1.37 node (flannel, its
  service load balancer, Linux 7.0), with a plain TCP pod in the
  server's place: a pod that reaches a ClusterIP Service is seen by its
  own address and can be called back, so locks work with `notify_name`
  set to the ClusterIP; so does a LoadBalancer with
  `externalTrafficPolicy: Local` reached from a pod. Reached from the
  node (a volume the kubelet mounts), any Service shows the node's
  address, which is the client there. A container behind the node's
  docker bridge, and a pod reaching a LoadBalancer with `Cluster`, are
  seen as the node: the NAT case above. A client on another machine was
  not measured.
- The state directory must outlive the server: tmpfs, ramfs and
  overlayfs are refused at startup. An `emptyDir` on the node's disk
  cannot be told from a volume and is taken, but goes with the pod:
  every start there is a first one, and the locks clients held are lost
  without a word. One server per directory (a second is refused): with
  Kubernetes, a `Recreate` deployment.
- With `state_secret` the state is in one Kubernetes Secret, and needs no
  volume. You make it, empty (`kubectl create secret generic <name>`); the
  pod's service account needs a Role that allows `get` and `update` on
  that name, and nothing else (`deploy/k8s/service/` has them all).
  `state_namespace` names a namespace other than the pod's. The server's
  keys in it are `state` (a number, new at each start), `holder` (which
  server has it: `held`, or `given back` after a clean stop) and a
  `client-<hex>` for each client that may hold a lock. A `damaged-<hex>` is
  a record that did not read back, set aside for you to delete. What is
  different from a directory:
  - One server at a time is kept by time, not by a lock on a disk. The
    server reads the Secret every 5 s. When another server has taken it
    over, the server stops, NFS and all, says why in its log, and is
    started again by Kubernetes.
  - When the API has not answered for 15 s (a control plane that is
    away), the locks are frozen: files are read and written as before, the
    locks clients hold stay theirs, and unlocking works, but no lock is
    granted. A program that asks for one waits, also with `F_SETLK`,
    `flock(LOCK_NB)` and `F_GETLK`, until the API is back or it is
    interrupted. Nothing is lost then: the server reads the Secret again
    within 5 s or so, and a client asks again every 5 s. After a restart no
    client is told of it meanwhile, and the time in which clients take
    their locks again stands still. The log has a line for the freeze and
    one for its end; in it `arcticwolfctl status` shows the locks frozen
    and for how long, and `arcticwolfctl metrics` `nlm_locks.frozen` 1.
    `arcticwolfctl locks clear` works, and others get the locks at its
    end. The pod stays ready.
  - After a server that did not stop cleanly (a crash, a lost node), or
    that was stopped while the API was away, the next one waits 20 s before
    it serves anything; after a clean stop it does not wait. It does not
    start without the API.
  - A client's first lock waits for one write of the Secret. While the API
    does not answer it waits as when the locks are frozen, without those
    15 s; it is refused (ENOLCK) if the API refuses the write, or the
    Secret is full.
  - This rests on the two machines' clocks running at about the same
    rate, and a server frozen whole (a suspended machine) and thawed later
    can answer for a moment before it notices that it was replaced.
- macOS clients mount with local locks until the server answers NLM's
  asynchronous calls: the macOS lock manager sends only those and waits
  for their answer (read in Apple's sources, not measured). SHARE and
  NM_LOCK (DOS and Windows clients) are answered "no locks available".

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
version 3) and the lock manager (100021, version 4) over TCP, and, with
locks on, the status monitor (100024, version 1) over UDP. `rpcinfo -t
<server> nfs` (with or without a version) and `showmount -e <server>` answer as they do against a Linux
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
overlayfs). `deploy/k8s/deployment.yaml` has both: a server on its node's
network, its state on a volume. `deploy/k8s/service/` is the other form.

### Behind a Kubernetes Service

`deploy/k8s/service/` runs the server on the pod network behind a
Service, its state in a Secret. It needs Kubernetes 1.30 or later and
amd64 nodes with AppArmor (below).

```sh
sudo apparmor_parser -r deploy/apparmor/arcticwolf   # on each node
head -c 32 /dev/urandom > handle.key                 # once: keep it
kubectl create secret generic arcticwolf-handle-key --from-file=handle.key
kubectl apply -k deploy/k8s/service
kubectl get service arcticwolf                       # the address to mount
```

To change first: the namespace and the image's tag in
`kustomization.yaml` (the handle key goes into the same namespace); the
exports, `clients` and `squash` in `config.toml`; the volume's size and
class in `server.yaml`. Clients mount the ClusterIP with `-o tcp`; for a
volume the kubelet mounts, the node needs `rpcbind` and `rpc.statd`. Where
they mount another address, a load balancer's, write it as `notify_name`
in `config.toml`: as shipped, the pod fills in the ClusterIP. Do not write
the Service's DNS name: a node does not resolve it, and its client lost
its lock at the first restart (measured). A Service made anew gets another
ClusterIP, which the pod reads only as it starts: start it again then
(`kubectl rollout restart deployment/arcticwolf`), or clients are told the
old address.

- Applying again is safe, client-side or `--server-side`: the server's
  keys in the state Secret stay, and the pod is replaced only when
  something changed. `kubectl replace` of that Secret, or deleting it,
  empties it. A running server writes its keys again within 5 s of finding
  the Secret there; with none running, every client's locks are lost at
  the next start, without a word. `kubectl delete -k` deletes the Secret,
  and the volume claim with the files.
- When the server's account may no longer read the Secret (the RoleBinding
  is gone, say), it is as when the API is away: the locks are frozen after
  15 s, and granted again once it may. A server that starts then ends at
  once, and Kubernetes starts it again.
- One server, one pod: a rollout stops the old one first. After a stop the
  next serves at once; after a kill it waits 20 s, and new locks up to 45 s
  more.
- `ci/nfstest.sh verify` applies these files to a k3s of one node, with
  three clients in pods: locks are kept as the pod is deleted, and as the
  server is killed and started again in its pod.
- What many restarts showed, and when locks are lost: "Restarts behind a
  Kubernetes Service", above. Not measured: a second node, a lost node.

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
  version 4), over TCP only. A server with locks on also answers the
  portmapper's NULL and GETPORT over UDP, on port 111, and listens there
  for clients that restarted, as a status monitor (NSM version 1, port
  4046 unless `nsm_port` says otherwise; `src/nsm/`); one with locks off
  listens on no UDP port (`src/rpc/programs.rs`; checked with
  `rpcinfo -p`, above).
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
- File locking between clients, with a state directory or Secret: see "Locks"
  above.

### Mounting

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
  (basic, general, special and lock, on a mount without `nolock`) and
  pjdfstest, each held to its list of known failures in `ci/`, which
  says what fails and why. `verify` checks locks between two clients,
  across a SIGKILL of the server, and with locks off. xfstests' `auto` group runs nightly
  (`.github/workflows/xfstests-nightly.yml`), held to
  `ci/xfstests.known-failures`.

### Operating it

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
