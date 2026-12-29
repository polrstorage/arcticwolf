# Linux clients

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
them across a restart of its own (`arcticwolf.example.toml` describes
the keys). The client runs `rpcbind` and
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
    call 8 to 35 s before, at 100 of 100 kills; one whose last call was
    minutes before, at 6 of 6 deletions and 6 of 6 kills.
  - Limit: a client in a pod that makes lock calls as the server is killed
    lost its locks at 5 of 100 kills (1 of 20 in a later run). While the
    Service has no pod, kube-proxy refuses connections to it, but k3s's
    network policy controller lets a pod's pass before that: they leave the
    node, nobody answers, and the client comes back after 60 s, too late.
    With kube-proxy's refusal put first (by hand, to measure it) the client
    came back after 6 s, and none lost a lock at 100 kills. The application
    is not told, and another client can take the lock. The client's kernel
    logs "lockd: failed to reclaim lock", and `arcticwolfctl metrics` counts
    `reclaims_refused`.
  - Limit: a node that mounts the server through two Services keeps only the
    locks taken through the one `notify_name` names (4 of 4 lost through the
    other), and new locks then waited the full 45 s. This is one node's
    view: its kernel has one lock manager and one name for all its mounts.
  - Cost, clients in pods: new locks wait until 15 to 19 s after the kill or
    the deletion, 28 to 29 s when a client did not take its locks again.
  - Files, with or without locks: calls made as the server ends can hang, at
    19 of 25 restarts from a pod (78 s) and 4 of 25 from the node (71 to
    134 s); otherwise they wait 3 s. From a pod the reason is the limit
    above, and how long is up to the network outside the node. From the
    node all 4 were deletions, where the pod's address was gone before the
    client first tried again.
  - What helps files is in the deployment, not in the server. Measured from
    pods, `publishNotReadyAddresses: true` on the Service left 4 of 25
    (deletions again); with it, a second container in the server's pod that
    has `lifecycle.preStop.sleep.seconds: 1`, whose pod keeps its address
    for that second and refuses: none of 30 (15 deletions, 15 rollouts),
    3 s each. Not more than 1 s: a rollout waits for the old pod to go, and
    with 5 s its clients came back to a Service without a pod, at 9 of 10
    (81 s). The new pod was there 0.8 s before the clients came: a node
    where it starts more slowly may need another way. These two settings
    were measured with files, not with locks, and not from the node.
  - Not kept (not measured): locks when the server's node is lost without a
    word (power, network). Nothing ends the clients' connections then, and
    their nodes go on sending them to the pod that is gone, for two minutes
    and more after the client has given one up: longer than the 45 s (read
    in Linux's and kube-proxy's sources). The application is not told.
  - Not measured: a client on another node than the server; a Service by
    IPVS or nftables.
- The same with the state in a Secret, by the manifests of
  `deploy/k8s/service/`
  ([Behind a Kubernetes Service](container.md#behind-a-kubernetes-service)),
  on the same k3s and Linux 7.0:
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
