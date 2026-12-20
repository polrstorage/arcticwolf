# Running in a container

The server opens the files it serves by their kernel handles
(`open_by_handle_at(2)`), which needs the capability
`CAP_DAC_READ_SEARCH` (Kubernetes: `securityContext.capabilities.add:
[DAC_READ_SEARCH]`; Docker: `--cap-add DAC_READ_SEARCH`) and exports on
a filesystem that decodes handles (a volume, not the container's own
overlayfs). `deploy/k8s/deployment.yaml` has both: a server on its node's
network, its state on a volume. `deploy/k8s/service/` is the other form.

## Behind a Kubernetes Service

`deploy/k8s/service/` runs the server on the pod network behind a
Service, its state in a Secret. It needs Kubernetes 1.30 or later and
amd64 nodes with AppArmor (below).

```sh
sudo apparmor_parser -r deploy/apparmor/arcticwolf   # on each node
(umask 077; head -c 32 /dev/urandom > handle.key)    # once: keep it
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
  Kubernetes Service" in [Locks](clients.md#locks). Not measured: a second
  node, a lost node.

## The AppArmor profile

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
