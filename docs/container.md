# Running in a container

The server opens the files it serves by their kernel handles
(`open_by_handle_at(2)`), which needs the capability
`CAP_DAC_READ_SEARCH` (Kubernetes: `securityContext.capabilities.add:
[DAC_READ_SEARCH]`; Docker: `--cap-add DAC_READ_SEARCH`) and exports on
a filesystem that decodes handles (a volume, not the container's own
overlayfs). `deploy/k8s/deployment.yaml` has both.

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
