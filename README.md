# arcticwolf

Arctic Wolf is an NFSv3 server meant to run as one pod in Kubernetes: a
single Rust process serves NFS, MOUNT, the portmapper and the lock
manager, with no `rpcbind`, `rpc.statd` or D-Bus daemon beside it. A
change it has answered is on stable storage (an UNSTABLE write, once
its COMMIT is answered; an export on tmpfs is in memory only, and is
gone when its host restarts), and after a pod restart clients take
their locks again on their own. Each behaviour with Linux clients is
tested in CI and written down with how it is known.

Against NFS-Ganesha 15.13 ([measured](docs/performance.md) on 2026-12-19,
on one virtual machine): ahead with many requests in flight (up to 1.95
times its rate, on 4 KiB reads), 4 to 11% behind with one, and well
behind on chmod, create and link, which arcticwolf syncs before
answering.

Status: v0.1.0, the first release, serves NFSv3
([releases](https://github.com/polrstorage/arcticwolf/releases)). NFSv4
is the next goal.

## Quick start

On a Linux machine with Docker and an NFS client (`nfs-common` on Debian
and Ubuntu). The image is built for x86-64 only; elsewhere,
`make image IMAGE_REPO=local IMAGE_TAG=dev` (it needs Earthly) builds
`local/arcticwolf:dev` from this repository, to name in step 2 instead.
Step 2 names the release; the tag `head` is main's newest commit.

1. A directory to export, the key the server signs its file handles
   with, and a configuration with one export:

   ```sh
   mkdir -p arcticwolf/export && chmod 0777 arcticwolf/export
   (umask 077; head -c 32 /dev/urandom > arcticwolf/handle.key) && chmod 0400 arcticwolf/handle.key && sudo chown root arcticwolf/handle.key
   printf '%s\n' '[[exports]]' 'name = "/data"' 'uid = 1' 'clients = ["*"]' \
     'backend = "local"' 'path = "/export"' > arcticwolf/config.toml
   ```

2. Start the server. It needs one added capability, and an export on a
   volume rather than the container's own overlayfs
   ([Running in a container](docs/container.md)):

   ```sh
   docker run -d --name arcticwolf --cap-add DAC_READ_SEARCH \
     -v "$PWD/arcticwolf:/etc/arcticwolf:ro" -v "$PWD/arcticwolf/export:/export" \
     ghcr.io/polrstorage/arcticwolf:v0.1.0
   ```

3. Mount it, with `nolock` because this server has no state directory,
   so it grants no locks:

   ```sh
   server=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' arcticwolf)
   sudo mkdir -p /mnt/arcticwolf
   sudo mount -t nfs -o tcp,nolock "$server:/data" /mnt/arcticwolf
   ```

4. Use it:

   ```sh
   echo hello > /mnt/arcticwolf/hello && ls -l /mnt/arcticwolf
   ```

To stop: `sudo umount /mnt/arcticwolf && docker rm -f arcticwolf`.
[Mounting from a Linux client](docs/clients.md) says why `tcp`, and what
a state directory changes.

## What works and what does not

From [What is and is not supported](docs/support.md), which says how
each is known:

- NFSv3, MOUNT v3, the portmapper and the lock manager (NLM 4) over TCP;
  with locks on, the portmapper and a status monitor (NSM) over UDP too.
  No NFSv4 yet.
- `AUTH_SYS` and `AUTH_NONE`; Kerberos is refused.
- File locks between clients, with a state directory or, in Kubernetes,
  a Secret: a client that waits is told when its lock comes free, and
  locks are kept across a restart of the server
  ([Locks](docs/clients.md#locks)).
- Every export is synchronous; there is no `async` option.
- The reply to a change is kept for up to 120 s, in memory. While it is
  kept, it answers a copy of the request the client sends again
  ([A request sent again](docs/support.md#a-request-sent-again)).
- Only an export itself can be mounted, not a subdirectory of it.
- Exports on ext4, XFS, btrfs or tmpfs; any other filesystem is refused.
- No NFSACL: clients cannot read or set ACLs.
- No quotas of the server's own.
- Linux 7.0 clients are tested in CI; macOS is read in Apple's sources,
  not measured; Windows and FreeBSD are not known.

## Kubernetes

[`deploy/k8s/`](deploy/k8s/) runs the server as one pod of a `Recreate`
deployment on the node's network, with `DAC_READ_SEARCH` added and the
AppArmor profile of [`deploy/apparmor/`](deploy/apparmor/), its
configuration in a ConfigMap, the handle key in a Secret, and its state
directory on a volume claim of its own. CI deploys this manifest, with
the image built from the commit, into a one-node k3s cluster
(`ci/nfstest.sh deploy`) and runs its client suites against that pod.

[`deploy/k8s/service/`](deploy/k8s/service/) is the other form: the
server on the pod network behind a Service, its state in a Kubernetes
Secret and no state volume
([Behind a Kubernetes Service](docs/container.md#behind-a-kubernetes-service)).

Both name the image `head`, built from main's newest commit, as the
files are main's. To run a release, check its tag out
(`git checkout v0.1.0`) and write it as `newTag` in the
`kustomization.yaml` you apply.

## Documentation

- [Mounting from a Linux client](docs/clients.md): mount options, locks,
  and looking at the server with `rpcinfo` and `showmount`.
- [Running in a container](docs/container.md): the capability it needs,
  the manifests for a Kubernetes Service, and the AppArmor profile.
- [What is and is not supported](docs/support.md): each statement with
  how it is known.
- [Performance against NFS-Ganesha](docs/performance.md): method, cells, limits.
- [`ARCHITECTURE.md`](ARCHITECTURE.md): where each thing lives in the
  code.
- [`arcticwolf.example.toml`](arcticwolf.example.toml): every setting,
  explained.

## Building and testing

```sh
make build    # build, in a container
make test     # the unit and integration tests
make lint     # clippy and rustfmt
make verify   # lint, test and the client suites, on a Linux host
```

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
