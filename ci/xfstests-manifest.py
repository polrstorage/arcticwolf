#!/usr/bin/env python3
"""The manifest ci/nfstest.sh deploys, changed for the xfstests run.

Usage: render_manifest | ci/xfstests-manifest.py <data-dir> <scratch-dir>

Reads the manifest as ci/nfstest.sh renders it (deploy/k8s/deployment.yaml
with the local image) on stdin and prints it with four changes:

- /data and /scratch are hostPath directories, each the root of an ext4
  filesystem of its own on the host (a loop device ci/nfstest.sh makes),
  instead of a PVC and an emptyDir on the host's root filesystem: the
  tests fill them, and a filesystem of a fixed size bounds what they take;
- /scratch does not squash root: xfstests acts as root on SCRATCH_DEV;
- the server logs at info, not debug: debug for the whole group would be
  gigabytes;
- no PersistentVolumeClaim for /data (the state directory's stays).

Each change replaces exactly one piece of the manifest, and fails, naming
it, when the manifest no longer has that piece.
"""

import sys

if len(sys.argv) != 3:
    sys.exit(__doc__)
data, scratch = sys.argv[1:3]
manifest = sys.stdin.read()


def change(old, new):
    global manifest
    if manifest.count(old) != 1:
        sys.exit(f"xfstests-manifest.py: expected exactly one {old!r} in the manifest")
    manifest = manifest.replace(old, new)


change('uid = 3\n    squash = "root"', 'uid = 3\n    squash = "none"')
change('level = "debug"', 'level = "info"')
change(
    "        - name: nfs-data\n          persistentVolumeClaim:\n            claimName: nfs-exports\n",
    f"        - name: nfs-data\n          hostPath:\n            path: {data}\n            type: Directory\n",
)
change(
    "        - name: nfs-scratch\n          emptyDir: {}\n",
    f"        - name: nfs-scratch\n          hostPath:\n            path: {scratch}\n            type: Directory\n",
)
documents = manifest.split("\n---\n")
kept = [
    d for d in documents if not ("kind: PersistentVolumeClaim" in d and "name: nfs-exports" in d)
]
if len(kept) != len(documents) - 1:
    sys.exit("xfstests-manifest.py: expected exactly one PersistentVolumeClaim nfs-exports in the manifest")
print("\n---\n".join(kept))
