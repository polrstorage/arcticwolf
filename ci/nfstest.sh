#!/usr/bin/env bash
# NFS integration test steps shared by CI and local runs.
#
# Runs on a Linux host with docker and passwordless sudo, such as the
# GitHub ubuntu-latest runner. The arcticwolf image ($IMAGE) must
# already be in the local docker image store (`make image` +
# `docker tag`).
#
# Usage: ci/nfstest.sh <selftest|setup|deploy|verify|posix|cthon04|pjdfstest|probes|logs|cleanup|all>
#        ci/nfstest.sh <xfstests-deploy|xfstests|xfstests-logs|xfstests-cleanup|xfstests-all>

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-arcticwolf:test}"
# Built from nfstest/client/Dockerfile under the tag the Apple-container
# run uses (nfstest/scripts/config.py).
NFSTEST_CLIENT_IMAGE="${NFSTEST_CLIENT_IMAGE:-arcticwolf-nfstest:client}"
NFSTEST_CASES="${NFSTEST_CASES:-all}"
MANIFEST="${REPO_ROOT}/deploy/k8s/deployment.yaml"

# kubectl runs as the invoking user against a private 0600 copy of the
# k3s admin kubeconfig; the system file keeps its own mode.
K3S_KUBECONFIG=/etc/rancher/k3s/k3s.yaml
export KUBECONFIG="${NFSTEST_KUBECONFIG:-${HOME}/.kube/arcticwolf-nfstest.yaml}"
# Everything the test deploys lives in its own namespace, so cleanup never
# touches a deployment of the regular manifest on the same cluster.
NS="${NFSTEST_NAMESPACE:-arcticwolf-nfstest}"

log() { printf '\n==> %s\n' "$*"; }

ensure_kubeconfig() {
  if [ ! -s "${KUBECONFIG}" ] || [ "${K3S_KUBECONFIG}" -nt "${KUBECONFIG}" ]; then
    mkdir -p "$(dirname "${KUBECONFIG}")"
    sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
      "${K3S_KUBECONFIG}" "${KUBECONFIG}"
  fi
}

# kubectl scoped to the test namespace; kc_cluster for the namespace itself.
kc() {
  ensure_kubeconfig
  kubectl -n "${NS}" "$@"
}
kc_cluster() {
  ensure_kubeconfig
  kubectl "$@"
}

node_ip() {
  kc get nodes \
    -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}'
}

# Where the admin socket of the server under test is, in its pod:
# render_manifest turns it on there, and server_metric asks through it.
ADMIN_SOCKET=/tmp/arcticwolf-admin.sock

# The image the manifest names, which .github/workflows/head-image.yml
# publishes from main: never the one under test.
PUBLISHED_IMAGE=ghcr.io/polrstorage/arcticwolf:head

# Point the deployment at the locally built image instead of pulling
# from the registry (cmd_deploy checks that it took), and turn on the
# admin socket, which the manifest
# leaves off, in a directory the image has: cmd_verify reads the
# server's own counters through it. The server logs at debug, which the
# manifest does not, so that the logs a failed run keeps say what each
# request was (cmd_verify asks the server its level). Rendered to stdout
# so the checked-in manifest is never modified.
render_manifest() {
  if ! grep -q '^    \[logging\]$' "${MANIFEST}"; then
    echo "render_manifest: no [logging] section in ${MANIFEST} to put [admin] before" >&2
    return 1
  fi
  if [ "$(grep -c '^    level = "info"$' "${MANIFEST}")" != 1 ]; then
    echo "render_manifest: no one line level = \"info\" in ${MANIFEST} to make debug" >&2
    return 1
  fi
  if ! grep -q "image: ${PUBLISHED_IMAGE}$" "${MANIFEST}"; then
    echo "render_manifest: ${MANIFEST} names no image ${PUBLISHED_IMAGE} to put ${IMAGE} in place of" >&2
    return 1
  fi
  sed -e "s|image: ${PUBLISHED_IMAGE}$|image: ${IMAGE}|" \
      -e '/imagePullPolicy/d' \
      -e "s|image: ${IMAGE}|image: ${IMAGE}\n          imagePullPolicy: Never|g" \
      -e "s|^    \[logging\]$|    [admin]\n    enabled = true\n    socket_path = \"${ADMIN_SOCKET}\"\n\n    [logging]|" \
      -e 's|^    level = "info"$|    level = "debug"|' \
      "${MANIFEST}"
}

# That the server under test logs at level $1, by its own word.
server_logs_at() {
  local said
  said="$(kc exec deploy/arcticwolf -- ./target/release/arcticwolfctl \
      --socket "${ADMIN_SOCKET}" --json log-level get |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["level"])')"
  echo "the server logs at ${said}"
  if [ "${said}" != "$1" ]; then
    echo "FAILURE: the server under test logs at ${said}, not $1" >&2
    return 1
  fi
}

# What the server under test says of itself: the value of `server.<name>`
# among its counters (`arcticwolfctl metrics`), asked in its pod.
server_metric() {
  kc exec deploy/arcticwolf -- ./target/release/arcticwolfctl \
      --socket "${ADMIN_SOCKET}" --json metrics |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["server"][sys.argv[1]])' "$1"
}

# The server's count of NFSv3 procedure `$1` served (`nfs_ops`).
server_ops() {
  kc exec deploy/arcticwolf -- ./target/release/arcticwolfctl \
      --socket "${ADMIN_SOCKET}" --json metrics |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["nfs_ops"][sys.argv[1]])' "$1"
}

cmd_setup() {
  if ! command -v k3s >/dev/null 2>&1; then
    log "Install k3s"
    curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable traefik" sh -
  fi

  log "Wait for k3s to be ready"
  # `kubectl wait` errors out instead of waiting when the node object
  # hasn't registered yet, which is common right after the k3s install.
  local i
  for i in $(seq 60); do
    [ -n "$(kc get nodes -o name 2>/dev/null)" ] && break
    sleep 2
  done
  kc wait --for=condition=Ready nodes --all --timeout=120s
  kc get nodes

  if ! command -v mount.nfs >/dev/null 2>&1; then
    log "Install NFS client tools"
    sudo apt-get update
    sudo apt-get install -y nfs-common
  fi
  # arcticwolf serves portmap on port 111 itself (hostNetwork); the
  # distro rpcbind that nfs-common pulls in would grab the port first.
  sudo systemctl mask --now rpcbind.socket rpcbind.service 2>/dev/null || true
}

APPARMOR_PROFILE="${REPO_ROOT}/deploy/apparmor/arcticwolf"

# The manifest runs the server under the AppArmor profile arcticwolf
# (deploy/apparmor/arcticwolf; docs/container.md, "Running in a container"),
# which has to be loaded on the node before the pod starts: without it
# the container does not start, and on a host without AppArmor the
# kubelet does not admit the pod. Loaded (or replaced, -r) on every
# deploy, so that a changed profile is the one the run tests. It stays
# loaded after cleanup: it confines nothing that does not name it, and
# another deployment of the manifest on the same host may be running
# under it, which unloading would leave unconfined.
load_apparmor_profile() {
  log "Load the AppArmor profile ${APPARMOR_PROFILE}"
  if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != Y ]; then
    echo "FAILURE: AppArmor is not enabled on this host, and the manifest runs the server under the AppArmor profile arcticwolf (deploy/apparmor): the kubelet would not admit the pod. Run this on a host with AppArmor (Ubuntu, Debian)." >&2
    return 1
  fi
  if ! command -v apparmor_parser >/dev/null 2>&1; then
    echo "FAILURE: apparmor_parser is not installed (package apparmor): it loads the profile the manifest names, deploy/apparmor/arcticwolf." >&2
    return 1
  fi
  sudo apparmor_parser -r "${APPARMOR_PROFILE}"
  sudo grep '^arcticwolf ' /sys/kernel/security/apparmor/profiles
}

# The pod runs the image this run built, not the one the manifest names:
# every container of it (the init container too) names ${IMAGE}, is never
# pulled, and ran the image k3s holds under that name, by its ID. The
# published image can be pulled by anyone, so a substitution that missed
# would test it and pass. The manifest rendered ($1) is checked before it
# is applied, so that a pod of another image is never started.
rendered_names_built_image() {
  local named policies wrong
  named="$(sed -nE 's/^[ -]*image: *//p' <<<"$1")"
  wrong="$(grep -vxF "${IMAGE}" <<<"${named}" || true)"
  policies="$(grep -cE '^ *imagePullPolicy: Never$' <<<"$1" || true)"
  if [ -z "${named}" ] || [ -n "${wrong}" ] || [ "${policies}" != "$(grep -c . <<<"${named}")" ]; then
    echo "FAILURE: the manifest rendered names the images [${named//$'\n'/, }], ${policies} of them never pulled: not ${IMAGE} alone, never pulled" >&2
    return 1
  fi
}

built_image_runs() {
  log "Verify the pod runs the image under test, ${IMAGE}"
  local pod built
  pod="$(kc get pods -l app=arcticwolf -o json)"
  built="$(sudo k3s crictl inspecti -o json "${IMAGE}")"
  python3 -c '
import json, sys
image, pod, built = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])["status"]
known = {built["id"]} | set(built.get("repoDigests") or [])
print("image under test:", " ".join(sorted(known)))
wrong = []
for item in pod["items"]:
    spec, status = item["spec"], item["status"]
    for c in spec.get("initContainers", []) + spec["containers"]:
        named, policy = c["image"], c.get("imagePullPolicy")
        if named != image or policy != "Never":
            wrong.append(c["name"] + " names " + named + ", pull policy " + str(policy))
    for s in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
        ran = s["imageID"]
        print(item["metadata"]["name"], s["name"] + ":", ran)
        if ran not in known and not any(ran.endswith("@" + d.split("@")[-1]) for d in known):
            wrong.append(s["name"] + " ran " + ran)
for line in wrong:
    print("FAILURE:", line, file=sys.stderr)
sys.exit(1 if wrong else 0)
' "${IMAGE}" "${pod}" "${built}"
}

# The pod's grace period, the time from SIGTERM to SIGKILL, holds the
# server's own ceiling for stopping, [shutdown] drain_timeout_seconds of
# the configuration deployed (30 when it sets none), and 10 s for what
# follows it (deploy/k8s/deployment.yaml says what). A drain is short
# when nothing is stuck, so no stop the stage makes shows a grace too
# short; this does.
grace_covers_drain() {
  local grace drain
  grace="$(kc get deployment arcticwolf -o jsonpath='{.spec.template.spec.terminationGracePeriodSeconds}')"
  drain="$(kc get configmap arcticwolf-config -o jsonpath='{.data.config\.toml}' |
    python3 -c 'import sys, tomllib; print(tomllib.loads(sys.stdin.read()).get("shutdown", {}).get("drain_timeout_seconds", 30))')"
  echo "grace period ${grace} s; the server's drain at most ${drain} s"
  if ! [ "${grace}" -ge $((drain + 10)) ] 2>/dev/null; then
    echo "FAILURE: the pod's grace period (${grace:-unset} s) is shorter than the server's drain (${drain} s) and 10 s: a slow stop is killed" >&2
    return 1
  fi
}

# [renderer]: the function that prints the manifest (default
# render_manifest; the xfstests run deploys its own, xfstests_manifest).
cmd_deploy() {
  local render="${1:-render_manifest}"
  load_apparmor_profile
  log "Load image ${IMAGE} into k3s"
  docker save "${IMAGE}" | sudo k3s ctr images import -

  log "Deploy arcticwolf into namespace ${NS}"
  kc_cluster create namespace "${NS}" --dry-run=client -o yaml | kc_cluster apply -f -
  # The key the server signs its file handles with (deploy/k8s): made
  # for this run, and gone with the namespace at cleanup.
  if ! kc get secret arcticwolf-handle-key >/dev/null 2>&1; then
    local key
    key="$(mktemp)"
    head -c 32 /dev/urandom > "${key}"
    kc create secret generic arcticwolf-handle-key --from-file=handle.key="${key}"
    rm -f "${key}"
  fi
  probe_stops_reset
  local rendered
  rendered="$("${render}")"
  rendered_names_built_image "${rendered}"
  kc apply -f - <<<"${rendered}"
  kc rollout status deployment/arcticwolf --timeout=120s
  kc wait --for=condition=Ready pod -l app=arcticwolf --timeout=120s
  built_image_runs
  ready_by_probe
  grace_covers_drain

  kc get pods -o wide
  echo "NFS server available at $(node_ip) (hostNetwork)"
}

# READDIR and READDIRPLUS as a Linux client sees them (issue #56), through
# three mounts of /data: the one cmd_verify made, which may list with
# READDIRPLUS; one with nordirplus, which lists with READDIR alone; and one
# whose rsize is the least there is, so that a listing takes many small
# replies (the client asks for min(dtpref, rsize) bytes of a directory at
# a time, fs/nfs/client.c, `nfs_server_set_fsinfo`). A client that may use
# READDIRPLUS does so for the first getdents of a listing and, after that,
# only while what it lists is also looked at, as `ls -l` does
# (fs/nfs/dir.c, `nfs_use_readdirplus`): a plain listing goes on with
# READDIR.
#
# What these catch, each tried against a server made to do it: a cookie
# that is an entry's index (entries skipped once those before them are
# gone), an end of directory said too early, `.` and `..` not sent. What
# they do not: the byte limits. Against a server that takes `count` and
# `maxcount` for numbers of entries, and so sends replies far longer than
# asked for, every check here passes: the unit tests of src/nfs hold the
# limits, to the byte.
verify_listing() {
  local ip="$1"
  local d=/mnt/nfs_data/listing plain=/mnt/nfs_data2 small=/mnt/nfs_data3
  local mounts=(/mnt/nfs_data "${plain}" "${small}")
  log "Verify directories are listed whole, and while they change"
  sudo rm -rf "${d}"
  sudo mkdir -p "${d}/dots/sub" "${d}/many" "${d}/loop" "${d}/loop-plain"
  sudo mkdir -p "${plain}" "${small}"
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache,nordirplus "${ip}:/data" "${plain}"
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache,rsize=1024 "${ip}:/data" "${small}"

  # `.` and `..` are the server's to send: the NFSv3 client makes up
  # neither. The directory is read as the kernel gives it, which `ls -a`
  # does not show: the one of uutils (Ubuntu 26.04) prints both whatever
  # came, and this check passed with it against a server that sent
  # neither. (python's os.listdir leaves both out.)
  local mount shown
  for mount in "${mounts[@]}"; do
    shown="$(perl -e 'opendir(D, shift) or die "$!\n"; print join(" ", sort readdir D)' \
      "${mount}/listing/dots")"
    if [ "${shown}" != ". .. sub" ]; then
      echo "FAILURE: ${mount}/listing/dots lists: ${shown}" >&2
      exit 1
    fi
  done

  # A directory of several thousand entries, listed through each mount:
  # every entry once, 1024 bytes of them at a time through the last. A
  # plain listing: READDIR for most of it, on every mount.
  local names
  names="$(mktemp)"
  seq -f 'file-%05g' 1 3000 > "${names}"
  sudo bash -c "cd ${d}/many && xargs touch < ${names}"
  for mount in "${mounts[@]}"; do
    if ! ls -f "${mount}/listing/many" | grep -vxE '\.\.?' | LC_ALL=C sort | cmp -s - "${names}"; then
      echo "FAILURE: ${mount}/listing/many does not list its 3000 entries, each once:" \
        "$(ls -f "${mount}/listing/many" | wc -l) lines" >&2
      exit 1
    fi
  done
  # With their attributes, which makes the client list with READDIRPLUS
  # throughout: every one a file.
  if [ "$(ls -l "${small}/listing/many" | grep -c '^-')" != 3000 ]; then
    echo "FAILURE: ls -l ${small}/listing/many does not show 3000 files" >&2
    exit 1
  fi

  # One pass of "read some entries, remove them" leaves none: an entry is
  # not skipped because those listed before it are gone. Through a mount
  # that may use READDIRPLUS, and through the one that has READDIR alone.
  head -n 2000 "${names}" | sudo bash -c "cd ${d}/loop && xargs touch"
  head -n 2000 "${names}" | sudo bash -c "cd ${d}/loop-plain && xargs touch"
  local dir left
  for dir in "/mnt/nfs_data/listing/loop" "${plain}/listing/loop-plain"; do
    left="$(sudo python3 -c '
import os, sys
for entry in os.scandir(sys.argv[1]):
    os.unlink(entry.path)
print(len(os.listdir(sys.argv[1])))' "${dir}")"
    if [ "${left}" != 0 ]; then
      echo "FAILURE: one pass of readdir and unlink left ${left} entries in ${dir}" >&2
      exit 1
    fi
  done

  # And so `rm -rf` of the large directory removes it: it lists, removes
  # what it listed, and lists again from where it was.
  sudo rm -rf "${d}/many"
  if sudo test -e "${d}/many"; then
    echo "FAILURE: rm -rf left ${d}/many" >&2
    exit 1
  fi

  rm -f "${names}"
  sudo umount "${plain}" "${small}"
  sudo rm -rf "${d}"
  echo "directories are listed whole: with . and .., in small replies, and while entries go"
}

# A name is the bytes a client sends, and a link's text the bytes it is
# made with, stored and sent back as they are, as nfsd does
# (fs/nfsd/nfs3xdr.c, `svcxdr_decode_filename3`: no byte checked but NUL
# and `/`; RFC 1813 section 3.3.5: a link's text "is not interpreted").
# Every byte value as a one-byte name (but NUL, `/` and `.`) and a name
# of 255 bytes that is not UTF-8, each holding its own name, with a link
# whose text is not UTF-8 and has a newline: made through the mount, then
# put on the export's disk by the server's side; each time listed as they
# are, stat-ed, read, READLINK-ed and removed through the mount. A name
# that is not UTF-8 was GARBAGE_ARGS (EIO at the client), and a listing
# sent it with U+FFFD in place of each such byte.
verify_names() {
  local d=/mnt/nfs_data/names put staged left
  log "Verify names and link texts of any bytes, made through the mount and on the disk"
  local probe='
import os, sys
mode, where = sys.argv[1], os.fsencode(sys.argv[2])
names = [bytes([b]) for b in range(1, 256) if b not in b"/."] + [b"\xe9" * 255]
link, text = b"link-\xe9", b"caf\xe9/\x83e\x83X\x83g\n\xff"
def at(name):
    return os.path.join(where, name)
if mode == "make":
    for name in names:
        with open(at(name), "xb") as f:
            f.write(name)
    os.symlink(text, at(link))
    sys.exit(0)
listed = os.listdir(where)
if len(listed) != len(names) + 1 or set(listed) != set(names) | {link}:
    odd = sorted(set(listed) ^ (set(names) | {link}))[:8]
    sys.exit(f"FAILURE: {len(listed)} entries listed for {len(names) + 1}, differing: {odd}")
for name in names:
    with open(at(name), "rb") as f:
        if os.fstat(f.fileno()).st_ino != os.lstat(at(name)).st_ino or f.read() != name:
            sys.exit(f"FAILURE: {name!r} does not read as the file it names")
if os.readlink(at(link)) != text:
    sys.exit(f"FAILURE: the link reads {os.readlink(at(link))!r}, made with {text!r}")
for name in names + [link]:
    os.unlink(at(name))
if os.listdir(where):
    sys.exit(f"FAILURE: left after unlink: {os.listdir(where)[:8]}")
print(f"{len(names)} names and a link listed, read and removed as they are")
'
  sudo rm -rf "${d}"
  sudo mkdir -p "${d}"
  sudo timeout 120 python3 -c "${probe}" make "${d}"
  sudo timeout 120 python3 -c "${probe}" check "${d}"
  sudo rmdir "${d}"

  # Put by the server's side: made here, carried into the pod by tar.
  put=/tmp/nfs_data/names-put
  staged="$(mktemp -d)"
  sudo timeout 120 python3 -c "${probe}" make "${staged}"
  sudo chmod 0755 "${staged}"
  kc exec deploy/arcticwolf -- mkdir -p "${put}"
  sudo tar -C "${staged}" --owner=0 --group=0 --numeric-owner -cf - . |
    kc exec -i deploy/arcticwolf -- tar -C "${put}" -xf -
  sudo rm -rf "${staged}"
  sudo timeout 120 python3 -c "${probe}" check /mnt/nfs_data/names-put
  left="$(kc exec deploy/arcticwolf -- ls -A "${put}" | wc -l)"
  sudo rmdir /mnt/nfs_data/names-put
  if [ "${left}" != 0 ]; then
    echo "FAILURE: ${left} entries left on the export's disk in ${put}" >&2
    exit 1
  fi
  echo "names and link texts of any bytes are made, listed and used as they are"
}

# A reply lost with its connection (issue #66). ci/reply-relay.py stands
# between a mount of /data and the server; told to, it swallows the
# reply to one call and resets both connections. The client connects
# again from the port it had and sends the call again, with its xid, and
# the server answers that copy with the reply it kept, unexecuted
# (src/rpc/reply_cache.rs). Without the cache the copy was executed
# again: REMOVE answered NOENT and MKDIR EXIST, and unlink(2) and
# mkdir(2) failed (measured, Linux 6.8 and 7.0). Each call is made by
# python, so that the system call's own result decides: the `mkdir` of
# uutils coreutils 0.10.0, Ubuntu 26.04's, exits 0 when mkdir(2) failed
# and the directory is there (src/uu/mkdir/src/mkdir.rs,
# `create_single_dir`; measured). Every wait has an end: the relay has
# 5 s to listen, and whatever goes through the mount 60 s.
verify_reply_cache() {
  local ip="$1" mnt=/mnt/nfs_relay port=20490 dir answered call tries=50
  local within=(sudo timeout -s KILL 60)
  log "Verify a call sent again after a reconnect is answered with the reply kept"
  dir="$(mktemp -d)"
  sudo python3 "${REPO_ROOT}/ci/reply-relay.py" "${port}" "${ip}" 2049 "${dir}" \
    >"${dir}/log" 2>&1 &
  until grep -q ' relay: ' "${dir}/log" || [ "$((tries -= 1))" -eq 0 ]; do sleep 0.1; done
  if ! grep -q ' relay: ' "${dir}/log"; then
    cat "${dir}/log"
    echo "FAILURE: ci/reply-relay.py was not listening within 5 s" >&2
    exit 1
  fi
  sudo mkdir -p "${mnt}"
  "${within[@]}" mount -t nfs -o "nfsvers=3,tcp,nolock,nosharecache,port=${port}" \
    "${ip}:/data" "${mnt}"
  "${within[@]}" touch "${mnt}/relay-file"
  answered="$(server_metric reply_cache_answered_total)"
  # The procedure whose reply is lost, and the call that sends it.
  for call in "12 unlink('${mnt}/relay-file')" "9 mkdir('${mnt}/relay-dir')"; do
    echo "${call%% *}" >"${dir}/arm"
    if ! "${within[@]}" python3 -c "import os; os.${call#* }"; then
      cat "${dir}/log"
      echo "FAILURE: ${call#* } failed, or had not returned in 60 s, when the reply to its call was lost" >&2
      exit 1
    fi
  done
  "${within[@]}" rmdir "${mnt}/relay-dir"
  "${within[@]}" umount "${mnt}"
  sudo rmdir "${mnt}"
  sudo pkill -f 'reply-rela[y].py' || true
  cat "${dir}/log"
  answered="$(($(server_metric reply_cache_answered_total) - answered))"
  if [ "$(grep -cE ' LOST [A-Z]+ xid=0x[0-9a-f]+ status=0 ' "${dir}/log")" -ne 2 ] ||
    [ "$(grep -cE ' COPY [A-Z]+ xid=0x[0-9a-f]+ status=0 ' "${dir}/log")" -ne 2 ] ||
    [ "${answered}" -lt 2 ]; then
    echo "FAILURE: the relay did not see two replies lost and two copies answered NFS3_OK, or the server answered ${answered} from its cache, not 2" >&2
    exit 1
  fi
  rm -rf "${dir}"
  echo "a REMOVE and a MKDIR sent again after a reconnect were answered with the replies kept"
}

# The probes of the manifest (deploy/k8s/deployment.yaml): the pod's
# readiness and liveness probes may fail only while the stage has the
# server stopped on purpose, from just before it stops it until it
# serves again, and 5 s more. Each such time is a stop, recorded as a
# line "<start> <end> <restarts>" (epoch seconds) of PROBE_STOPS_FILE:
# kill_window_open and kill_window_close mark one. A file, not this
# process's memory, because CI runs verify and each suite as steps of
# their own, and asserts the probes in a later step (`probes`); cmd_all
# reads the same file. cmd_deploy starts it empty, cmd_cleanup removes
# it: it is the record of one deployment's stops. (A second `verify` on
# the same deployment adds stops whose restarts no longer add up, as a
# pod deleted starts its count again: deploy again first.)
PROBE_STOPS_FILE="${NFSTEST_PROBE_STOPS:-/var/tmp/arcticwolf-nfstest-${NS}.probe-stops}"
KILL_STARTED=""
probe_stops_reset() { : >"${PROBE_STOPS_FILE}"; }
kill_window_open() { KILL_STARTED="$(date +%s)"; }
# [restarts]: how many restarts of the container this stop makes (1 for
# a process killed in its pod, 0 for a pod deleted, whose successor
# starts at 0).
# Called once the server serves again. The kubelet's events are stamped
# to the second, and a probe it began just before may be counted after.
kill_window_close() {
  echo "$((KILL_STARTED - 1)) $(($(date +%s) + 5)) ${1:-0}" >>"${PROBE_STOPS_FILE}"
}

# That no probe failed outside those stops, and the pod's container was
# restarted only as often as they restart it, never for a failed probe
# (ci/probes-check.py says what is judged, and prints the namespace's
# events when it fails). Readiness gates the rollout cmd_deploy waits for.
probes_held() {
  log "Verify the pod's probes failed only while the server was stopped on purpose"
  local dir rc=0
  dir="$(mktemp -d)"
  if kc get events -o json >"${dir}/events" && kc get pods -l app=arcticwolf -o json >"${dir}/pods"; then
    "${REPO_ROOT}/ci/probes-check.py" "${PROBE_STOPS_FILE}" "${dir}/events" "${dir}/pods" || rc=$?
  else
    echo "FAILURE: could not read the namespace's events and pods" >&2
    rc=1
  fi
  rm -rf "${dir}"
  return "${rc}"
}

# The step CI runs after the suites: the probes held through their load.
cmd_probes() { probes_held; }

# probes_held's record and judge, without a cluster: two stops written as
# verify writes them, then ci/probes-tests/run.py reads them back and holds
# ci/probes-check.py to its verdicts on events made around them.
probes_selftest() {
  log "Test the probes' check"
  local dir rc=0
  dir="$(mktemp -d)"
  local PROBE_STOPS_FILE="${dir}/stops" KILL_STARTED=""
  probe_stops_reset
  kill_window_open
  kill_window_close 1
  kill_window_open
  kill_window_close 0
  "${REPO_ROOT}/ci/probes-tests/run.py" "${PROBE_STOPS_FILE}" || rc=$?
  rm -rf "${dir}"
  return "${rc}"
}

# That the pod became ready by its probes: every one of the three is
# set on the server's container, so Ready (which `kc rollout status`
# waited for) is the readiness probe's verdict, not the start of the
# process.
ready_by_probe() {
  local set
  set="$(kc get pods -l app=arcticwolf -o jsonpath='{range .items[0].spec.containers[?(@.name=="arcticwolf")]}{.startupProbe.exec.command} {.readinessProbe.exec.command} {.livenessProbe.exec.command}{end}')"
  echo "probes: ${set}"
  if [ "$(grep -o 'probe.sh' <<<"${set}" | wc -l)" -ne 3 ]; then
    echo "FAILURE: the server's container has not its three probes, each running probe.sh" >&2
    return 1
  fi
}

cmd_verify() {
  local ip
  ip="$(node_ip)"
  server_logs_at debug

  # Phase 4 of #26: MOUNT MNT now routes the client dirpath against
  # ExportRegistry, and MOUNT EXPORT (proc 5) enumerates configured
  # exports. Verify both protocol pieces against the two exports
  # defined in deploy/k8s/deployment.yaml.
  log "Verify MOUNT EXPORT lists every export"
  showmount -e "${ip}"
  showmount -e "${ip}" | grep -E '^/data\b'
  showmount -e "${ip}" | grep -E '^/backup\b'
  showmount -e "${ip}" | grep -E '^/scratch\b'

  # The tools an operator reaches for first. `rpcinfo -p` lists the
  # mappings (PMAPPROC_DUMP); `rpcinfo -t` finds a program's port
  # (rpcbind v4 and v3 are answered PROG_MISMATCH 2..2, and libtirpc
  # steps down to PMAP v2, src/rpcb_clnt.c) and calls its NULL. Without a
  # version it calls version 0 and is told the range served, which needs
  # GETPORT to answer for a version not registered, as rpcbind does
  # (src/pmap_svc.c, `find_service_pmap`). A version not served is told
  # the range. `showmount -a` and `-d` call MOUNTPROC_DUMP, an empty list
  # here (docs/clients.md, "Looking at the server").
  log "Verify rpcinfo and showmount"
  local listed want out
  listed="$(rpcinfo -p "${ip}")"
  echo "${listed}"
  for want in '100000 +2 +tcp +111 ' '100003 +3 +tcp +2049 ' '100005 +3 +tcp +[0-9]+ ' \
    '100021 +4 +tcp +4045 ' '100024 +1 +udp +4046 '; do
    if ! grep -qE "^ *${want}" <<<"${listed} "; then
      echo "FAILURE: rpcinfo -p does not list ${want}" >&2
      exit 1
    fi
  done
  rpcinfo -t "${ip}" nfs 3 | grep -x 'program 100003 version 3 ready and waiting'
  rpcinfo -t "${ip}" mountd 3 | grep -x 'program 100005 version 3 ready and waiting'
  rpcinfo -t "${ip}" nfs | grep -x 'program 100003 version 3 ready and waiting'
  if out="$(rpcinfo -t "${ip}" nfs 4 2>&1)"; then
    echo "FAILURE: rpcinfo -t ${ip} nfs 4 succeeded: ${out}" >&2
    exit 1
  fi
  echo "${out}"
  if ! grep -q 'low version = 3, high version = 3' <<<"${out}"; then
    echo "FAILURE: NFS v4 is not told the versions served, 3 to 3" >&2
    exit 1
  fi
  showmount -a "${ip}"
  showmount -d "${ip}"
  echo "rpcinfo lists and reaches every service; showmount -a and -d answer"

  # Mounts that name no version, as a user types them: docs/clients.md's
  # command (tcp) and the barest one, each with nolock. mount.nfs tries
  # NFSv4 first, and steps down to v3 when the server answers
  # PROG_MISMATCH (nfs-utils utils/mount/stropts.c, `nfs_autonegotiate`:
  # EPROTONOSUPPORT); PROG_UNAVAIL made it give up ("Protocol family not
  # supported"). nolock: this host's port 111 is the server's, so it runs
  # no rpcbind of its own, nor rpc.statd, which a mount without nolock
  # needs; the lock checks run their clients in containers (verify_locks).
  # Without tcp, MOUNT is looked up over UDP first (utils/mount/network.c,
  # `nfs_probe_mntport`: `probe_udp_first`), which this host refuses at
  # once (dropped, it costs 3 s a mount); the time each mount takes is
  # printed.
  log "Verify mounts with no vers= negotiate NFSv3"
  sudo mkdir -p /mnt/nfs_plain
  local plain_opts options started
  for options in tcp,nolock nolock; do
    started="${SECONDS}"
    sudo mount -t nfs -o "${options}" "${ip}:/data" /mnt/nfs_plain
    plain_opts=$(awk '$2 == "/mnt/nfs_plain" { print $4 }' /proc/mounts)
    echo "-o ${options}, mounted in $((SECONDS - started))s: ${plain_opts}"
    case ",${plain_opts}," in
      *,vers=3,*) ;;
      *) echo "FAILURE: a mount with -o ${options} did not come up as vers=3" >&2; exit 1 ;;
    esac
    sudo ls /mnt/nfs_plain >/dev/null
    sudo umount /mnt/nfs_plain
  done
  echo "mounts with no vers= are NFSv3"

  log "Mount /data export"
  sudo mkdir -p /mnt/nfs_data
  sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/data" /mnt/nfs_data
  ls -la /mnt/nfs_data/

  log "Mount /backup export"
  sudo mkdir -p /mnt/nfs_backup
  sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/backup" /mnt/nfs_backup
  ls -la /mnt/nfs_backup/

  # A mount that names no rsize or wsize reads and writes FSINFO's rtpref
  # and wtpref at a time (fs/nfs/client.c, `nfs_server_set_fsinfo`), which
  # are the maxima, 1 MiB: the most a Linux client asks for as well
  # (NFS_MAX_FILE_IO_SIZE).
  log "Verify a mount without rsize/wsize transfers 1 MiB at a time"
  local mount_opts
  mount_opts=$(awk '$2 == "/mnt/nfs_data" { print $4 }' /proc/mounts)
  echo "${mount_opts}"
  case ",${mount_opts}," in
    *,rsize=1048576,*) ;;
    *) echo "FAILURE: /mnt/nfs_data does not have rsize=1048576" >&2; exit 1 ;;
  esac
  case ",${mount_opts}," in
    *,wsize=1048576,*) ;;
    *) echo "FAILURE: /mnt/nfs_data does not have wsize=1048576" >&2; exit 1 ;;
  esac

  # Requests of one mount are served at once. A mount is one connection
  # (nothing here mounts with nconnect), and the server counts the most
  # requests any one connection has had in flight at once since it
  # started (`connection_requests_in_flight_most`): served one request at
  # a time that stays 1, however many the client has sent. So 2 or more
  # proves that a real client's requests on one connection have
  # overlapped, and that is all this holds: the number is of the whole
  # run so far, not of the readers below, which only make sure there has
  # been a mount with several requests outstanding (eight readers of one
  # file through a mount of its own, each reading its own eighth with
  # O_DIRECT so that every read(2) is a READ on the wire). What it read
  # before them is printed beside it.
  log "Verify requests of one mount are served at once"
  local most before reader reading
  before="$(server_metric connection_requests_in_flight_most)"
  sudo mkdir -p /mnt/nfs_data5
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_data5
  sudo dd if=/dev/zero of=/mnt/nfs_data5/at-once bs=1M count=64 conv=fsync status=none
  reading=()
  for reader in 0 1 2 3 4 5 6 7; do
    sudo dd if=/mnt/nfs_data5/at-once of=/dev/null bs=64k skip=$((reader * 128)) count=128 \
      iflag=direct status=none &
    reading+=("$!")
  done
  for reader in "${reading[@]}"; do
    wait "${reader}"
  done
  most="$(server_metric connection_requests_in_flight_most)"
  echo "most requests of one connection in flight at once: ${most} (before the eight readers: ${before})"
  if [ "${most:-0}" -lt 2 ]; then
    echo "FAILURE: no connection has had two requests in flight at once, eight readers of one mount among them: the server serves a connection one request at a time" >&2
    exit 1
  fi
  sudo rm -f /mnt/nfs_data5/at-once
  sudo umount /mnt/nfs_data5

  # Files written through /data must not show up in /backup — the
  # multi-export router dispatches by the uid prefix in each file
  # handle, so /data and /backup own disjoint trees even though they
  # share a single NFS server. /backup is read_only in Phase 5 of #26,
  # so we only seed /data and check that the filename doesn't leak into
  # the other mount.
  log "Verify per-export isolation"
  sudo bash -c 'echo data-only > /mnt/nfs_data/hello-data.txt'
  sudo test -f /mnt/nfs_data/hello-data.txt
  if sudo test -e /mnt/nfs_backup/hello-data.txt; then
    echo "ISOLATION FAILURE: /data file visible in /backup mount" >&2
    exit 1
  fi
  echo "per-export isolation verified"

  # Phase 5 of #26: every write-class NFS procedure short-circuits to
  # NFS3ERR_ROFS when the handle's export is configured read_only=true.
  # The kernel client surfaces that as EROFS, so any write against
  # /mnt/nfs_backup must fail at the syscall layer while reads still
  # succeed.
  log "Verify /backup rejects writes with EROFS"
  local errfile rc
  errfile="$(mktemp)"
  set +e
  sudo bash -c 'echo nope > /mnt/nfs_backup/ro-write.txt' 2> "${errfile}"
  rc=$?
  set -e
  if [ "${rc}" -eq 0 ]; then
    echo "FAILURE: write to read-only /backup unexpectedly succeeded" >&2
    exit 1
  fi
  # NFS3ERR_ROFS → EROFS → "Read-only file system" in shell error.
  # Match loosely so locale variations don't break the assertion.
  if ! grep -qi "read-only" "${errfile}"; then
    echo "FAILURE: expected EROFS, got:" >&2
    cat "${errfile}" >&2
    exit 1
  fi
  rm -f "${errfile}"
  # mkdir against the ro export must also fail.
  if sudo mkdir /mnt/nfs_backup/ro-dir 2>/dev/null; then
    echo "FAILURE: mkdir on read-only /backup unexpectedly succeeded" >&2
    exit 1
  fi
  # Reads must still work — only write-class ops are gated.
  sudo ls /mnt/nfs_backup/ >/dev/null
  echo "read-only export correctly rejects writes"

  # Phase 5 of #26: fsstat now consults statvfs(2) on the export's root
  # rather than returning hardcoded values. df should report numbers
  # consistent with the underlying mount on the pod (a PVC for /data,
  # an emptyDir for /backup); we don't pin exact figures because the
  # host filesystem varies between runs, but the values must be
  # non-zero and df must succeed for both mounts.
  log "Show per-export df stats"
  df -h /mnt/nfs_data /mnt/nfs_backup
  local data_total backup_total
  data_total=$(df --output=size /mnt/nfs_data | tail -n1 | tr -d ' ')
  backup_total=$(df --output=size /mnt/nfs_backup | tail -n1 | tr -d ' ')
  if [ "${data_total}" = "0" ] || [ "${backup_total}" = "0" ]; then
    echo "FAILURE: fsstat reports zero size for an export" >&2
    df --output=source,size,used,avail /mnt/nfs_data /mnt/nfs_backup >&2
    exit 1
  fi
  echo "per-export fsstat stats look sane"

  # A bogus dirpath must fail at mount time — MNT3ERR_NOENT surfaces to
  # the client as ENOENT and mount(8) exits non-zero.
  log "Verify MNT NOENT for unknown dirpath"
  sudo mkdir -p /mnt/nfs_missing
  if sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/nonexistent" /mnt/nfs_missing 2>&1; then
    sudo umount /mnt/nfs_missing || true
    echo "ERROR: mounting an unknown export should have failed" >&2
    exit 1
  fi
  echo "unknown dirpath correctly rejected"

  # Only an export itself can be mounted (docs/support.md, "Mounting"): a
  # subdirectory of one is refused. What the client prints, with vers=3
  # and with none, is shown (docs/support.md quotes it); the server's line
  # names the export the path lies under.
  log "Verify a subdirectory of an export is refused, and said so"
  local options said
  for options in nfsvers=3,tcp,nolock tcp,nolock; do
    if said=$(sudo timeout 150 mount -t nfs -o "${options}" "${ip}:/data/sub" /mnt/nfs_missing 2>&1); then
      sudo umount /mnt/nfs_missing || true
      echo "FAILURE: a subdirectory of an export was mounted (-o ${options})" >&2
      exit 1
    fi
    echo "-o ${options}: ${said}"
  done
  if ! kc logs deploy/arcticwolf | grep -F 'MNT of "/data/sub" from' | grep -F 'lies under the export "/data",'; then
    echo "FAILURE: the server's line for /data/sub does not name its export" >&2
    exit 1
  fi

  # Which clients may use an export (crate::clients). Every export here
  # takes calls from reserved ports only, as nfsd's `secure`: a root
  # mount sends from one, a `noresvport` mount does not and is refused
  # (NFS3ERR_PERM, or MNT3ERR_ACCES for an MNT from such a port). An
  # export whose clients name another address refuses this host's MNT,
  # MNT3ERR_ACCES ("access denied by server"), and serves it once an
  # update at run time lists it again.
  log "Verify which clients may mount: the port rule, and the list"
  sudo mkdir -p /mnt/nfs_refused
  if said=$(sudo mount -t nfs -o nfsvers=3,tcp,nolock,noresvport "${ip}:/data" /mnt/nfs_refused 2>&1); then
    sudo umount /mnt/nfs_refused || true
    echo "FAILURE: a mount from a port of 1024 or more was served" >&2
    exit 1
  fi
  echo "a noresvport mount of a secure export is refused: ${said}"
  admin() {
    kc exec deploy/arcticwolf -- ./target/release/arcticwolfctl --socket "${ADMIN_SOCKET}" "$@"
  }
  admin exports update --name /backup --clients 192.0.2.1
  if said=$(sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/backup" /mnt/nfs_refused 2>&1); then
    sudo umount /mnt/nfs_refused || true
    admin exports update --name /backup --clients '*'
    echo "FAILURE: an export that names another address was mounted" >&2
    exit 1
  fi
  admin exports update --name /backup --clients '*'
  if [[ "${said}" != *"access denied by server"* ]]; then
    echo "FAILURE: the mount was refused, but not as MNT3ERR_ACCES: ${said}" >&2
    exit 1
  fi
  sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/backup" /mnt/nfs_refused
  sudo umount /mnt/nfs_refused
  echo "an export that names another address is refused, and served once it lists this host"

  # The server now evaluates every call against the AUTH_SYS credential:
  # POSIX mode bits on the object, ownership of new objects, and the
  # export's squash policy. Exercise each with a real Linux client, as
  # root (which /data leaves unsquashed) and as an ordinary user.
  log "Verify permission checks against the caller credential"
  local user
  user=$(id -nu 1000 2>/dev/null || true)
  if [ -z "${user}" ]; then
    sudo useradd -u 1000 -M -s /bin/sh nfsperm
    user=nfsperm
  fi
  local ugid
  ugid=$(id -g "${user}")
  as_user() { sudo -u "${user}" "$@"; }
  must_fail() {
    if "$@" 2>/dev/null; then
      echo "FAILURE: expected to be denied: $*" >&2
      exit 1
    fi
  }
  expect_owner() {
    local got
    got=$(stat -c %u:%g "$1")
    if [ "${got}" != "$2" ]; then
      echo "FAILURE: $1 owned by ${got}, expected $2" >&2
      exit 1
    fi
  }

  local d=/mnt/nfs_data/perm
  sudo rm -rf "${d}"
  sudo mkdir -m 0777 "${d}"
  sudo bash -c "echo secret > ${d}/secret && chmod 600 ${d}/secret"
  sudo bash -c "echo root > ${d}/rootfile && chmod 644 ${d}/rootfile"

  # New objects belong to the caller, not to the daemon.
  as_user touch "${d}/mine"
  as_user mkdir "${d}/minedir"
  expect_owner "${d}/mine" "1000:${ugid}"
  expect_owner "${d}/minedir" "1000:${ugid}"

  # Mode bits: 0600 root file is unreadable, 0644 is readable but not
  # writable, by a plain user.
  must_fail as_user cat "${d}/secret"
  as_user cat "${d}/rootfile" >/dev/null
  must_fail as_user sh -c "echo x >> ${d}/rootfile"

  # chmod/chown: the owner may chmod but not give the file away; root may.
  as_user chmod 600 "${d}/mine"
  must_fail as_user chown 0 "${d}/mine"
  sudo chown 2000:2000 "${d}/mine"
  expect_owner "${d}/mine" "2000:2000"

  # Sticky bit: a plain user cannot remove someone else's entry but can
  # still remove its own, and the same goes for renaming over one.
  sudo chmod 1777 "${d}"
  must_fail as_user rm "${d}/rootfile"
  as_user rmdir "${d}/minedir"
  as_user touch "${d}/mine2" "${d}/mine3"
  must_fail as_user mv "${d}/mine2" "${d}/rootfile"
  expect_owner "${d}/rootfile" "0:0"
  as_user mv "${d}/mine2" "${d}/mine3"

  # CREATE UNCHECKED on a name that already exists must not take the file
  # over. The kernel client sends CREATE only for a name it believes is
  # missing, and then treats the file as freshly made (no truncate), so
  # cache a negative lookup first and plant the file through a second
  # mount with its own cache. The data then goes out as an ordinary WRITE:
  # refused for a stranger, fine for the owner — who must still own it.
  sudo mkdir -p /mnt/nfs_data2
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_data2
  local d2=/mnt/nfs_data2/perm
  as_user test ! -e "${d}/victim"
  as_user test ! -e "${d}/mine4"
  sudo bash -c "echo keep > ${d2}/victim && chmod 644 ${d2}/victim"
  sudo bash -c "echo keep > ${d2}/mine4 && chown 1000 ${d2}/mine4"
  as_user sh -c "echo replaced > ${d}/victim" 2>/dev/null || true
  expect_owner "${d2}/victim" "0:0"
  test "$(sudo cat "${d2}/victim")" = "keep"
  as_user sh -c "echo replaced > ${d}/mine4"
  expect_owner "${d2}/mine4" "1000:0"
  test "$(sudo cat "${d2}/mine4")" = "replaced"
  sudo umount /mnt/nfs_data2

  # The owner of a file in a directory it may not write appends to it. A
  # client from 6.10 on opens a name it has not cached with O_CREAT by a
  # CREATE (UNCHECKED), with no LOOKUP first (fs/nfs/dir.c,
  # `nfs_atomic_open_v23`); the server answers that by the file, as nfsd
  # does, not by the directory's write permission (`nfsd3_create_file`).
  # A 6.8 client has no atomic_open for NFSv3: it sends LOOKUP, finds the
  # file and opens it, so on 6.8 this passes without a CREATE. Through a
  # mount of its own, whose cache has not seen the name; the CREATEs it
  # sent (/proc/self/mountstats) must be one or more where the kernel is
  # 6.10 or later, or this step proves nothing.
  log "Verify a file's owner appends to it in a directory it may not write"
  sudo mkdir -m 0755 "${d}/appendto"
  sudo bash -c "echo one > ${d}/appendto/own && chown 1000 ${d}/appendto/own"
  sudo mkdir -p /mnt/nfs_append
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_append
  # The mount goes, whether the append worked or not; then the verdict.
  local appended=0 creates
  as_user sh -c "echo two >> /mnt/nfs_append/perm/appendto/own" || appended=$?
  creates="$(awk '$1 == "device" { here = ($5 == "/mnt/nfs_append") }
    here && $1 == "CREATE:" { print $2 }' /proc/self/mountstats)"
  sudo umount /mnt/nfs_append
  sudo rmdir /mnt/nfs_append
  if [ "${appended}" -ne 0 ]; then
    echo "FAILURE: the owner of ${d}/appendto/own could not append to it (exit ${appended})" >&2
    exit 1
  fi
  test "$(sudo cat "${d}/appendto/own")" = "$(printf 'one\ntwo')"
  echo "kernel $(uname -r): ${creates} CREATE sent for the append"
  local kmajor kminor
  IFS=. read -r kmajor kminor _ <<< "$(uname -r)"
  if [ $((kmajor * 100 + kminor)) -ge 610 ] && [ "${creates:-0}" -lt 1 ]; then
    echo "FAILURE: a ${creates:-0}-CREATE append on kernel $(uname -r): the client did not send the CREATE this step is for" >&2
    exit 1
  fi
  sudo rm -r "${d}/appendto"

  # A readable directory without search permission lists names only: the
  # client gets no handles from READDIRPLUS, so reading an entry still has
  # to go through LOOKUP, which denies it.
  sudo mkdir -m 0744 "${d}/listonly"
  sudo bash -c "echo s > ${d}/listonly/f && chmod 644 ${d}/listonly/f"
  as_user ls "${d}/listonly" | grep -qx f
  must_fail as_user cat "${d}/listonly/f"

  # A dangling symlink has an owner like anything else, so chown -h on it
  # obeys the usual rules instead of slipping past them.
  as_user ln -s /nowhere "${d}/dangle"
  expect_owner "${d}/dangle" "1000:${ugid}"
  must_fail as_user chown -h 0 "${d}/dangle"
  expect_owner "${d}/dangle" "1000:${ugid}"

  # Whatever a user makes is the user's from the start: the server makes
  # each object as its caller, a FIFO as much as a file, a directory or a
  # link. In a set-gid directory each takes the directory's group, which
  # the user is not in, and a directory made there is set-gid as well: the
  # filesystem decides both, for the caller.
  as_user mkfifo "${d}/pipe"
  expect_owner "${d}/pipe" "1000:${ugid}"
  sudo mkdir "${d}/shared"
  sudo chgrp 4242 "${d}/shared"
  sudo chmod 2777 "${d}/shared"
  as_user touch "${d}/shared/file"
  as_user mkdir "${d}/shared/dir"
  as_user ln -s /nowhere "${d}/shared/link"
  as_user mkfifo "${d}/shared/pipe"
  local each
  for each in file dir link pipe; do
    expect_owner "${d}/shared/${each}" "1000:4242"
  done
  case "$(stat -c %a "${d}/shared/dir")" in
    2???) ;;
    *)
      echo "FAILURE: a directory made in a set-gid directory is not set-gid" >&2
      exit 1
      ;;
  esac
  # And a directory the user may not write stays shut to each kind of
  # object. Through a Linux client the refusal may be the client's own:
  # it asks the server what the user may do there (ACCESS) and need not
  # send the creating call at all. So this shows that what the client is
  # told of the directory keeps the user out; that the server's own check
  # and the filesystem each refuse the call is for the unit tests to show
  # (src/nfs/made_as.rs).
  sudo mkdir -m 0755 "${d}/shut"
  must_fail as_user touch "${d}/shut/file"
  must_fail as_user mkdir "${d}/shut/dir"
  must_fail as_user ln -s /nowhere "${d}/shut/link"
  must_fail as_user mkfifo "${d}/shut/pipe"

  # A user binds a UNIX socket on the export: the client asks the server
  # for the name (MKNOD of a socket), which is the user's, and a socket.
  as_user python3 -c 'import socket, sys
socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "${d}/sock"
  expect_owner "${d}/sock" "1000:${ugid}"
  case "$(ls -ld "${d}/sock")" in
    s*) ;;
    *)
      echo "FAILURE: ${d}/sock is not a socket: $(ls -ld "${d}/sock")" >&2
      exit 1
      ;;
  esac

  # A directory the user may not write cannot be moved to another parent
  # (its `..` would change), only renamed where it is. The client leaves
  # write permission on a directory to the server (fs/nfs/dir.c,
  # `nfs_permission`), so the refusal is the server's.
  sudo mkdir -m 0777 "${d}/from" "${d}/to"
  sudo mkdir -m 0755 "${d}/from/theirs"
  # rename(2) itself: mv could fall back to copying.
  local rename='import os, sys; os.rename(sys.argv[1], sys.argv[2])'
  must_fail as_user python3 -c "${rename}" "${d}/from/theirs" "${d}/to/theirs"
  test -d "${d}/from/theirs" && test ! -e "${d}/to/theirs"
  as_user python3 -c "${rename}" "${d}/from/theirs" "${d}/from/renamed"
  echo "permission checks behave as expected on /data"

  # What SETATTR sets, and the attributes the client is sent back, as a
  # program on the client sees them: times set to a given moment (touch
  # -d, cp -p) and to now (touch), who may set which, the times of a file
  # made with O_EXCL (the client sets them with a SETATTR right after its
  # EXCLUSIVE create), a device node's major and minor, and a program
  # its caller may only execute. Only what coreutils and uutils agree on:
  # `stat -c` with %X %Y %a %t %T, compared with local files.
  log "Verify the attributes a client sets and sees"
  local a=/mnt/nfs_data/attrs
  sudo rm -rf "${a}"
  sudo mkdir -m 0777 "${a}"
  expect_stat() {
    local got
    got=$(stat -c "$2" "$1")
    if [ "${got}" != "$3" ]; then
      echo "FAILURE: stat -c '$2' $1 is '${got}', expected '$3'" >&2
      exit 1
    fi
  }
  # The server's clock for file times, in seconds: the mtime the server
  # gives a file made now in the export, as the client is told it. A time
  # the server set to "now" is bounded by two of these, read before and
  # after: the server's clock against itself, never the client's against
  # the server's (they are two clocks, each with its own coarse lag).
  server_now() {
    local clock="${a}/.clock"
    sudo rm -f "${clock}"
    sudo sh -c ": > ${clock}"
    stat -c %Y "${clock}"
    sudo rm -f "${clock}"
  }
  # `stat -c "$2"` of $1, in seconds, is from $3 to $4.
  expect_between() {
    local got
    got=$(stat -c "$2" "$1")
    if [ "${got}" -lt "$3" ] || [ "${got}" -gt "$4" ]; then
      echo "FAILURE: stat -c '$2' $1 is ${got}, the change was from $3 to $4" >&2
      exit 1
    fi
  }
  local before after
  # 2001-02-03 04:05:06 UTC, and its seconds since the epoch.
  local when="2001-02-03 04:05:06 UTC" epoch=981173106
  as_user touch "${a}/touched"
  as_user touch -d "${when}" "${a}/touched"
  expect_stat "${a}/touched" '%X %Y' "${epoch} ${epoch}"
  # Back to now: the server's time.
  before=$(server_now)
  as_user touch "${a}/touched"
  after=$(server_now)
  expect_between "${a}/touched" %X "${before}" "${after}"
  expect_between "${a}/touched" %Y "${before}" "${after}"
  # cp -p keeps the times and the mode of what it copies.
  local src
  src="$(as_user mktemp)"
  as_user chmod 0640 "${src}"
  as_user touch -d "${when}" "${src}"
  as_user cp -p "${src}" "${a}/copied"
  as_user rm -f "${src}"
  expect_stat "${a}/copied" '%Y %a' "${epoch} 640"
  # Anyone who may write a file may set its times to now; only its owner
  # may set them to a given moment.
  sudo touch "${a}/shared"
  sudo chmod 0666 "${a}/shared"
  sudo touch -d "${when}" "${a}/shared"
  before=$(server_now)
  as_user touch "${a}/shared"
  after=$(server_now)
  must_fail as_user touch -d "${when}" "${a}/shared"
  expect_between "${a}/shared" %Y "${before}" "${after}"
  # O_EXCL (bash's noclobber): the times are the time it was made, not
  # the verifier the EXCLUSIVE create kept in them; the mode is the one
  # asked for.
  before=$(server_now)
  as_user bash -c "umask 022; set -C; : > ${a}/exclusive"
  after=$(server_now)
  expect_between "${a}/exclusive" %X "${before}" "${after}"
  expect_between "${a}/exclusive" %Y "${before}" "${after}"
  expect_stat "${a}/exclusive" '%a' "644"
  # A device node: its major and minor as the local /dev/null has them.
  sudo mknod "${a}/null" c 1 3
  expect_stat "${a}/null" '%F %t %T' "$(stat -c '%F %t %T' /dev/null)"
  # A program its caller may only execute runs: the client reads it from
  # the server as that caller. Through a second mount, whose cache has
  # none of it, so the pages are read with READ.
  sudo cp /bin/echo "${a}/echo"
  sudo chmod 0711 "${a}/echo"
  sudo mkdir -p /mnt/nfs_data3
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_data3
  test "$(as_user /mnt/nfs_data3/attrs/echo ran)" = "ran"
  must_fail as_user cat /mnt/nfs_data3/attrs/echo
  sudo umount /mnt/nfs_data3
  sudo rm -rf "${a}"
  echo "attributes are set and seen as a client expects"

  # WRITE's `stable` is honoured: what a program writes without O_SYNC a
  # Linux client sends as WRITEs asked UNSTABLE, and its fsync as a
  # COMMIT. The client sends that COMMIT only for WRITEs the server
  # answered UNSTABLE (`nfs_write_need_commit`, fs/nfs/write.c): a server
  # that syncs every WRITE and answers FILE_SYNC, as this one did, gets
  # none. Eight WRITEs' worth, at the most a WRITE carries (1 MiB, which
  # is what a mount without wsize sends, see above): a flush that fits
  # one WRITE and has nothing waiting to be committed is sent FILE_SYNC
  # by the client itself (`nfs_generic_pgio`, fs/nfs/pagelist.c), so
  # there have to be at least two, however large the client makes them;
  # and the one fsync is one COMMIT, of the whole file. Through a mount of
  # its own, whose counters (/proc/self/mountstats) start at nothing;
  # read back through another, whose cache has none of it.
  log "Verify a buffered write and its fsync arrive as UNSTABLE and COMMIT"
  local unstable writes commits
  unstable="$(sudo mktemp)"
  sudo dd if=/dev/urandom of="${unstable}" bs=1M count=8 status=none
  sudo mkdir -p /mnt/nfs_data4
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_data4
  ops() {
    awk -v at=/mnt/nfs_data4 -v op="$1:" \
      '$1 == "device" { here = ($5 == at) } here && $1 == op { print $2 }' /proc/self/mountstats
  }
  sudo dd if="${unstable}" of=/mnt/nfs_data4/unstable bs=1M conv=fsync status=none
  writes="$(ops WRITE)"
  commits="$(ops COMMIT)"
  echo "8 MiB written and fsynced: ${writes} WRITE, ${commits} COMMIT"
  if [ "${writes:-0}" -lt 2 ] || [ "${commits:-0}" -ne 1 ]; then
    echo "FAILURE: a buffered write and its fsync took ${writes} WRITE and ${commits} COMMIT, not two WRITEs or more and one COMMIT: the client sends a COMMIT only when its WRITEs were answered UNSTABLE" >&2
    exit 1
  fi
  sudo umount /mnt/nfs_data4
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_data4
  if ! sudo cmp "${unstable}" /mnt/nfs_data4/unstable; then
    echo "FAILURE: what was written UNSTABLE and committed is not what is read back" >&2
    exit 1
  fi
  sudo rm -f /mnt/nfs_data4/unstable "${unstable}"
  sudo umount /mnt/nfs_data4
  echo "a buffered write is answered UNSTABLE, committed by fsync, and read back"

  # REMOVE answers the directory's attributes before and after, read in
  # the server's section (`src/fsal/local/handles/sections.rs`). The Linux
  # client compares the ones before with what it cached
  # (`nfs_wcc_update_inode`, fs/nfs/inode.c) and, finding only its own
  # change, keeps what it cached of the directory: its entries and its
  # access. Without them it dropped both after each REMOVE and sent a
  # LOOKUP and an ACCESS before the next. So: files listed through a
  # mount of their own, then removed one by one, each by an rm of its
  # own; the client sends one REMOVE each, no LOOKUP, and at most one
  # ACCESS for all of them (/proc/self/mountstats, before and after).
  #
  # The listing and the removals run in one process, under one sudo: the
  # client keeps what ACCESS answered for a login, and takes a process
  # whose credentials are not its parent's for a new one
  # (`nfs_access_login_time`, fs/nfs/dir.c), so a `sudo rm` of its own
  # asks ACCESS again of both directories of its path, the mount's root
  # and this one, whatever the server answers (seen: 40 ACCESS for 20).
  log "Verify files removed one by one after a listing take no LOOKUP"
  local removing=20 at counted
  sudo mkdir -p /mnt/nfs_rm
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_rm
  sudo mkdir /mnt/nfs_rm/removing
  for at in $(seq "${removing}"); do
    sudo touch "/mnt/nfs_rm/removing/f${at}"
  done
  local before_ops after_ops lookups_before access_before removes_before
  local lookups_after access_after removes_after
  # LOOKUP, ACCESS and REMOVE, in the order mountstats lists them: the
  # counts before the removals, then after.
  read -r before_ops after_ops < <(sudo sh -c '
    ops() {
      awk -v at=/mnt/nfs_rm "\$1 == \"device\" { here = (\$5 == at) }
        here && (\$1 == \"LOOKUP:\" || \$1 == \"ACCESS:\" || \$1 == \"REMOVE:\") { printf \"%s,\", \$2 }" \
        /proc/self/mountstats
    }
    ls -l /mnt/nfs_rm/removing > /dev/null
    before=$(ops)
    for at in $(seq "$1"); do rm "/mnt/nfs_rm/removing/f${at}"; done
    echo "${before} $(ops)"' sh "${removing}")
  sudo rmdir /mnt/nfs_rm/removing
  sudo umount /mnt/nfs_rm
  sudo rmdir /mnt/nfs_rm
  IFS=, read -r lookups_before access_before removes_before _ <<<"${before_ops}"
  IFS=, read -r lookups_after access_after removes_after _ <<<"${after_ops}"
  counted="$((lookups_after - lookups_before)) LOOKUP, $((access_after - access_before)) ACCESS, $((removes_after - removes_before)) REMOVE"
  echo "${removing} files removed one by one after a listing: ${counted}"
  if [ $((removes_after - removes_before)) -ne "${removing}" ] ||
    [ $((lookups_after - lookups_before)) -ne 0 ] ||
    [ $((access_after - access_before)) -gt 1 ]; then
    echo "FAILURE: ${counted}, not ${removing} REMOVE, no LOOKUP and at most one ACCESS: the client did not keep the directory it removed from" >&2
    exit 1
  fi

  # CREATE answers the directory's attributes before and after the same
  # way (`Filesystem::create_checked`), and the client, finding only its
  # own change, keeps the directory's access cache: without them it
  # dropped it after each CREATE and sent an ACCESS before the next. So:
  # a directory listed through a mount of its own, then files made in it
  # one by one by the same process (a shell's `: >`, no process of its
  # own each), under one sudo for the reason above; the client sends one
  # CREATE each and at most one ACCESS for all of them. LOOKUP is counted
  # and shown, not held: whether the client looks a new name up before
  # it creates it is its own choice (from 6.10 `nfs_atomic_open_v23`,
  # fs/nfs/dir.c, sends CREATE without one).
  log "Verify files created one by one after a listing take no ACCESS"
  local creating=20 made_ops
  sudo mkdir -p /mnt/nfs_mk
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_mk
  sudo mkdir /mnt/nfs_mk/creating
  local creates_before creates_after
  # LOOKUP, ACCESS and CREATE, in the order mountstats lists them.
  read -r before_ops made_ops < <(sudo sh -c '
    ops() {
      awk -v at=/mnt/nfs_mk "\$1 == \"device\" { here = (\$5 == at) }
        here && (\$1 == \"LOOKUP:\" || \$1 == \"ACCESS:\" || \$1 == \"CREATE:\") { printf \"%s,\", \$2 }" \
        /proc/self/mountstats
    }
    ls -l /mnt/nfs_mk/creating > /dev/null
    before=$(ops)
    for at in $(seq "$1"); do : > "/mnt/nfs_mk/creating/f${at}"; done
    echo "${before} $(ops)"' sh "${creating}")
  sudo rm -rf /mnt/nfs_mk/creating
  sudo umount /mnt/nfs_mk
  sudo rmdir /mnt/nfs_mk
  IFS=, read -r lookups_before access_before creates_before _ <<<"${before_ops}"
  IFS=, read -r lookups_after access_after creates_after _ <<<"${made_ops}"
  counted="$((lookups_after - lookups_before)) LOOKUP, $((access_after - access_before)) ACCESS, $((creates_after - creates_before)) CREATE"
  echo "${creating} files created one by one after a listing: ${counted}"
  if [ $((creates_after - creates_before)) -ne "${creating}" ] ||
    [ $((access_after - access_before)) -gt 1 ]; then
    echo "FAILURE: ${counted}, not ${creating} CREATE and at most one ACCESS: the client did not keep the directory it created in" >&2
    exit 1
  fi

  # RENAME and LINK answer each directory's attributes before and after,
  # read in the section of their directories (`Filesystem::rename_checked`,
  # `link_checked`), and the client, finding only its own change, keeps
  # the directories' entries and access cache. Without them it dropped
  # both after each RENAME (fs/nfs/inode.c, `nfs_update_inode`) and sent
  # an ACCESS and a second LOOKUP before the next. So, in one process
  # under one sudo for the reason above: files renamed one by one within
  # a directory just listed, files moved one by one between two, and
  # files linked one by one. Held, on both kernels the CI runs: one
  # RENAME each and at most one ACCESS for all of them, and no more than
  # one LOOKUP each (mv's look at the new name, which the client has never
  # seen); one LINK each, and at most one ACCESS each and one more. LINK's
  # are the client's own: with fs.protected_hardlinks it asks read and
  # write permission of each file linked that it has not asked before
  # (`may_linkat`, `safe_hardlink_source`, fs/namei.c), whatever the server
  # answers; the directory's are kept. LINK's LOOKUP is shown, not held:
  # kernel 6.8 sends none for these, 7.0 one each, before and after this
  # change alike.
  log "Verify files renamed and linked one by one keep their directories"
  local moving=20 moved_ops
  sudo mkdir -p /mnt/nfs_mv
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_mv
  sudo mkdir /mnt/nfs_mv/a /mnt/nfs_mv/b /mnt/nfs_mv/l
  for at in $(seq "${moving}"); do
    sudo touch "/mnt/nfs_mv/a/r${at}" "/mnt/nfs_mv/a/m${at}" "/mnt/nfs_mv/l/f${at}"
  done
  # LOOKUP, ACCESS, RENAME and LINK, in the order mountstats lists them:
  # the counts before and after each of the three.
  moved_ops="$(sudo sh -c '
    ops() {
      awk -v at=/mnt/nfs_mv "\$1 == \"device\" { here = (\$5 == at) }
        here && (\$1 == \"LOOKUP:\" || \$1 == \"ACCESS:\" || \$1 == \"RENAME:\" || \$1 == \"LINK:\") { printf \"%s,\", \$2 }" \
        /proc/self/mountstats
    }
    M=/mnt/nfs_mv
    ls -l $M/a > /dev/null
    b=$(ops)
    for at in $(seq "$1"); do mv "$M/a/r${at}" "$M/a/s${at}"; done
    echo "within ${b} $(ops)"
    ls -l $M/a $M/b > /dev/null
    b=$(ops)
    for at in $(seq "$1"); do mv "$M/a/m${at}" "$M/b/m${at}"; done
    echo "across ${b} $(ops)"
    ls -l $M/l > /dev/null
    b=$(ops)
    for at in $(seq "$1"); do ln "$M/l/f${at}" "$M/l/g${at}"; done
    echo "link ${b} $(ops)"' sh "${moving}")"
  sudo rm -rf /mnt/nfs_mv/a /mnt/nfs_mv/b /mnt/nfs_mv/l
  sudo umount /mnt/nfs_mv
  sudo rmdir /mnt/nfs_mv
  local what before after lookups access renames links failed=0
  while read -r what before after; do
    local l0 a0 r0 k0 l1 a1 r1 k1
    IFS=, read -r l0 a0 r0 k0 _ <<<"${before}"
    IFS=, read -r l1 a1 r1 k1 _ <<<"${after}"
    lookups=$((l1 - l0)) access=$((a1 - a0)) renames=$((r1 - r0)) links=$((k1 - k0))
    echo "${moving} ${what}, one by one after a listing: ${lookups} LOOKUP, ${access} ACCESS, ${renames} RENAME, ${links} LINK"
    case "${what}" in
      within | across)
        if [ "${renames}" -ne "${moving}" ] || [ "${access}" -gt 1 ] ||
          [ "${lookups}" -gt "${moving}" ]; then
          echo "FAILURE: ${what}: not ${moving} RENAME, at most one ACCESS and at most one LOOKUP each: the client did not keep the directories it renamed in" >&2
          failed=1
        fi
        ;;
      link)
        if [ "${links}" -ne "${moving}" ] || [ "${access}" -gt $((moving + 1)) ]; then
          echo "FAILURE: link: not ${moving} LINK and at most one ACCESS each and one more: the client did not keep the directory it linked in" >&2
          failed=1
        fi
        ;;
    esac
  done <<<"${moved_ops}"
  if [ "${failed}" -ne 0 ]; then
    exit 1
  fi

  # SETATTR answers the file's attributes before and after, and they are
  # true for a client that alone changed it (main sends attributes before
  # too, read in another trip, and passes; a server that answers none
  # fails). Such a client keeps the file's access cache: finding attributes
  # before that match what it holds, it takes the change attribute (NFSv3's
  # ctime) of the reply as its own (`nfs_wcc_update_inode`, fs/nfs/inode.c
  # v6.8), and `nfs_update_inode` finds no change of another's; without
  # them it drops the access cache and the pages (NFS_INO_INVALID_ACCESS,
  # NFS_INO_INVALID_DATA), and the next open asks ACCESS again. The pages
  # go either way: `nfs_setattr` refreshes the inode a second time from the
  # same reply, which, no longer newer than the inode, is recorded as one
  # out of order (`nfs_refresh_inode_locked`, `nfs_ooo_record`: the gap
  # from the change after back to the change before), and the next open of
  # a file with such a gap drops its pages (`nfs_inode_attach_open_context`,
  # `nfs_ooo_test`). A change of mode drops the access cache itself
  # (`nfs_setattr_update_inode`). So, in one process under one sudo for the
  # reason above: files read, their mtime set to now one by one
  # (`touch -m`), and read again; then their mode changed one by one, and
  # read again. `touch -m` asks `utimensat(2)` for the mtime UTIME_NOW,
  # which the client sends as the server's time (`encode_sattr3`,
  # fs/nfs/nfs3xdr.c); GNU's (Ubuntu 24.04's) leaves the atime alone
  # (UTIME_OMIT), uutils' (Ubuntu 26.04's, 0.10.0) sends the atime the file
  # has as a time of the client's. Held, on both kernels the CI runs: one
  # SETATTR each, and no ACCESS when the files are read again after
  # `touch -m`. The READs, and the rest after chmod, are shown.
  log "Verify files whose times are set keep their access cache"
  local changing=20 setattr_ops
  sudo mkdir -p /mnt/nfs_ch
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_ch
  sudo mkdir /mnt/nfs_ch/c
  for at in $(seq "${changing}"); do
    printf 'content %s\n' "${at}" | sudo tee "/mnt/nfs_ch/c/f${at}" >/dev/null
  done
  # GETATTR, SETATTR, ACCESS and READ, in the order mountstats lists them:
  # the counts before and after each change, and after each second reading.
  setattr_ops="$(sudo sh -c '
    ops() {
      awk -v at=/mnt/nfs_ch "\$1 == \"device\" { here = (\$5 == at) }
        here && (\$1 == \"GETATTR:\" || \$1 == \"SETATTR:\" || \$1 == \"ACCESS:\" || \$1 == \"READ:\") { printf \"%s,\", \$2 }" \
        /proc/self/mountstats
    }
    M=/mnt/nfs_ch/c
    for at in $(seq "$1"); do cat "$M/f${at}" > /dev/null; done
    for change in touch chmod; do
      b=$(ops)
      for at in $(seq "$1"); do
        case "${change}" in
          touch) touch -m "$M/f${at}" ;;
          chmod) chmod 0600 "$M/f${at}" ;;
        esac
      done
      a=$(ops)
      echo "${change} ${b} ${a}"
      for at in $(seq "$1"); do cat "$M/f${at}" > /dev/null; done
      echo "read-after-${change} ${a} $(ops)"
    done' sh "${changing}")"
  sudo rm -rf /mnt/nfs_ch/c
  sudo umount /mnt/nfs_ch
  sudo rmdir /mnt/nfs_ch
  local getattrs setattrs reads
  failed=0
  while read -r what before after; do
    local g0 s0 a0 d0 g1 s1 a1 d1
    IFS=, read -r g0 s0 a0 d0 _ <<<"${before}"
    IFS=, read -r g1 s1 a1 d1 _ <<<"${after}"
    getattrs=$((g1 - g0)) setattrs=$((s1 - s0)) access=$((a1 - a0)) reads=$((d1 - d0))
    echo "${changing} files, ${what} one by one: ${getattrs} GETATTR, ${setattrs} SETATTR, ${access} ACCESS, ${reads} READ"
    case "${what}" in
      touch | chmod)
        if [ "${setattrs}" -ne "${changing}" ]; then
          echo "FAILURE: ${what}: not ${changing} SETATTR" >&2
          failed=1
        fi
        ;;
      read-after-touch)
        if [ "${access}" -ne 0 ]; then
          echo "FAILURE: read again after touch: ${access} ACCESS: the client did not keep the access cache of the files whose times it set" >&2
          failed=1
        fi
        ;;
    esac
  done <<<"${setattr_ops}"
  if [ "${failed}" -ne 0 ]; then
    exit 1
  fi

  log "Verify root squash on /scratch"
  sudo mkdir -p /mnt/nfs_scratch
  sudo mount -t nfs -o nfsvers=3,tcp,nolock "${ip}:/scratch" /mnt/nfs_scratch
  # /scratch is 0777, not 1777: in a world-writable sticky directory a
  # Linux client with fs.protected_regular refuses to open the file root
  # just created, because squash gave it to 65534 (see the init
  # container in deploy/k8s/deployment.yaml).
  local scratch_mode
  scratch_mode=$(stat -c %a /mnt/nfs_scratch)
  if [ "${scratch_mode}" != 777 ]; then
    echo "FAILURE: /scratch is mode ${scratch_mode}, expected 777 (sticky 1777 makes root's own new file unopenable under squash)" >&2
    exit 1
  fi
  sudo touch /mnt/nfs_scratch/byroot
  expect_owner /mnt/nfs_scratch/byroot "65534:65534"
  as_user touch /mnt/nfs_scratch/byuser
  expect_owner /mnt/nfs_scratch/byuser "1000:${ugid}"
  # Squashed root is just nobody: it cannot read another user's 0600 file.
  as_user chmod 600 /mnt/nfs_scratch/byuser
  must_fail sudo cat /mnt/nfs_scratch/byuser
  echo "root squash behaves as expected on /scratch"

  verify_listing "${ip}"
  verify_names
  verify_reply_cache "${ip}"

  # LINK of a file the server reaches by its kernel handle alone, with
  # the host's dentry cache cold (issue #73). A file opened by handle
  # then is a dentry with no path to the root, which AppArmor names "/"
  # (attach_disconnected); the link pair of the container runtime's
  # default profile ("file,") takes no target that is "/", and the
  # kernel refuses the link: the client's ln fails with EACCES. The
  # profile the manifest names (deploy/apparmor/arcticwolf, loaded by
  # cmd_deploy) allows it. The file is held open here, so the client
  # keeps its dentry through the drop and sends LINK with the handle it
  # has; a LOOKUP first would give the server a dentry with a path. No
  # other check here drops the caches while a client holds a handle;
  # xfstests generic/795 does, but its fsstress ignores the error.
  log "Verify LINK of a file reached by its handle alone, caches dropped"
  local cold=/mnt/nfs_data/cold_link held linked=0 since
  sudo mkdir -p "${cold}"
  sudo touch "${cold}/f"
  exec {held}<"${cold}/f"
  sync
  echo 2 | sudo tee /proc/sys/vm/drop_caches >/dev/null
  since="$(date +%s)"
  sudo ln "${cold}/f" "${cold}/g" || linked=$?
  exec {held}<&-
  if [ "${linked}" -ne 0 ]; then
    # The kernel's audit line names the profile and the target ("/").
    { sudo journalctl -k -o cat --since "@${since}" 2>/dev/null || sudo dmesg; } |
      grep 'apparmor="DENIED"' | tail -n 5 >&2 || true
    echo "FAILURE: LINK of a file the server held by its handle alone, after a cache drop (issue #73: is the pod under deploy/apparmor/arcticwolf?)" >&2
    exit 1
  fi
  sudo rm -rf "${cold}"
  echo "LINK of a file reached by its handle alone, caches dropped: works"

  # The server's file handles are the kernel's: what the client holds
  # names the same objects after the server restarts, and after the
  # objects are renamed. A process holds a directory (its working
  # directory) and a file in it (open, read-write) across the deletion
  # of the pod; once a new pod is up, it writes through the file it holds
  # and makes a file in the directory it holds. Those go to the server by
  # the handles the client has: a Linux client that gets ESTALE for a
  # cached name walks the path again from the root, but it cannot do that
  # for a file it holds open or a working directory.
  # (/backup and /scratch are emptyDirs, made afresh with the pod: only
  # /data, a PVC, is used after this.)
  log "Verify handles outlive a server restart, the pod stopped while a client writes"
  local holder_pid old new i
  # Root-owned: with fs.protected_regular, root may not write a file
  # another user owns in /tmp.
  holder_pid="$(sudo mktemp)"
  sudo mkdir -p /mnt/nfs_data/restart/dir
  sudo bash -c 'echo before > /mnt/nfs_data/restart/dir/kept'
  sudo bash -c "cd /mnt/nfs_data/restart/dir && exec 3<>kept && echo \$\$ > ${holder_pid} && exec sleep 600" &
  for i in $(seq 50); do sudo test -s "${holder_pid}" && break; sleep 0.1; done
  local holder
  holder="$(sudo cat "${holder_pid}")"
  old="$(kc get pods -l app=arcticwolf -o jsonpath='{.items[0].metadata.name}')"
  # The pod is stopped while a client writes: 128 MiB, 1 MiB at a time
  # with a pause between, committed every 8 MiB, so that WRITEs and
  # COMMITs are in flight when SIGTERM comes. The old server has to end
  # by itself ("shutdown complete" its last line: a SIGKILL leaves none)
  # within the pod's grace period; the client then sends again, to the
  # new one, what was not committed, and the file is whole.
  local grace source writer logged stopping wrote
  grace="$(kc get deployment arcticwolf -o jsonpath='{.spec.template.spec.terminationGracePeriodSeconds}')"
  source="$(mktemp)"
  logged="$(mktemp)"
  head -c $((128 << 20)) /dev/urandom >"${source}"
  sudo timeout 240 python3 -c '
import os, sys, time
data = open(sys.argv[1], "rb").read()
with open(sys.argv[2], "wb") as out:
    for i in range(0, len(data), 1 << 20):
        out.write(data[i:i + (1 << 20)])
        if (i >> 20) % 8 == 7:
            out.flush()
            os.fsync(out.fileno())
        time.sleep(0.05)
    out.flush()
    os.fsync(out.fileno())
' "${source}" /mnt/nfs_data/restart/stream &
  writer=$!
  for i in $(seq 100); do
    [ "$(sudo stat -c %s /mnt/nfs_data/restart/stream 2>/dev/null || echo 0)" -ge $((16 << 20)) ] && break
    sleep 0.2
  done
  timeout $((grace + 60)) kubectl -n "${NS}" logs -f --tail=1 "pod/${old}" >"${logged}" 2>&1 &
  local follower=$!
  sleep 2
  wrote="$(sudo stat -c %s /mnt/nfs_data/restart/stream)"
  stopping="${SECONDS}"
  kill_window_open
  kc delete pod "${old}" --wait=true --timeout=$((grace + 60))s
  wait "${follower}" || true
  sed -i 's/\x1b\[[0-9;]*m//g' "${logged}"
  echo "pod ${old} deleted with $((wrote >> 20)) MiB of 128 written; gone in $((SECONDS - stopping)) s (grace ${grace} s); its last lines:"
  tail -n 3 "${logged}"
  local took
  took="$(grep 'shutdown complete' "${logged}" | sed -nE 's/.*total_ms=([0-9]+).*/\1/p' | tail -n 1)"
  if ! tail -n 1 "${logged}" | grep -q 'shutdown complete' || [ -z "${took}" ] ||
    [ "${took}" -ge $((grace * 1000)) ]; then
    echo "FAILURE: pod ${old}, stopped while a client wrote, did not end by itself within its grace period of ${grace} s (shutdown in ${took:-no} ms)" >&2
    exit 1
  fi
  if [ "${wrote}" -ge $((128 << 20)) ]; then
    echo "FAILURE: the client had written the whole file before the pod was stopped: nothing was in flight" >&2
    exit 1
  fi
  new=""
  for i in $(seq 90); do
    new="$(kc get pods -l app=arcticwolf \
      -o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].ready}{"\n"}{end}' \
      | awk -v old="${old}" '$1 != old && $2 == "true" {print $1; exit}')"
    [ -n "${new}" ] && break
    sleep 2
  done
  if [ -z "${new}" ]; then
    echo "FAILURE: no new arcticwolf pod became ready after ${old} was deleted" >&2
    exit 1
  fi
  kill_window_close 0
  echo "pod ${old} replaced by ${new}"
  if ! wait "${writer}"; then
    echo "FAILURE: the client writing while the pod stopped did not finish" >&2
    exit 1
  fi
  if ! sudo cmp "${source}" /mnt/nfs_data/restart/stream; then
    echo "FAILURE: the file written while the pod stopped is not what the client wrote" >&2
    exit 1
  fi
  rm -f "${source}" "${logged}"
  echo "a client writing while the pod stopped: the server ended in ${took} ms, the file is whole"
  # Through the file held open, and in the directory held.
  sudo bash -c "printf held >> /proc/${holder}/fd/3"
  sudo bash -c "echo made > /proc/${holder}/cwd/made-after"
  test "$(sudo cat /proc/${holder}/fd/3)" = "$(printf 'before\nheld')"
  test "$(sudo cat /mnt/nfs_data/restart/dir/made-after)" = "made"
  sudo kill "${holder}"
  sudo rm -f "${holder_pid}"
  sudo mv /mnt/nfs_data/restart/dir /mnt/nfs_data/restart/moved
  sudo bash -c 'echo after >> /mnt/nfs_data/restart/moved/kept'
  test "$(sudo cat /mnt/nfs_data/restart/moved/kept)" = "$(printf 'before\nheldafter')"
  sudo rm -r /mnt/nfs_data/restart
  echo "handles outlive a server restart and a rename"

  verify_locks "${ip}"
  verify_lock_client_restart "${ip}"
  verify_locks_off
  verify_locks_untold
  verify_locks_behind_service
  verify_state_secret

  # The shipped binary runs its read-only backend calls on the runtime
  # worker that asks (src/fsal/local/pool.rs, the door): after the checks
  # above, some must have been made there. A build whose door stayed
  # closed would answer every request as before, only slower, and pass
  # everything else. And READ is among them where the export's filesystem
  # takes a read without waiting (ext4, XFS, btrfs: src/fsal/local/
  # handles/open_files.rs, `read_into_now`): a file just written, read back
  # twice with O_DIRECT (every read(2) a READ on the wire, its pages in the
  # server's page cache), has READs answered on a worker, those not handed
  # to the pool. (tmpfs takes none: every READ falls back there.)
  log "Verify read-only calls are made on the runtime's workers"
  local export_fs reads_before fell_before
  export_fs="$(kc exec deploy/arcticwolf -- stat -f -c %T /tmp/nfs_data)"
  reads_before="$(server_ops read)"
  fell_before="$(server_metric reads_fell_back_total)"
  sudo mkdir -p /mnt/nfs_door
  sudo mount -t nfs -o nfsvers=3,tcp,nolock,nosharecache "${ip}:/data" /mnt/nfs_door
  sudo dd if=/dev/urandom of=/mnt/nfs_door/door bs=64k count=16 conv=fsync status=none
  sudo dd if=/mnt/nfs_door/door of=/dev/null bs=64k iflag=direct status=none
  sudo dd if=/mnt/nfs_door/door of=/dev/null bs=64k iflag=direct status=none
  sudo rm -f /mnt/nfs_door/door
  sudo umount /mnt/nfs_door
  local on_worker no_place fell reads read_on_worker
  on_worker="$(server_metric backend_calls_on_worker_total)"
  no_place="$(server_metric backend_calls_no_place_total)"
  fell="$(server_metric reads_fell_back_total)"
  reads="$(( $(server_ops read) - reads_before ))"
  read_on_worker="$(( reads - (fell - fell_before) ))"
  echo "export filesystem: ${export_fs}"
  echo "backend calls on a worker: ${on_worker}; with no place, on the pool: ${no_place}; READs handed to the pool: ${fell}"
  echo "READs of the file read back: ${reads}, answered on a worker: ${read_on_worker}"
  if ! [ "${on_worker}" -gt 0 ] 2>/dev/null; then
    echo "FAILURE: no backend call was made on a runtime worker: the door of the read-only calls is closed in the shipped binary" >&2
    exit 1
  fi
  case "${export_fs}" in
    ext2/ext3|ext4|xfs|btrfs)
      if ! [ "${read_on_worker}" -gt 0 ] 2>/dev/null; then
        echo "FAILURE: on ${export_fs}, no READ of a file just read was answered on a runtime worker" >&2
        exit 1
      fi
      ;;
    *) echo "the export is on ${export_fs}: READ on a worker is not checked" ;;
  esac

  probes_held
}

# The network of verify_lock_client_restart, and the volume of the same
# name; the first three numbers of its addresses.
LOCK_NET="arcticwolf-lock-net"
LOCK_SUBNET="172.31.77"

# arcticwolfctl <arguments> at the server under test.
server_ctl() {
  kc exec deploy/arcticwolf -- ./target/release/arcticwolfctl --socket "${ADMIN_SOCKET}" "$@"
}

# What the server under test counts of its locks: `<section> <key>` of its
# counters (`nlm_restart <key>`, `nlm_locks outcomes <kind>`).
server_locks() {
  server_ctl --json metrics |
    python3 -c 'import json, sys
v = json.load(sys.stdin)
for key in sys.argv[1:]:
    v = v[key]
print(v)' "$@"
}

# The containers, the network, the volume and the firewall rules the lock
# checks make, all named arcticwolf-lock-*: gone, whatever became of the
# checks (cmd_cleanup calls this too). A client's mount is let go first,
# and a client cut from its network is given it back before: removing one
# whose kernel cannot reach the server hangs docker (measured).
lock_checks_gone() {
  local name rule
  for name in $(docker ps -aq --filter 'name=^arcticwolf-lock'); do
    docker network connect "${LOCK_NET}" "${name}" >/dev/null 2>&1 || true
    docker exec "${name}" umount -l /mnt/lock >/dev/null 2>&1 || true
    docker rm -fv "${name}" >/dev/null 2>&1 || true
  done
  docker network rm "${LOCK_NET}" >/dev/null 2>&1 || true
  docker volume rm "${LOCK_NET}" >/dev/null 2>&1 || true
  local rules
  rules="$(sudo iptables -S 2>/dev/null | grep -F 'arcticwolf-lock-check' || true)"
  while read -r rule; do
    # shellcheck disable=SC2086 # the rule's words, as iptables -S prints them
    [ -z "${rule}" ] || sudo iptables ${rule/-A /-D } || true
  done <<<"${rules}"
}

# A lock client: a container of the client image on docker's bridge, with
# a network namespace, an rpcbind and an rpc.statd of its own (this host's
# port 111 is the server's), <server>:/data mounted without nolock at
# /mnt/lock, left running. Waits for the mount, 60 s at most. The
# arguments after <server> are docker's.
lock_client() {
  local name="$1" server="$2" i
  shift 2
  docker run -d --privileged --name "${name}" -v "${REPO_ROOT}/ci:/ci:ro" "$@" \
    "${NFSTEST_CLIENT_IMAGE}" \
    "mkdir -p /run/rpcbind /mnt/lock && rpcbind -w && rpc.statd \
      && mount -t nfs -o nfsvers=3,tcp ${server}:/data /mnt/lock && : > /tmp/mounted \
      && exec sleep 1800" >/dev/null
  for i in $(seq 60); do
    docker exec "${name}" test -e /tmp/mounted 2>/dev/null && break
    sleep 1
  done
  local options
  options="$(docker exec "${name}" awk '$2 == "/mnt/lock" { print $4 }' /proc/mounts)" || true
  echo "${name} mounted ${server}:/data: ${options:-nothing}"
  case ",${options}," in
    *,local_lock=none,*) ;;
    *)
      docker logs "${name}" >&2 || true
      echo "FAILURE: the lock client ${name} has no mount of ${server}:/data without nolock in 60 s" >&2
      exit 1
      ;;
  esac
}

# ci/nlm-locks.py <arguments> in the lock client <name>.
locks_in() {
  local name="$1"
  shift
  docker exec "${name}" python3 /ci/nlm-locks.py "$@"
}

# The lock client <name> holds an exclusive lock of /mnt/lock/<file> in a
# process of its own, until `locks_let_go <name>`: started, and waited for
# (30 s at most).
locks_hold() {
  local name="$1" file="$2" i
  docker exec "${name}" rm -f /tmp/held
  docker exec -d "${name}" python3 /ci/nlm-locks.py hold "/mnt/lock/${file}" /tmp/held
  for i in $(seq 30); do
    docker exec "${name}" test -e /tmp/held && return 0
    sleep 1
  done
  echo "FAILURE: ${name} could not take the lock of ${file} in 30 s" >&2
  exit 1
}
locks_let_go() { docker exec "${1}" pkill "${2:--TERM}" -f 'nlm-locks.py hold'; }

# Waits, 60 s at most, until <n> requests wait for a lock at the server,
# and it is 40 s old: before 35 s it tells no client of a lock
# (src/nlm/grant.rs, `ASKS_WITHIN`).
locks_waiting() {
  for _ in $(seq 60); do
    [ "$(ps -o etimes= -p "$(pgrep -x -f './target/release/arcticwolf')")" -ge 40 ] &&
      [ "$(server_locks nlm_locks waiters)" = "$1" ] && return 0
    sleep 1
  done
  echo "FAILURE: the server has not $1 waiting request(s), or is not 40 s old, after 60 s" >&2
  exit 1
}

# <holder> locks a new file, the clients <name>... wait for it in turn, a
# second apart, and <holder> lets go: the clients' letters in the order
# each held the lock, alone (`turn`), and the seconds until all had it.
locks_in_turn() {
  local holder="$1" name turns=() freed
  shift
  docker exec "${holder}" sh -c 'rm -f /mnt/lock/locks/turns.held; : > /mnt/lock/locks/turns'
  locks_hold "${holder}" locks/turns
  for name in "$@"; do
    docker exec "${name}" python3 /ci/nlm-locks.py turn /mnt/lock/locks/turns 100 "${name:16:1}" >&2 &
    turns+=("$!")
    locks_waiting "${#turns[@]}"
    sleep 1
  done
  freed="${SECONDS}"
  locks_let_go "${holder}"
  wait "${turns[@]}" || true
  echo "$(docker exec "${holder}" cat /mnt/lock/locks/turns) $((SECONDS - freed))"
}

# What `try` or `wait` said (`<command> <said> after <seconds> s`) is
# <said>, in at most <seconds>; fails, saying <what>, otherwise.
locks_said() {
  local out="$1" said="$2" most="$3" what="$4" took
  echo "${what}: ${out}"
  took="$(awk '{ print $4 }' <<<"${out}")"
  if [ "$(awk '{ print $2 }' <<<"${out}")" != "${said}" ] ||
    ! awk -v t="${took}" -v m="${most}" 'BEGIN { exit !(t + 0 <= m + 0) }'; then
    echo "FAILURE: ${what}: expected ${said} within ${most} s (docs/clients.md, \"Locks\")" >&2
    exit 1
  fi
}

# Locks between Linux clients, on the server's state directory
# (docs/clients.md, "Locks"; deploy/k8s/deployment.yaml): two lock clients, A and
# B, each a lock manager and a status monitor of its own. Every wait is
# bounded (ci/nlm-locks.py, and the loops here).
# - Two clients contend: B's F_SETLK is EAGAIN while A holds the lock;
#   B's F_SETLKW returns within 2 s of A letting go (the server calls B's
#   lock manager, GRANTED; B's own poll comes at 30 s); 300 increments of
#   one counter from each at once, under the lock, end at 600 (below 600
#   with nolock).
# - The server is killed (SIGKILL) under A's lock, A's status monitor
#   frozen (docker pause) so that A cannot reclaim at once. B, which asks
#   while the grace period lasts, is answered "grace" (counted) and asks
#   again by itself every 5 s; once A is let go, told and has reclaimed, B
#   is EAGAIN, then again at once after the grace period. A's kernel logs
#   no "failed to reclaim", and the server counts one reclaim granted. A
#   server that kept no grace period would grant B the lock before A
#   reclaims; one that told nobody would let A's lock go at the grace
#   period's end: each fails here.
# - A client gone silent while it holds a lock (phase 1's limit): the
#   process holding it is killed while A's packets to the lock manager are
#   dropped, so its UNLOCK does not arrive, and the server keeps the lock:
#   B is EAGAIN. Once A reaches the server again, its kernel sends the
#   UNLOCK again and B gets the lock.
# - An operator lists the locks and clears A, which holds one, by the name
#   the list shows: B, which waits, gets the lock within 5 s. A, alive
#   after all, lets go of what it no longer has: its kernel logs nothing,
#   B's new lock stays, and A can lock again.
# - B, C and D wait in turn while A holds the lock: once A lets go, each
#   gets it in that order, all before a poll could bring it, by a GRANTED
#   its kernel answered "granted" (counted).
# - C, D and E wait under one `svid`, on this one kernel: a GRANTED to one
#   would wake all three. C is told, D and E ask (every 5 s), and each
#   holds it in its turn, alone: the file it makes under the lock, for
#   0.3 s, is not there yet.
# - The server's packets to C's lock manager are dropped: C still gets the
#   lock, at its poll, and the server counts that it was not reached.
verify_locks() {
  local ip="$1" a="arcticwolf-lock-a-$$" b="arcticwolf-lock-b-$$"
  local started a_ip kernel_log counted
  build_client
  lock_checks_gone
  log "Verify locks between two clients, and across a restart of the server"
  rpcinfo -t "${ip}" 100021 4 | grep -x 'program 100021 version 4 ready and waiting'
  started="${SECONDS}"
  lock_client "${a}" "${ip}"
  lock_client "${b}" "${ip}"
  docker exec "${a}" sh -c 'mkdir -p /mnt/lock/locks && : > /mnt/lock/locks/f \
    && : > /mnt/lock/locks/counter'
  locks_waiting 0

  locks_hold "${a}" locks/f
  locks_said "$(locks_in "${b}" try /mnt/lock/locks/f 30)" EAGAIN 5 "B's F_SETLK while A holds"
  docker exec "${b}" sh -c 'python3 /ci/nlm-locks.py wait /mnt/lock/locks/f 45 > /tmp/waited' &
  local waiter=$!
  sleep 2
  locks_let_go "${a}"
  wait "${waiter}" || true
  locks_said "$(docker exec "${b}" cat /tmp/waited)" OK 4 "B's F_SETLKW, A letting go 2 s in"
  docker exec "${a}" python3 /ci/nlm-locks.py count /mnt/lock/locks/counter 300 120 &
  local count_a=$!
  docker exec "${b}" python3 /ci/nlm-locks.py count /mnt/lock/locks/counter 300 120 &
  local count_b=$!
  if ! wait "${count_a}" || ! wait "${count_b}"; then
    echo "FAILURE: the counter's increments did not end in 120 s" >&2
    exit 1
  fi
  counted="$(docker exec "${a}" cat /mnt/lock/locks/counter)"
  echo "300 increments from each client under the lock: ${counted}"
  if [ "${counted}" != 600 ]; then
    echo "FAILURE: two clients counting under the lock ended at ${counted}, not 600" >&2
    exit 1
  fi
  echo "two clients contend for a lock as two processes do: TIME $((SECONDS - started))s"

  log "Verify a lock survives a SIGKILL of the server"
  started="${SECONDS}"
  locks_hold "${a}" locks/f
  local since
  since="$(date +%s)"
  docker pause "${a}" >/dev/null
  lock_server_killed "${ip}"
  echo "the server serves again $((SECONDS - started)) s after it was killed"
  docker exec "${b}" sh -c 'python3 /ci/nlm-locks.py try /mnt/lock/locks/f 120 > /tmp/tried' &
  local trier=$!
  sleep 10
  docker unpause "${a}" >/dev/null
  wait "${trier}" || true
  locks_said "$(docker exec "${b}" cat /tmp/tried)" EAGAIN 120 \
    "B's F_SETLK in the grace period, A frozen for its first 10 s"
  locks_said "$(locks_in "${b}" try /mnt/lock/locks/f 30)" EAGAIN 5 \
    "B's F_SETLK after the grace period"
  if ! kernel_log="$(sudo journalctl -k --no-pager --since "@${since}")"; then
    echo "FAILURE: the kernel log could not be read, so whether A reclaimed is unknown" >&2
    exit 1
  fi
  grep -E 'lockd' <<<"${kernel_log}" || echo "no lockd line in the kernel log"
  if grep -q 'failed to reclaim' <<<"${kernel_log}"; then
    echo "FAILURE: a client's kernel failed to reclaim its lock after the restart" >&2
    exit 1
  fi
  kc logs deploy/arcticwolf | grep -E 'Locks:|told of the restart|reclaim' || true
  local reclaims grace notified
  reclaims="$(server_locks nlm_restart reclaims_granted)"
  notified="$(server_locks nlm_restart notified)"
  grace="$(server_locks nlm_locks outcomes grace_period)"
  echo "reclaims granted: ${reclaims}; clients told: ${notified}; answered grace: ${grace}"
  if [ "${reclaims}" != 1 ] || [ "${notified}" != 2 ] || ! [ "${grace}" -ge 1 ]; then
    echo "FAILURE: after the restart the server counts ${reclaims} reclaim(s) granted (1 expected), ${notified} client(s) told (2) and ${grace} answer(s) of grace (1 or more)" >&2
    exit 1
  fi
  locks_let_go "${a}"
  locks_said "$(locks_in "${b}" wait /mnt/lock/locks/f 45)" OK 40 "B's F_SETLKW once A lets go"
  echo "a lock is kept across a SIGKILL of the server: TIME $((SECONDS - started))s"

  log "Verify a client gone silent keeps its lock (phase 1)"
  started="${SECONDS}"
  locks_hold "${a}" locks/f
  a_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${a}")"
  sudo iptables -I INPUT -s "${a_ip}" -p tcp --dport 4045 \
    -m comment --comment arcticwolf-lock-check -j DROP
  locks_let_go "${a}" -KILL
  sleep 3
  locks_said "$(locks_in "${b}" try /mnt/lock/locks/f 30)" EAGAIN 5 \
    "B's F_SETLK, A's holder dead and A silent"
  lock_checks_rule_gone "${a_ip}"
  # B asks each second (a blocking lock would wait for its 30 s poll).
  local heard="${SECONDS}" out=""
  while [ $((SECONDS - heard)) -lt 150 ]; do
    out="$(locks_in "${b}" try /mnt/lock/locks/f 10)"
    case "${out}" in "try OK "*) break ;; esac
    sleep 1
  done
  locks_said "${out}" OK 10 "B's F_SETLK $((SECONDS - heard)) s after A reaches the server again"
  echo "a client gone silent keeps its lock until it is heard: TIME $((SECONDS - started))s"

  log "Verify an operator frees the locks of one client"
  started="${SECONDS}"
  since="$(date +%s)"
  local listed named cleared
  locks_hold "${a}" locks/f
  docker exec "${b}" sh -c 'python3 /ci/nlm-locks.py wait /mnt/lock/locks/f 45 > /tmp/waited' &
  waiter=$!
  locks_waiting 1
  listed="$(server_ctl locks list)"
  echo "${listed}"
  named="$(awk '$NF == "held" { print $1 }' <<<"${listed}")"
  if [ "${named%%/*}" != "${a_ip}" ] || ! grep -q ' waiting$' <<<"${listed}"; then
    echo "FAILURE: locks list does not show A (${a_ip}) holding and B waiting" >&2
    exit 1
  fi
  server_ctl locks clear "${named}" --dry-run
  server_ctl locks clear "${named}"
  cleared="${SECONDS}"
  wait "${waiter}" || true
  cleared="$((SECONDS - cleared))"
  locks_said "$(docker exec "${b}" cat /tmp/waited)" OK 45 \
    "B's F_SETLKW, ${cleared} s after an operator cleared A"
  if [ "${cleared}" -gt 5 ]; then
    echo "FAILURE: B got the lock ${cleared} s after the clear, not within 5 s: it was not told" >&2
    exit 1
  fi
  locks_hold "${b}" locks/f
  locks_let_go "${a}"
  sleep 2
  locks_said "$(locks_in "${a}" try /mnt/lock/locks/f 30)" EAGAIN 5 \
    "A's F_SETLK while B holds, A having let go of the lock it lost"
  locks_let_go "${b}"
  locks_said "$(locks_in "${a}" wait /mnt/lock/locks/f 45)" OK 40 "A's F_SETLKW once B lets go"
  if ! kernel_log="$(sudo journalctl -k --no-pager --since "@${since}")"; then
    echo "FAILURE: the kernel log could not be read" >&2
    exit 1
  fi
  if grep 'lockd' <<<"${kernel_log}"; then
    echo "FAILURE: a client's lock manager complained of an unlock after the clear" >&2
    exit 1
  fi
  echo "an operator frees the locks of one client: TIME $((SECONDS - started))s"

  log "Verify waiting clients are told in turn that the lock came free"
  started="${SECONDS}"
  local c="arcticwolf-lock-c-$$" d="arcticwolf-lock-d-$$" e="arcticwolf-lock-e-$$" turns
  for turns in "${c}" "${d}" "${e}"; do lock_client "${turns}" "${ip}"; done
  # A client's first process to lock has `svid` 0, its next 1 (fs/lockd/
  # clntproc.c, `__nlm_alloc_pid`): D's now waits as 1, C's as 0, and B,
  # which locked many times, as a higher one.
  locks_in "${d}" try /mnt/lock/locks/f 10
  locks_waiting 0
  counted="$(server_locks nlm_grants granted)"
  turns="$(locks_in_turn "${a}" "${b}" "${c}" "${d}")"
  counted="$(($(server_locks nlm_grants granted) - counted))"
  echo "the lock went to ${turns% *} in ${turns#* } s; GRANTED answered granted: ${counted}"
  if [ "${turns% *}" != bcd ] || [ "${turns#* }" -gt 6 ] || [ "${counted}" != 3 ]; then
    echo "FAILURE: three waiting clients did not get the lock in the order asked (bcd), told by the server, in 6 s" >&2
    exit 1
  fi

  log "Verify clients on one kernel that wait under one svid never hold the lock together"
  # C, D and E wait as `svid` 2 now.
  for turns in "${c}" "${e}" "${e}"; do locks_in "${turns}" try /mnt/lock/locks/f 10; done
  local asking
  counted="$(server_locks nlm_grants offers)"
  asking="$(server_locks nlm_grants queued_behind)"
  turns="$(locks_in_turn "${a}" "${c}" "${d}" "${e}")"
  counted="$(($(server_locks nlm_grants offers) - counted))"
  asking="$(($(server_locks nlm_grants queued_behind) - asking))"
  echo "the lock went to ${turns% *} in ${turns#* } s; offers: ${counted}, made to ask: ${asking}"
  # 5 s at most for each of the two that ask, and room.
  if [ "${turns% *}" != cde ] || [ "${turns#* }" -gt 20 ] || [ "${counted}" != 1 ] || [ "${asking}" != 2 ]; then
    echo "FAILURE: three clients waiting under one svid did not each hold the lock alone, in the order asked (cde) and within 20 s, one of them told and two asking" >&2
    exit 1
  fi

  log "Verify a client whose lock manager is closed to the server gets its lock at its poll"
  local c_ip c_port
  c_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${c}")"
  c_port="$(docker exec "${c}" rpcinfo -p | awk '$1 == 100021 && $2 == 4 && $3 == "tcp" { print $4; exit }')"
  sudo iptables -I OUTPUT -d "${c_ip}" -p tcp --dport "${c_port}" \
    -m comment --comment arcticwolf-lock-check -j DROP
  counted="$(server_locks nlm_grants not_reached)"
  locks_hold "${a}" locks/turns
  docker exec "${c}" sh -c 'python3 /ci/nlm-locks.py wait /mnt/lock/locks/turns 45 > /tmp/waited' &
  waiter=$!
  locks_waiting 1
  locks_let_go "${a}"
  wait "${waiter}" || true
  locks_said "$(docker exec "${c}" cat /tmp/waited)" OK 40 "C's F_SETLKW, its lock manager closed to the server"
  counted="$(($(server_locks nlm_grants not_reached) - counted))"
  if [ "${counted}" != 1 ]; then
    echo "FAILURE: the server counts ${counted} client(s) not reached, 1 expected" >&2
    exit 1
  fi
  echo "not reached: ${counted}; waiting clients are told in turn: TIME $((SECONDS - started))s"
  lock_checks_gone
  # A client's network namespace is taken down after its container, and
  # lockd's complaints, if any, come then: before the next check reads the
  # kernel log.
  sleep 5
}

# The server at <ip> killed (SIGKILL), and its lock manager waited for,
# 120 s at most: its process in the pod, by its whole command line (the
# image's entrypoint, no argument), which the kubelet starts again.
lock_server_killed() {
  kill_window_open
  sudo pkill -KILL -x -f './target/release/arcticwolf'
  for _ in $(seq 120); do
    rpcinfo -t "$1" 100021 4 >/dev/null 2>&1 && break
    sleep 1
  done
  rpcinfo -t "$1" 100021 4 | grep -x 'program 100021 version 4 ready and waiting'
  kill_window_close 1
}

# The firewall rule of the silent client <address>, lifted.
lock_checks_rule_gone() {
  sudo iptables -D INPUT -s "$1" -p tcp --dport 4045 \
    -m comment --comment arcticwolf-lock-check -j DROP
}

# A client that dies holding a lock and starts again says so, and its lock
# is free (docs/clients.md, "Locks"; src/nsm/). A is a container at an address
# and with a host name and an rpc.statd state (a volume) of its own. It is
# cut from its network, so that nothing it sends arrives, and the process
# holding the lock is killed: B is EAGAIN. A second container then starts
# as A started again: the same address, name and state. Its rpc.statd runs
# sm-notify, which tells the server over UDP; it asks for no lock, whose
# state number would free the old one too. B gets the lock, in 60 s at
# most (sm-notify sends again after 2, 4, 8 ... s), and the server counts
# one notice that released something.
# Then the same again with a lock it only reclaimed: A, started again,
# takes the lock and the server is killed. A reclaims (one reclaim is
# counted, and B is EAGAIN once the grace period is over), takes no other
# lock, and dies as before. The server knows the state number to compare
# the notice of its third start with from A's record alone.
verify_lock_client_restart() {
  local ip="$1" a="arcticwolf-lock-c-$$" again="arcticwolf-lock-d-$$" b="arcticwolf-lock-e-$$"
  local third="arcticwolf-lock-f-$$" started="${SECONDS}" reclaims
  log "Verify the lock of a client that died is free once the client starts again"
  lock_checks_gone
  docker network create --subnet "${LOCK_SUBNET}.0/24" "${LOCK_NET}" >/dev/null
  local as_a=(--network "${LOCK_NET}" --ip "${LOCK_SUBNET}.10" --hostname arcticwolf-lock-a
    --tmpfs /run -v "${LOCK_NET}:/var/lib/nfs")
  lock_client "${a}" "${ip}" "${as_a[@]}"
  lock_client "${b}" "${ip}" --network "${LOCK_NET}" --ip "${LOCK_SUBNET}.11"
  docker exec "${a}" sh -c 'mkdir -p /mnt/lock/locks && : > /mnt/lock/locks/restart'
  locks_hold "${a}" locks/restart
  lock_client_dies_and_starts "${ip}" "${b}" "${a}" "${again}" "${as_a[@]}"
  echo "a client that starts again gives up what it held: TIME $((SECONDS - started))s"

  log "Verify the same of a lock the client reclaimed from a restarted server"
  started="${SECONDS}"
  locks_hold "${again}" locks/restart
  lock_server_killed "${ip}"
  locks_said "$(locks_in "${b}" try /mnt/lock/locks/restart 120)" EAGAIN 120 \
    "B's F_SETLK from the grace period on"
  reclaims="$(server_locks nlm_restart reclaims_granted)"
  if [ "${reclaims}" != 1 ]; then
    echo "FAILURE: the server counts ${reclaims} reclaim(s) granted, not 1" >&2
    exit 1
  fi
  lock_client_dies_and_starts "${ip}" "${b}" "${again}" "${third}" "${as_a[@]}"
  echo "a client that starts again gives up what it reclaimed: TIME $((SECONDS - started))s"
  docker exec "${third}" umount -l /mnt/lock
  docker rm -f "${third}" >/dev/null
  lock_checks_gone
  sleep 5
}

# The lock client <a>, which holds the lock of locks/restart, cut from its
# network and its holder killed; then <again> started as the same host
# (docker's arguments after it), after which <b> must get the lock.
lock_client_dies_and_starts() {
  local ip="$1" b="$2" a="$3" again="$4" heard out="" released
  shift 4
  released="$(server_locks nsm released)"
  docker network disconnect "${LOCK_NET}" "${a}"
  locks_let_go "${a}" -KILL
  sleep 3
  locks_said "$(locks_in "${b}" try /mnt/lock/locks/restart 30)" EAGAIN 5 \
    "B's F_SETLK, A dead with the lock"
  lock_client "${again}" "${ip}" "$@"
  heard="${SECONDS}"
  while [ $((SECONDS - heard)) -lt 60 ]; do
    out="$(locks_in "${b}" try /mnt/lock/locks/restart 10)"
    case "${out}" in "try OK "*) break ;; esac
    sleep 1
  done
  kc logs deploy/arcticwolf | grep 'started again' || true
  locks_said "${out}" OK 10 "B's F_SETLK $((SECONDS - heard)) s after A started again"
  released=$(($(server_locks nsm released) - released))
  if [ "${released}" != 1 ]; then
    echo "FAILURE: the server counts ${released} notice(s) that released a lock, not 1" >&2
    exit 1
  fi
}

# A server with no state directory, locks off: what docs/clients.md says a
# client sees without nolock. A second server, in a container of its own
# on docker's bridge (the first holds this host's ports), its export on a
# tmpfs. A client with its own rpcbind and rpc.statd mounts it, and every
# kind of lock call fails with ENOLCK at once (`nlm_stat_to_errno`,
# fs/lockd/clntproc.c). Before NLM was served, each never returned: the
# client's lockd asked the portmapper again every 3 seconds
# (fs/lockd/host.c, `nlm_bind_host`), and every call it gave up on left a
# task retrying in the client's kernel. lockd reports one left when the
# client's last mount of the server goes ("lockd: couldn't shutdown host
# module for net <n>", fs/lockd/host.c, `nlm_complain_hosts`). None may be
# left now: the kernel log of this check must not say so, nor that this
# server is "not responding". (The same words without "for net" count
# every network namespace, so they also count what ran before: not
# checked.) And the same calls on a mount with nolock succeed: the client
# locks for itself. If this fails, locking changed: update docs/clients.md.
verify_locks_off() {
  local name="arcticwolf-lock-server-off-$$" config server
  log "Verify a lock through a mount without nolock fails at once with ENOLCK, locks off"
  config="$(mktemp -d)"
  head -c 32 /dev/urandom > "${config}/handle.key"
  chmod 0400 "${config}/handle.key"
  printf '%s\n' '[server]' 'handle_key_file = "/cfg/handle.key"' '' '[[exports]]' \
    'name = "/data"' 'clients = ["*"]' 'uid = 1' 'squash = "none"' 'backend = "local"' \
    'path = "/export"' 'handles = "kernel"' > "${config}/config.toml"
  docker run -d --name "${name}" --cap-add DAC_READ_SEARCH --tmpfs /export:mode=0777 \
    -v "${config}:/cfg:ro" "${IMAGE}" --config /cfg/config.toml >/dev/null
  server="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${name}")"
  for _ in $(seq 60); do
    rpcinfo -t "${server}" 100021 4 >/dev/null 2>&1 && break
    sleep 1
  done
  rpcinfo -t "${server}" 100021 4 | grep -x 'program 100021 version 4 ready and waiting'
  if ! docker logs "${name}" 2>&1 | grep -F 'Locks: off (no [server] state_dir or state_secret)'; then
    docker logs "${name}" >&2 || true
    echo "FAILURE: the server without a state directory does not say its locks are off" >&2
    exit 1
  fi
  local lock_result lock_started
  lock_started="$(date +%s)"
  lock_result=$(docker run --rm --privileged -v "${REPO_ROOT}/ci:/ci:ro" \
    "${NFSTEST_CLIENT_IMAGE}" \
    "rpcbind -w && rpc.statd && mkdir -p /mnt/lock /mnt/nolock \
      && mount -t nfs -o nfsvers=3,tcp ${server}:/data /mnt/lock \
      && grep ' /mnt/lock ' /proc/mounts \
      && : > /mnt/lock/nlm-check \
      && { python3 /ci/nlm-check.py enolck /mnt/lock/nlm-check; echo \"without nolock rc=\$?\"; \
           rm -f /mnt/lock/nlm-check; umount /mnt/lock; } \
      && mount -t nfs -o nfsvers=3,tcp,nolock ${server}:/data /mnt/nolock \
      && grep ' /mnt/nolock ' /proc/mounts \
      && : > /mnt/nolock/nlm-check \
      && { python3 /ci/nlm-check.py granted /mnt/nolock/nlm-check; echo \"with nolock rc=\$?\"; \
           rm -f /mnt/nolock/nlm-check; umount /mnt/nolock; }" 2>&1) || true
  echo "${lock_result}"
  docker rm -f "${name}" >/dev/null
  rm -rf "${config}"
  # The client's network namespace is taken down after the container
  # ends, and lockd's complaint, if any, comes then.
  sleep 3
  # A kernel log that cannot be read says nothing: that fails, rather
  # than passing as a log without complaints.
  local kernel_log kernel_said
  if ! kernel_log="$(sudo journalctl -k --no-pager --since "@${lock_started}")"; then
    echo "FAILURE: the kernel log could not be read, so what lockd left is unknown" >&2
    exit 1
  fi
  kernel_said="$(grep -E "lockd: (couldn.t shutdown host module for net|server ${server} not responding)" \
    <<<"${kernel_log}" || true)"
  echo "kernel log since the lock check, lockd's complaints: ${kernel_said:-none}"
  case "${lock_result}" in
    *local_lock=none*"without nolock rc=0"*local_lock=all*"with nolock rc=0"*) ;;
    *)
      echo "FAILURE: a lock without nolock did not fail at once with ENOLCK, or one with nolock failed, as docs/clients.md says; if locking changed, update docs/clients.md" >&2
      exit 1
      ;;
  esac
  if [ -n "${kernel_said}" ]; then
    echo "FAILURE: a lock call left lockd retrying in the client's kernel" >&2
    exit 1
  fi
  echo "with locks off, a lock without nolock fails at once with ENOLCK and leaves nothing behind, as docs/clients.md says"
}

# A server with `[locks] tell_waiters = false`: a waiting client gets its
# lock at its poll, 30 s after it asked, and nobody is told.
verify_locks_untold() {
  local a="arcticwolf-lock-a-$$" b="arcticwolf-lock-b-$$" s="arcticwolf-lock-server-untold-$$"
  local config server name waited offers
  log "Verify a waiting client is not told with tell_waiters = false"
  config="$(mktemp -d)"
  head -c 32 /dev/urandom > "${config}/handle.key" && chmod 0400 "${config}/handle.key"
  printf '%s\n' '[server]' 'handle_key_file = "/cfg/handle.key"' 'state_dir = "/state"' \
    '[admin]' 'enabled = true' 'socket_path = "/state/admin.sock"' \
    '[locks]' 'tell_waiters = false' '[[exports]]' \
    'name = "/data"' 'clients = ["*"]' 'uid = 1' 'squash = "none"' 'backend = "local"' \
    'path = "/export"' 'handles = "kernel"' > "${config}/config.toml"
  docker run -d --name "${s}" --cap-add DAC_READ_SEARCH --tmpfs /export:mode=0777 -v /state \
    -v "${config}:/cfg:ro" "${IMAGE}" --config /cfg/config.toml >/dev/null
  server="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${s}")"
  sleep 40 # past the time in which nobody is told anyway (`ASKS_WITHIN`)
  for name in "${a}" "${b}"; do lock_client "${name}" "${server}"; done
  docker exec "${a}" sh -c ': > /mnt/lock/f'
  locks_hold "${a}" f
  { sleep 2; locks_let_go "${a}"; } &
  waited="$(locks_in "${b}" wait /mnt/lock/f 45)"
  offers="$(docker exec "${s}" ./target/release/arcticwolfctl --socket /state/admin.sock --json metrics |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["nlm_grants"]["offers"])')"
  lock_checks_gone
  rm -rf "${config}"
  locks_said "${waited}" OK 40 "B's F_SETLKW, B not told (offers: ${offers})"
  if [ "${offers}" != 0 ] || awk '{ exit !($4 < 20) }' <<<"${waited}"; then
    echo "FAILURE: a server with tell_waiters = false told a waiting client of its lock" >&2
    exit 1
  fi
}

# Locks behind a Kubernetes Service ------------------------------------------

# A second server, in a namespace of its own, whose pod has an address of
# its own behind a ClusterIP: in turn the one of service_server and the one
# of secret_server.
SERVICE_NS="${NS}-svc"

# The manifest as render_manifest gives it, changed as docs/clients.md ("Locks")
# says a server behind a Service is: no host network, the MOUNT port one
# the Service has, and notify_name the Service's address <ip>.
service_manifest() {
  local rendered line
  rendered="$(render_manifest)"
  for line in '      hostNetwork: true' '    mount_port = 0' '    [logging]'; do
    if [ "$(grep -cxF "${line}" <<<"${rendered}")" != 1 ]; then
      echo "service_manifest: no one line '${line}' in ${MANIFEST} to change" >&2
      return 1
    fi
  done
  sed -e '/^      hostNetwork: true$/d' \
      -e 's/^    mount_port = 0$/    mount_port = 20048/' \
      -e "s/^    \[logging\]$/    [locks]\n    notify_name = \"$1\"\n\n    [logging]/" \
      <<<"${rendered}"
}

# The server of deploy/k8s/deployment.yaml, its state in a directory,
# behind the Service of ci/service-locks.yaml: applied.
service_server() {
  local ip rendered
  # The Service, the file's first object, alone at first: for its address.
  sed '/^---$/,$d' "${REPO_ROOT}/ci/service-locks.yaml" | kc apply -f -
  ip="$(kc get service arcticwolf -o jsonpath='{.spec.clusterIP}')"
  rendered="$(service_manifest "${ip}")"
  rendered_names_built_image "${rendered}"
  kc apply -f - <<<"${rendered}"
}

# The server <server> applies (service_server, secret_server), behind its
# Service, and the clients lock-client-0, -1 and -2, ready. Asks for the
# images: the server's is in k3s since cmd_deploy.
service_up() {
  local NS="${SERVICE_NS}" server="$1" ip key
  build_client
  service_gone
  docker save "${NFSTEST_CLIENT_IMAGE}" | sudo k3s ctr images import -
  kc_cluster create namespace "${NS}"
  key="$(mktemp)"
  head -c 32 /dev/urandom >"${key}"
  kc create secret generic arcticwolf-handle-key --from-file=handle.key="${key}"
  rm -f "${key}"
  kc create configmap lock-tools --from-file="${REPO_ROOT}/ci/nlm-locks.py"
  "${server}"
  # The clients once the server is Ready, not before: while the Service has
  # no pod, k3s lets a pod's connection to it leave the node (docs/clients.md,
  # "Restarts behind a Kubernetes Service"), and a client that starts then
  # waits for one that nobody answers: 75 s where the network outside
  # refuses it in the end (a VM), and over the 120 s where it does not.
  kc rollout status deployment/arcticwolf --timeout=120s
  ip="$(kc get service arcticwolf -o jsonpath='{.spec.clusterIP}')"
  # Without the file's first object, a Service: <server> applied its own,
  # which that one would replace.
  sed -e '1,/^---$/d' -e "s|CLIENT_IMAGE|${NFSTEST_CLIENT_IMAGE}|" -e "s|SERVICE_IP|${ip}|g" \
    "${REPO_ROOT}/ci/service-locks.yaml" | kc apply -f -
  kc rollout status statefulset/lock-client --timeout=120s
}

# What a check that failed left behind the Service, for its reader: the
# pods, the Service and where it leads, what each client printed, and the
# server's last lines. Nothing where service_up did not run or the check
# passed: its namespace is gone then.
service_logs() {
  local NS="${SERVICE_NS}"
  [ -n "$(kc_cluster get namespace "${NS}" --ignore-not-found -o name 2>/dev/null)" ] || return 0
  log "Locks behind a Service: pods, Service and endpoints"
  kc get pods,services,endpointslices -o wide || true
  log "Locks behind a Service: the clients' output"
  kc logs -l app=lock-client --prefix --tail=40 || true
  log "Locks behind a Service: the server's last lines"
  kc logs -l app=arcticwolf --tail=100 || true
}

# What service_up made: gone, whatever became of the checks, the clients
# first, while a server answers: a lock call is sent until it is answered
# (fs/lockd/host.c, `nlm_bind_host`: hard), and one left without a server
# keeps its pod from ending (seen). The client image leaves k3s, too.
service_gone() {
  local NS="${SERVICE_NS}" pod
  if [ -n "$(kc_cluster get namespace "${NS}" --ignore-not-found -o name 2>/dev/null)" ]; then
    for pod in $(kc get pods -l app=lock-client -o name 2>/dev/null); do
      kc exec "${pod}" -- sh -c 'pkill -f "[n]lm-locks"; timeout 30 umount /mnt/lock || umount -l /mnt/lock' \
        >/dev/null 2>&1 || true
    done
    kc delete statefulset lock-client --ignore-not-found --cascade=foreground --timeout=60s || true
    kc_cluster delete namespace "${NS}" --ignore-not-found --wait --timeout=120s || true
  fi
  sudo k3s crictl rmi "docker.io/library/${NFSTEST_CLIENT_IMAGE}" >/dev/null 2>&1 || true
}

# ci/nlm-locks.py <arguments> in the client pod lock-client-<n>.
service_locks_in() {
  local n="$1"
  shift
  kc exec "lock-client-${n}" -- python3 /ci/nlm-locks.py "$@"
}

# The server's pod <name> replaced, by a pod at another address: deleted
# (SIGTERM, its own shutdown), or with `kill` its server killed (SIGKILL)
# and the pod's object deleted by force. The new pod Ready, 120 s at most.
service_pod_replaced() {
  local old="$1" how="$2" old_ip uid pid new="" now
  old_ip="$(kc get pod "${old}" -o jsonpath='{.status.podIP}')"
  if [ "${how}" = kill ]; then
    # Of the servers on this node, the one in this pod's cgroup.
    uid="$(kc get pod "${old}" -o jsonpath='{.metadata.uid}')"
    for pid in $(pgrep -x arcticwolf); do
      sudo grep -qE "${uid//-/[-_]}" "/proc/${pid}/cgroup" && sudo kill -KILL "${pid}"
    done
    kc delete pod "${old}" --wait=false --force --grace-period=0
  else
    kc delete pod "${old}" --wait=false
  fi
  for _ in $(seq 120); do
    new="$(kc get pods -l app=arcticwolf -o jsonpath='{range .items[*]}{.metadata.name} {.status.podIP} {.status.containerStatuses[0].ready}{"\n"}{end}' |
      awk -v old="${old}" '$1 != old && $3 == "true" { print $1, $2 }')"
    [ -n "${new}" ] && break
    sleep 1
  done
  now="${new#* }"
  echo "pod ${old} at ${old_ip} replaced (${how}) by ${new:-none in 120 s}"
  if [ -z "${now}" ] || [ "${now}" = "${old_ip}" ]; then
    echo "FAILURE: no new pod at a new address, so this restart tests nothing" >&2
    exit 1
  fi
  service_leads
}

# The Service leads to its new pod, as client 2 sees it, 60 s at most: a
# pod is Ready a moment before kube-proxy knows it (0.2 s, measured), and
# a file call of client 2 in between may be on a connection nobody answers
# (service_up), for longer than its lock call is given.
service_leads() {
  local ip
  ip="$(kc get service arcticwolf -o jsonpath='{.spec.clusterIP}')"
  kc exec lock-client-2 -- sh -c "for i in \$(seq 20); do
      timeout -s KILL 2 rpcinfo -t ${ip} 100021 4 >/dev/null 2>&1 && exit 0; sleep 1
    done
    echo 'FAILURE: the Service does not lead to its new pod in 60 s' >&2; exit 1"
}

# lock-client-0 and -1 hold a lock each, lock-0 and lock-1; 2 is refused.
service_locks_held() {
  local n
  kc exec lock-client-0 -- sh -c 'cd /mnt/lock && : > lock-0 && : > lock-1 && : > busy'
  for n in 0 1; do
    kc exec "lock-client-${n}" -- sh -c "setsid python3 /ci/nlm-locks.py hold /mnt/lock/lock-${n} /tmp/held >/dev/null 2>&1 &
      for i in \$(seq 60); do test -e /tmp/held && exit 0; sleep 0.5; done
      echo 'FAILURE: lock-client-${n} could not take its lock in 30 s' >&2; exit 1"
  done
  for n in 0 1; do
    locks_said "$(service_locks_in 2 try "/mnt/lock/lock-${n}" 30)" EAGAIN 15 "a third client's F_SETLK while ${n} holds"
  done
}

# After a <how> of the server at <since> (`date +%s`), 0 and 1 have taken
# their locks again: 2, which asks for both from the grace period on, is
# refused, no kernel (all are the node's) says it failed to reclaim, and
# the server granted a reclaim to each and refused none.
service_locks_kept() {
  local how="$1" since="$2" n kernel_log reclaims refused
  for n in 0 1; do
    locks_said "$(service_locks_in 2 try "/mnt/lock/lock-${n}" 90)" EAGAIN 90 "after a ${how}, a third client's F_SETLK of ${n}'s lock"
  done
  kernel_log="$(sudo journalctl -k --no-pager --since "@${since}")"
  reclaims="$(server_locks nlm_restart reclaims_granted)"
  refused="$(server_locks nlm_restart reclaims_refused)"
  echo "after a ${how}, reclaims granted: ${reclaims}, refused: ${refused}"
  if grep 'failed to reclaim' <<<"${kernel_log}" || [ "${reclaims}" -lt 2 ] || [ "${refused}" != 0 ]; then
    kc logs deploy/arcticwolf | grep -E 'Locks:|told of the restart|proc=Lock' | head -n 40 >&2 || true
    echo "FAILURE: behind a Service, two clients did not both take their locks again after a ${how}" >&2
    exit 1
  fi
}

# Clients keep their locks behind a Service whose pod is started again at
# a new address (docs/clients.md, "Locks"): 0 and 1 hold a lock each, 1 without
# another lock call. The pod is deleted, while 0 locks and unlocks another
# file, so that its lock manager is called at any moment of the restart;
# then its server is killed, 0 having stopped that just before. Not while:
# a client that calls as the server is killed can lose its lock, a limit
# docs/clients.md states (measured on k3s as it comes, which this is: at 5 of 100
# such restarts, and at none of 50 deletions, nor in 100 kills for a client
# that had locked shortly before).
# After each, 2, which asks for both locks from the grace period on, is
# EAGAIN, no kernel (all are the node's) says it failed to reclaim, and
# the server granted a reclaim to each and refused none. A server whose
# grace period did not wait for the reclaims, or whose lock connections
# ended with a FIN, loses them: measured, at each of 10 restarts.
verify_locks_behind_service() {
  local NS="${SERVICE_NS}" how started="${SECONDS}" began since
  log "Verify locks behind a Kubernetes Service whose pod is replaced"
  service_up service_server
  echo "a server behind a Service, and three clients: TIME $((SECONDS - started))s"
  service_locks_held
  kc exec lock-client-0 -- sh -c ': > /tmp/busy
    setsid sh -c "while test -e /tmp/busy; do python3 /ci/nlm-locks.py try /mnt/lock/busy 200; sleep 0.1; done; : > /tmp/idle" >/dev/null 2>&1 &'
  for how in delete kill; do
    if [ "${how}" = kill ]; then
      # The loop's last call may hang since the restart before (docs/clients.md:
      # the NFS connection), until the network outside the node refuses the
      # connection (78 s, measured in a VM) or the client's kernel gives it
      # up: 131 s after its first SYN, which it sends again at 1, 2, 3, 4,
      # 5, 7, 11, 19, 35 and 67 s (net/ipv4/tcp_timer.c, `tcp_write_timeout`:
      # tcp_syn_retries 6 and tcp_syn_linear_timeouts 4; the 180 s of
      # timeo=600,retrans=2 do not shorten it, net/sunrpc/xprtsock.c,
      # `xs_tcp_set_socket_timeouts`; v7.0). The connection after that finds
      # the new pod.
      kc exec lock-client-0 -- sh -c 'rm /tmp/busy
        for i in $(seq 420); do test -e /tmp/idle && exit 0; sleep 0.5; done
        echo "FAILURE: lock-client-0 has a file call hanging for 210 s" >&2; exit 1'
      locks_said "$(service_locks_in 0 try /mnt/lock/busy 60)" OK 15 "0's last lock call before the kill"
    fi
    began="${SECONDS}"
    since="$(date +%s)"
    service_pod_replaced "$(kc get pods -l app=arcticwolf -o jsonpath='{.items[0].metadata.name}')" "${how}"
    service_locks_kept "${how}" "${since}"
    echo "a ${how}: TIME $((SECONDS - began))s"
  done
  service_gone
  echo "locks are kept behind a Service whose pod is replaced: TIME $((SECONDS - started))s"
}

# The manifests of deploy/k8s/service, for this run: the shipped files with
# this run's namespace and image, never pulled, an [admin] table after the
# configuration's last, and the server at debug.
secret_manifest() {
  local dir rc=0
  dir="$(mktemp -d)"
  cp -R "${REPO_ROOT}/deploy/k8s/service" "${dir}/service"
  printf '\n[admin]\nenabled = true\nsocket_path = "%s"\n' "${ADMIN_SOCKET}" >>"${dir}/service/config.toml"
  printf '%s\n' 'resources: [service]' "namespace: ${SERVICE_NS}" \
    "images: [{name: '${PUBLISHED_IMAGE%:*}', newName: '${IMAGE%:*}', newTag: '${IMAGE##*:}'}]" \
    'patches:' '- patch: |' \
    '    apiVersion: apps/v1' '    kind: Deployment' '    metadata: {name: arcticwolf}' \
    '    spec:' '      template:' '        spec:' \
    '          initContainers: [{name: config, imagePullPolicy: Never}]' \
    '          containers:' \
    '          - {name: arcticwolf, imagePullPolicy: Never, env: [{name: RUST_LOG, value: debug}]}' \
    '          - {name: linger, imagePullPolicy: Never}' >"${dir}/kustomization.yaml"
  kc_cluster kustomize "${dir}" || rc=$?
  rm -rf "${dir}"
  return "${rc}"
}

# secret_manifest, applied; <option>... are `kubectl apply`'s.
secret_server() {
  local rendered
  rendered="$(secret_manifest)"
  rendered_names_built_image "${rendered}"
  kc apply "$@" -f - <<<"${rendered}"
}

# The state Secret's `data`, as JSON with its keys in order.
state_data() {
  kc get secret arcticwolf-state -o json |
    python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin).get("data", {}), sort_keys=True))'
}

# That the Secret holds what docs/clients.md says ("With `state_secret`"):
# the number, a holder that is `held`, <clients> records, and nothing else.
state_keys_are() {
  python3 -c '
import base64, json, re, sys
data, clients = json.loads(sys.argv[1]), int(sys.argv[2])
holder = base64.b64decode(data.get("holder", "")).decode()
records = [key for key in data if re.fullmatch("client-[0-9a-f]{32}", key)]
shown = holder.rsplit(" ", 1)[0]
print("the state Secret: %s; holder: %s" % (" ".join(sorted(data)), shown))
if set(data) != {"state", "holder", *records} or shown != "held" or len(records) != clients:
    sys.exit("FAILURE: not the keys state, holder (held) and %d records" % clients)
' "$1" "$2"
}

# What the server's account may ask of the API: <yes|no> <verb> <what>, by
# the API's own word.
account_may() {
  local expected="$1" said
  shift
  said="$(kc auth can-i "$@" --as="system:serviceaccount:${NS}:arcticwolf" 2>/dev/null)" || true
  echo "the server's account may $*: ${said:-no answer}"
  if [ "${said}" != "${expected}" ]; then
    echo "FAILURE: expected ${expected} (deploy/k8s/service/server.yaml, the Role)" >&2
    exit 1
  fi
}

# Waits, <seconds> at most, until the server's locks are frozen (1) or not
# (0), by its own count.
locks_frozen() {
  local began="${SECONDS}"
  until [ "$(server_locks nlm_locks frozen)" = "$1" ]; do
    if [ $((SECONDS - began)) -ge "$2" ]; then
      echo "FAILURE: the server does not count its locks frozen=$1 after $2 s" >&2
      exit 1
    fi
    sleep 1
  done
  echo "the server's locks: frozen=$1 after $((SECONDS - began)) s"
}

# That the cluster has the Service of deploy/k8s/service/server.yaml, by the
# field that decides what a client meets while the server is away: it leads
# to a pod that is not Ready, too.
service_as_shipped() {
  local said
  said="$(kc get service arcticwolf -o jsonpath='{.spec.publishNotReadyAddresses}')"
  if [ "${said}" != true ]; then
    echo "FAILURE: the Service has publishNotReadyAddresses ${said:-not set}, not true: it is not the one of deploy/k8s/service/server.yaml" >&2
    exit 1
  fi
  echo "the Service is the shipped one: publishNotReadyAddresses ${said}"
}

# What deploy/k8s/service repeats of deploy/k8s/deployment.yaml is the same:
# both servers run now, and are compared as the cluster has them.
manifests_agree() {
  local ns shown=()
  for ns in "${SERVICE_NS%-svc}" "${SERVICE_NS}"; do
    shown+=("$(kc_cluster -n "${ns}" get deployment arcticwolf -o json | python3 -c '
import json, sys
pod = json.load(sys.stdin)["spec"]["template"]["spec"]
server = next(c for c in pod["containers"] if c["name"] == "arcticwolf")
print("terminationGracePeriodSeconds", pod["terminationGracePeriodSeconds"])
for key in "startupProbe", "readinessProbe", "livenessProbe", "securityContext", "resources":
    print(key, json.dumps(server[key], sort_keys=True))'
      kc_cluster -n "${ns}" exec deploy/arcticwolf -c arcticwolf -- grep -v '^#' /etc/arcticwolf/probe.sh)")
  done
  if ! diff <(echo "${shown[0]}") <(echo "${shown[1]}"); then
    echo "FAILURE: deploy/k8s/deployment.yaml (<) and deploy/k8s/service (>) differ in what they have in common" >&2
    exit 1
  fi
  echo "both manifests have the same probes, grace period, security context and resources"
}

# The manifests of deploy/k8s/service, as they are shipped, against the
# cluster's own API (docs/container.md, "Behind a Kubernetes Service"): the
# state in a Secret made empty.
# - The server starts on it and grants locks, and the Secret then holds the
#   keys docs/clients.md names. The server's account may read and replace
#   that one object, and nothing else.
# - The manifests applied again, client-side and server-side, leave the
#   Secret's data as it was, and the pod too.
# - The Role taken from the account for a while: the API answers 403, which
#   freezes the locks as an API that is away does (src/fsal/state/
#   kubernetes.rs, `watch`: no read shows the server to be the holder for
#   15 s). Meanwhile a lock call waits; the next apply gives the Role back,
#   and nothing is lost. The k3s API itself is not stopped: this script
#   needs it.
# - A lock is kept when the pod is deleted: the Secret is given back, and
#   the next server does not wait. And when the server is killed (SIGKILL)
#   and started again in its pod: the next one waits 20 s before it serves
#   (`WAIT`, src/fsal/state/kubernetes.rs), then come the notices and the
#   grace period, 45 s at most, so the 90 s given to the lock call begin
#   once the pod is Ready again.
# Not here: a second server on the same Secret (the unit tests of
# src/fsal/state/kubernetes have it, on an API of their own), and a client
# that makes lock calls all through a restart (verify_locks_behind_service).
verify_state_secret() {
  local NS="${SERVICE_NS}" started="${SECONDS}" began since ip pod uid pid data how
  log "Verify the state in a Kubernetes Secret, by the manifests of deploy/k8s/service"
  service_up secret_server
  service_as_shipped
  echo "a server with its state in a Secret, and three clients: TIME $((SECONDS - started))s"
  # That address, the ClusterIP: a client in a pod would take the Service's
  # DNS name as well, one on a node not (deploy/k8s/service/config.toml).
  ip="$(kc get service arcticwolf -o jsonpath='{.spec.clusterIP}')"
  if ! kc logs deploy/arcticwolf | grep -F "Locks: on, Kubernetes Secret ${NS}/arcticwolf-state" |
    grep -F "told of a restart as ${ip};"; then
    echo "FAILURE: the server does not say that its state is in the Secret and that it names ${ip} to its clients" >&2
    exit 1
  fi
  manifests_agree
  service_locks_held
  data="$(state_data)"
  state_keys_are "${data}" 3

  account_may yes get secret/arcticwolf-state
  account_may yes update secret/arcticwolf-state
  account_may no patch secret/arcticwolf-state
  account_may no delete secret/arcticwolf-state
  account_may no get secret/arcticwolf-handle-key
  # By name too: a `list` of resourceNames is allowed for that name alone.
  account_may no list secret/arcticwolf-state
  account_may no watch secret/arcticwolf-state
  account_may no list secrets
  account_may no create secrets
  account_may no get configmaps
  account_may no get pods

  began="${SECONDS}"
  pod="$(kc get pods -l app=arcticwolf -o jsonpath='{.items[*].metadata.name}')"
  kc delete rolebinding arcticwolf-state
  locks_frozen 1 40
  locks_said "$(service_locks_in 2 try /mnt/lock/busy 3)" still 4 "a lock call while the server may not read its Secret"
  for how in --server-side=false --server-side; do
    secret_server "${how}"
    if [ "$(state_data)" != "${data}" ]; then
      state_data | python3 -c 'import json, sys; print("left:", *json.load(sys.stdin))' >&2
      echo "FAILURE: kubectl apply ${how} of the same manifests changed the server's state" >&2
      exit 1
    fi
    locks_frozen 0 20
  done
  locks_said "$(service_locks_in 2 try /mnt/lock/busy 30)" OK 15 "a lock call once it may again"
  if [ "$(kc get pods -l app=arcticwolf -o jsonpath='{.items[*].metadata.name}')" != "${pod}" ]; then
    echo "FAILURE: the same manifests applied again replaced the pod ${pod}" >&2
    exit 1
  fi
  echo "the state is left alone by a second apply: TIME $((SECONDS - began))s"

  began="${SECONDS}"
  since="$(date +%s)"
  service_pod_replaced "${pod}" delete
  service_locks_kept delete "${since}"
  if kc logs deploy/arcticwolf | grep -F 'did not give the state back'; then
    echo "FAILURE: a server that was stopped cleanly did not give its state back" >&2
    exit 1
  fi
  echo "a delete: TIME $((SECONDS - began))s"

  began="${SECONDS}"
  since="$(date +%s)"
  pod="$(kc get pods -l app=arcticwolf -o jsonpath='{.items[0].metadata.name}')"
  uid="$(kc get pod "${pod}" -o jsonpath='{.metadata.uid}')"
  for pid in $(pgrep -x arcticwolf); do
    sudo grep -qE "${uid//-/[-_]}" "/proc/${pid}/cgroup" && sudo kill -KILL "${pid}"
  done
  for _ in $(seq 120); do
    [ "$(kc get pod "${pod}" -o jsonpath='{range .status.containerStatuses[?(@.name=="arcticwolf")]}{.restartCount} {.ready}{end}')" = "1 true" ] && break
    sleep 1
  done
  echo "the server killed, and Ready again in the same pod after $((SECONDS - began)) s"
  if ! kc logs "${pod}" | grep -F 'did not give the state back'; then
    echo "FAILURE: the server after a killed one does not say that it waits 20 s" >&2
    exit 1
  fi
  service_locks_kept kill "${since}"
  state_keys_are "$(state_data)" 3
  echo "a kill: TIME $((SECONDS - began))s"
  service_gone
  echo "locks are kept by a state in a Secret: TIME $((SECONDS - started))s"
}

# The client image is built here instead of pulled: its recipe is in this
# repository, so it cannot go missing or change underneath CI. Each suite
# asks for it; after the first, docker's cache answers.
build_client() {
  log "Build the nfstest client image"
  local start="${SECONDS}"
  docker build -t "${NFSTEST_CLIENT_IMAGE}" "${REPO_ROOT}/nfstest/client" || return
  echo "TIME client image: $((SECONDS - start))s"
}

# How long each suite may take, in minutes, before it is stopped and its
# run is BROKEN. Measured in the Linux 6.8 and 7.0 VMs (4 CPUs) at most:
# nfstest_posix 51 s, cthon04 15 s, pjdfstest 179 s. A suite mounts hard,
# so one that the server stops answering would wait for ever; these give a
# runner several times slower room, and add up (55) to well under the CI
# job's own limit (.github/workflows/nfstest-factory.yml), so that a
# suite's timeout is reported as its own.
POSIX_MINUTES="${NFSTEST_POSIX_MINUTES:-15}"
CTHON04_MINUTES="${NFSTEST_CTHON04_MINUTES:-10}"
PJDFSTEST_MINUTES="${NFSTEST_PJDFSTEST_MINUTES:-30}"

# Run <command> in the client image, stopped after <minutes>, and hold its
# log to <known>, the suite's known-failures list
# (ci/known-failures-check.py, given the rest of the arguments). The
# suite's own exit status says nothing: it is non-zero on any failure.
# What decides is the comparison with the failures already known, which
# also fails a log that does not show a whole run; a suite stopped by its
# time limit says so in its log (`SUITE TIMED OUT`), which the checker
# reads as BROKEN. The image's entrypoint is `sh -c`: the command is one
# argument. SUITE_IMAGE names another image than the client's,
# SUITE_RESULTS a host directory the container sees as /results, and
# SUITE_NETWORK the container's network (default: host's).
run_suite() {
  local suite="$1" known="$2" minutes="$3" command="$4" out rc=0 status
  local start="${SECONDS}" name="arcticwolf-suite-${suite//_/-}-$$"
  local image="${SUITE_IMAGE:-${NFSTEST_CLIENT_IMAGE}}" volumes=()
  [ -z "${SUITE_RESULTS:-}" ] || volumes=(--volume "${SUITE_RESULTS}:/results")
  shift 4
  out="$(mktemp)"
  # --sig-proxy=false: timeout(1)'s SIGTERM ends the docker client, which
  # would otherwise pass it on to the container's shell, which ignores it,
  # and wait for the suite to end; the container is then killed by name.
  # --foreground: timeout stays in this process group, so that a Ctrl-C
  # reaches it and the docker client, and this script's EXIT trap then
  # kills the container (kill_suites).
  { timeout --foreground --kill-after=30s "${minutes}m" docker run --sig-proxy=false \
      --name "${name}" --network "${SUITE_NETWORK:-host}" --privileged --rm \
      "${volumes[@]}" "${image}" "${command}"
    echo "$?" >"${out}.status"
  } 2>&1 | tee "${out}" || true
  status="$(cat "${out}.status")"
  rm -f "${out}.status"
  # timeout(1) answers 124 at its limit and 137 when it had to KILL; a
  # Ctrl-C that it passed on can end the same way.
  if [ "${status}" = 124 ] || [ "${status}" = 137 ]; then
    echo "SUITE TIMED OUT (its limit is ${minutes} min) or was stopped: exit status ${status} (ci/nfstest.sh)" |
      tee -a "${out}"
  fi
  if [ -n "$(docker ps -q --filter "name=^${name}\$")" ]; then
    docker kill "${name}" >/dev/null ||
      echo "FAILURE: could not kill the suite container ${name}" >&2
  fi
  echo "TIME ${suite}: $((SECONDS - start))s"

  log "Compare with ${known#"${REPO_ROOT}/"}"
  "${REPO_ROOT}/ci/known-failures-check.py" "${suite}" "${out}" "${known}" "$@" || rc=$?
  rm -f "${out}"
  return "${rc}"
}

# Kill the suite containers still running whose names match <pattern>
# (default: those run_suite started from this script, named
# arcticwolf-suite-<suite>-<its pid>). The EXIT traps call it before the
# namespace goes: a container left on a hard mount whose server is gone
# can no longer be killed.
kill_suites() {
  local pattern="${1:-arcticwolf-suite-.*-$$}" name
  for name in $(docker ps --format '{{.Names}}' | grep -E "^${pattern}\$"); do
    echo "Kill the suite container ${name}"
    docker kill "${name}" >/dev/null ||
      echo "FAILURE: could not kill the suite container ${name}" >&2
  done
}

# The command, for the client container, that mounts /data as the other
# clients here do, runs <command> in a directory <dir> of its own there,
# then takes the directory and the mount away. Its output is the log.
on_data() {
  local dir="$1" command="$2"
  printf '%s' "mkdir -p /mnt/suite \
    && mount -t nfs -o nfsvers=3,tcp,nolock localhost:/data /mnt/suite \
    && mkdir -p /mnt/suite/${dir} && cd /mnt/suite/${dir} \
    && { ${command}; cd /; rm -rf /mnt/suite/${dir}; umount /mnt/suite; }"
}

cmd_posix() {
  build_client || return 1
  log "Run NFS POSIX tests (${NFSTEST_CASES}) against /data"
  # A run of some test cases only is not held to the list's floor.
  local subset=()
  [ "${NFSTEST_CASES}" = all ] || subset=(--subset)
  run_suite nfstest_posix "${REPO_ROOT}/ci/nfstest-posix.known-failures" "${POSIX_MINUTES}" \
    "nfstest_posix -s localhost --export=/data --nfsversion=3 \
      -o nolock --runtest=${NFSTEST_CASES}" "${subset[@]}"
}

# The checker that judges the suites' runs, held to its own tests first
# (ci/known-failures-tests/run.py), by the same python; then the client
# image's clone script, nfstest/client/fetch.sh (ci/fetch-tests/run.py),
# the probes' check (ci/probes-tests/run.py), and the release workflow's
# script, ci/release.sh (ci/release-tests/run.py).
cmd_selftest() {
  log "Test the known-failures checker"
  "${REPO_ROOT}/ci/known-failures-tests/run.py" || return
  log "Test the client image's clone script"
  "${REPO_ROOT}/ci/fetch-tests/run.py" || return
  probes_selftest || return
  log "Test the release script"
  "${REPO_ROOT}/ci/release-tests/run.py"
}

# Connectathon basic, general, special and lock, one result per program
# (nfstest/client/cthon04-run.sh). The lock tests' locks are the server's:
# the client mounts without nolock, so it runs on docker's bridge, with a
# network namespace, an rpcbind and an rpc.statd of its own (this host's
# port 111 is the server's), and mounts the node's address.
cmd_cthon04() {
  build_client || return 1
  log "Run cthon04 basic, general, special and lock against /data, without nolock"
  local ip
  ip="$(node_ip)"
  SUITE_NETWORK=bridge run_suite cthon04 "${REPO_ROOT}/ci/cthon04.known-failures" \
    "${CTHON04_MINUTES}" \
    "rpcbind -w && rpc.statd && mkdir -p /mnt/suite \
      && mount -t nfs -o nfsvers=3,tcp ${ip}:/data /mnt/suite \
      && grep ' /mnt/suite .*local_lock=none' /proc/mounts \
      && mkdir -p /mnt/suite/cthon04.run && cd /mnt/suite/cthon04.run \
      && { cthon04-run.sh /mnt/suite/cthon04.run lock; cd /; rm -rf /mnt/suite/cthon04.run; \
           umount /mnt/suite; }"
}

# pjdfstest, as root on the client, every test file: one result per
# assertion. /data does not squash root, and the tests act as 65534, 65533
# and 65532 too.
cmd_pjdfstest() {
  build_client || return 1
  log "Run pjdfstest against /data"
  run_suite pjdfstest "${REPO_ROOT}/ci/pjdfstest.known-failures" "${PJDFSTEST_MINUTES}" \
    "$(on_data pjdfstest.run "prove -rv /opt/pjdfstest/tests")"
}

# xfstests ------------------------------------------------------------------
#
# xfstests' auto group against NFSv3 mounts of /data (TEST_DEV) and
# /scratch (SCRATCH_DEV), held to ci/xfstests.known-failures. It takes
# most of an hour, so it is not part of `all` (the per-pull-request run):
# .github/workflows/xfstests-nightly.yml runs it every night, and
# `make xfstests` on a Linux host with k3s (ci/verify.sh xfstests).
#
#   xfstests-deploy   the server, with /data and /scratch on filesystems
#                     of their own (xfstests_fs_up, xfstests_manifest)
#   xfstests          the run (XFSTESTS_TESTS="generic/001 ..." runs those
#                     tests only, not held to the list's floor)
#   xfstests-logs     the server's and the kernel's log, into the results
#   xfstests-cleanup  cleanup, and the filesystems taken away
#   xfstests-all      all of the above, as `all` does for the other suites
#
# The results (./check's own results directory, check.out, the logs) are
# left in ${XFSTESTS_DIR}/results for whoever ran it: the workflow uploads
# them. The client image is left in docker, as the nfstest client is.

XFSTESTS_IMAGE="${XFSTESTS_IMAGE:-arcticwolf-xfstests:client}"
XFSTESTS_DIR="${XFSTESTS_DIR:-/var/tmp/arcticwolf-xfstests}"
XFSTESTS_TESTS="${XFSTESTS_TESTS:-}"
# Each of /data and /scratch: an ext4 filesystem in a sparse file of this
# size. Two tests want more free space on TEST_DEV and do not run (the list
# names them).
XFSTESTS_FS_SIZE="${XFSTESTS_FS_SIZE:-3G}"
# A test still running after this is killed (nfstest/client/xfstests-run.sh)
# and the run is BROKEN; the longest one measured took 416 s (generic/438,
# from 186 s to 416 s in four alike runs).
XFSTESTS_TEST_SECONDS="${XFSTESTS_TEST_SECONDS:-1200}"
# The whole run, after which it is stopped and BROKEN: measured 39 to 55
# minutes in the Linux 6.8 and 7.0 VMs (4 CPUs); room for a runner twice
# as slow.
XFSTESTS_MINUTES="${NFSTEST_XFSTESTS_MINUTES:-120}"
# Tests left out of the run (./check -e), each with its reason. They are
# not in the log, and not in ci/xfstests.known-failures.
XFSTESTS_EXCLUDE=(
  # Its helper (aio-dio-write-verify) writes up to the client's available
  # memory at once: OOM-killed on an 8 GB client (2 of 2 runs), passed on
  # 11 GB, so its verdict is the machine's size; and it writes about
  # 200 GiB a run.
  generic/551
  # It takes the machine's CPUs offline and online in a loop under fsstress
  # (the client container is privileged, so they are the host's CPUs): a
  # test of the client's kernel, not of the server, and on 2026-12-07 a
  # Linux 7.0 VM stopped answering 20 s into it and had to be restarted.
  generic/650
)

build_xfstests() {
  build_client || return
  log "Build the xfstests client image"
  local start="${SECONDS}"
  docker build -t "${XFSTESTS_IMAGE}" --build-arg BASE="${NFSTEST_CLIENT_IMAGE}" \
    -f "${REPO_ROOT}/nfstest/client/xfstests.Dockerfile" "${REPO_ROOT}/nfstest/client" || return
  echo "TIME xfstests image: $((SECONDS - start))s"
}

# /data and /scratch for the server: each an ext4 filesystem on a loop
# device, mounted on ${XFSTESTS_DIR}/exp/<name>, made afresh.
xfstests_fs_up() {
  local name need avail
  need=$(( 2 * $(numfmt --from=iec "${XFSTESTS_FS_SIZE}") ))
  sudo mkdir -p "${XFSTESTS_DIR}/img"
  avail=$(( $(df --output=avail -k "${XFSTESTS_DIR}/img" | tail -n 1) * 1024 ))
  if [ "${avail}" -lt "${need}" ]; then
    echo "FAILURE: ${XFSTESTS_DIR} has $(numfmt --to=iec "${avail}") free;" \
      "the two filesystems may take $(numfmt --to=iec "${need}")" >&2
    return 1
  fi
  for name in data scratch; do
    sudo mkdir -p "${XFSTESTS_DIR}/exp/${name}"
    sudo rm -f "${XFSTESTS_DIR}/img/${name}.img"
    sudo truncate -s "${XFSTESTS_FS_SIZE}" "${XFSTESTS_DIR}/img/${name}.img"
    sudo mkfs.ext4 -q -F "${XFSTESTS_DIR}/img/${name}.img"
    sudo mount -o loop,discard "${XFSTESTS_DIR}/img/${name}.img" "${XFSTESTS_DIR}/exp/${name}"
  done
  findmnt -T "${XFSTESTS_DIR}/exp/data"
  findmnt -T "${XFSTESTS_DIR}/exp/scratch"
}

xfstests_fs_down() {
  local name
  for name in data scratch; do
    if mountpoint -q "${XFSTESTS_DIR}/exp/${name}"; then
      sudo umount "${XFSTESTS_DIR}/exp/${name}"
    fi
    sudo rm -f "${XFSTESTS_DIR}/img/${name}.img"
    [ ! -d "${XFSTESTS_DIR}/exp/${name}" ] || sudo rmdir "${XFSTESTS_DIR}/exp/${name}"
  done
  for name in exp img; do
    [ ! -d "${XFSTESTS_DIR}/${name}" ] || sudo rmdir "${XFSTESTS_DIR}/${name}"
  done
  if sudo losetup -a | grep -F "${XFSTESTS_DIR}/img/"; then
    echo "FAILURE: loop devices of ${XFSTESTS_DIR}/img are left" >&2
    return 1
  fi
}

xfstests_manifest() {
  render_manifest |
    "${REPO_ROOT}/ci/xfstests-manifest.py" "${XFSTESTS_DIR}/exp/data" "${XFSTESTS_DIR}/exp/scratch"
}

cmd_xfstests_deploy() {
  xfstests_fs_up
  cmd_deploy xfstests_manifest
}

cmd_xfstests() {
  build_xfstests || return 1
  local results="${XFSTESTS_DIR}/results" which subset=()
  sudo rm -rf "${results}"
  sudo mkdir -p "${results}"
  sudo chown "$(id -u):$(id -g)" "${results}"
  date -u '+%F %T UTC' >"${results}/started"
  if [ -n "${XFSTESTS_TESTS}" ]; then
    which="${XFSTESTS_TESTS}"
    subset=(--subset)
  else
    which="-g auto"
  fi
  # ./check takes its options before the tests it is given.
  if [ "${#XFSTESTS_EXCLUDE[@]}" -gt 0 ]; then
    which="-e $(IFS=,; echo "${XFSTESTS_EXCLUDE[*]}") ${which}"
  fi
  log "Run xfstests (${which}) against /data and /scratch"
  SUITE_IMAGE="${XFSTESTS_IMAGE}" SUITE_RESULTS="${results}" \
    run_suite xfstests "${REPO_ROOT}/ci/xfstests.known-failures" "${XFSTESTS_MINUTES}" \
    "xfstests-run.sh /results ${XFSTESTS_TEST_SECONDS} ${which}" "${subset[@]}"
}

cmd_xfstests_logs() {
  local results="${XFSTESTS_DIR}/results"
  cmd_logs
  sudo mkdir -p "${results}"
  sudo chown -R "$(id -u):$(id -g)" "${results}"
  kc logs deploy/arcticwolf --all-containers >"${results}/server.log" 2>&1 || true
  kc logs deploy/arcticwolf --all-containers --previous >"${results}/server-previous.log" 2>/dev/null ||
    rm -f "${results}/server-previous.log"
  if [ -s "${results}/started" ]; then
    sudo journalctl -k --no-pager --since "$(cat "${results}/started")" >"${results}/kernel.log" 2>&1 ||
      sudo dmesg >"${results}/kernel.log" 2>&1 || true
  fi
  # ./check leaves links to files of the run that are gone; an upload of
  # the directory fails on them.
  find "${results}" -xtype l -delete
  echo "xfstests results: ${results} ($(du -sh "${results}" | cut -f1))"
}

cmd_xfstests_cleanup() {
  # A run in another process (a workflow step) named its container with
  # its own pid.
  kill_suites 'arcticwolf-suite-xfstests-[0-9]+'
  cmd_cleanup
  xfstests_fs_down
}

cmd_xfstests_all() {
  cmd_selftest
  cmd_setup
  cmd_xfstests_cleanup
  trap 'kill_suites; cmd_xfstests_logs; cmd_xfstests_cleanup' EXIT
  cmd_xfstests_deploy
  cmd_xfstests
}

cmd_logs() {
  log "Pod status"
  kc get pods -l app=arcticwolf -o wide || true
  log "Pod logs"
  kc logs -l app=arcticwolf --tail=200 || true
  service_logs
}

cmd_cleanup() {
  log "Cleanup"
  service_gone
  lock_checks_gone
  sudo umount /mnt/nfs_data 2>/dev/null || true
  sudo umount /mnt/nfs_data2 2>/dev/null || true
  sudo umount /mnt/nfs_data3 2>/dev/null || true
  sudo umount /mnt/nfs_data4 2>/dev/null || true
  sudo umount /mnt/nfs_data5 2>/dev/null || true
  sudo umount /mnt/nfs_backup 2>/dev/null || true
  sudo umount /mnt/nfs_scratch 2>/dev/null || true
  sudo umount /mnt/nfs_append 2>/dev/null || true
  sudo rmdir /mnt/nfs_append 2>/dev/null || true
  sudo umount /mnt/nfs_rm 2>/dev/null || true
  sudo rmdir /mnt/nfs_rm 2>/dev/null || true
  sudo umount /mnt/nfs_mk 2>/dev/null || true
  sudo rmdir /mnt/nfs_mk 2>/dev/null || true
  sudo umount /mnt/nfs_ch 2>/dev/null || true
  sudo rmdir /mnt/nfs_ch 2>/dev/null || true
  sudo umount /mnt/nfs_relay 2>/dev/null || true
  sudo rmdir /mnt/nfs_relay 2>/dev/null || true
  sudo pkill -f 'reply-rela[y].py' 2>/dev/null || true
  rm -f "${PROBE_STOPS_FILE}"
  # Only this run's namespace goes, PVC included; anything deployed from
  # the manifest elsewhere on the cluster is not ours to touch.
  kc_cluster delete namespace "${NS}" --ignore-not-found --wait --timeout=120s || true
  # The image cmd_deploy loaded goes too, now that no pod runs it. Left
  # there, the next load takes its name and it stays without one: a host
  # that runs this again and again (a developer's VM) fills with them
  # until the kubelet collects images, and that takes the pause image
  # with them, which the next pod then has to pull.
  sudo k3s crictl rmi "${IMAGE}" >/dev/null 2>&1 || true
}

cmd_all() {
  cmd_selftest
  cmd_setup
  # Start from a clean slate so reruns in a long-lived VM don't reuse
  # the previous run's PVC contents or pod.
  cmd_cleanup
  trap 'kill_suites; cmd_logs; cmd_cleanup' EXIT
  cmd_deploy
  cmd_verify
  # Every suite runs, whichever failed before it, so that one run gives
  # every verdict; the run fails if any did.
  local rc=0 suite
  for suite in posix cthon04 pjdfstest; do
    "cmd_${suite}" || rc=1
  done
  # Again, under the suites' load: the step CI runs after them.
  cmd_probes || rc=1
  return "${rc}"
}

case "${1:-}" in
  selftest|setup|deploy|verify|posix|cthon04|pjdfstest|probes|logs|cleanup|all) "cmd_$1" ;;
  xfstests-deploy|xfstests|xfstests-logs|xfstests-cleanup|xfstests-all) "cmd_${1//-/_}" ;;
  *)
    echo "usage: $0 <selftest|setup|deploy|verify|posix|cthon04|pjdfstest|probes|logs|cleanup|all>" >&2
    echo "       $0 <xfstests-deploy|xfstests|xfstests-logs|xfstests-cleanup|xfstests-all>" >&2
    exit 2
    ;;
esac
