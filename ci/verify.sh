#!/usr/bin/env bash
# Run what CI runs and print one verdict line per stage.
#
# Usage: ci/verify.sh [lint|test|nfstest|xfstests ...]
#        (default: lint test nfstest; xfstests, most of an hour, is asked
#        for by name: `make xfstests`)
#
# Each stage's output goes to a log file, not to the terminal: only the
# verdict, and the tail of the log of a stage that failed, are printed.
# The first failure stops the run.
#
# Several runs can go side by side, one per worktree for instance: each
# gets its own log directory, and the nfstest and xfstests stages, which
# own state the whole host shares, are taken in turns.
#
# The nfstest and xfstests stages need a Linux host with docker,
# passwordless sudo and k3s. It refuses to run without k3s rather than install it for you; use
# `ci/nfstest.sh setup` on a CI runner or a disposable VM to get one.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="${VERIFY_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/arcticwolf-verify.XXXXXX")}"
# What the nfstest stage shares with every other run on the host: the k3s
# namespace, the mount points, ports 111 and 2049, and the image tag.
LOCK_FILE="${VERIFY_LOCK_FILE:-/tmp/arcticwolf-nfstest.lock}"
TAIL_LINES="${VERIFY_TAIL_LINES:-40}"
IMAGE_REPO="${VERIFY_IMAGE_REPO:-local}"
IMAGE_TAG="${VERIFY_IMAGE_TAG:-verify}"

stage_lint() { make -C "${REPO_ROOT}" lint; }
stage_test() { make -C "${REPO_ROOT}" test; }
stage_nfstest() { on_cluster all; }
# Not among the default stages: most of an hour (ci/nfstest.sh, xfstests).
stage_xfstests() { on_cluster xfstests-all; }
# The server's image built, and `ci/nfstest.sh <command>` run against it.
on_cluster() {
  if ! command -v k3s >/dev/null 2>&1; then
    echo "k3s is not installed on this host."
    echo "Run 'ci/nfstest.sh setup' once on a CI runner or a disposable VM."
    return 1
  fi
  local image="${IMAGE_REPO}/arcticwolf:${IMAGE_TAG}" rc=0
  make -C "${REPO_ROOT}" image IMAGE_REPO="${IMAGE_REPO}" IMAGE_TAG="${IMAGE_TAG}" &&
    IMAGE="${image}" "${REPO_ROOT}/ci/nfstest.sh" "$1" || rc=$?
  # Every build leaves a multi-gigabyte image in docker and in k3s; a few
  # of them put the node under disk pressure and the next pod stays Pending.
  sudo k3s ctr images rm "docker.io/${image}" >/dev/null 2>&1 || true
  docker rmi "${image}" >/dev/null 2>&1 || true
  return "${rc}"
}

# What each client suite the nfstest stage ran took, and its verdict, from
# the stage's log: the lines ci/known-failures-check.py prints (each
# REGRESSION, FIXED, NOT RUN and BROKEN, and the summary), and those of its
# own tests; and the probes' verdicts (ci/probes-check.py) and their
# tests'. On a failure they would otherwise be lost above the tail of
# the log, which is the server's.
suites() {
  sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "$1" |
    grep -E '^((nfstest_posix|cthon04|pjdfstest|xfstests): [0-9]+ (results|selected)|TIME |XFSTESTS WATCHDOG |(REGRESSION|FIXED) x[0-9]+: |NOT RUN: |BROKEN: |BAD  |known-failures-tests: |fetch-tests: |probes-tests: |probes: [0-9]+ failure event|release-tests: )' |
    sed 's/^/      /' || true
}

if [ "$#" -eq 0 ]; then
  set -- lint test nfstest
fi
for stage in "$@"; do
  case "${stage}" in
    lint|test|nfstest|xfstests) ;;
    *)
      echo "usage: $0 [lint|test|nfstest|xfstests ...]" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${LOG_DIR}"
for stage in "$@"; do
  log="${LOG_DIR}/${stage}.log"
  if { [ "${stage}" = nfstest ] || [ "${stage}" = xfstests ]; } && command -v flock >/dev/null 2>&1; then
    : >>"${LOCK_FILE}"
    exec 9<"${LOCK_FILE}"
    if ! flock -n 9; then
      printf "WAIT  %-8s  another run has the test cluster\n" "${stage}"
      flock 9
    fi
  fi
  start="${SECONDS}"
  # The lock stays with this shell: the stage's own processes do not get
  # the descriptor, so nothing they leave behind can keep it held.
  if "stage_${stage}" >"${log}" 2>&1 9<&-; then
    printf 'PASS  %-8s %4ss\n' "${stage}" "$((SECONDS - start))"
    suites "${log}"
  else
    printf 'FAIL  %-8s %4ss  log: %s\n' "${stage}" "$((SECONDS - start))" "${log}"
    suites "${log}"
    echo "----- last ${TAIL_LINES} lines -----"
    # Earthly colours its output; strip the escapes so the tail is readable.
    sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "${log}" | tail -n "${TAIL_LINES}"
    exit 1
  fi
  if [ "${stage}" = nfstest ] || [ "${stage}" = xfstests ]; then
    exec 9<&-
  fi
done
echo "VERDICT: pass ($*)  logs: ${LOG_DIR}"
