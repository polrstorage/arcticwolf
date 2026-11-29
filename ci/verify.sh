#!/usr/bin/env bash
# Run what CI runs and print one verdict line per stage.
#
# Usage: ci/verify.sh [lint|test|nfstest ...]    (default: all three)
#
# Each stage's output goes to a log file, not to the terminal: only the
# verdict, and the tail of the log of a stage that failed, are printed.
# The first failure stops the run.
#
# The nfstest stage needs a Linux host with docker, passwordless sudo and
# k3s. It refuses to run without k3s rather than install it for you; use
# `ci/nfstest.sh setup` on a CI runner or a disposable VM to get one.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="${VERIFY_LOG_DIR:-${TMPDIR:-/tmp}/arcticwolf-verify}"
TAIL_LINES="${VERIFY_TAIL_LINES:-40}"
IMAGE_REPO="${VERIFY_IMAGE_REPO:-local}"
IMAGE_TAG="${VERIFY_IMAGE_TAG:-verify}"

stage_lint() { make -C "${REPO_ROOT}" lint; }
stage_test() { make -C "${REPO_ROOT}" test; }
stage_nfstest() {
  if ! command -v k3s >/dev/null 2>&1; then
    echo "k3s is not installed on this host."
    echo "Run 'ci/nfstest.sh setup' once on a CI runner or a disposable VM."
    return 1
  fi
  local image="${IMAGE_REPO}/arcticwolf:${IMAGE_TAG}" rc=0
  make -C "${REPO_ROOT}" image IMAGE_REPO="${IMAGE_REPO}" IMAGE_TAG="${IMAGE_TAG}" &&
    IMAGE="${image}" "${REPO_ROOT}/ci/nfstest.sh" all || rc=$?
  # Every build leaves a multi-gigabyte image in docker and in k3s; a few
  # of them put the node under disk pressure and the next pod stays Pending.
  sudo k3s ctr images rm "docker.io/${image}" >/dev/null 2>&1 || true
  docker rmi "${image}" >/dev/null 2>&1 || true
  return "${rc}"
}

if [ "$#" -eq 0 ]; then
  set -- lint test nfstest
fi
for stage in "$@"; do
  case "${stage}" in
    lint|test|nfstest) ;;
    *)
      echo "usage: $0 [lint|test|nfstest ...]" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${LOG_DIR}"
for stage in "$@"; do
  log="${LOG_DIR}/${stage}.log"
  start="${SECONDS}"
  if "stage_${stage}" >"${log}" 2>&1; then
    printf 'PASS  %-8s %4ss\n' "${stage}" "$((SECONDS - start))"
  else
    printf 'FAIL  %-8s %4ss  log: %s\n' "${stage}" "$((SECONDS - start))" "${log}"
    echo "----- last ${TAIL_LINES} lines -----"
    # Earthly colours its output; strip the escapes so the tail is readable.
    sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "${log}" | tail -n "${TAIL_LINES}"
    exit 1
  fi
done
echo "VERDICT: pass ($*)"
