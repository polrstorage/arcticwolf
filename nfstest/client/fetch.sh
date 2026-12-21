#!/bin/sh
# Fetch a suite's source at one commit, for the client image.
#
# Usage: fetch.sh <url> <commit> <dir> [<url> ...]
#
# Clones the first <url> into <dir> and checks out <commit>, a full 40-hex
# commit id. A failed clone is tried again, up to 4 times, 15, 30 and 45
# seconds apart, so that a short outage of one host does not fail the
# image (CI builds it from scratch on every run). When every try of a URL
# has failed, the next URL given is tried the same way: another transport
# to the same repository (git:// where https:// failed, as when one
# host's https served a broken object). Checking out the full commit id is
# what verifies the content, whatever the URL or transport it came by, so
# a URL whose clone lacks the commit counts as failed too. The log names
# the URL the suite came from; when every URL has failed, the build fails,
# naming each URL and its last error.
#
# Each clone has a time limit, FETCH_CLONE_SECONDS (default 60): a clone
# still running then is stopped by timeout(1) (coreutils, in the image's
# debian base), with a KILL 10 seconds later if it lingers, and counts as
# a failed try. A host that accepts the connection and never answers
# stalled a clone for an hour on 2026-12-19; git only gives up on a
# connection that fails. The slowest clone measured took 8 s (nfstest
# over https, three runs of each URL here, 2026-12-21), so 60 s is about
# seven times that. With every try stopped, one URL takes at most
# 4 x 70 s + 90 s of pauses, about 6 minutes, and a suite with two URLs
# about 12. FETCH_PAUSE_SECONDS (default 15) is the first pause, the
# others its multiples; the tests (ci/fetch-tests/run.py) set both short.

set -eu

limit="${FETCH_CLONE_SECONDS:-60}"
pause="${FETCH_PAUSE_SECONDS:-15}"
for n in "${limit}" "${pause}"; do
  case "${n}" in
    *[!0-9]* | "") echo "fetch.sh: ${n}: not a number of seconds" >&2; exit 2 ;;
  esac
done
if [ "${limit}" -eq 0 ]; then
  # timeout(1) reads 0 as no limit at all.
  echo "fetch.sh: FETCH_CLONE_SECONDS=0 would be no limit" >&2
  exit 2
fi

url="$1"
commit="$2"
dir="$3"
shift 3

case "${commit}" in
  *[!0-9a-f]* | "") echo "fetch.sh: ${commit}: not a commit id" >&2; exit 2 ;;
esac
if [ "${#commit}" -ne 40 ]; then
  echo "fetch.sh: ${commit}: not a full 40-hex commit id" >&2
  exit 2
fi

# Clones $1 into ${dir} at ${commit}, trying the clone up to 4 times; on
# failure, leaves no ${dir} and the last error in ${last}.
fetch_from() {
  try=1
  while :; do
    # Whatever an earlier try left, a clone stopped by KILL included.
    rm -rf "${dir}"
    rc=0
    out=$(timeout --kill-after=10 "${limit}" git clone --quiet "$1" "${dir}" 2>&1) || rc=$?
    if [ "${rc}" -eq 0 ]; then
      if out=$(git -C "${dir}" checkout --quiet --detach "${commit}" 2>&1); then
        return 0
      fi
      last="no commit ${commit} in its clone: $(printf '%s\n' "${out}" | tail -n 1)"
      echo "fetch.sh: $1: ${last}" >&2
      rm -rf "${dir}"
      return 1
    fi
    # timeout(1): 124 when it stopped the clone, 137 when it had to KILL.
    case "${rc}" in
      124 | 137) last="stopped after ${limit} s (FETCH_CLONE_SECONDS)" ;;
      *) last=$(printf '%s\n' "${out}" | tail -n 1) ;;
    esac
    echo "fetch.sh: $1: clone ${try} of 4 failed: ${last}" >&2
    rm -rf "${dir}"
    if [ "${try}" -ge 4 ]; then
      return 1
    fi
    sleep $((try * pause))
    try=$((try + 1))
  done
}

failed=""
for source in "${url}" "$@"; do
  last=""
  if fetch_from "${source}"; then
    echo "fetch.sh: ${dir}: ${commit} from ${source}"
    exit 0
  fi
  failed="${failed}
  ${source}: ${last}"
done
echo "fetch.sh: ${dir}: ${commit} from none of its URLs:${failed}" >&2
exit 1
