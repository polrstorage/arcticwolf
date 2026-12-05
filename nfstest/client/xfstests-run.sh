#!/bin/bash
# Run xfstests' ./check against the mounts local.config names (the image's
# xfstests.config), with its results under <results>, and stop a test
# that runs longer than <test-limit-s>, so that one test that hangs does
# not take the night: ./check records it as failed and goes on.
#
# The log is ./check's own output (also kept as <results>/check.out),
# which ci/known-failures-check.py (xfstests) reads, then one line per
# test stopped, and the exit status of ./check:
#
#   XFSTESTS WATCHDOG <time> stopped generic/089 after 720 s
#   XFSTESTS CHECK EXIT 1
#
# Usage: xfstests-run.sh <results> <test-limit-s> <check arguments...>
#        (in the image, as root; e.g. `xfstests-run.sh /results 720 -g auto`)

set -u
results="$1" limit="$2"
shift 2
out="${results}/check.out"
stopped="${results}/watchdog.log"
mkdir -p "${results}"
: >"${out}"
: >"${stopped}"

# <pid> and every process below it, children first.
descendants() {
  local child
  for child in $(ps -o pid= --ppid "$1"); do
    descendants "${child}"
  done
  echo "$1"
}

# The test running is the last one ./check has named at the start of a
# line; one that is still the same after <limit> seconds is killed with
# everything it started, however deep (fsstress's workers are its
# grandchildren and keep the scratch mount busy for the tests after it).
# A test that ./check runs in a session of its own is killed with its
# session as well (never this watchdog's own session). Nothing found to
# kill, nothing is said.
watchdog() {
  local last="" since="${SECONDS}" mysid t pid sid tree roots
  mysid="$(ps -o sid= -p $$ | tr -d ' ')"
  while sleep 15; do
    t="$(grep -oE '^(generic|nfs|shared)/[0-9]+' "${out}" 2>/dev/null | tail -n 1)"
    [ -n "${t}" ] || continue
    if [ "${t}" != "${last}" ]; then
      last="${t}" since="${SECONDS}"
      continue
    fi
    [ $((SECONDS - since)) -ge "${limit}" ] || continue
    tree=""
    roots="$(pgrep -f "tests/${t}( |\$)")"
    for pid in ${roots}; do
      sid="$(ps -o sid= -p "${pid}" | tr -d ' ')"
      if [ -n "${sid}" ] && [ "${sid}" != "${mysid}" ]; then
        pkill -KILL -s "${sid}" 2>/dev/null
      fi
    done
    # Stopped first, so that nothing forks between listing and killing.
    for pid in ${roots}; do tree="${tree} $(descendants "${pid}")"; done
    # shellcheck disable=SC2086 # one pid a word
    [ -z "${tree// /}" ] || kill -STOP ${tree} 2>/dev/null
    for pid in ${roots}; do tree="${tree} $(descendants "${pid}")"; done
    if [ -n "${tree// /}" ]; then
      # shellcheck disable=SC2086 # one pid a word
      kill -KILL ${tree} 2>/dev/null
      echo "$(date -u +%FT%TZ) stopped ${t} after $((SECONDS - since)) s" >>"${stopped}"
    fi
    since="${SECONDS}"
  done
}

watchdog &
dog=$!
cd /opt/xfstests || exit 1
RESULT_BASE="${results}" ./check -nfs "$@" 2>&1 | tee "${out}"
rc="${PIPESTATUS[0]}"
kill "${dog}" 2>/dev/null
wait "${dog}" 2>/dev/null
while read -r line; do
  echo "XFSTESTS WATCHDOG ${line}"
done <"${stopped}"
echo "XFSTESTS CHECK EXIT ${rc}"
exit "${rc}"
