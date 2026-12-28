#!/usr/bin/env bash
# Inside Earthly's +mutants (ci/mutants.sh starts it there): cargo-mutants
# over the mutants its arguments select, then each mutant that timed out
# once more, alone. Prints cargo-mutants' own lines, and one line for each
# mutant run again, "mutants-run: again <outcome> <mutant>[<TAB>running:
# <tests>]", outcome caught, missed, timeout or unknown; one for each that
# there was no time to run again, "mutants-run: late <mutant>"; what the
# time went on, "mutants-run: time <words>"; and every mutant of the first
# run, "mutants-run: list <outcome> <mutant>". The verdict is
# ci/mutants.sh's.
#
# A timeout is the run's limit met, not a result. The limit (five times
# the unmutated tests' time, .cargo/mutants.toml) is met now and then by
# a mutant whose tests take a second alone, run beside another mutant's
# build and tests on a busy machine (issue #94). Run again alone, with the
# same limit, such a mutant is caught; one whose tests then pass is
# missed; one that times out again hangs the tests (a test waits for
# something the mutant removed), and the tests that were still running
# are named: libtest says which have run for over 60 seconds, and the
# limit is longer than that.
#
# Each run again costs a build of a fresh copy of the tree and at most the
# limit. Measured on the 6.8 VM (2026-12-28): 332 to 347 s for one that
# hangs, with a limit of 249 s and 72 s for the unmutated tree's build, so
# its own build takes longer than that one. One is started only while its
# worst case, taken as twice that build and the limit, still ends by UNTIL
# (seconds since the epoch; ci/mutants.sh sets it and says why), and is
# stopped at UNTIL.
#
# Usage: UNTIL=<seconds> ci/mutants-run.sh <cargo-mutants arguments>

set -uo pipefail

deadline="${UNTIL:?the time by which the last run again has ended}"
# Each mutant meets the unit tests; the one integration test that runs the
# server binary (tests/test_server_binary.rs): only it sees a change to
# `main`; and the two that hold rules no unit test does:
# tests/test_architecture.rs, which reads the source (where a call a rule
# wants may be what a mutant removed), and tests/test_rfc1813_coverage.rs,
# whose table sends every handle status through the dispatcher. Cargo
# stops at the first target that fails, so those two run only for a
# mutant the others miss: no cost measured on a shard of 16 (2026-12-19).
# Not tests/test_docs.rs (the documents are not in this image, and no
# mutant changes them); the other integration suites take far longer and
# see nothing the unit tests do not.
tests=(--lib --test test_server_binary --test test_architecture --test test_rfc1813_coverage)
log=/tmp/mutants-run.log

# cargo-mutants' exit code is not the verdict: it is 2 or 3 for a missed
# mutant or a timeout, and ci/mutants.sh reads the output.
cargo mutants "$@" --no-shuffle -j 2 -- "${tests[@]}" 2>&1 | tee "${log}"

# Every mutant by its outcome, for ci/mutants.sh to group the ones that did
# not build by function: cargo-mutants prints the caught and the unviable
# only when asked, and then each with its timings.
for kind in caught missed timeout unviable; do
  sed "s/^/mutants-run: list ${kind} /" "mutants.out/${kind}.txt" 2>/dev/null || true
done

timeouts=mutants.out/timeout.txt
[ -s "${timeouts}" ] || exit 0
plain="$(sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "${log}")"
limit="$(sed -nE 's/.*Auto-set test timeout to ([0-9.]+)s.*/\1/p' <<<"${plain}" | head -n 1)"
build="$(sed -nE 's/^ok +Unmutated baseline in ([0-9.]+)s build.*/\1/p' <<<"${plain}" | head -n 1)"
if [ -z "${limit}" ] || [ -z "${build}" ]; then
  echo "mutants-run: no test timeout or no build time in the output, nothing run again"
  exit 0
fi
worst="$(awk -v b="${build}" -v l="${limit}" 'BEGIN { print int(2 * b + l + 1) }')"
echo "mutants-run: time one run again is at most ${worst} s (limit ${limit} s, build ${build} s, twice); $((deadline - $(date +%s))) s left for $(wc -l <"${timeouts}")"

# The same arguments without the shard: `--shard k/n` slices the list the
# filters leave, and a filter that leaves one mutant leaves it to shard 0.
again=()
skip=0
for arg in "$@"; do
  if [ "${skip}" -eq 1 ]; then
    skip=0
    continue
  fi
  case "${arg}" in
    --shard | --sharding) skip=1 ;;
    --shard=* | --sharding=*) ;;
    *) again+=("${arg}") ;;
  esac
done

n=0
while IFS= read -r name; do
  n=$((n + 1))
  out="/tmp/mutants-again-${n}"
  pattern="^$(printf '%s' "${name}" | sed -E 's/[][\\.*+?(){}|^$]/\\&/g')\$"
  began="$(date +%s)"
  left=$((deadline - began))
  if [ "${left}" -lt "${worst}" ]; then
    echo "mutants-run: late ${name}"
    continue
  fi
  echo "mutants-run: running again alone, limit ${limit}s: ${name}"
  timeout --kill-after=10 "${left}" \
    cargo mutants "${again[@]}" --re "${pattern}" --no-shuffle -j 1 --baseline=skip \
    --timeout "${limit}" --build-timeout 1800 --output "${out}" -- "${tests[@]}" \
    >"${out}.log" 2>&1 </dev/null
  status=$?
  echo "mutants-run: time $(($(date +%s) - began)) s: ${name}"
  if [ "${status}" -eq 124 ] || [ "${status}" -eq 137 ]; then
    echo "mutants-run: late ${name}"
    continue
  fi
  outcome=unknown
  for kind in caught missed timeout; do
    if grep -qxF -- "${name}" "${out}/mutants.out/${kind}.txt" 2>/dev/null; then
      outcome="${kind}"
    fi
  done
  # cargo-mutants 27.1.0 keeps a mutant's log in mutants.out/log/ (its
  # book says logs/).
  running="$(cat "${out}"/mutants.out/log/*.log 2>/dev/null |
    sed -nE 's/^test (.+) has been running for over 60 seconds$/\1/p' | sort -u | paste -sd, -)"
  printf 'mutants-run: again %s %s%s\n' "${outcome}" "${name}" "${running:+$'\t'running: ${running}}"
  if [ "${outcome}" = unknown ]; then
    tail -n 20 "${out}.log"
  fi
done <"${timeouts}"
