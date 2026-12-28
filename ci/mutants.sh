#!/usr/bin/env bash
# Mutation testing: break the code one small change at a time and list the
# changes no unit test notices.
#
# Usage: ci/mutants.sh [base]       mutants in the source lines changed since
#                                   the merge base with <base> (default
#                                   upstream/main, else origin/main)
#        ci/mutants.sh <file>...    every mutant in the given source files
#
# A MISSED mutant is one of two things: a test that is missing, or a change
# that makes no difference (an equivalent mutant). Write the test for the
# first kind. Record the second kind, with the reason, in
# .cargo/mutants.toml.
#
# A mutant that TIMED OUT is not counted as missed: it is run again alone
# (ci/mutants-run.sh), and is then caught, missed (the tests passed), or
# listed as one with which the tests hang, the tests still running named:
# give that wait an exit. A hang fails nothing. One there was no time left
# to run again fails the shard, as undecided, not as missed.
#
# MUTANTS_BUDGET=<minutes>, 55 when not set, is the time from this script's
# start by which the last run again has ended, or is stopped. CI stops a
# shard at 60, and spends at most 15 s before this script and 3 s after it
# (24 shards, 2026-12-25): the rest of the five minutes is to spare. The
# time covers the image and the first run, which nothing here cuts short.
# A mutant is run again only if its worst case still fits:
# ci/mutants-run.sh.
#
# The mutants that did not build (cargo-mutants' "unviable": most often a
# function's body replaced with `Default::default()` for a type that has
# none) are listed by function, and a function none of whose mutants
# builds is named: the run says nothing about it. That fails nothing.
#
# MUTANTS_SHARD=k/n (`make mutants SHARD=k/n`) runs one shard of those
# mutants, k from 0 to n-1: cargo-mutants' `--shard k/n` with
# `--sharding round-robin`, mutant i of the list (filtered by the diff)
# on shard i % n, so the n shards together run each mutant exactly once.
# Round-robin rather than consecutive slices: the mutants of one file
# sit together in the list, and a slice would give one shard most of a
# slow file. Every shard builds and tests the unmutated tree first. CI
# runs eight shards side by side.
#
# Each mutant is run against the unit tests, tests/test_server_binary.rs,
# tests/test_architecture.rs and tests/test_rfc1813_coverage.rs
# (ci/mutants-run.sh says why those). Exits 0 when nothing is missed, 1
# when something is, 2 when the run itself failed, 3 when a mutant that
# timed out was not run again for lack of time.

set -euo pipefail
started="$(date +%s)"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

EARTHLY="${EARTHLY:-earthly}"
budget="${MUTANTS_BUDGET:-55}"
if ! [[ "${budget}" =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo "mutants: MUTANTS_BUDGET=${budget}: expected whole minutes" >&2
  exit 2
fi
shard="${MUTANTS_SHARD:-}"
if [ -n "${shard}" ]; then
  if ! [[ "${shard}" =~ ^([0-9]+)/([1-9][0-9]*)$ ]] ||
    [ "${BASH_REMATCH[1]}" -ge "${BASH_REMATCH[2]}" ]; then
    echo "mutants: shard ${shard}: expected k/n with 0 <= k < n" >&2
    exit 2
  fi
fi
scratch="$(mktemp -d "${TMPDIR:-/tmp}/arcticwolf-mutants.XXXXXX")"
trap 'rm -rf "${scratch}"' EXIT
change="${scratch}/change.diff"
log="${scratch}/earthly.log"
: >"${change}"

if [ "$#" -gt 0 ] && [ -f "$1" ]; then
  args=""
  for file in "$@"; do
    args="${args} --file ${file}"
  done
  echo "mutants: everything in $*"
else
  base_ref="${1:-}"
  if [ -z "${base_ref}" ]; then
    for candidate in upstream/main origin/main; do
      if git rev-parse --verify --quiet "${candidate}" >/dev/null; then
        base_ref="${candidate}"
        break
      fi
    done
  fi
  if [ -z "${base_ref}" ]; then
    echo "usage: $0 [base | file...]   (no upstream/main or origin/main here)" >&2
    exit 2
  fi
  base="$(git merge-base "${base_ref}" HEAD)"
  git diff "${base}" -- src >"${change}"
  # Source files that are new and not yet added are part of the change too.
  git ls-files --others --exclude-standard -- src | while IFS= read -r file; do
    git diff --no-index -- /dev/null "${file}" >>"${change}" || true
  done
  if [ ! -s "${change}" ]; then
    echo "mutants: no source change since ${base_ref}"
    exit 0
  fi
  args="--in-diff /tmp/mutants.diff"
  echo "mutants: source lines changed since ${base_ref}"
fi

if [ -n "${shard}" ]; then
  args="${args} --shard ${shard} --sharding round-robin"
  echo "mutants: shard ${shard}"
fi

# -P: the RUN that executes the tests is privileged (see the Earthfile).
if ! "${EARTHLY}" -P --secret-file "mutants_diff=${change}" +mutants --ARGS="${args}" \
  --UNTIL="$((started + budget * 60))" \
  >"${log}" 2>&1; then
  echo "mutants: the build failed" >&2
  sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "${log}" | tail -n 30 >&2
  exit 2
fi

# cargo-mutants' own lines, without Earthly's prefix and colours.
report="$(sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "${log}" | sed -nE 's/^ *\+mutants \| //p')"
summary="$(printf '%s\n' "${report}" | grep -E '^[0-9]+ mutants? tested' || true)"
found="$(printf '%s\n' "${report}" | grep -E '^Found [0-9]+ mutants? to test' || true)"
# What cargo-mutants 27.1.0 prints, with no "Found" line, for a change under
# src that is test code only.
unmutable="$(printf '%s\n' "${report}" | grep -E '^ *INFO No mutants to filter$' || true)"

if [ -z "${summary}" ]; then
  if [ -n "${unmutable}" ] || printf '%s\n' "${found}" | grep -q '^Found 0 '; then
    echo "mutants: nothing in this change${shard:+ (shard ${shard})} can be mutated"
    exit 0
  fi
  echo "mutants: no result in the output" >&2
  printf '%s\n' "${report}" | tail -n 30 >&2
  exit 2
fi

# Drop the timings: "... in 6s build + 1s test".
untimed() { sed -E 's/ in [0-9.]+s build \+ [0-9.]+s test$//'; }
missed="$(printf '%s\n' "${report}" | grep -E '^MISSED ' | untimed || true)"
timed_out="$(printf '%s\n' "${report}" | grep -E '^TIMEOUT ' | untimed || true)"
again="$(printf '%s\n' "${report}" | sed -nE 's/^mutants-run: again //p')"
late="$(printf '%s\n' "${report}" | sed -nE 's/^mutants-run: late //p')"

# What each mutant run again came to (ci/mutants-run.sh).
outcome_of() { printf '%s\n' "${again}" | sed -nE "s/^$1 //p" | grep . || true; }
again_missed="$(outcome_of missed)"
hangs="$(outcome_of timeout)"
unknown="$(outcome_of unknown)"
# Every mutant that timed out is run again, or said to have had no time.
count_of() { printf '%s' "$1" | grep -c . || true; }
if [ "$(count_of "${timed_out}")" -ne "$(($(count_of "${again}") + $(count_of "${late}")))" ]; then
  unknown="$(printf '%s\n' "${unknown}" "${timed_out} (not run again)" | grep . || true)"
fi
if [ -n "${again_missed}" ]; then
  missed="$(printf '%s\n' "${missed}" "$(printf '%s\n' "${again_missed}" |
    sed -E 's/^/MISSED   /; s/$/ (timed out; run again alone, the tests passed)/')" | grep .)"
fi

if [ -n "${timed_out}" ]; then
  echo "Timed out, and run again alone while there was time (not counted as missed):"
  printf '%s\n' "${timed_out}" | sed -E 's/^TIMEOUT +/  /'
  outcome_of caught | sed 's/^/  caught when run again: /'
  echo "The time that took (budget ${budget} min):"
  printf '%s\n' "${report}" | sed -nE 's/^mutants-run: time /  /p'
fi
if [ -n "${late}" ]; then
  echo "Timed out, and no time left to run again (not decided):"
  printf '%s\n' "${late}" | sed 's/^/  /'
fi
if [ -n "${hangs}" ]; then
  echo "The tests hang with this edit: give the wait an exit (fails nothing):"
  printf '%s\n' "${hangs}" | awk -F '\t' '{ print "  " $1; if ($2 != "") print "    " $2 }'
fi
if [ -n "${missed}" ]; then
  printf '%s\n' "${missed}"
fi
# The mutants that did not build, by function (fails nothing): a function
# none of whose mutants builds is one about which this run says nothing.
# A mutant's function is the name after its last " in " (an operator, an
# arm), or the one it replaces ("replace f -> T with v", "replace f with
# ()"); a mutant outside any function counts under its file. A shard sees
# only its own share of a function's mutants (round-robin), so what it
# says is of that shard: another may have built one.
printf '%s\n' "${report}" | sed -nE 's/^mutants-run: list //p' | awk -v where="${shard:+shard ${shard}}" '
  {
    kind = $1; name = substr($0, length(kind) + 2)
    file = name; sub(/:.*/, "", file)
    rest = name; sub(/^[^:]*:[0-9]+:[0-9]+: /, "", rest)
    function_name = "(outside a function)"
    if (match(rest, / in [^ ].*$/)) {
      function_name = rest
      while (match(function_name, / in [^ ]/)) function_name = substr(function_name, RSTART + 4)
    } else if (rest ~ /^replace /) {
      function_name = substr(rest, 9); sub(/ (->|with) .*$/, "", function_name)
      # An operator outside a function ("replace | with ^") is no name.
      if (function_name !~ /^[A-Za-z_<]/) function_name = "(outside a function)"
    }
    key = file ": " function_name
    if (!(key in total)) order[++keys] = key
    total[key]++
    if (kind == "unviable") unviable[key]++
  }
  END {
    for (i = 1; i <= keys; i++) {
      key = order[i]
      if (!(key in unviable)) continue
      if (!header++) print "Did not build, by function (fails nothing):"
      none = ""
      if (unviable[key] == total[key])
        none = " (none builds: " (where == "" ? "this run" : where) " says nothing about it)"
      printf "  %s: %d of %d%s\n", key, unviable[key], total[key], none
    }
  }
'
echo "${summary}"
if [ -n "${unknown}" ]; then
  echo "mutants: a mutant run again has no outcome:" >&2
  printf '%s\n' "${unknown}" >&2
  printf '%s\n' "${report}" | grep -vE '^(caught|ok|unviable|MISSED|TIMEOUT) ' | tail -n 30 >&2
  exit 2
fi
if [ -n "${late}" ]; then
  echo "mutants: $(count_of "${late}") of $(count_of "${timed_out}") mutants that timed out not run again in ${budget} min: not decided" >&2
  exit 3
fi
[ -z "${missed}" ]
