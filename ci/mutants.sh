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
# MUTANTS_SHARD=k/n (`make mutants SHARD=k/n`) runs one shard of those
# mutants, k from 0 to n-1: cargo-mutants' `--shard k/n` with
# `--sharding round-robin`, mutant i of the list (filtered by the diff)
# on shard i % n, so the n shards together run each mutant exactly once.
# Round-robin rather than consecutive slices: the mutants of one file
# sit together in the list, and a slice would give one shard most of a
# slow file. Every shard builds and tests the unmutated tree first. CI
# runs four shards side by side.
#
# Each mutant is run against the unit tests, tests/test_server_binary.rs,
# tests/test_architecture.rs and tests/test_rfc1813_coverage.rs (the
# Earthfile's +mutants says why those). Exits 0 when nothing is
# missed, 1 when something is, 2 when the run itself failed.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

EARTHLY="${EARTHLY:-earthly}"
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

missed="$(printf '%s\n' "${report}" | grep -E '^(MISSED|TIMEOUT) ' || true)"
if [ -n "${missed}" ]; then
  # Drop the timings: "... in 6s build + 1s test".
  printf '%s\n' "${missed}" | sed -E 's/ in [0-9.]+s build \+ [0-9.]+s test$//'
fi
echo "${summary}"
[ -z "${missed}" ]
