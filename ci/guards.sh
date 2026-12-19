#!/usr/bin/env bash
# Show what a change does to the checks themselves.
#
# Usage: ci/guards.sh [base]     (default: upstream/main, else origin/main)
#
# Compares the working tree with its merge base on <base> and lists every
# edit to what decides whether a change passes: lint levels, new
# #[allow]/#[expect], tests that were removed or ignored, tests changed in
# place (a body changed, a test renamed or gone, under a `#[test]` line the
# diff leaves alone), the lists of tolerated failures, untested cells and
# excluded mutants, and the tests, scripts, client image (nfstest/client)
# and workflows that do the checking. Such an edit can be right. It must not
# go unseen: put this output in the pull request.
#
# A test is a function under an attribute that ends in `test` (#[test],
# #[tokio::test(...)]), its body up to the first `}` at its own indent, as
# rustfmt writes it. Not seen: a helper function a test calls, changed in
# place; a test that a macro makes (`fn $name`); a test moved to another
# file (it shows as gone, or not at all when the file was renamed).
#
# Prints one line when the checks are untouched. Always exits 0.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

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
  echo "usage: $0 <base>   (no upstream/main or origin/main here)" >&2
  exit 2
fi
base="$(git merge-base "${base_ref}" HEAD)"

# Diff against a throwaway index holding the whole working tree, so files
# that are new and not yet added count too. The real index is not touched.
scratch_index="$(mktemp)"
trap 'rm -f "${scratch_index}"' EXIT
cp "$(git rev-parse --git-path index)" "${scratch_index}"
GIT_INDEX_FILE="${scratch_index}" git add -A
tree_diff() { GIT_INDEX_FILE="${scratch_index}" git diff --cached "$@"; }

# Lines the change adds ("+") or removes ("-") that match an awk regular
# expression, printed as path:line: text.
changed_lines() {
  local sign="$1" pattern="$2"
  shift 2
  tree_diff -U0 "${base}" -- "$@" | awk -v sign="${sign}" -v pattern="${pattern}" '
    /^--- /    { old_file = substr($2, 3); next }
    /^\+\+\+ / { new_file = substr($2, 3); next }
    /^@@ /     { split($2, minus, ","); old = substr(minus[1], 2) + 0
                 split($3, plus, ","); new = substr(plus[1], 2) + 0; next }
    /^\+/      { if (sign == "+" && $0 ~ pattern) printf "%s:%d: %s\n", new_file, new, substr($0, 2)
                 new++; next }
    /^-/       { if (sign == "-" && $0 ~ pattern) printf "%s:%d: %s\n", old_file, old, substr($0, 2)
                 old++; next }
  '
}

found=0
report() {
  local title="$1" body="$2"
  if [ -n "${body}" ]; then
    found=1
    printf '\n== %s\n%s\n' "${title}" "${body}"
  fi
}

lint_level='[[]lints|= *"(deny|forbid|warn|allow)"'
report "Lint levels: lines removed" \
  "$(changed_lines - "${lint_level}" Cargo.toml clippy.toml)"
report "Lint levels: lines added" \
  "$(changed_lines + "${lint_level}" Cargo.toml clippy.toml)"

report "New #[allow] or #[expect]" \
  "$(changed_lines + '#!?[[](allow|expect)[(]' '*.rs')"

removed_tests="$(changed_lines - '#[[](tokio::)?test' '*.rs')"
report "Tests removed" "${removed_tests}"
report "Tests ignored" \
  "$(changed_lines + '#[[]ignore' '*.rs')"

# The tests of a Rust source on stdin, one a line: name, the line of its
# attribute, the line of its `fn`, and its body joined into one field with
# the name blanked, so that a renamed test has the same body as before.
tests_in() {
  awk '
    function emit() {
      inside = 0
      gsub(/\t/, " ", body)
      printf "%s\t%d\t%d\t%s\n", name, attr, start, body
    }
    inside { body = body "\\n" $0; if ($0 == indent "}") emit(); next }
    /^[ \t]*#\[([a-z_]+::)?test[(\]]/ { if (!pending) attr = NR; pending = 1; next }
    pending && /^[ \t]*#\[/ { next }
    pending && /^[ \t]*(pub(\([a-z]+\))? )?(async )?fn [A-Za-z0-9_]+/ {
      pending = 0
      match($0, /^[ \t]*/); indent = substr($0, 1, RLENGTH)
      name = $0
      sub(/^[ \t]*(pub(\([a-z]+\))? )?(async )?fn /, "", name)
      sub(/[^A-Za-z0-9_].*/, "", name)
      body = $0; sub("fn " name, "fn _", body)
      if (seen[name]++) name = name "#" seen[name]
      start = NR; inside = 1
      if ($0 ~ /[{]}$/) emit()
      next
    }
    { pending = 0 }
  '
}

# Tests whose body changed, that were renamed, or that are gone without
# their attribute line in "Tests removed" (passed as $1), in the Rust files
# present on both sides.
tests_changed_in_place() {
  local removed="$1" path
  tree_diff --name-only --no-renames --diff-filter=M "${base}" -- '*.rs' |
    while IFS= read -r path; do
      {
        git show "${base}:${path}" | tests_in | sed 's/^/B\t/'
        GIT_INDEX_FILE="${scratch_index}" git show ":${path}" | tests_in | sed 's/^/H\t/'
      } | REMOVED="${removed}" awk -F '\t' -v path="${path}" '
        BEGIN { n = split(ENVIRON["REMOVED"], lines, "\n"); for (i = 1; i <= n; i++) gone_attr[lines[i]] = 1 }
        $1 == "B" { b_attr[$2] = $3; b_body[$2] = $5 }
        $1 == "H" { h_line[$2] = $4; h_body[$2] = $5 }
        END {
          for (name in b_body) {
            if (name in h_body) {
              if (b_body[name] != h_body[name])
                printf "%s:%d: %s: body changed\n", path, h_line[name], name
              continue
            }
            renamed = ""
            for (new in h_body)
              if (!(new in b_body) && !(new in taken) && h_body[new] == b_body[name]) { renamed = new; break }
            if (renamed != "") {
              taken[renamed] = 1
              printf "%s:%d: %s -> %s: renamed\n", path, h_line[renamed], name, renamed
            } else if (!((path ":" b_attr[name]) in gone_attr)) {
              printf "%s:%d: %s: gone (the line before the change)\n", path, b_attr[name], name
            }
          }
        }
      ' | sort -t: -k2,2n
    done
}

report "Tests changed in place (body changed, renamed, or gone)" \
  "$(tests_changed_in_place "$(printf '%s\n' "${removed_tests}" | cut -d: -f1,2)")"

# Every suite's list in ci/ by its name, so that a new suite's list is seen
# from its first line (not ci/known-failures-tests/, the checker's own
# test data: `:(glob)` keeps `*` from crossing a `/`).
report "Entries added to the lists of tolerated failures and gaps" \
  "$(changed_lines + '^.[^#]' \
    ':(glob)ci/*.known-failures' \
    tests/rfc1813/known-gaps.txt tests/rfc1813/exempt.txt \
    tests/handle-object-types/known-failures.txt \
    tests/entry-names/known-failures.txt)"
report "Mutants excluded from mutation testing" \
  "$(
    changed_lines + '^.[^#]' .cargo/mutants.toml
    changed_lines + 'mutants::skip' '*.rs'
  )"
report "RFC 1813 status table changed" \
  "$(tree_diff --stat "${base}" -- tests/rfc1813/errors.txt)"

report "Checks, runners and workflows changed" \
  "$(tree_diff --stat "${base}" -- \
    tests/test_architecture.rs tests/test_rfc1813_coverage.rs \
    src/nfs/handle_object_types.rs src/nfs/entry_names.rs \
    ci nfstest/client .github/workflows Makefile Earthfile)"

if [ "${found}" -eq 0 ]; then
  echo "guards: the checks themselves are untouched (compared with ${base_ref})"
fi
