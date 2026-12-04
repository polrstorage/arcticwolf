#!/usr/bin/env bash
# What READ, WRITE and COMMIT cost, and what listing a directory of
# 100,000 entries takes: the measurement of src/measure.rs, run whole, and
# the system calls one READ and one WRITE of 4 KiB, one REMOVE and one
# RENAME make.
#
# Run through `make measure`, which runs this in the test environment
# (Earthfile, +measure: privileged, the tests' binary built optimized, as
# a release is). It is the tests' build that is measured, with the tests'
# record of changes and syncs switched off: src/measure.rs says what that
# leaves in a request that the server itself does not have (no system
# call). Not a check: it fails only when the measurement itself cannot run.
#
# The filesystems measured (ext4, XFS, btrfs) are images on loop devices in
# MEASURE_DIR (default /var/tmp: the container's own disk, which is the
# host's; the tests' TMPDIR is a tmpfs, and a sync of an image there costs
# nothing). The times of a virtual machine's disk vary several-fold between
# runs: read the ratios.

set -euo pipefail

images="${MEASURE_DIR:-/var/tmp}"
tmp="${TMPDIR:-/run/test-tmp}"
results="${tmp}/measure.txt"
test="measure::tests::the_cost_of_reads_and_writes_is_measured"
binary="$(cargo test --release --lib --no-run 2>&1 |
  sed -n 's/.*Executable unittests src\/lib.rs (\(.*\))$/\1/p')"
if [ ! -x "${binary}" ]; then
  echo "measure: the unit tests' binary was not found" >&2
  exit 2
fi

run() {
  env TMPDIR="${tmp}" ARCTICWOLF_MEASURE="${results}" ARCTICWOLF_MEASURE_DIR="${images}" \
    "$@" "${binary}" --exact "${test}" --nocapture
}

echo "== Conditions"
echo "kernel $(uname -r), $(nproc) processors, $(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo) MiB of memory"
echo "images in ${images}: $(df --output=fstype,source "${images}" | tail -1)"
echo "the tests' build, optimized, their record of changes and syncs off;"
echo "every request through nfs::dispatch, no socket"

echo
echo "== Times (the least and the most of three runs each)"
: >"${results}"
run >"${tmp}/measure.log" 2>&1 || {
  cat "${results}" "${tmp}/measure.log"
  exit 2
}
cat "${results}"

# The system calls of one request: the calls of 1500 requests less those of
# 500, over 1000. What the test makes around them (the filesystem, the
# export, the file) is in both runs alike.
echo
echo "== System calls a request, on ext4 (files and descriptors; strace -f -c)"
for kind in read write-unstable write-stable remove rename rename-over; do
  for count in 500 1500; do
    run ARCTICWOLF_MEASURE_SYSCALLS="${kind}:${count}" \
      strace -f -c -e trace=%file,%desc -o "${tmp}/calls.${kind}.${count}" \
      >"${tmp}/measure.log" 2>&1 || {
      cat "${tmp}/measure.log"
      exit 2
    }
  done
  echo "${kind}:"
  awk '
    FNR == 1 { file += 1 }
    $NF ~ /^[a-z_0-9]+$/ && $4 ~ /^[0-9]+$/ { calls[file, $NF] = $4; names[$NF] = 1 }
    END {
      for (name in names) {
        each = (calls[2, name] - calls[1, name]) / 1000
        if (each >= 0.01 || each <= -0.01) printf "  %-20s %6.2f\n", name, each
      }
    }
  ' "${tmp}/calls.${kind}.500" "${tmp}/calls.${kind}.1500" | sort
done
