#!/usr/bin/env bash
# Load the kernel's dm-flakey and dm-delay modules on the host the tests
# run on.
#
# The crash tests (src/fsal/local/crash_tests.rs) cut the power under a
# filesystem with a device-mapper `flakey` target; the test of a READ on
# a runtime worker (src/fsal/local/door_tests.rs) reads from a device made
# slow by a `delay` target. The tests run in a container, on the host's
# kernel, which loads a module by itself when a table names its target, if
# the module is installed. Ubuntu ships them in linux-modules-extra-<kernel>
# on some kernels (cloud ones among them), so this installs that package
# when a module is not there, then loads it. Exits non-zero, naming the
# module, when it cannot.

set -euo pipefail

kernel="$(uname -r)"

for module in dm_flakey dm_delay; do
  if ! modinfo "${module}" >/dev/null 2>&1; then
    echo "dm-flakey: no ${module} module for kernel ${kernel}; installing linux-modules-extra-${kernel}"
    sudo apt-get update -q
    sudo apt-get install -y -q "linux-modules-extra-${kernel}" || true
  fi
  if ! sudo modprobe "${module}"; then
    echo "dm-flakey: the kernel ${kernel} has no ${module} module, and it could not be installed:" >&2
    echo "the tests on device-mapper volumes (src/test_volumes.rs, Flakey) cannot run on this host" >&2
    exit 1
  fi
  echo "dm-flakey: ${module} loaded on ${kernel}"
done
