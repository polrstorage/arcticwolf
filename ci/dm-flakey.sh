#!/usr/bin/env bash
# Load the kernel's dm-flakey module on the host the tests run on.
#
# The crash tests (src/fsal/local/crash_tests.rs) cut the power under a
# filesystem with a device-mapper `flakey` target. The tests run in a
# container, on the host's kernel, which loads the module by itself when a
# table names the target, if the module is installed. Ubuntu ships it in
# linux-modules-extra-<kernel> on some kernels (cloud ones among them), so
# this installs that package when the module is not there, then loads it.
# Exits non-zero, naming the module, when it cannot.

set -euo pipefail

module=dm_flakey
kernel="$(uname -r)"

if ! modinfo "${module}" >/dev/null 2>&1; then
  echo "dm-flakey: no ${module} module for kernel ${kernel}; installing linux-modules-extra-${kernel}"
  sudo apt-get update -q
  sudo apt-get install -y -q "linux-modules-extra-${kernel}" || true
fi
if ! sudo modprobe "${module}"; then
  echo "dm-flakey: the kernel ${kernel} has no ${module} module, and it could not be installed:" >&2
  echo "the crash tests (src/fsal/local/crash_tests.rs) cannot run on this host" >&2
  exit 1
fi
echo "dm-flakey: ${module} loaded on ${kernel}"
