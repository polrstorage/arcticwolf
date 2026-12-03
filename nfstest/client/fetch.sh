#!/bin/sh
# Fetch a suite's source at one commit, for the client image.
#
# Usage: fetch.sh <url> <commit> <dir>
#
# Clones <url> into <dir> and checks out <commit>, a full 40-hex commit id:
# checking out that id is what verifies the content, whatever the host
# serves. A failed clone is tried again, up to 4 times, 15, 30 and 45
# seconds apart, so that a short outage of one host does not fail the
# image (CI builds it from scratch on every run); then the build fails.

set -eu

url="$1"
commit="$2"
dir="$3"

case "${commit}" in
  *[!0-9a-f]* | "") echo "fetch.sh: ${commit}: not a commit id" >&2; exit 2 ;;
esac
if [ "${#commit}" -ne 40 ]; then
  echo "fetch.sh: ${commit}: not a full 40-hex commit id" >&2
  exit 2
fi

try=1
until git clone --quiet "${url}" "${dir}"; do
  rm -rf "${dir}"
  if [ "${try}" -ge 4 ]; then
    echo "fetch.sh: ${url}: no clone after ${try} tries" >&2
    exit 1
  fi
  sleep $((try * 15))
  try=$((try + 1))
done
git -C "${dir}" checkout --quiet --detach "${commit}"
