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

set -eu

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
    rm -rf "${dir}"
    if out=$(git clone --quiet "$1" "${dir}" 2>&1); then
      if out=$(git -C "${dir}" checkout --quiet --detach "${commit}" 2>&1); then
        return 0
      fi
      last="no commit ${commit} in its clone: $(printf '%s\n' "${out}" | tail -n 1)"
      echo "fetch.sh: $1: ${last}" >&2
      rm -rf "${dir}"
      return 1
    fi
    last=$(printf '%s\n' "${out}" | tail -n 1)
    echo "fetch.sh: $1: clone ${try} of 4 failed: ${last}" >&2
    rm -rf "${dir}"
    if [ "${try}" -ge 4 ]; then
      return 1
    fi
    sleep $((try * 15))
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
