#!/usr/bin/env bash
# The release's logic, for .github/workflows/release.yml; each step can be
# run on its own, in a VM or on a runner, and ci/release-tests/run.py
# holds them to their tests (`ci/nfstest.sh selftest`).
#
# Usage:
#   ci/release.sh tag <tag>
#       The tag's shape and its version. A tag is vX.Y.Z or vX.Y.Z-rcN;
#       with the v and any -rcN taken off it must be Cargo.toml's version.
#       Prints `version=X.Y.Z` and `prerelease=true|false` (for
#       $GITHUB_OUTPUT).
#   ci/release.sh on-main <owner/repo> <commit>
#       The commit is main's or one of its ancestors (GitHub's compare).
#   ci/release.sh ci-green <owner/repo> <commit>
#       The CI workflow (ci.yml) ran on a push of that commit and passed.
#   ci/release.sh digest <registry> <name> <reference>
#       Prints the digest of <registry>/<name>:<reference>, or fails
#       saying there is no such image.
#   ci/release.sh find <registry> <name> <reference>
#       Prints `digest=<digest>` (for $GITHUB_OUTPUT), or `digest=` when
#       the registry says it has no such image (HTTP 404). Any other
#       answer fails: not having been told is not the image's absence.
#   ci/release.sh stage <tag> <commit> <image> <out-dir>
#       From the image: each binary's --version is exactly
#       `<binary> <version> (<commit>)`; the binaries are copied out, the
#       tarball arcticwolf-<tag>-linux-<arch>.tar.gz and its .sha256 are
#       made in <out-dir>, and the tarball's binaries are checked to be the
#       image's, by sha256. Also writes <out-dir>/notes.md.
#   ci/release.sh retag <registry> <name> <digest> <tag>
#       Gives the manifest <digest> the name <tag>: the same bytes PUT
#       under the new name, so the tag's digest is the source's (checked).
#
# Registry access (digest, retag): a registry that asks for a token gets
# one from where it says (its Bearer challenge), with REGISTRY_USER and
# REGISTRY_PASSWORD when set (GHCR gives one for a GITHUB_TOKEN), else
# anonymous, which a public image's pull allows.
# REGISTRY_SCHEME is https unless set (the tests' registry is http).
# Needs bash, curl, python3, docker (stage), gh (on-main, ci-green), and
# GNU tar, gzip and sha256sum.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Where the image keeps the binaries (Earthfile, +image: WORKDIR /src,
# cargo build --release).
BIN_DIR="${RELEASE_BIN_DIR:-/src/target/release}"
CARGO_TOML="${RELEASE_CARGO_TOML:-${REPO_ROOT}/Cargo.toml}"
SCHEME="${REGISTRY_SCHEME:-https}"
# The release is amd64 only. A VM on an arm64 host stages its own
# image's architecture (RELEASE_ARCH=arm64), as the tests do.
ARCH="${RELEASE_ARCH:-amd64}"
BINARIES="arcticwolf arcticwolfctl"
# What goes in the tarball beside the binaries, from the repository.
SHIPPED="arcticwolf.example.toml LICENSE deploy/apparmor/arcticwolf"
MANIFEST_TYPES="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"

fail() {
  echo "release.sh: $*" >&2
  exit 1
}

# One scratch directory per run, gone when the run ends, failed or not.
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT

full_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] || fail "$1: not a full 40-hex commit id"
}

# Sets VERSION and PRERELEASE from the tag $1, or fails.
read_tag() {
  local tag="$1" cargo
  if [[ ! "${tag}" =~ ^v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))(-rc[1-9][0-9]*)?$ ]]; then
    fail "${tag}: not a release tag; the shapes taken are vX.Y.Z (a release) and vX.Y.Z-rcN (a pre-release), N from 1"
  fi
  VERSION="${BASH_REMATCH[1]}"
  PRERELEASE=false
  [ -z "${BASH_REMATCH[5]}" ] || PRERELEASE=true
  cargo="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' "${CARGO_TOML}")" ||
    fail "${CARGO_TOML}: no [package] version"
  [ "${cargo}" = "${VERSION}" ] ||
    fail "${tag}: names version ${VERSION}, but Cargo.toml says ${cargo}"
}

cmd_tag() {
  [ "$#" -eq 1 ] || fail "usage: tag <tag>"
  read_tag "$1"
  echo "version=${VERSION}"
  echo "prerelease=${PRERELEASE}"
}

cmd_on_main() {
  [ "$#" -eq 2 ] || fail "usage: on-main <owner/repo> <commit>"
  full_commit "$2"
  local status
  # main compared with the commit: `ahead` or `identical` when the commit
  # is in main's history.
  status="$(gh api "repos/$1/compare/$2...main" --jq .status)" ||
    fail "$2: GitHub could not compare it with main in $1"
  case "${status}" in
    ahead | identical) echo "$2 is on main (${status})" ;;
    *) fail "$2 is not on main in $1 (main is ${status} of it)" ;;
  esac
}

cmd_ci_green() {
  [ "$#" -eq 2 ] || fail "usage: ci-green <owner/repo> <commit>"
  full_commit "$2"
  local passed
  passed="$(gh api "repos/$1/actions/workflows/ci.yml/runs?head_sha=$2&event=push&status=success" \
    --jq .total_count)" || fail "$2: GitHub could not list ci.yml's runs in $1"
  [ "${passed}" -ge 1 ] ||
    fail "$2: no ci.yml run on a push of it passed in $1"
  echo "$2: ci.yml passed (${passed} run(s))"
}

# An Authorization header for <registry> <name> <actions> (`pull`, or
# `pull,push`), or nothing.
# A registry that wants a token says where to get one when /v2/ is asked
# (a Bearer challenge: realm and service), as GHCR does even for a public
# image; one that says nothing is asked without.
auth_header() {
  local challenge realm service token
  challenge="$(curl -sS -o /dev/null -D - "${SCHEME}://$1/v2/" | tr -d '\r' |
    sed -n 's/^[Ww][Ww][Ww]-[Aa]uthenticate: *[Bb]earer *//p')" || fail "$1: no answer"
  [ -n "${challenge}" ] || return 0
  realm="$(printf '%s' "${challenge}" | sed -n 's/.*realm="\([^"]*\)".*/\1/p')"
  service="$(printf '%s' "${challenge}" | sed -n 's/.*service="\([^"]*\)".*/\1/p')"
  [ -n "${realm}" ] || fail "$1: a challenge with no realm: ${challenge}"
  token="$(curl -fsS ${REGISTRY_USER:+-u "${REGISTRY_USER}:${REGISTRY_PASSWORD:-}"} \
    "${realm}?service=${service}&scope=repository:$2:$3" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')" ||
    fail "$1: no token for $2 ($3)"
  echo "Authorization: Bearer ${token}"
}

# Prints the digest of <registry> <name> <reference> (a tag or a digest).
# With `or-none` after them, a reference the registry does not have
# (HTTP 404) prints nothing and is no failure.
manifest_digest() {
  local auth status headers digest
  auth="$(auth_header "$1" "$2" pull)"
  headers="$(mktemp -p "${SCRATCH}")"
  status="$(curl -sS -o /dev/null -D "${headers}" -w '%{http_code}' -I \
    ${auth:+-H "${auth}"} -H "Accept: ${MANIFEST_TYPES}" \
    "${SCHEME}://$1/v2/$2/manifests/$3")" || fail "$1: no answer"
  if [ "${status}" = 404 ] && [ "${4:-}" = or-none ]; then
    return 0
  fi
  [ "${status}" = 200 ] || fail "no image $1/$2:$3 (HTTP ${status})"
  digest="$(tr -d '\r' <"${headers}" | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p')"
  [ -n "${digest}" ] || fail "$1/$2:$3: the registry named no digest"
  echo "${digest}"
}

cmd_digest() {
  [ "$#" -eq 3 ] || fail "usage: digest <registry> <name> <reference>"
  manifest_digest "$@"
}

cmd_find() {
  [ "$#" -eq 3 ] || fail "usage: find <registry> <name> <reference>"
  local digest
  digest="$(manifest_digest "$@" or-none)"
  echo "digest=${digest}"
}

cmd_retag() {
  [ "$#" -eq 4 ] || fail "usage: retag <registry> <name> <digest> <tag>"
  local registry="$1" name="$2" digest="$3" tag="$4" auth body headers type now
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "${digest}: not a sha256 digest"
  auth="$(auth_header "${registry}" "${name}" pull,push)"
  body="${SCRATCH}/manifest"
  headers="${SCRATCH}/manifest.headers"
  curl -fsS -o "${body}" -D "${headers}" ${auth:+-H "${auth}"} -H "Accept: ${MANIFEST_TYPES}" \
    "${SCHEME}://${registry}/v2/${name}/manifests/${digest}" ||
    fail "no manifest ${registry}/${name}@${digest}"
  type="$(tr -d '\r' <"${headers}" | sed -n 's/^[Cc]ontent-[Tt]ype: *//p')"
  [ -n "${type}" ] || fail "${digest}: the registry named no content type"
  # The bytes fetched are the digest's: a manifest put back as they are
  # keeps it.
  [ "sha256:$(sha256sum "${body}" | cut -d' ' -f1)" = "${digest}" ] ||
    fail "${digest}: the manifest fetched is not that digest"
  curl -fsS -X PUT ${auth:+-H "${auth}"} -H "Content-Type: ${type}" --data-binary "@${body}" \
    "${SCHEME}://${registry}/v2/${name}/manifests/${tag}" >/dev/null ||
    fail "${registry}/${name}: the name ${tag} was not put"
  now="$(manifest_digest "${registry}" "${name}" "${tag}")"
  [ "${now}" = "${digest}" ] ||
    fail "${registry}/${name}:${tag} is ${now}, not ${digest}"
  echo "${registry}/${name}:${tag} is ${digest}"
}

cmd_stage() {
  [ "$#" -eq 4 ] || fail "usage: stage <tag> <commit> <image> <out-dir>"
  local tag="$1" commit="$2" image="$3" out="$4"
  read_tag "${tag}"
  full_commit "${commit}"
  local platform said want b cid work name inside got glibc
  platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "${image}")" ||
    fail "${image}: no such image here (docker pull it first)"
  [ "${platform}" = "linux/${ARCH}" ] || fail "${image}: ${platform}, not linux/${ARCH}"

  # Each binary says the version and the commit the release is of.
  for b in ${BINARIES}; do
    said="$(docker run --rm --entrypoint "${BIN_DIR}/${b}" "${image}" --version)" ||
      fail "${image}: ${b} --version failed"
    want="${b} ${VERSION} (${commit})"
    [ "${said}" = "${want}" ] ||
      fail "${image}: ${b} --version says '${said}', not '${want}'"
    echo "${b} --version: ${said}"
  done

  name="arcticwolf-${tag}-linux-${ARCH}"
  work="${SCRATCH}/stage"
  mkdir -p "${work}/${name}" "${out}"
  cid="$(docker create "${image}")"
  for b in ${BINARIES}; do
    docker cp "${cid}:${BIN_DIR}/${b}" "${work}/${name}/${b}" ||
      { docker rm "${cid}" >/dev/null; fail "${image}: no ${BIN_DIR}/${b}"; }
  done
  docker rm "${cid}" >/dev/null
  for f in ${SHIPPED}; do
    [ -f "${REPO_ROOT}/${f}" ] || fail "${f}: not in the repository"
    mkdir -p "$(dirname "${work}/${name}/${f}")"
    cp "${REPO_ROOT}/${f}" "${work}/${name}/${f}"
  done
  # The same files make the same tarball: names sorted, owners and times
  # fixed (SOURCE_DATE_EPOCH, the commit's time in the workflow), no
  # gzip timestamp.
  tar -C "${work}" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" --mode='u+rwX,go+rX,go-w' -cf - "${name}" |
    gzip -n -9 >"${out}/${name}.tar.gz"
  (cd "${out}" && sha256sum "${name}.tar.gz" >"${name}.tar.gz.sha256")

  # What the tarball holds is what the image holds.
  mkdir "${work}/check"
  (cd "${out}" && sha256sum --quiet -c "${name}.tar.gz.sha256") || fail "${name}.tar.gz: its .sha256 does not match"
  tar -C "${work}/check" -xzf "${out}/${name}.tar.gz"
  for b in ${BINARIES}; do
    inside="$(docker run --rm --entrypoint sha256sum "${image}" "${BIN_DIR}/${b}" | cut -d' ' -f1)"
    got="$(sha256sum "${work}/check/${name}/${b}" | cut -d' ' -f1)"
    [ -n "${inside}" ] && [ "${inside}" = "${got}" ] ||
      fail "${name}.tar.gz: ${b} is ${got}, the image's is ${inside:-unknown}"
    echo "${b}: sha256 ${got}, the image's"
  done

  glibc="$(glibc_needed "${image}")"
  echo "the binaries need glibc ${glibc}"
  {
    echo "Arctic Wolf ${tag}, built from ${commit}."
    echo
    echo "- Image: the commit's own (\`sha-${commit}\`), named \`${tag}\`; linux/${ARCH}."
    echo "- \`${name}.tar.gz\`: \`arcticwolf\` and \`arcticwolfctl\` from that image, with ${SHIPPED// /, }; its sha256 in \`${name}.tar.gz.sha256\`."
    echo "- The binaries are for Linux on ${ARCH} and need glibc ${glibc} or newer."
  } >"${out}/notes.md"
  echo "staged: ${out}/${name}.tar.gz"
}

# The newest glibc symbol version the image's binaries ask for, read by
# the image's own objdump (the builder's binutils), or a failure: the
# release notes say it.
glibc_needed() {
  local paths="" b found
  for b in ${BINARIES}; do paths="${paths} ${BIN_DIR}/${b}"; done
  # shellcheck disable=SC2016 # expanded in the image's shell
  found="$(docker run --rm --entrypoint sh "$1" -c 'for b; do objdump -T "$b"; done' sh ${paths} |
    grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)" || true
  [ -n "${found}" ] || fail "$1: no glibc version read from its binaries (objdump -T)"
  echo "${found}"
}

case "${1:-}" in
  tag | on-main | ci-green | digest | find | stage | retag)
    command="cmd_${1//-/_}"
    shift
    "${command}" "$@"
    ;;
  *)
    echo "usage: $0 <tag|on-main|ci-green|digest|find|stage|retag> ..." >&2
    exit 2
    ;;
esac
