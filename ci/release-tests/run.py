#!/usr/bin/env python3
"""The tests of ci/release.sh, the release workflow's logic.

Usage: ci/release-tests/run.py

- tag: the shapes a tag may take, and its version against a Cargo.toml
  made here;
- stage: against an image built here (debian:bookworm-slim with two
  scripts standing in for the binaries, each answering --version as a
  commit's build would): the image of the right commit is staged, its
  tarball holds what it should and its .sha256 is right; an image of
  another commit, and a tag of another version, are refused;
- digest, find and retag: against a registry stub here (the manifest
  calls of the distribution API, over http): a name is given to a digest
  with the digest kept, and a name the registry does not have is said to
  be missing; find tells an image that is not there from a registry that
  did not say.

on-main and ci-green ask GitHub, and are not run here. Needs docker and
python3. Prints one line per case; exits 1 if any case is not as
expected. ci/nfstest.sh runs it with the other scripts' tests
(`selftest`). Every run of release.sh has a deadline.
"""

import hashlib
import http.server
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE = os.path.join(HERE, "..", "release.sh")
DEADLINE = 300
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER = "fedcba9876543210fedcba9876543210fedcba98"
failed = []


def release(*args, env=None):
    """Runs release.sh; returns (exit status, output)."""
    done = subprocess.run(
        ["bash", RELEASE, *args],
        capture_output=True, text=True, timeout=DEADLINE,
        env=dict(os.environ, **(env or {})),
    )
    return done.returncode, done.stdout + done.stderr


def case(label, right, why, output=""):
    print(f"{'ok  ' if right else 'BAD '} {label}")
    if not right:
        failed.append(label)
        print("     " + why)
        for line in output.strip().split("\n")[-8:]:
            print("     | " + line)


def expect(label, args, status, says, env=None):
    got, out = release(*args, env=env)
    case(label, got == status and says in out,
         f"expected status {status} saying {says!r}; got {got}", out)
    return out


class Registry(http.server.BaseHTTPRequestHandler):
    """The manifest calls of the distribution API, in memory."""

    manifests = {}  # reference (tag or digest) -> (content type, bytes)
    refused = set()  # references answered 500, as a registry in trouble

    def log_message(self, *args):
        pass

    def _name_ref(self):
        parts = self.path.split("/manifests/")
        return parts[1] if len(parts) == 2 and self.path.startswith("/v2/") else None

    def _answer(self, with_body):
        found = self.manifests.get(self._name_ref() or "")
        if self._name_ref() in self.refused:
            self.send_response(500)
            self.end_headers()
            return
        if found is None:
            self.send_response(404)
            self.end_headers()
            return
        kind, body = found
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Docker-Content-Digest", "sha256:" + hashlib.sha256(body).hexdigest())
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if with_body:
            self.wfile.write(body)

    def do_HEAD(self):
        self._answer(False)

    def do_GET(self):
        self._answer(True)

    def do_PUT(self):
        ref = self._name_ref()
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.manifests[ref] = (self.headers.get("Content-Type", ""), body)
        self.manifests["sha256:" + hashlib.sha256(body).hexdigest()] = self.manifests[ref]
        self.send_response(201)
        self.end_headers()


def fake_image(tag, commit, objdump=True):
    """An image whose two 'binaries' answer --version as a build of
    `commit` would; with an objdump that answers for them as a binary
    asking for glibc 2.34 (and 2.17) would, or with none."""
    lines = ["FROM debian:bookworm-slim", "RUN mkdir -p /src/target/release"]
    if objdump:
        lines.append(
            "RUN printf '#!/bin/sh\\necho \"0000 DF *UND* 0000 (GLIBC_2.17) memcpy\"\\n"
            "echo \"0000 DF *UND* 0000 (GLIBC_2.34) pthread_create\"\\n' > /usr/local/bin/objdump"
            " && chmod 755 /usr/local/bin/objdump"
        )
    for b in ("arcticwolf", "arcticwolfctl"):
        lines.append(
            f"RUN printf '#!/bin/sh\\necho \"{b} 0.1.0 ({commit})\"\\n' > /src/target/release/{b}"
            f" && chmod 755 /src/target/release/{b}"
        )
    subprocess.run(["docker", "build", "-q", "-t", tag, "-"], input="\n".join(lines) + "\n",
                   text=True, check=True, capture_output=True, timeout=DEADLINE)


scratch = tempfile.mkdtemp(prefix="release-tests-")
image = f"arcticwolf-release-test:{os.getpid()}"
try:
    cargo = os.path.join(scratch, "Cargo.toml")
    with open(cargo, "w") as file:
        file.write('[package]\nname = "arcticwolf"\nversion = "0.1.0"\n\n[dependencies]\nversion = "9"\n')
    # The image built here is the host's architecture (amd64 on a runner,
    # arm64 in a VM on an Apple machine).
    arch = subprocess.run(["docker", "version", "-f", "{{.Server.Arch}}"], capture_output=True,
                          text=True, check=True, timeout=DEADLINE).stdout.strip()
    env = {"RELEASE_CARGO_TOML": cargo, "RELEASE_ARCH": arch}

    # The tag.
    out = expect("a release tag", ["tag", "v0.1.0"], 0, "version=0.1.0", env)
    case("a release tag is no pre-release", "prerelease=false" in out, "", out)
    out = expect("an -rcN tag, compared without its suffix", ["tag", "v0.1.0-rc1"], 0, "version=0.1.0", env)
    case("an -rcN tag is a pre-release", "prerelease=true" in out, "", out)
    expect("a tag of another version", ["tag", "v0.2.0"], 1,
           "names version 0.2.0, but Cargo.toml says 0.1.0", env)
    for bad in ("0.1.0", "v0.1", "v0.1.0-rc0", "v0.1.0-beta1", "v01.1.0", "v0.1.0-rc1-x", "v0.1.0rc1"):
        expect(f"a tag shaped {bad}", ["tag", bad], 1, "the shapes taken are vX.Y.Z", env)

    # The stage.
    fake_image(image, COMMIT)
    out_dir = os.path.join(scratch, "dist")
    name = f"arcticwolf-v0.1.0-rc1-linux-{arch}"
    out = expect("an image of the tag's commit is staged",
                 ["stage", "v0.1.0-rc1", COMMIT, image, out_dir], 0, f"staged: {out_dir}/{name}.tar.gz", env)
    tarball = os.path.join(out_dir, f"{name}.tar.gz")
    if os.path.exists(tarball):
        with tarfile.open(tarball) as archive:
            members = sorted(m.name for m in archive.getmembers() if m.isfile())
        wanted = sorted(f"{name}/{f}" for f in (
            "arcticwolf", "arcticwolfctl", "arcticwolf.example.toml", "LICENSE", "deploy/apparmor/arcticwolf"))
        case("the tarball holds the binaries and the shipped files", members == wanted,
             f"holds {members}")
        with open(tarball, "rb") as file:
            digest = hashlib.sha256(file.read()).hexdigest()
        with open(tarball + ".sha256") as file:
            line = file.read()
        case("its .sha256 is in sha256sum's form", line == f"{digest}  {name}.tar.gz\n", f"is {line!r}")
        with open(os.path.join(out_dir, "notes.md")) as file:
            notes = file.read()
        case("the notes name the commit and the newest glibc asked for",
             COMMIT in notes and "need glibc 2.34 or newer" in notes, notes)
    else:
        case("the tarball is made", False, f"no {tarball}", out)
    expect("an image of another commit is refused", ["stage", "v0.1.0-rc1", OTHER, image, out_dir], 1,
           f"arcticwolf --version says 'arcticwolf 0.1.0 ({COMMIT})', not 'arcticwolf 0.1.0 ({OTHER})'", env)
    expect("an image of another architecture is refused",
           ["stage", "v0.1.0-rc1", COMMIT, image, out_dir], 1, f"not linux/s390x",
           dict(env, RELEASE_ARCH="s390x"))
    expect("a tag of another version is refused at the stage", ["stage", "v0.2.0", COMMIT, image, out_dir], 1,
           "names version 0.2.0", env)
    fake_image(image + "-bare", COMMIT, objdump=False)
    expect("an image whose glibc cannot be read is refused",
           ["stage", "v0.1.0-rc1", COMMIT, image + "-bare", os.path.join(scratch, "bare")], 1,
           "no glibc version read from its binaries", env)

    # The registry.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    registry = f"127.0.0.1:{server.server_address[1]}"
    manifest = b'{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}'
    digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    Registry.manifests[f"sha-{COMMIT}"] = ("application/vnd.docker.distribution.manifest.v2+json", manifest)
    Registry.manifests[digest] = Registry.manifests[f"sha-{COMMIT}"]
    http_env = {"REGISTRY_SCHEME": "http"}
    expect("the digest of a commit's image", ["digest", registry, "o/arcticwolf", f"sha-{COMMIT}"], 0, digest, http_env)
    expect("a commit with no image is said to have none", ["digest", registry, "o/arcticwolf", f"sha-{OTHER}"], 1,
           f"no image {registry}/o/arcticwolf:sha-{OTHER} (HTTP 404)", http_env)
    expect("an image that is there is found, by its digest", ["find", registry, "o/arcticwolf", f"sha-{COMMIT}"], 0,
           f"digest={digest}\n", http_env)
    got, out = release("find", registry, "o/arcticwolf", f"sha-{OTHER}", env=http_env)
    case("an image that is not there is found absent, and that is no failure", got == 0 and out == "digest=\n",
         f"status {got}", out)
    Registry.refused.add(f"sha-{OTHER}")
    expect("a registry that does not say is not taken for an absent image",
           ["find", registry, "o/arcticwolf", f"sha-{OTHER}"], 1,
           f"no image {registry}/o/arcticwolf:sha-{OTHER} (HTTP 500)", http_env)
    Registry.refused.clear()
    expect("a name given to a digest keeps it", ["retag", registry, "o/arcticwolf", digest, "v0.1.0-rc1"], 0,
           f"{registry}/o/arcticwolf:v0.1.0-rc1 is {digest}", http_env)
    kept = Registry.manifests.get("v0.1.0-rc1")
    case("the name holds the digest's very bytes", kept is not None and kept[1] == manifest
         and kept[0] == "application/vnd.docker.distribution.manifest.v2+json", f"holds {kept}")
    expect("a digest the registry does not have is refused",
           ["retag", registry, "o/arcticwolf", "sha256:" + "0" * 64, "v0.1.0"], 1, "no manifest", http_env)
    server.shutdown()
finally:
    subprocess.run(["docker", "rmi", "-f", image, image + "-bare"], capture_output=True, timeout=DEADLINE)
    shutil.rmtree(scratch, ignore_errors=True)

if failed:
    print(f"release-tests: {len(failed)} cases not as expected")
    sys.exit(1)
print("release-tests: every case as expected")
