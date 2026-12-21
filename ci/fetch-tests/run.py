#!/usr/bin/env python3
"""The tests of nfstest/client/fetch.sh, the client image's clone script.

Usage: ci/fetch-tests/run.py

Each case runs fetch.sh against URLs on this host: a listener that
accepts a connection and never answers (what stalled a clone of cthon04
for an hour on 2026-12-19), and a repository made here with one commit.
The clone limit and the pauses are set short (FETCH_CLONE_SECONDS,
FETCH_PAUSE_SECONDS). Every run of fetch.sh has its own deadline, so a
clone that is never stopped fails its case instead of hanging the run.
Prints one line per case; exits 1 if any case is not as expected.
ci/nfstest.sh runs it with the checker's tests (`selftest`). Needs git,
timeout(1) and python3, as the CI runner has.
"""

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FETCH = os.path.join(HERE, "..", "..", "nfstest", "client", "fetch.sh")
LIMIT = 2
# A run of fetch.sh that has not ended by then is a clone nobody stopped.
DEADLINE = 90
failed = []


def stalling_listener():
    """A port on 127.0.0.1 that accepts every connection and never
    answers; the connections are held open until the tests end."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    held = []

    def accept():
        while True:
            conn, _ = server.accept()
            held.append(conn)

    threading.Thread(target=accept, daemon=True).start()
    return server.getsockname()[1]


def repository(where):
    """A bare repository with one commit; returns (file:// URL, commit)."""
    work = os.path.join(where, "work")
    bare = os.path.join(where, "suite.git")
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t",
    )
    for argv in (
        ["git", "init", "--quiet", work],
        ["git", "-C", work, "commit", "--quiet", "--allow-empty", "-m", "one"],
        ["git", "clone", "--quiet", "--bare", work, bare],
    ):
        subprocess.run(argv, check=True, env=env, capture_output=True)
    commit = subprocess.run(
        ["git", "-C", bare, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return "file://" + bare, commit


def fetch(commit, dest, urls, limit=LIMIT):
    """Runs fetch.sh; returns (exit status or None past the deadline,
    its output, seconds taken)."""
    env = dict(os.environ, FETCH_CLONE_SECONDS=str(limit), FETCH_PAUSE_SECONDS="0")
    start = time.monotonic()
    # A session of its own: past the deadline the whole group goes, the
    # git processes under fetch.sh too, which would otherwise hold the
    # output pipe open and keep this run waiting for ever.
    proc = subprocess.Popen(
        ["sh", FETCH, urls[0], commit, dest, *urls[1:]],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=DEADLINE)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        return None, out, time.monotonic() - start
    return proc.returncode, out, time.monotonic() - start


def case(label, right, why, output):
    print(f"{'ok  ' if right else 'BAD '} {label}")
    if not right:
        failed.append(label)
        print("     " + why)
        for line in output.strip().split("\n")[-8:]:
            print("     | " + line)


scratch = tempfile.mkdtemp(prefix="fetch-tests-")
try:
    port = stalling_listener()
    good, commit = repository(scratch)
    dest = os.path.join(scratch, "suite")
    stalled = [f"http://127.0.0.1:{port}/suite.git", f"git://127.0.0.1:{port}/suite.git"]

    # Both transports stall (git-remote-http is a process of its own, which
    # the limit has to reach too), four tries each, then the good URL. A
    # file left where the clone goes must not get in the way either.
    os.makedirs(dest)
    with open(os.path.join(dest, "left-behind"), "w") as left:
        left.write("x")
    status, out, took = fetch(commit, dest, stalled + [good])
    if status is None:
        case("a stalled clone is stopped at its limit", False,
             f"fetch.sh still running after {DEADLINE} s: no clone was stopped", out)
    else:
        stopped = out.count(f"stopped after {LIMIT} s")
        case(
            "a stalled clone is stopped at its limit, then the next URL",
            status == 0 and stopped == 8 and f"{commit} from {good}" in out
            and os.path.exists(os.path.join(dest, ".git"))
            and not os.path.exists(os.path.join(dest, "left-behind")),
            f"expected status 0, 8 stopped tries and the good URL; got status {status}, {stopped} stopped",
            out,
        )
        # Eight tries of LIMIT seconds; each well under its KILL 10 s later.
        case(
            "each stopped try takes about the limit",
            8 * LIMIT <= took < 8 * (LIMIT + 3) + 10,
            f"took {took:.1f} s for 8 tries of {LIMIT} s",
            out,
        )

    # Every URL stalls: the script fails, naming each, within its bound.
    status, out, took = fetch(commit, dest, stalled)
    case(
        "every URL stalled: the build fails, naming each",
        status == 1 and all(f"{u}: stopped after {LIMIT} s" in out for u in stalled)
        and not os.path.exists(dest),
        f"expected status 1 naming both URLs and no {dest}; got status {status}",
        out,
    )

    # A limit of 0 is no limit to timeout(1): refused, not run unbounded.
    status, out, _ = fetch(commit, dest, [good], limit=0)
    case("a limit of 0 is refused", status == 2 and "would be no limit" in out,
         f"expected status 2; got {status}", out)
finally:
    shutil.rmtree(scratch, ignore_errors=True)

if failed:
    print(f"fetch-tests: {len(failed)} cases not as expected")
    sys.exit(1)
print("fetch-tests: every case as expected")
