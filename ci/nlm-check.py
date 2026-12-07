#!/usr/bin/env python3
"""nlm-check.py <expect> <file>

What a lock call on an NFS mount returns, each kind a program makes:
flock (non-blocking and blocking), fcntl F_SETLK, F_SETLKW and F_GETLK.
Each runs in a child of its own, ended with SIGKILL if it has not
returned within DEADLINE seconds (a lock call against a server without a
lock manager never returns, and only SIGKILL ends it reliably).

<expect> is what every call must do: "enolck", fail with ENOLCK within
FAST seconds (a mount without nolock: the server answers every request
for a lock NLM4_DENIED_NOLOCKS); or "granted", succeed (a mount with nolock: the
client locks for itself). Prints one line a call, and exits 0 when every
call did what was expected. Run by ci/nfstest.sh verify in the client
image.
"""
import errno
import fcntl
import os
import select
import signal
import struct
import sys
import time

DEADLINE = 10.0
# What "at once" allows. The failure this guards against is a call that
# never returns (killed at DEADLINE); a refused one takes milliseconds
# (4 ms at most measured, the first call's portmap lookup and the
# client's SM_MON to its own rpc.statd included). The bound leaves room
# for a loaded CI machine while still telling a refusal from a wait.
FAST = 5.0
FLOCK = "hhqqi4x"


def call(kind, fd):
    if kind == "flock -n":
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    elif kind == "flock":
        fcntl.flock(fd, fcntl.LOCK_EX)
    elif kind == "F_SETLK":
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    elif kind == "F_SETLKW":
        fcntl.lockf(fd, fcntl.LOCK_EX)
    elif kind == "F_GETLK":
        fcntl.fcntl(fd, fcntl.F_GETLK, struct.pack(FLOCK, fcntl.F_WRLCK, 0, 0, 0, 0))


def run(kind, path):
    """(errno name or "OK" or "still waiting", seconds)."""
    r, w = os.pipe()
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            fd = os.open(path, os.O_RDWR)
            call(kind, fd)
            said = "OK"
        except OSError as e:
            said = errno.errorcode.get(e.errno, str(e.errno))
        os.write(w, said.encode())
        os._exit(0)
    os.close(w)
    ready, _, _ = select.select([r], [], [], DEADLINE)
    took = time.monotonic() - started
    if ready:
        said = os.read(r, 64).decode()
    else:
        said = "still waiting"
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(r)
    return said, took


def main():
    expect, path = sys.argv[1], sys.argv[2]
    wrong = 0
    for kind in ["flock -n", "flock", "F_SETLK", "F_SETLKW", "F_GETLK"]:
        said, took = run(kind, path)
        if expect == "enolck":
            right = said == "ENOLCK" and took < FAST
        else:
            right = said == "OK"
        wrong += not right
        print("%-8s %s after %.3f s%s" % (kind, said, took, "" if right else "  <-- wrong"))
    print("%s: %s" % (expect, "as expected" if not wrong else "%d wrong" % wrong))
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
