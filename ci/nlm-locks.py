#!/usr/bin/env python3
"""nlm-locks.py <command> <file> [arguments]

Locks between clients, as ci/nfstest.sh verify checks them: each command
takes an exclusive fcntl lock of the whole <file> (on a mount without
nolock, a lock the server's lock manager decides) and prints one line.
Every call that may wait runs in a child of its own, ended with SIGKILL
when it has not returned by its deadline: no wait is unbounded.

  hold <file> <ready>        take the lock (F_SETLK), make the file <ready>,
                             and hold it until killed
  try <file> <deadline>      F_SETLK: "OK", or the error's name (EAGAIN
                             when another client holds it), or "still
                             waiting" at <deadline> seconds; then the
                             seconds it took. The lock is let go at once.
  wait <file> <deadline>     F_SETLKW, the same
  turn <file> <deadline> <name>
                             F_SETLKW, the same; under the lock, <file>.held
                             made for 0.3 s ("EEXIST" when another that
                             holds the lock has made it), then <name> added
                             to the file's end
  count <file> <n> <deadline>
                             <n> times: the lock (F_SETLK, again every 10 ms
                             while another holds it), the number in the
                             file read, one more written, the lock let go;
                             then the number. Fails past <deadline> seconds.

Exits 0 when the command ran to its end; what it saw is for the caller to
judge.
"""
import errno
import fcntl
import os
import select
import signal
import sys
import time


def name_of(error):
    return errno.errorcode.get(error.errno, str(error.errno))


def bounded(lock, path, deadline):
    """(what the lock call said, seconds), the call in a child of its own."""
    r, w = os.pipe()
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            fd = os.open(path, os.O_RDWR)
            lock(fd)
            said = "OK"
        except OSError as e:
            said = name_of(e)
        os.write(w, said.encode())
        os._exit(0)
    os.close(w)
    ready, _, _ = select.select([r], [], [], deadline)
    took = time.monotonic() - started
    if ready:
        said = os.read(r, 64).decode()
    else:
        said = "still waiting"
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(r)
    return said, took


def turn(path, name):
    def lock(fd):
        fcntl.lockf(fd, fcntl.LOCK_EX)
        os.close(os.open(path + ".held", os.O_CREAT | os.O_EXCL))
        time.sleep(0.3)
        os.lseek(fd, 0, os.SEEK_END)
        os.write(fd, name.encode())
        os.unlink(path + ".held")
    return lock


def hold(path, ready):
    fd = os.open(path, os.O_RDWR)
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with open(ready, "w") as made:
        made.write("%d\n" % os.getpid())
    print("holding %s" % path, flush=True)
    while True:
        time.sleep(3600)


def count(path, times, deadline):
    end = time.monotonic() + deadline
    fd = os.open(path, os.O_RDWR)
    for _ in range(times):
        while True:
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                if time.monotonic() > end:
                    sys.exit("count: past %s s" % deadline)
                time.sleep(0.01)
        text = os.pread(fd, 64, 0).decode().strip()
        number = int(text) if text else 0
        data = ("%d\n" % (number + 1)).encode()
        os.pwrite(fd, data, 0)
        os.ftruncate(fd, len(data))
        fcntl.lockf(fd, fcntl.LOCK_UN)
    os.close(fd)
    with open(path) as done:
        print("count %s" % done.read().strip(), flush=True)


def main():
    command, path = sys.argv[1], sys.argv[2]
    if command == "hold":
        hold(path, sys.argv[3])
    elif command in ("try", "wait"):
        how = fcntl.LOCK_EX | (fcntl.LOCK_NB if command == "try" else 0)
        said, took = bounded(lambda fd: fcntl.lockf(fd, how), path, float(sys.argv[3]))
        print("%s %s after %.1f s" % (command, said, took), flush=True)
    elif command == "turn":
        said, took = bounded(turn(path, sys.argv[4]), path, float(sys.argv[3]))
        print("turn %s after %.1f s" % (said, took), flush=True)
    elif command == "count":
        count(path, int(sys.argv[3]), float(sys.argv[4]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
