#!/usr/bin/env python3
"""The tests of ci/probes-check.py.

Usage: ci/probes-tests/run.py <stops>

<stops> is a record of two stops that ci/nfstest.sh has just written as
verify writes them (`probes_selftest`: the first a process killed in its
pod, 1 restart; the second a pod deleted, 0), so that what the shell
writes is what the check reads. Each case makes the namespace's events and
pods around those stops, runs the check, and holds it to a verdict, pass
or fail, and for a failure to a line it has to print, so that a case fails
for the reason it is about. Prints one line per case; exits 1 if any case
is not as expected. ci/nfstest.sh runs it before the suites (`selftest`).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "..", "probes-check.py")
failed = []


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(reason, message, first, last=None, count=1, name="arcticwolf-7d9f-abcde"):
    return {
        "involvedObject": {"kind": "Pod", "name": name},
        "reason": reason,
        "message": message,
        "count": count,
        "firstTimestamp": stamp(first),
        "lastTimestamp": stamp(first if last is None else last),
    }


def pod(restarts, container="arcticwolf"):
    return {
        "metadata": {"name": "arcticwolf-7d9f-abcde"},
        "status": {"containerStatuses": [{"name": container, "restartCount": restarts}]},
    }


def main():
    if len(sys.argv) != 2:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    stops_file = sys.argv[1]
    scratch = tempfile.mkdtemp(prefix="probes-tests-")
    try:
        return run(stops_file, scratch)
    finally:
        shutil.rmtree(scratch)


def run(stops_file, scratch):
    # Read back: two lines, as kill_window_close writes them.
    with open(stops_file) as file:
        lines = file.read().splitlines()
    now = int(time.time())
    stops = [tuple(int(f) for f in line.split()) for line in lines]
    shape = (
        len(stops) == 2
        and [r for _, _, r in stops] == [1, 0]
        and all(now - 60 <= s and 6 <= e - s <= 8 for s, e, _ in stops)
    )
    print("%s  the stops written are read back: %r" % ("ok  " if shape else "FAIL", lines))
    if not shape:
        failed.append("read back")
        return 1
    (start, end, _), _ = stops
    inside, outside = start + 2, end + 600
    readiness = "Readiness probe failed: arcticwolf: no answer to NFS NULL"
    liveness = "Liveness probe failed: arcticwolf: no answer to NFS NULL"
    scheduled = event("Scheduled", "Successfully assigned arcticwolf-nfstest/arcticwolf-7d9f-abcde", start - 300)

    def case(label, events, pods, expect, says=None, stops=stops_file):
        files = []
        for name, items in (("events", events), ("pods", pods)):
            path = os.path.join(scratch, name)
            with open(path, "w") as file:
                json.dump({"items": items}, file)
            files.append(path)
        done = subprocess.run(
            [sys.executable, CHECK, stops, *files], capture_output=True, text=True
        )
        output = done.stdout + done.stderr
        verdict = "pass" if done.returncode == 0 else "fail"
        good = verdict == expect and (says is None or says in output)
        print("%s  %s" % ("ok  " if good else "FAIL", label))
        if not good:
            failed.append(label)
            print("      expected %s%s, got %s (exit %d):" % (
                expect, "" if says is None else " saying %r" % says, verdict, done.returncode))
            for line in output.splitlines():
                print("      | " + line)

    case("no probe failed, one restart as the stops make", [scheduled], [pod(1)], "pass",
         "none outside the 2 stop(s); 1 restart(s)")
    case("a readiness failure inside a stop", [scheduled, event("Unhealthy", readiness, inside)],
         [pod(1)], "pass", "probe failed: ")
    case("a liveness failure inside a stop, again inside it", [
        event("Unhealthy", liveness, inside, inside + 3, count=2)], [pod(1)], "pass")
    case("a readiness failure outside every stop", [scheduled, event("Unhealthy", readiness, outside)],
         [pod(1)], "fail", "Readiness probe failed outside the stops")
    case("a readiness failure before the first stop",
         [event("Unhealthy", readiness, start - 120)], [pod(1)], "fail", "outside the stops")
    case("a liveness failure that began inside a stop and was seen again after it",
         [event("Unhealthy", liveness, inside, outside, count=5)], [pod(1)], "fail",
         "Liveness probe failed outside the stops")
    case("the failure outside names the probe, when, and the pod's events",
         [scheduled, event("Unhealthy", readiness, outside)], [pod(1)], "fail",
         "Successfully assigned arcticwolf-nfstest/arcticwolf-7d9f-abcde")
    case("a startup probe failing outside the stops is not counted",
         [event("Unhealthy", "Startup probe failed: no answer", outside)], [pod(1)], "pass")
    case("killed for a probe", [event(
        "Killing", "Container arcticwolf failed liveness probe, will be restarted", inside)],
        [pod(1)], "fail", "killed for a probe")
    case("killed to be deleted is not for a probe", [event(
        "Killing", "Stopping container arcticwolf", inside)], [pod(1)], "pass")
    case("one restart more than the stops make", [], [pod(2)], "fail",
         "restarted 2 times, the stops account for 1")
    case("no restart where a stop made one", [], [pod(0)], "fail",
         "restarted 0 times, the stops account for 1")
    case("no server's container to count", [], [pod(1, container="other")], "fail",
         "no pod has a container arcticwolf")
    case("an event of the events.k8s.io form inside a stop", [{
        "involvedObject": {"name": "arcticwolf-7d9f-abcde"}, "reason": "Unhealthy",
        "message": readiness, "eventTime": stamp(inside).replace("Z", ".000000Z"),
        "series": {"count": 2, "lastObservedTime": stamp(inside + 1).replace("Z", ".000000Z")}}],
        [pod(1)], "pass")

    missing = os.path.join(scratch, "no-such-stops")
    case("no record of the stops", [], [pod(0)], "fail", "no record of the server's stops", stops=missing)
    empty = os.path.join(scratch, "empty-stops")
    open(empty, "w").close()
    case("a deployment no check stopped, nothing failed", [], [pod(0)], "pass",
         "none outside the 0 stop(s)", stops=empty)
    case("a deployment no check stopped, a readiness failure", [event("Unhealthy", readiness, inside)],
         [pod(0)], "fail", "outside the stops", stops=empty)
    bad = os.path.join(scratch, "bad-stops")
    with open(bad, "w") as file:
        file.write("%d %d\n" % (start, end))
    case("a line of the record that is not a stop", [], [pod(1)], "fail",
         "is not '<start> <end> <restarts>'", stops=bad)

    if failed:
        print("probes-tests: %d cases not as expected" % len(failed))
        return 1
    print("probes-tests: every case as expected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
