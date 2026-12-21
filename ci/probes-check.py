#!/usr/bin/env python3
"""That the pod's probes failed only while the checks stopped the server.

Usage: ci/probes-check.py <stops> <events.json> <pods.json>

<stops> is the record ci/nfstest.sh keeps of the times its checks stop
the server on purpose (`kill_window_close`): one line per stop,
"<start> <end> <restarts>", the first two in epoch seconds, the third how
many restarts of the server's container that stop makes (1 for a process
killed in its pod, 0 for a pod deleted, whose successor starts at 0). It
is a file, not the memory of one process, so that a step that runs after
the suites (CI runs each in a process of its own) judges by the same
stops as the one that made them. <events.json> and <pods.json> are
`kubectl get events -o json` and `kubectl get pods -l app=arcticwolf -o
json` of the test's namespace.

Fails (exit 1) when:
- a readiness or liveness probe failed outside every stop (an `Unhealthy`
  event whose first or last time is outside). A startup probe failing is
  not counted: it is what a starting server does until it listens, and
  one that gave up would show as a kill;
- the kubelet killed the container for a probe (`Killing`);
- the server's container restarted another number of times than the stops
  account for, or there is no such container to ask;
- there is no record of the stops, or a line of it is not one.

On a failure it prints every event of the namespace, oldest first, so that
the step's log says what the pod went through. Its own tests:
ci/probes-tests/run.py (`ci/nfstest.sh selftest`).
"""

import json
import sys
from datetime import datetime, timezone

CONTAINER = "arcticwolf"


def epoch(stamp):
    if not stamp:
        return None
    return int(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp())


def utc(t):
    if t is None:
        return "?"
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_stops(path):
    """The stops recorded, as (start, end, restarts); raises ValueError
    with what is wrong."""
    try:
        with open(path) as file:
            lines = file.read().splitlines()
    except FileNotFoundError:
        raise ValueError(
            "no record of the server's stops at %s: `ci/nfstest.sh deploy` starts it, "
            "and every stop the checks make adds a line" % path
        )
    stops = []
    for number, line in enumerate(lines, 1):
        fields = line.split()
        try:
            start, end, restarts = (int(f) for f in fields)
        except ValueError:
            raise ValueError("%s:%d: %r is not '<start> <end> <restarts>'" % (path, number, line))
        if end < start or restarts < 0:
            raise ValueError("%s:%d: %r ends before it starts, or restarts less than 0" % (path, number, line))
        stops.append((start, end, restarts))
    return stops


def times(e):
    first = epoch(e.get("firstTimestamp") or e.get("eventTime"))
    last = epoch(e.get("lastTimestamp") or (e.get("series") or {}).get("lastObservedTime")) or first
    return first, last


def said(e):
    first, last = times(e)
    count = e.get("count") or (e.get("series") or {}).get("count") or 1
    return "%s %s x%s %s..%s: %s" % (
        e.get("involvedObject", {}).get("name", "?"),
        e.get("reason"),
        count,
        utc(first),
        utc(last),
        e.get("message", "")[:160],
    )


def judge(stops, events, pods):
    """Lines to print, and the failures."""
    out, wrong = [], []
    expected = sum(r for _, _, r in stops)

    def inside(t):
        return t is not None and any(start <= t <= end for start, end, _ in stops)

    out.append(
        "stops: %s; restarts they account for: %d"
        % (", ".join("%s..%s (%d)" % (utc(s), utc(e), r) for s, e, r in stops) or "none", expected)
    )
    counted = 0
    for e in events:
        message, reason = e.get("message", ""), e.get("reason")
        first, last = times(e)
        if reason == "Killing" and "probe" in message:
            wrong.append("killed for a probe: " + said(e))
        elif reason == "Unhealthy":
            counted += 1
            # "Readiness probe failed: ...": which probe, in its own word.
            probe = message.split(" ", 1)[0]
            out.append("probe failed: " + said(e))
            if probe == "Startup":
                continue
            if not (inside(first) and inside(last)):
                wrong.append("%s probe failed outside the stops: %s" % (probe, said(e)))
    seen = False
    for p in pods:
        for s in p.get("status", {}).get("containerStatuses", []):
            out.append("%s %s restarts: %d" % (p["metadata"]["name"], s["name"], s["restartCount"]))
            if s["name"] == CONTAINER:
                seen = True
                if s["restartCount"] != expected:
                    wrong.append(
                        "%s: the server's container restarted %d times, the stops account for %d"
                        % (p["metadata"]["name"], s["restartCount"], expected)
                    )
    if not seen:
        wrong.append("no pod has a container %s whose restarts could be counted" % CONTAINER)
    if wrong:
        out.append("the namespace's events, oldest first:")
        for e in sorted(events, key=lambda e: times(e)[0] or 0):
            out.append("  " + said(e))
    else:
        out.append(
            "probes: %d failure event(s), none outside the %d stop(s); %d restart(s), as the stops make"
            % (counted, len(stops), expected)
        )
    return out, wrong


def main(argv):
    if len(argv) != 4:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        stops = read_stops(argv[1])
    except ValueError as error:
        print("FAILURE:", error, file=sys.stderr)
        return 1
    with open(argv[2]) as file:
        events = json.load(file)["items"]
    with open(argv[3]) as file:
        pods = json.load(file)["items"]
    out, wrong = judge(stops, events, pods)
    for line in out:
        print(line)
    for line in wrong:
        print("FAILURE:", line, file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
