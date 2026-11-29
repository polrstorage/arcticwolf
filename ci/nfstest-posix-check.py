#!/usr/bin/env python3
"""Compare an nfstest_posix log with the failures already known.

Usage: nfstest-posix-check.py <log> <known-failures>

The run passes when its failed assertions are exactly the known ones for the
test cases that ran. It fails on a failure that is not listed (a regression),
on a listed failure that no longer happens (fixed: delete its line), and on a
log without a summary (the suite did not finish).
"""

import re
import sys
from collections import Counter

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RUNNING = re.compile(r"^\s*TEST: Running test '([^']+)'")
RESULT = re.compile(r"^\s*(PASS|FAIL): (.*)$")
TAGGED = re.compile(r"^\s*(PASS|FAIL|TEST|TIME|INFO|WARN|BUG|DBG\d*): ")
COUNTS = re.compile(r" \(\d+ passed, \d+ failed\)$")
SUMMARY = re.compile(r"^(\d+) tests \((\d+) passed, (\d+) failed\)")


def parse_log(path):
    """Return (test cases that ran, Counter of failed assertions, total)."""
    with open(path, errors="replace") as log:
        lines = [ANSI.sub("", line.rstrip("\n")) for line in log]

    ran, failures, total = set(), Counter(), None
    test = None
    for index, line in enumerate(lines):
        if match := RUNNING.match(line):
            test = match.group(1)
            ran.add(test)
        elif match := SUMMARY.match(line):
            total = int(match.group(1))
        elif (match := RESULT.match(line)) and match.group(1) == "FAIL":
            text = COUNTS.sub("", match.group(2))
            if text.startswith("Traceback"):
                text = f"Traceback: {traceback_cause(lines[index + 1:])}"
            failures[(test, text)] += 1
    return ran, failures, total


def traceback_cause(following):
    """The exception line that ends a traceback printed after a FAIL."""
    cause = "unknown"
    for line in following:
        if not line.strip() or TAGGED.match(line):
            break
        cause = line.strip()
    return cause


def parse_known(path):
    known = Counter()
    with open(path) as listing:
        for number, line in enumerate(listing, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            test, separator, text = line.partition(" | ")
            if not separator:
                sys.exit(f"{path}:{number}: expected '<test> | <assertion>'")
            known[(test, text)] += 1
    return known


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    log_path, known_path = sys.argv[1], sys.argv[2]

    ran, failures, total = parse_log(log_path)
    if total is None:
        sys.exit("nfstest_posix: no summary in the log; the suite did not finish")

    known = Counter(
        {key: count for key, count in parse_known(known_path).items() if key[0] in ran}
    )
    regressions = failures - known
    fixed = known - failures

    for (test, text), count in sorted(regressions.items()):
        print(f"REGRESSION x{count}: {test} | {text}")
    for (test, text), count in sorted(fixed.items()):
        print(f"FIXED x{count}: {test} | {text}")
        print(f"    delete this line from {known_path}")

    print(
        f"nfstest_posix: {total} assertions in {len(ran)} test cases, "
        f"{sum(failures.values())} failed "
        f"({sum(regressions.values())} not known, {sum(fixed.values())} known ones fixed)"
    )
    sys.exit(1 if regressions or fixed else 0)


if __name__ == "__main__":
    main()
