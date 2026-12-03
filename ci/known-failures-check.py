#!/usr/bin/env python3
"""Compare a client test suite's log with the failures already known.

Usage: known-failures-check.py <suite> <log> <known-failures> [kernel] [--subset]

<suite> is nfstest_posix, cthon04 or pjdfstest; [kernel] is the release of
the kernel whose NFS client ran the suite (default: this host's, `uname -r`,
which a client container shares). --subset (nfstest_posix only) says the run
was asked for some test cases only (NFSTEST_CASES): its floor is not held.

The run passes when its failures are exactly the known ones and it ran what
its list says it runs. It fails on a failure that is not listed (a
regression), on a listed failure that no longer happens (fixed: delete its
line), on a run that ran more or less than its floor, and on a log that does
not show a whole run (no summary, a test that bailed out, a test file that
ran another number of tests than it planned, a run that timed out).

The lists:

  nfstest_posix  one assertion per line, `<test case> | <assertion text>`; a
                 line may repeat. Only the test cases that ran are compared.
  cthon04        one program per line, `<dir>/<program>` (`basic/test6`).
  pjdfstest      one assertion per line, `<dir>/<file.t> <number>`
                 (`chmod/12.t 3`): the names inside the tests are random per
                 run, so the number is the key. A file that exits non-zero
                 is `<dir>/<file.t> exit`.

Each list states its floor, what a whole run runs, in lines that begin with
`ran`, and the run is held to it exactly: fewer fails, and so does more,
until the floor is changed in the change that says why.

  nfstest_posix  `ran units=<test cases> results=<assertions>`
  cthon04        `ran <dir>/<program>`, one line per program
  pjdfstest      `ran files=<test files> results=<assertions>`

In the cthon04 and pjdfstest lists a `#` starts a comment, on a line of its
own (the cause of the lines under it) or after a key. A key followed by
`kernel=<release>` is known only on a client kernel whose release starts
with <release> (`kernel=6.8` matches 6.8.0-151-generic); several such words
mean any of them. Every listed program or file must have run.

A pjdfstest failure counts unless it is pjdfstest's own TODO, which its
misc.sh prints as exactly `not ok <n> # TODO <reason>`: a `# TODO` inside
a failure's description does not hide it.

ci/nfstest.sh adds `SUITE TIMED OUT ...` to a log whose suite it stopped.
"""

import os
import re
import sys
from collections import Counter

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
TIMED_OUT = re.compile(r"^SUITE TIMED OUT\b.*$")


def read_lines(path):
    with open(path, errors="replace") as log:
        return [ANSI.sub("", line.rstrip("\n").rstrip("\r")) for line in log]


class Run:
    """What a log shows: the units that ran (test cases, programs, files),
    the failures by key, how many results there were, and why the log is not
    a whole run, if it is not."""

    def __init__(self):
        self.ran = set()
        self.failures = Counter()
        self.texts = {}
        self.total = 0
        self.broken = []


# nfstest_posix ------------------------------------------------------------

POSIX_RUNNING = re.compile(r"^\s*TEST: Running test '([^']+)'")
POSIX_RESULT = re.compile(r"^\s*(PASS|FAIL): (.*)$")
POSIX_TAGGED = re.compile(r"^\s*(PASS|FAIL|TEST|TIME|INFO|WARN|BUG|DBG\d*): ")
POSIX_COUNTS = re.compile(r" \(\d+ passed, \d+ failed\)$")
POSIX_SUMMARY = re.compile(r"^(\d+) tests \((\d+) passed, (\d+) failed\)")


def parse_posix(lines):
    run, test, total = Run(), None, None
    for index, line in enumerate(lines):
        if match := POSIX_RUNNING.match(line):
            test = match.group(1)
            run.ran.add(test)
        elif match := POSIX_SUMMARY.match(line):
            total = int(match.group(1))
        elif (match := POSIX_RESULT.match(line)) and match.group(1) == "FAIL":
            text = POSIX_COUNTS.sub("", match.group(2))
            if text.startswith("Traceback"):
                text = f"Traceback: {traceback_cause(lines[index + 1:])}"
            run.failures[f"{test} | {text}"] += 1
    if total is None:
        run.broken.append("no summary in the log; the suite did not finish")
    else:
        run.total = total
    return run


def traceback_cause(following):
    """The exception line that ends a traceback printed after a FAIL."""
    cause = "unknown"
    for line in following:
        if not line.strip() or POSIX_TAGGED.match(line):
            break
        cause = line.strip()
    return cause


def unit_of_posix(key):
    return key.partition(" | ")[0]


# cthon04 (nfstest/client/cthon04-run.sh) ---------------------------------

CTHON_RESULT = re.compile(r"^CTHON04 (PASS|FAIL) (\S+)$")
CTHON_DONE = re.compile(r"^CTHON04 DONE (\d+)$")


def parse_cthon(lines):
    run, done = Run(), None
    for line in lines:
        if match := CTHON_RESULT.match(line):
            program = match.group(2)
            if program in run.ran:
                run.broken.append(f"{program}: two results")
            if done is not None:
                run.broken.append(f"{program}: a result after 'CTHON04 DONE'")
            run.ran.add(program)
            run.total += 1
            if match.group(1) == "FAIL":
                run.failures[program] += 1
        elif match := CTHON_DONE.match(line):
            if done is not None:
                run.broken.append("two 'CTHON04 DONE' lines")
            done = int(match.group(1))
    if done is None:
        run.broken.append("no 'CTHON04 DONE' line; the run did not finish")
    elif done != run.total:
        run.broken.append(f"{run.total} results, but the run says {done}")
    return run


def unit_of_cthon(key):
    return key


# pjdfstest under `prove -rv` ----------------------------------------------

PROVE_FILE = re.compile(r"^(?:\[\d\d:\d\d:\d\d\] )?(\S+/\S+\.t) \.+")
TAP_PLAN = re.compile(r"^1\.\.(\d+)")
TAP_RESULT = re.compile(r"^(not )?ok (\d+)\b(.*)$")
# pjdfstest's own TODO (tests/misc.sh): `not ok <n> # TODO <reason>`.
TAP_TODO = re.compile(r"^ # TODO\b")
PROVE_DUBIOUS = re.compile(r"Dubious, test returned (\d+)")
PROVE_FILES = re.compile(r"^Files=(\d+), Tests=(\d+)")
PROVE_RESULT = re.compile(r"^Result: (PASS|FAIL)")


def short_name(path):
    """`chmod/00.t` for /opt/pjdfstest/tests/chmod/00.t."""
    parts = path.split("/")
    return "/".join(parts[-2:])


def parse_pjdfstest(lines):
    run = Run()
    plans, numbers = {}, {}
    current, files, tests, result = None, None, None, None
    for line in lines:
        if line.startswith("Bail out!"):
            run.broken.append(f"{current}: {line}")
        elif match := PROVE_FILE.match(line):
            current = short_name(match.group(1))
            if current in run.ran:
                run.broken.append(f"{current}: ran twice")
            run.ran.add(current)
            numbers.setdefault(current, [])
        elif match := PROVE_FILES.match(line):
            files, tests = int(match.group(1)), int(match.group(2))
            current = None
        elif match := PROVE_RESULT.match(line):
            result = match.group(1)
        elif current is None:
            continue
        elif match := TAP_PLAN.match(line):
            if current in plans:
                run.broken.append(f"{current}: two plans")
            plans[current] = int(match.group(1))
        elif match := TAP_RESULT.match(line):
            number = int(match.group(2))
            numbers[current].append(number)
            if match.group(1) and not TAP_TODO.match(match.group(3)):
                key = f"{current} {number}"
                run.failures[key] += 1
                run.texts[key] = match.group(3).strip(" -")
        elif match := PROVE_DUBIOUS.search(line):
            run.failures[f"{current} exit"] += 1
            run.texts[f"{current} exit"] = f"exit status {match.group(1)}"
    for name in sorted(run.ran):
        seen = numbers.get(name, [])
        planned = plans.get(name)
        if planned is None:
            run.broken.append(f"{name}: no plan")
        elif sorted(seen) != list(range(1, planned + 1)):
            run.broken.append(f"{name}: planned {planned} tests, ran {len(seen)}")
        run.total += len(seen)
    if files is None or result is None:
        run.broken.append("no prove summary in the log; the suite did not finish")
    elif files != len(run.ran) or tests != run.total:
        run.broken.append(
            f"prove counted {files} files and {tests} tests, "
            f"the log shows {len(run.ran)} and {run.total}"
        )
    return run


def unit_of_pjdfstest(key):
    return key.rpartition(" ")[0]


# The lists -----------------------------------------------------------------


class Listing:
    """A list: the known failures by key (a count of 0 for a key whose
    `kernel=` excludes this kernel), and the floor it states."""

    def __init__(self):
        self.known = Counter()
        self.floor_units = set()
        self.floor_counts = {}


def refuse(path, number, why):
    sys.exit(f"{path}:{number}: {why}")


def parse_floor(listing, words, counted, path, number):
    """A `ran` line: `ran <unit>` (no counts named) or `ran a=N b=M`."""
    if counted:
        for word in words[1:]:
            name, equals, value = word.partition("=")
            if not equals or name not in counted or not value.isdigit():
                refuse(path, number, f"expected 'ran {' '.join(n + '=<n>' for n in counted)}'")
            if name in listing.floor_counts:
                refuse(path, number, f"{name} is stated twice")
            listing.floor_counts[name] = int(value)
    else:
        if len(words) != 2 or "/" not in words[1]:
            refuse(path, number, "expected 'ran <dir>/<program>'")
        if words[1] in listing.floor_units:
            refuse(path, number, f"{words[1]} is stated twice")
        listing.floor_units.add(words[1])


def parse_known_posix(path, _kernel):
    listing = Listing()
    with open(path) as lines:
        for number, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.split()[0] == "ran" and " | " not in line:
                parse_floor(listing, line.split(), ("units", "results"), path, number)
                continue
            test, separator, text = line.partition(" | ")
            if not separator:
                refuse(path, number, "expected '<test> | <assertion>'")
            listing.known[f"{test} | {text}"] += 1
    return listing


def parse_known_keyed(words_in_key, counted, valid_key):
    def parse(path, kernel):
        listing = Listing()
        with open(path) as lines:
            for number, line in enumerate(lines, 1):
                words = line.partition("#")[0].split()
                if not words:
                    continue
                if words[0] == "ran":
                    parse_floor(listing, words, counted, path, number)
                    continue
                if len(words) < words_in_key:
                    refuse(path, number, f"expected a key of {words_in_key} words")
                key = " ".join(words[:words_in_key])
                if not valid_key(words[:words_in_key]):
                    refuse(path, number, f"{key!r} is not a key of this suite")
                kernels = []
                for word in words[words_in_key:]:
                    if not word.startswith("kernel=") or word == "kernel=":
                        refuse(path, number, f"unexpected {word!r} after the key")
                    kernels.append(word.removeprefix("kernel="))
                if key in listing.known:
                    refuse(path, number, f"{key} is listed twice")
                if not kernels or any(applies(k, kernel) for k in kernels):
                    listing.known[key] += 1
                else:
                    listing.known[key] += 0
        return listing

    return parse


def applies(release, kernel):
    """Whether `kernel=<release>` names the running kernel `kernel`: the
    same release, or one it is a prefix of up to a `.` or `-`."""
    return kernel == release or (
        kernel.startswith(release) and kernel[len(release)] in ".-"
    )


def floor_broken(listing, run, counts):
    """How the run differs from the floor its list states."""
    why = []
    if counts is None:
        if not listing.floor_units:
            return ["the list states no floor ('ran <dir>/<program>' lines)"]
        for unit in sorted(listing.floor_units - run.ran):
            why.append(f"{unit} did not run, and the list says it runs")
        for unit in sorted(run.ran - listing.floor_units):
            why.append(f"{unit} ran, and the list does not say it runs")
        return why
    if set(listing.floor_counts) != set(counts):
        return [f"the list states no floor ('ran {' '.join(n + '=<n>' for n in counts)}')"]
    for name, value in counts.items():
        stated = listing.floor_counts[name]
        if value != stated:
            more = "more" if value > stated else "fewer"
            why.append(f"{name}: {value} ran, {more} than the {stated} the list states")
    return why


SUITES = {
    # parse the log, parse the list, the unit of a key, every listed unit
    # must run, the counts of the floor (None: the units themselves)
    "nfstest_posix": (
        parse_posix,
        parse_known_posix,
        unit_of_posix,
        False,
        lambda run: {"units": len(run.ran), "results": run.total},
    ),
    "cthon04": (
        parse_cthon,
        parse_known_keyed(1, (), lambda words: "/" in words[0]),
        unit_of_cthon,
        True,
        None,
    ),
    "pjdfstest": (
        parse_pjdfstest,
        parse_known_keyed(
            2,
            ("files", "results"),
            lambda words: "/" in words[0]
            and words[0].endswith(".t")
            and (words[1].isdigit() or words[1] == "exit"),
        ),
        unit_of_pjdfstest,
        True,
        lambda run: {"files": len(run.ran), "results": run.total},
    ),
}


def main():
    args = [arg for arg in sys.argv[1:] if arg != "--subset"]
    subset = len(args) != len(sys.argv) - 1
    if len(args) not in (3, 4) or args[0] not in SUITES:
        sys.exit(__doc__)
    suite, log_path, known_path = args[:3]
    kernel = args[3] if len(args) == 4 else os.uname().release
    parse_log, parse_known, unit_of, every_unit_runs, counted = SUITES[suite]
    if subset and suite != "nfstest_posix":
        sys.exit("--subset is for nfstest_posix only")

    lines = read_lines(log_path)
    run = parse_log(lines)
    for line in lines:
        if TIMED_OUT.match(line):
            run.broken.append(f"the suite timed out: {line}")
    listing = parse_known(known_path, kernel)
    if not subset:
        counts = counted(run) if counted else None
        for why in floor_broken(listing, run, counts):
            run.broken.append(f"floor: {why}")
    listed = listing.known
    if every_unit_runs:
        not_run = sorted(k for k in listed if unit_of(k) not in run.ran)
    else:
        not_run = []
    known = Counter(
        {k: n for k, n in listed.items() if n > 0 and unit_of(k) in run.ran}
    )
    regressions = run.failures - known
    fixed = known - run.failures

    for key, count in sorted(regressions.items()):
        text = f"  ({run.texts[key]})" if key in run.texts else ""
        print(f"REGRESSION x{count}: {key}{text}")
    for key, count in sorted(fixed.items()):
        print(f"FIXED x{count}: {key}")
        print(f"    delete this line from {known_path}")
    for key in not_run:
        print(f"NOT RUN: {key} is listed in {known_path}, and did not run")
    for why in run.broken:
        print(f"BROKEN: {why}")

    print(
        f"{suite}: {run.total} results in {len(run.ran)} units, "
        f"{sum(run.failures.values())} failed "
        f"({sum(regressions.values())} not known, "
        f"{sum(fixed.values())} known ones fixed); client kernel {kernel}"
    )
    sys.exit(1 if regressions or fixed or not_run or run.broken else 0)


if __name__ == "__main__":
    main()
