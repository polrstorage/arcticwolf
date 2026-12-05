#!/usr/bin/env python3
"""The tests of ci/known-failures-check.py.

Usage: ci/known-failures-tests/run.py

Each case makes a log and a list from the logs of whole runs kept here
(nfstest_posix, cthon04 and pjdfstest against /data, Linux 7.0; xfstests'
auto group, whose log is ./check's output as nfstest/client/xfstests-run.sh
prints it) and their lists, runs the checker on them, and holds it to a verdict, pass or fail,
and for a failure to a line it has to print, so that a case fails for the
reason it is about. Prints one line per case; exits 1 if any case is not
as expected. ci/nfstest.sh runs it before the suites (`selftest`).
"""

import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(HERE, "..", "known-failures-check.py")
KERNEL = "7.0.0-34-generic"
SCRATCH = tempfile.mkdtemp(prefix="known-failures-tests-")
RESULT = re.compile(r"^(not )?ok \d+")


def read(name):
    with open(os.path.join(HERE, name)) as file:
        return file.read()


POSIX, CTHON, PJD, XFS = (
    read(f).split("\n") for f in ("posix.log", "cthon04.log", "pjdfstest.log", "xfstests.log")
)
LISTS = {
    "nfstest_posix": read("nfstest-posix.known-failures"),
    "cthon04": read("cthon04.known-failures"),
    "pjdfstest": read("pjdfstest.known-failures"),
    "xfstests": read("xfstests.known-failures"),
}
failed = []


def case(label, suite, lines, expect, says=None, known=None, kernel=KERNEL, extra=()):
    """Run the checker on `lines` and `known` (default: the suite's list
    here); `expect` is "pass" or "fail", and `says` a text its output has
    to hold."""
    log = os.path.join(SCRATCH, "log")
    listing = os.path.join(SCRATCH, "list")
    with open(log, "w") as file:
        file.write("\n".join(lines))
    with open(listing, "w") as file:
        file.write(LISTS[suite] if known is None else known)
    done = subprocess.run(
        [sys.executable, CHECKER, suite, log, listing, kernel, *extra],
        capture_output=True,
        text=True,
    )
    output = done.stdout + done.stderr
    verdict = "pass" if done.returncode == 0 else "fail"
    right = verdict == expect and (says is None or says in output)
    print(f"{'ok  ' if right else 'BAD '} {label}: {verdict}")
    if not right:
        failed.append(label)
        print("     expected " + expect + (f", saying {says!r}" if says else ""))
        for line in output.strip().split("\n")[-6:]:
            print("     | " + line)


def section(lines, name):
    """(start, end) of the prove section of the test file `name`."""
    start = next(i for i, l in enumerate(lines) if l.startswith(f"/opt/pjdfstest/tests/{name} "))
    end = next(
        i
        for i in range(start + 1, len(lines))
        if lines[i].startswith("/opt/pjdfstest/tests/") or lines[i].startswith("Test Summary Report")
    )
    return start, end


def results_in(lines):
    return sum(1 for l in lines if RESULT.match(l))


def totals(lines, files, tests):
    """`lines` with prove's totals moved by `files` and `tests`."""
    out = []
    for line in lines:
        if match := re.match(r"^Files=(\d+), Tests=(\d+)(.*)$", line):
            line = f"Files={int(match.group(1)) + files}, Tests={int(match.group(2)) + tests}{match.group(3)}"
        out.append(line)
    return out


def replaced(lines, old, new, within=None):
    """`lines` with the first line equal to `old` (inside `within`, a
    (start, end) range) made `new`."""
    start, end = within or (0, len(lines))
    out = list(lines)
    index = next(i for i in range(start, end) if out[i] == old or out[i].startswith(old))
    out[index] = new
    return out


# pjdfstest -----------------------------------------------------------------

case("whole pjdfstest run", "pjdfstest", PJD, "pass")
s, e = section(PJD, "open/00.t")
n = results_in(PJD[s:e])
case("a file without failures does not run, prove's totals to match", "pjdfstest",
     totals(PJD[:s] + PJD[e:], -1, -n), "fail", "floor: files: 237 ran, fewer")
keep, gone_files, gone_tests, skip = [], 0, 0, False
for line in PJD:
    if line.startswith("/opt/pjdfstest/tests/"):
        skip = line.startswith("/opt/pjdfstest/tests/open/")
        gone_files += skip
    if line.startswith("Test Summary Report"):
        skip = False
    gone_tests += skip and bool(RESULT.match(line))
    if not skip:
        keep.append(line)
case("a whole directory does not run, prove's totals to match", "pjdfstest",
     totals(keep, -gone_files, -gone_tests), "fail", "floor: files")
s2, e2 = section(PJD, "rename/20.t")
case("a listed file does not run", "pjdfstest",
     totals(PJD[:s2] + PJD[e2:], -1, -results_in(PJD[s2:e2])), "fail", "NOT RUN: rename/20.t")
case("the log stops half-way", "pjdfstest", PJD[: len(PJD) // 2], "fail", "no prove summary")
case("an empty log", "pjdfstest", [], "fail", "no prove summary")
case("the summary alone", "pjdfstest",
     ["Files=238, Tests=8798, 1 wallclock secs", "Result: PASS"], "fail", "floor: files: 0 ran")
case("a file reduced to '1..1 / ok 1', prove's totals to match", "pjdfstest",
     totals(PJD[: s + 1] + ["1..1", "ok 1", "ok"] + PJD[e:], 0, 1 - n), "fail", "floor: results")
case("a failure not listed", "pjdfstest",
     replaced(PJD, "ok 5", "not ok 5 - tried 'x', expected 0, got EIO", (s, e)), "fail",
     "REGRESSION x1: open/00.t 5")
s3, e3 = section(PJD, "unlink/14.t")
case("a listed failure passes", "pjdfstest", replaced(PJD, "not ok 4", "ok 4", (s3, e3)), "fail",
     "FIXED x1: unlink/14.t 4")
case("pjdfstest's own TODO is not a failure", "pjdfstest",
     replaced(PJD, "ok 5", "not ok 5 # TODO whatever", (s, e)), "pass")
case("a failure whose own text holds '# TODO' counts", "pjdfstest",
     replaced(PJD, "ok 5", "not ok 5 - tried 'open a # TODO b', expected 0, got EIO", (s, e)),
     "fail", "REGRESSION x1: open/00.t 5")
half = PJD[s:e][: (e - s) // 2]
case("a file stops half-way, prove's totals to match", "pjdfstest",
     totals(PJD[:s] + half + PJD[e:], 0, results_in(half) - n), "fail", "open/00.t: planned")
plan = next(l for l in PJD[s:e] if l.startswith("1.."))
case("a file runs more than it planned", "pjdfstest",
     replaced(PJD, plan, "1..3", (s, e)), "fail", "open/00.t: planned 3 tests")
case("a file prints no plan", "pjdfstest",
     PJD[:s] + [l for l in PJD[s:e] if l != plan] + PJD[e:], "fail", "open/00.t: no plan")
case("a file prints nothing, prove's totals to match", "pjdfstest",
     totals(PJD[: s + 1] + PJD[e:], 0, -n), "fail", "open/00.t: no plan")
case("a file exits non-zero after all its tests", "pjdfstest",
     PJD[:e] + ["Dubious, test returned 1 (wstat 256, 0x100)"] + PJD[e:], "fail",
     "REGRESSION x1: open/00.t exit")
case("Bail out!", "pjdfstest", PJD[: s + 3] + ["Bail out!"] + PJD[s + 3:], "fail", "Bail out!")
case("a stray 'ok 3' inside a file", "pjdfstest", PJD[: s + 3] + ["ok 3"] + PJD[s + 3:], "fail",
     "open/00.t: planned")
case("cthon04 lines inside the pjdfstest log", "pjdfstest",
     PJD[: s + 3] + ["CTHON04 FAIL basic/test1", "CTHON04 DONE 1"] + PJD[s + 3:], "pass")
case("a test prints a line shaped like a prove file line", "pjdfstest",
     PJD[: s + 3] + ["/opt/pjdfstest/tests/zzz/99.t .... "] + PJD[s + 3:], "fail", "zzz/99.t: no plan")
case("a file runs twice", "pjdfstest", PJD[:e] + PJD[s:e] + PJD[e:], "fail", "open/00.t: ran twice")
case("'Result: PASS' with failures in the log", "pjdfstest",
     [("Result: PASS" if l.startswith("Result:") else l) for l in PJD], "pass")
case("'Result: NOTESTS'", "pjdfstest",
     ["Files=0, Tests=0, 0 wallclock secs", "Result: NOTESTS"], "fail", "no prove summary")
case("carriage returns (docker run -t)", "pjdfstest", [l + "\r" for l in PJD], "pass")
case("the suite timed out", "pjdfstest", PJD + ["SUITE TIMED OUT after 1800 s"], "fail",
     "BROKEN: the suite timed out")

# pjdfstest lists -----------------------------------------------------------

LIST = LISTS["pjdfstest"]
case("every line for another kernel", "pjdfstest", PJD, "fail", "REGRESSION",
     known="\n".join((l + " kernel=6.8") if l[:1].isalpha() and not l.startswith("ran") else l
                     for l in LIST.split("\n")))
case("a key that never fails, for another kernel", "pjdfstest", PJD, "pass",
     known=LIST + "open/00.t 5 kernel=9.9\n")
case("a key of an assertion that does not exist", "pjdfstest", PJD, "fail",
     "FIXED x1: open/00.t 99999", known=LIST + "open/00.t 99999\n")
case("a line listed twice", "pjdfstest", PJD, "fail", "listed twice", known=LIST + "unlink/14.t 4\n")
case("a line listed twice, once for another kernel", "pjdfstest", PJD, "fail", "listed twice",
     known=LIST + "unlink/14.t 4 kernel=6.8\n")
case("a one-word key", "pjdfstest", PJD, "fail", "a key of 2 words", known=LIST + "unlink/14.t\n")
case("a key whose number is not one", "pjdfstest", PJD, "fail", "not a key",
     known=LIST + "unlink/14.t four\n")
case("junk after a key", "pjdfstest", PJD, "fail", "unexpected 'flaky'",
     known=LIST + "open/00.t 5 flaky\n")
case("a key of a file that does not exist", "pjdfstest", PJD, "fail", "NOT RUN: nosuch/00.t 1",
     known=LIST + "nosuch/00.t 1\n")
case("kernel=7 on 7.0.0-34", "pjdfstest", PJD, "pass",
     known=LIST.replace("unlink/14.t 4", "unlink/14.t 4 kernel=7"))
case("kernel=7.0.0-34-generic on itself", "pjdfstest", PJD, "pass",
     known=LIST.replace("unlink/14.t 4", "unlink/14.t 4 kernel=7.0.0-34-generic"))
case("kernel=7.0.0-3, a prefix that is not a part", "pjdfstest", PJD, "fail",
     "REGRESSION x1: unlink/14.t 4", known=LIST.replace("unlink/14.t 4", "unlink/14.t 4 kernel=7.0.0-3"))
case("an empty list", "pjdfstest", PJD, "fail", "states no floor", known="")
case("an exit key for a file that exits 0", "pjdfstest", PJD, "fail", "FIXED x1: open/00.t exit",
     known=LIST + "open/00.t exit\n")
case("the floor says one file more", "pjdfstest", PJD, "fail", "fewer than the 239",
     known=LIST.replace("files=238", "files=239"))
case("the floor says one assertion fewer", "pjdfstest", PJD, "fail", "more than the 8797",
     known=LIST.replace("results=8798", "results=8797"))
case("the floor names an unknown count", "pjdfstest", PJD, "fail", "expected 'ran files=<n>",
     known=LIST.replace("results=8798", "asserts=8798"))
case("the floor stated twice", "pjdfstest", PJD, "fail", "stated twice",
     known=LIST + "ran files=238\n")

# cthon04 -------------------------------------------------------------------

case("whole cthon04 run", "cthon04", CTHON, "pass")
mod = [("CTHON04 DONE 29" if l.startswith("CTHON04 DONE") else l)
       for l in CTHON if l != "CTHON04 PASS special/bigfile2"]
case("special/bigfile2 never ran, DONE 29", "cthon04", mod, "fail",
     "floor: special/bigfile2 did not run")
mod = [("CTHON04 DONE 9" if l.startswith("CTHON04 DONE") else l) for l in CTHON
       if not l.startswith(("CTHON04 PASS special/", "CTHON04 PASS general/"))]
case("only the nine basic programs, DONE 9", "cthon04", mod, "fail", "floor: general/4lrg did not run")
mod = [("CTHON04 DONE 31" if l.startswith("CTHON04 DONE") else l) for l in CTHON]
case("a program the list does not name", "cthon04",
     mod[:-1] + ["CTHON04 PASS special/extra"] + mod[-1:], "fail",
     "floor: special/extra ran, and the list does not say")
case("a failure not listed", "cthon04", [l.replace("PASS basic/test5", "FAIL basic/test5") for l in CTHON],
     "fail", "REGRESSION x1: basic/test5")
case("a listed failure passes", "cthon04", [l.replace("FAIL basic/test6", "PASS basic/test6") for l in CTHON],
     "fail", "FIXED x1: basic/test6")
case("no DONE", "cthon04", [l for l in CTHON if not l.startswith("CTHON04 DONE")], "fail",
     "no 'CTHON04 DONE'")
case("DONE says 30, 29 results", "cthon04", [l for l in CTHON if l != "CTHON04 PASS special/bigfile2"],
     "fail", "29 results, but the run says 30")
case("a result line twice", "cthon04", CTHON[:5] + ["CTHON04 PASS basic/test6"] + CTHON[5:], "fail",
     "basic/test6: two results")
case("'CTHON04 DONE 30' early, then the run dies", "cthon04", CTHON[:40] + ["CTHON04 DONE 30"], "fail",
     "but the run says 30")
case("a result after DONE", "cthon04", CTHON + ["CTHON04 PASS basic/test1"], "fail",
     "a result after 'CTHON04 DONE'")
case("an empty log", "cthon04", [], "fail", "no 'CTHON04 DONE'")
case("the listed failure for another kernel", "cthon04", CTHON, "fail", "REGRESSION x1: basic/test6",
     known=LISTS["cthon04"].replace("basic/test6\n", "basic/test6 kernel=6.8\n", 1))
case("a listed program that never runs", "cthon04", CTHON, "fail", "NOT RUN: lock/tlock",
     known=LISTS["cthon04"] + "lock/tlock\n")
case("a list without the floor", "cthon04", CTHON, "fail", "states no floor", known="basic/test6\n")
case("carriage returns (docker run -t)", "cthon04", [l + "\r" for l in CTHON], "pass")
case("the suite timed out", "cthon04", CTHON[:40] + ["SUITE TIMED OUT after 600 s"], "fail",
     "BROKEN: the suite timed out")

# nfstest_posix -------------------------------------------------------------

case("whole nfstest_posix run", "nfstest_posix", POSIX, "pass")
i = next(i for i, l in enumerate(POSIX) if re.match(r"^\s*PASS: ", l))
mod = list(POSIX)
mod[i] = mod[i].replace("PASS:", "FAIL:", 1)
case("a failure not listed", "nfstest_posix", mod, "fail", "REGRESSION x1")
case("no summary", "nfstest_posix", [l for l in POSIX if not re.match(r"^\d+ tests \(", l)], "fail",
     "no summary")
case("the summary alone", "nfstest_posix", ["461 tests (461 passed, 0 failed)"], "fail",
     "floor: units: 0 ran")
summary = [l for l in POSIX if re.match(r"^\d+ tests \(", l)]
case("half the test cases, summary kept", "nfstest_posix", POSIX[: len(POSIX) // 2] + summary, "fail",
     "floor: units")
case("half the test cases asked for (--subset)", "nfstest_posix", POSIX[: len(POSIX) // 2] + summary,
     "pass", extra=("--subset",))
case("the floor says another count", "nfstest_posix", POSIX, "fail", "more than the 460",
     known="ran units=33 results=460\n")

# xfstests --------------------------------------------------------------------

XFS_LINE = re.compile(r"^((?:generic|nfs|shared)/\d+)\s+(.*)$")
XFS_SUMMARY = ("Ran:", "Not run:", "Failures:", "Failed ", "Passed all ")


def check_log(lines):
    """`lines` with ./check's summary made again from its test lines, as
    ./check would print it for them."""
    body = [l for l in lines if not l.startswith(XFS_SUMMARY)]
    ran, not_run, failures = [], [], []
    for line in body:
        if match := XFS_LINE.match(line):
            test, result = match.groups()
            if result == "[expunged]":
                continue
            ran.append(test)
            if result.startswith("[not run]"):
                not_run.append(test)
            elif not re.fullmatch(r"(\d+s \.\.\.\s+)?\d+s", result):
                failures.append(test)
    end = next(i for i, l in enumerate(body) if l.startswith("XFSTESTS CHECK EXIT"))
    summary = [f"Ran: {' '.join(ran)}", f"Not run: {' '.join(not_run)}"]
    if failures:
        summary += [f"Failures: {' '.join(failures)}", f"Failed {len(failures)} of {len(ran)} tests"]
    else:
        summary += [f"Passed all {len(ran)} tests"]
    return body[:end] + summary + [""] + body[end:]


def result_of(lines, test, result):
    """`lines` with the result of `test` made `result`, and the summary
    made again."""
    out = [f"{test}        {result}" if XFS_LINE.match(l) and l.split()[0] == test else l
           for l in lines]
    return check_log(out)


XLIST = LISTS["xfstests"]
KINDS = {"ran": [], "notrun": [], "fails": []}
for words in (l.partition("#")[0].split() for l in XLIST.split("\n")):
    if words:
        KINDS[words[0] if words[0] in KINDS else "fails"].append(words[-1])
# A listed failure, a test that runs and passes, a test listed as not run.
FAILS = KINDS["fails"][0]
PASSES = next(t for t in KINDS["ran"] if t not in KINDS["fails"])
NOTRUN = KINDS["notrun"][0]

case("whole xfstests run", "xfstests", XFS, "pass")
case("the summary made again is the same", "xfstests", check_log(XFS), "pass")
case("a failure not listed", "xfstests", result_of(XFS, PASSES, "- output mismatch (see x)"),
     "fail", f"REGRESSION x1: {PASSES}  (- output mismatch")
case("a test fails with an exit status", "xfstests",
     result_of(XFS, PASSES, "[failed, exit status 1]- output mismatch (see x)"), "fail",
     f"REGRESSION x1: {PASSES}")
case("a listed failure passes", "xfstests", result_of(XFS, FAILS, "3s"), "fail", f"FIXED x1: {FAILS}")
case("a listed failure passes, with the time of the run before", "xfstests",
     result_of(XFS, FAILS, "4s ...  3s"), "fail", f"FIXED x1: {FAILS}")
case("a test that ran does not run", "xfstests",
     result_of(XFS, PASSES, "[not run] something is missing"), "fail",
     f"floor: {PASSES} did not run")
case("a listed failure does not run", "xfstests",
     result_of(XFS, FAILS, "[not run] something is missing"), "fail", f"NOT RUN: {FAILS}")
case("a test that ran is expunged", "xfstests", result_of(XFS, PASSES, "[expunged]"), "fail",
     f"floor: {PASSES} did not run")
case("a test listed as not run runs", "xfstests", result_of(XFS, NOTRUN, "3s"), "fail",
     f"notrun: {NOTRUN} ran")
case("a test listed as not run is not in the log", "xfstests",
     check_log([l for l in XFS if not l.startswith(NOTRUN + " ")]), "fail",
     f"notrun: {NOTRUN} is not in the log")
case("a test not listed at all leaves the log", "xfstests",
     check_log([l for l in XFS if not l.startswith(PASSES + " ")]), "fail",
     f"floor: {PASSES} did not run")
stopped = result_of(XFS, PASSES, "[failed, exit status 137]- output mismatch (see x)")
end = next(i for i, l in enumerate(stopped) if l.startswith("XFSTESTS CHECK EXIT"))
stopped.insert(end, f"XFSTESTS WATCHDOG 2026-12-05T01:02:03Z stopped {PASSES} after 735 s")
case("a test the watchdog stopped", "xfstests", stopped, "fail", "stopped by the watchdog after 735 s")
case("a test the watchdog stopped is BROKEN", "xfstests", stopped, "fail",
     f"BROKEN: the watchdog stopped {PASSES} after 735 s")
stopped = result_of(XFS, FAILS, "[failed, exit status 137]- output mismatch (see x)")
stopped.insert(end, f"XFSTESTS WATCHDOG 2026-12-05T01:02:03Z stopped {FAILS} after 735 s")
case("the watchdog stopped a listed failure", "xfstests", stopped, "fail",
     f"BROKEN: the watchdog stopped {FAILS} after 735 s")
case("a watchdog line, and its test then passed", "xfstests",
     XFS[:end] + [f"XFSTESTS WATCHDOG 2026-12-05T01:02:03Z stopped {PASSES} after 735 s"] + XFS[end:],
     "fail", f"BROKEN: the watchdog stopped {PASSES}")
case("'Not run:' leaves a test out", "xfstests",
     [l.replace(f" {NOTRUN}", "") if l.startswith("Not run:") else l for l in XFS], "fail",
     "'Not run:' names")
ran_line = next(l for l in XFS if l.startswith("Ran:"))
case("two 'Ran:' lines", "xfstests", XFS[:end] + [ran_line] + XFS[end:], "fail", "two 'Ran:' lines")
count_line = next(l for l in XFS if l.startswith(("Failed ", "Passed all ")))
case("two counts", "xfstests", XFS[:end] + [count_line] + XFS[end:], "fail", "two counts")
at = next(i for i, l in enumerate(XFS) if l.startswith(PASSES + " "))
case("the run ends inside a test", "xfstests", XFS[:at] + [PASSES], "fail", f"{PASSES}: no result")
case("the log stops half-way", "xfstests", XFS[: len(XFS) // 2], "fail", "no summary from ./check")
case("an empty log", "xfstests", [], "fail", "no summary from ./check")
case("the summary alone", "xfstests", [l for l in XFS if l.startswith(XFS_SUMMARY)], "fail",
     "'Ran:' names")
case("'Failures:' leaves a failure out", "xfstests",
     [l.replace(f" {FAILS}", "") if l.startswith("Failures:") else l for l in XFS], "fail",
     "'Failures:' names")
case("the count says one failure fewer", "xfstests",
     [re.sub(r"^Failed (\d+)", lambda m: f"Failed {int(m.group(1)) - 1}", l) for l in XFS], "fail",
     "./check counts")
case("a result twice", "xfstests", XFS[: at + 1] + XFS[at:], "fail", f"{PASSES}: two results")
case("the suite timed out", "xfstests", XFS + ["SUITE TIMED OUT after 120 min"], "fail",
     "BROKEN: the suite timed out")
case("carriage returns (docker run -t)", "xfstests", [l + "\r" for l in XFS], "pass")
few = [l for l in XFS if not XFS_LINE.match(l) or l.split()[0] in (FAILS, PASSES)]
case("two tests asked for (--subset)", "xfstests", check_log(few), "pass", extra=("--subset",))
case("two tests asked for, one failing not listed (--subset)", "xfstests",
     result_of(few, PASSES, "- output mismatch (see x)"), "fail", f"REGRESSION x1: {PASSES}",
     extra=("--subset",))
case("two tests asked for, without --subset", "xfstests", check_log(few), "fail",
     "did not run, and the list says it runs")

# xfstests lists ----------------------------------------------------------------

case("the listed failure for another kernel", "xfstests", XFS, "fail", f"REGRESSION x1: {FAILS}",
     known=XLIST.replace(f"\n{FAILS}", f"\n{FAILS} kernel=6.8", 1))
case("a test that ran, listed for another kernel only", "xfstests", XFS, "fail",
     f"floor: {PASSES} ran, and the list does not say",
     known=XLIST.replace(f"ran {PASSES}\n", f"ran {PASSES} kernel=6.8\n", 1))
case("a test that runs, listed as not run on another kernel only", "xfstests", XFS, "pass",
     known=XLIST + f"notrun {PASSES} kernel=6.8  # not on 6.8\n")
case("a 'kernel=' after the '#'", "xfstests", XFS, "fail", "after the '#' is a comment",
     known=XLIST.replace(f"\n{FAILS}\n", f"\n{FAILS}  # fails kernel=6.8\n", 1))
case("a notrun line without its reason", "xfstests", XFS, "fail", "say why",
     known=XLIST + f"notrun generic/999\n")
case("a test listed as both ran and notrun", "xfstests", XFS, "fail", "both ran and notrun",
     known=XLIST + f"notrun {PASSES}  # why\n")
case("a line listed twice", "xfstests", XFS, "fail", "listed twice", known=XLIST + f"{FAILS}\n")
case("a key that is not a test", "xfstests", XFS, "fail", "expected '[ran|notrun] <test>'",
     known=XLIST + "basic/test6\n")
case("junk after a test", "xfstests", XFS, "fail", "unexpected 'flaky'",
     known=XLIST + f"{PASSES} flaky\n")
case("a listed failure that does not exist", "xfstests", XFS, "fail", "NOT RUN: generic/999",
     known=XLIST + "generic/999\n")
case("a listed failure for another kernel that does not exist", "xfstests", XFS, "fail",
     "NOT RUN: generic/999", known=XLIST + "generic/999 kernel=6.8\n")
case("an empty list", "xfstests", XFS, "fail", "states no floor", known="")

if failed:
    print(f"known-failures-tests: {len(failed)} cases not as expected")
    sys.exit(1)
print("known-failures-tests: every case as expected")
