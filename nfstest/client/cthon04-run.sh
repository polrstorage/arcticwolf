#!/bin/sh
# Run Connectathon cthon04's basic, general and special tests in <dir> (a
# directory on an NFS mount), and its lock tests when `lock` follows, and
# print one result line per program:
#
#   CTHON04 PASS basic/test1
#   CTHON04 FAIL basic/test6
#   ...
#   CTHON04 DONE 30
#
# The suite's own scripts (`server`, `runtests`, and each directory's
# `runtests` and `runtests.wrk`) stop at the first program that fails, so a
# failure would hide every program after it. This runs each program as
# those scripts run it, at the commit the image pins (nfstest/client/
# Dockerfile), with the same arguments and environment, and goes on after a
# failure. `DONE` is printed only when every program has had its turn: a
# run without it did not finish.
#
# Usage: cthon04-run.sh <dir> [lock]     (run as root, from anywhere)

set -u

CTHON=/opt/cthon04
TOP="$1"
LOCK="${2:-}"
DONE=0

# What tests.init sets for Linux (its `CFLAGS+=` line is not sh, so dash
# drops it, as it did under the suite's own `server` script); the -w is
# general/runtests.wrk's.
CC=gcc
CFLAGS="-DLINUX -DHAVE_SOCKLEN_T -DGLIBC=22 -DMMAP -DSTDARG -w"
export CC CFLAGS

result() {
  # result <name> <exit status>
  if [ "$2" -eq 0 ]; then
    echo "CTHON04 PASS $1"
  else
    echo "CTHON04 FAIL $1"
  fi
  DONE=$((DONE + 1))
}

fresh() {
  # A new, empty directory for one group, as the master runtests makes it.
  rm -rf "$1" && mkdir -p "$1"
}

# basic/runtests -t: each program run from the build directory, against
# $NFSTESTDIR, in this order (test4, test7 and not test4a, test7a:
# HARDLINKS and CIFS are unset).
NFSTESTDIR="${TOP}/basic"
export NFSTESTDIR
fresh "${NFSTESTDIR}"
cd "${CTHON}/basic" || exit 1
for t in test1 test2 test3 test4 test5 test6 test7 test8 test9; do
  echo ""
  ./"${t}" -t
  result "basic/${t}" $?
done

# general/runtests: the files copied into the test directory (make copy),
# then runtests.wrk's six steps there. A step fails where runtests.wrk
# would exit: a build that fails (its `errexit`), or `./stat` refusing the
# times. tbl and nroff failing on their own do not fail the step there
# (`|| cat`), and do not here.
NFSTESTDIR="${TOP}/general"
export NFSTESTDIR
fresh "${NFSTESTDIR}"
cd "${CTHON}/general" && make -s copy DESTDIR="${NFSTESTDIR}" >/dev/null || exit 1
cd "${NFSTESTDIR}" || exit 1
chmod 777 large4.sh mkdummy rmdummy
umask 0

five() {
  # five <file> <command...>: the command five times, its times appended
  # to <file>; fails on the first that fails.
  file="$1"
  shift
  for i in 1 2 3 4 5; do
    sh -c "time $*" 2>>"${file}" || return 1
  done
}
five_tolerated() {
  file="$1"
  shift
  for i in 1 2 3 4 5; do
    sh -c "time $*" 2>>"${file}" || cat "${file}"
  done
  return 0
}
step() {
  # step <name> <time file>: the outcome of the commands just run ($rc) and
  # then of `./stat <time file>`.
  if [ "${rc}" -eq 0 ]; then
    ./stat "$2"
    rc=$?
  else
    cat "$2"
  fi
  result "general/$1" "${rc}"
}

echo ""
echo "Small Compile"
rm -f smcomp.time
five smcomp.time "${CC} ${CFLAGS} -o stat stat.c -lm"
rc=$?
# Without its own `stat` nothing after can be judged.
step smcomp smcomp.time

echo ""
echo "Tbl"
rm -f tbl.time
five_tolerated tbl.time "tbl nroff.in > nroff.tbl"
grep -E -v '^tbl:.*$' <tbl.time >tbl.new
mv -f tbl.new tbl.time
rc=0
step tbl tbl.time

echo ""
echo "Nroff"
rm -f nroff.time
five_tolerated nroff.time "nroff < nroff.tbl > nroff.out"
rm -f nroff.out nroff.tbl
rc=0
step nroff nroff.time

echo ""
echo "Large Compile"
rm -f lrgcomp.time
five lrgcomp.time "${CC} ${CFLAGS} -o large large.c"
rc=$?
rm -f large
step lrgcomp lrgcomp.time

echo ""
echo "Four simultaneous large compiles"
rm -f 4lrg.time
five 4lrg.time "./large4.sh"
rc=$?
step 4lrg 4lrg.time

echo ""
echo "Makefile"
./mkdummy
rm -f makefile.time
five makefile.time "make -e -f makefile.tst > /dev/null"
rc=$?
./rmdummy
grep -iv warning: makefile.time | grep -v 'make: ' > makefile.time2
mv makefile.time2 makefile.time
step makefile makefile.time

# special/runtests: the programs copied into the test directory (make
# copy), then runtests.wrk's list, with its arguments, there.
NFSTESTDIR="${TOP}/special"
export NFSTESTDIR
fresh "${NFSTESTDIR}"
cd "${CTHON}/special" && make -s copy DESTDIR="${NFSTESTDIR}" >/dev/null || exit 1
cd "${NFSTESTDIR}" || exit 1
umask 0
special() {
  # special <name> <command...>
  name="$1"
  shift
  echo ""
  "$@"
  result "special/${name}" $?
}
special op_unlk env TMPDIR= ./op_unlk
special op_ren env TMPDIR= ./op_ren
special op_chmod env TMPDIR= ./op_chmod
special dupreq ./dupreq 100 testfile
special excltest ./excltest
special negseek ./negseek testfile
special rename ./rename 100
special truncate ./truncate
special holey ./holey
special nfsidem ./nfsidem 50 testdir
special rewind ./rewind
special telldir ./telldir
special freesp ./freesp
special bigfile ./bigfile -s 30 "bigfile$$"
special bigfile2 ./bigfile2 "bigfile$$"

# lock/runtests, when asked for (`lock` after <dir>: a mount without
# nolock, whose locks are the server's): each program of tests.init's
# LOCKTESTS for Linux run from the build directory against $NFSTESTDIR,
# with runtests' arguments for no option (none).
if [ "${LOCK}" = lock ]; then
  NFSTESTDIR="${TOP}/lock"
  export NFSTESTDIR
  fresh "${NFSTESTDIR}"
  cd "${CTHON}/lock" || exit 1
  for t in tlocklfs tlock64; do
    echo ""
    ./"${t}" "${NFSTESTDIR}"
    result "lock/${t}" $?
  done
fi

cd / && rm -rf "${TOP:?}/basic" "${TOP}/general" "${TOP}/special" "${TOP}/lock"
echo "CTHON04 DONE ${DONE}"
