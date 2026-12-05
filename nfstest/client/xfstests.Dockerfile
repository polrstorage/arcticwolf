# xfstests (fstests) client for an NFSv3 mount of the server: the nightly
# run (ci/nfstest.sh xfstests, .github/workflows/xfstests-nightly.yml).
#
# Built on the CI client image (Dockerfile here), which already has
# nfs-common, gcc, make, autoconf and fetch.sh:
#
#   docker build -t arcticwolf-nfstest:client nfstest/client
#   docker build -t arcticwolf-xfstests:client -f nfstest/client/xfstests.Dockerfile nfstest/client
ARG BASE=arcticwolf-nfstest:client
FROM ${BASE}

# What xfstests builds against and the tools its tests call. Some are
# missing on purpose or by Debian's age, and the tests that need them do
# not run: ci/xfstests.known-failures names those with the reason.
RUN apt-get update && apt-get install -y --no-install-recommends \
        acl attr bc dbench e2fsprogs fio gawk indent file keyutils \
        libacl1-dev libaio-dev libcap-dev libgdbm-dev libgdbm-compat-dev \
        libtool libtool-bin liburing-dev uuid-dev uuid-runtime \
        xfsprogs xfslibs-dev psmisc quota sqlite3 openssl perl \
    && rm -rf /var/lib/apt/lists/*

# xfstests at a fixed commit (master of xfstests-dev on 2026-12-05), so
# that the auto group and each test in it mean the same thing until this
# line changes; ci/xfstests.known-failures is measured at it.
ARG XFSTESTS_COMMIT=d07dca72d2455f4ba8c660ad4c008541ccccb707
RUN fetch.sh https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git "${XFSTESTS_COMMIT}" /opt/xfstests \
        git://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git \
    && make -C /opt/xfstests -j4

# The users and groups the tests switch to (xfstests' README).
RUN useradd -m fsgqa && useradd -m fsgqa2 \
    && (useradd -m 123456-fsgqa || useradd --badname -m 123456-fsgqa) \
    && (getent group fsgqa >/dev/null || groupadd fsgqa)

COPY xfstests.config /opt/xfstests/local.config
COPY xfstests-run.sh /usr/local/bin/xfstests-run.sh
RUN mkdir -p /mnt/test /mnt/scratch
