# NFS client image for the integration tests. CI builds it with docker
# (ci/nfstest.sh); the local run builds it with Apple `container`
# (make nfstest).
#
# Runs upstream nfstest's `nfstest_posix`, Connectathon cthon04 (basic,
# general, special; cthon04-run.sh) and pjdfstest against the Arctic Wolf
# server.
# Built for the host architecture, so it needs no emulation. On Apple
# `container` the in-kernel NFS client is provided at run time via
# `container run --kernel` (Apple's default kernel has CONFIG_NFS_FS
# disabled — see nfstest/kernel/).
#
#   docker build -t arcticwolf-nfstest:client nfstest/client
#   container build -t arcticwolf-nfstest:client -f nfstest/client/Dockerfile nfstest/client

FROM debian:bookworm-slim

# nfs-common: mount.nfs + rpc helpers. python3: nfstest is a Python suite.
# procps/iproute2: nfstest_posix probes the environment during setup.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nfs-common \
        netbase \
        python3 \
        python3-pip \
        git \
        ca-certificates \
        iproute2 \
        procps \
        tcpdump \
        sudo \
        gcc libc6-dev make pkg-config libtirpc-dev \
        groff-base time \
        autoconf automake perl \
    && rm -rf /var/lib/apt/lists/*

# Each suite at a fixed commit, so a run means the same thing until its
# line changes. fetch.sh clones over https, each clone within a time
# limit, tries again over a short outage or a stall, then over the second URL given (git://, the same repository),
# and checks out the full commit id, which is what verifies the content
# whatever the transport. pjdfstest has no second URL: GitHub is its only
# official home.
COPY fetch.sh /usr/local/bin/fetch.sh

ARG NFSTEST_COMMIT=94089545caa18bbe4be1b055125d0721fe8dee80
RUN fetch.sh https://git.linux-nfs.org/cgit/mora/nfstest.git "${NFSTEST_COMMIT}" /opt/nfstest \
        git://git.linux-nfs.org/projects/mora/nfstest.git

ENV PYTHONPATH=/opt/nfstest
ENV PATH=/opt/nfstest/test:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# cthon04 at a fixed commit, built in place. gcc, libtirpc and make build
# it; general's steps compile on the mount and run tbl and nroff
# (groff-base) under time(1).
ARG CTHON04_COMMIT=86a4501a6e1e415844dc632894a85a5253cc1505
RUN fetch.sh https://git.linux-nfs.org/cgit/steved/cthon04.git "${CTHON04_COMMIT}" /opt/cthon04 \
        git://git.linux-nfs.org/projects/steved/cthon04.git \
    && make -C /opt/cthon04 all
COPY cthon04-run.sh /usr/local/bin/cthon04-run.sh

# pjdfstest at a fixed commit, in its classic form: sh tests run by prove
# (perl) around the pjdfstest helper, built with autotools.
ARG PJDFSTEST_COMMIT=85a8aea9e685999ef0540392fd80535f873d7ff7
RUN fetch.sh https://github.com/pjd/pjdfstest.git "${PJDFSTEST_COMMIT}" /opt/pjdfstest \
    && cd /opt/pjdfstest && autoreconf -ifs && ./configure && make pjdfstest

RUN mkdir -p /mnt/nfstest

ENTRYPOINT ["/bin/sh", "-c"]
