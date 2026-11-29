# NFS client image for the integration tests. CI builds it with docker
# (ci/nfstest.sh); the local run builds it with Apple `container`
# (make nfstest).
#
# Runs upstream nfstest's `nfstest_posix` against the Arctic Wolf server.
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
    && rm -rf /var/lib/apt/lists/*

# nfstest at a fixed commit, so a run means the same thing until this line
# changes. The host only serves git://; checking out by hash is what pins
# the content.
ARG NFSTEST_COMMIT=94089545caa18bbe4be1b055125d0721fe8dee80
RUN git clone git://git.linux-nfs.org/projects/mora/nfstest.git /opt/nfstest \
    && git -C /opt/nfstest checkout --detach "${NFSTEST_COMMIT}"

ENV PYTHONPATH=/opt/nfstest
ENV PATH=/opt/nfstest/test:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN mkdir -p /mnt/nfstest

ENTRYPOINT ["/bin/sh", "-c"]
