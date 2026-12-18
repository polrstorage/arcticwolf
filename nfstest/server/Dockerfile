# Arctic Wolf NFS server image, built with Apple `container build`.
#
# DEPRECATED, with the rest of the Apple-container flow (see CLAUDE.md,
# "Integration test (Apple `container`)"): not run since file handles
# became the kernel's. The server needs CAP_DAC_READ_SEARCH (nfstest.py
# asks for it) and its exports on a filesystem that decodes kernel file
# handles; they are on the image's root filesystem here. Unverified.
#
# Replaces the Earthly `server-docker` target for the local integration
# test. Build from the repo root:
#
#   container build -t arcticwolf:test -f nfstest/server/Dockerfile .

FROM rust:1.91 AS build

# build.rs shells out to `xdrgen` to generate Rust types from xdr/v3/*.x.
RUN cargo install xdrgen

WORKDIR /src

# Cargo manifests first so dependency fetch caches independently of source.
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
# `--cfg tokio_unstable`, which every build of the crate needs.
COPY .cargo/config.toml .cargo/config.toml
COPY xdr ./xdr
COPY src ./src

RUN cargo build --release

FROM debian:bookworm-slim AS runtime

# Export roots must exist before startup: LocalFilesystem::new canonicalizes
# and stat()s each export path and fails fast if it is missing.
RUN mkdir -p /srv/nfs/data /srv/nfs/backup /etc/arcticwolf /var/lib/arcticwolf \
    && chmod 0777 /srv/nfs/data /srv/nfs/backup

COPY --from=build /src/target/release/arcticwolf /usr/local/bin/arcticwolf
COPY nfstest/config/arcticwolf.test.toml /etc/arcticwolf/config.toml

EXPOSE 111 2049

# Every file handle is signed: a key is made for each container when it
# starts, at the path the configuration names, readable by root alone. The
# umask 077 is for that key and its directory, which the shell makes; the
# server clears the umask it inherits as soon as it starts.
ENTRYPOINT ["/bin/sh", "-c", "umask 077 && mkdir -p /run/arcticwolf && head -c 32 /dev/urandom > /run/arcticwolf/handle.key && exec /usr/local/bin/arcticwolf"]
