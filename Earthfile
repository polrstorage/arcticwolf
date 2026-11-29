# Earthfile

VERSION 0.8


common:
    FROM rust:1.91
    WORKDIR /src

    # Install xdrgen for XDR code generation
    RUN cargo install xdrgen

    # Copy Cargo files (Cargo.lock is optional, Earthly will ignore if missing)
    COPY Cargo.toml Cargo.lock* ./

    # Pre-fetch dependencies against empty targets, so the layer is reused
    # until the manifest or the lockfile changes instead of being downloaded
    # again after every source edit
    RUN mkdir -p src/bin \
        && touch src/lib.rs src/main.rs src/bin/arcticwolfctl.rs \
        && cargo fetch

    # Copy build script for XDR type generation
    COPY build.rs ./

    # Copy XDR protocol specifications
    COPY xdr ./xdr

    # Copy source code
    COPY src ./src

    # Copy Rust integration tests
    COPY tests ./tests

# earthly +build
build:
    FROM +common
    RUN cargo build --release
    SAVE ARTIFACT target/release/arcticwolf AS LOCAL build/release/arcticwolf

# earthly +test
test:
    FROM +common
    RUN cargo test

# earthly +lint
lint:
    FROM +common
    RUN rustup component add clippy rustfmt
    RUN cargo fmt -- --check
    RUN cargo clippy -- -D warnings

# earthly +lockfile
# Reconcile Cargo.lock with Cargo.toml — preserves existing pins when
# constraints still permit. If a top-level requirement in Cargo.toml
# is changed (e.g. `bytes = "1.5"` → `"1.6"`), that crate will resolve
# to a new version.
# Re-run after adding a dep or enabling a feature that pulls new transitives.
lockfile:
    FROM rust:1.91
    WORKDIR /src
    # Copy the existing Cargo.lock alongside Cargo.toml so cargo treats
    # already-pinned entries as fixed and only resolves newly-required
    # transitives. `cargo generate-lockfile` (the previous approach)
    # re-resolves from scratch and bumps unrelated semver-compatible
    # dependencies. The `Cargo.lock*` wildcard mirrors `+common` and
    # handles a fresh checkout where no lockfile exists yet — `cargo
    # fetch` then resolves from scratch (similar to `generate-lockfile`
    # but via the fetch interface).
    COPY Cargo.toml Cargo.lock* ./
    COPY build.rs ./
    COPY xdr ./xdr
    COPY src ./src
    RUN cargo fetch
    SAVE ARTIFACT Cargo.lock AS LOCAL Cargo.lock

# earthly +image
image:
    ARG IMAGE_REPO=freezevicente
    ARG IMAGE_TAG=latest
    FROM +common
    RUN cargo build --release
    EXPOSE 111 2049
    ENTRYPOINT ["./target/release/arcticwolf"]
    SAVE IMAGE ${IMAGE_REPO}/arcticwolf:${IMAGE_TAG}

# The local NFS integration test no longer uses Earthly. It runs entirely on
# Apple `container` (server + nfstest client + custom NFS-enabled kernel) and
# is driven by `make nfstest` -> nfstest/scripts/nfstest.py. See
# nfstest/server, nfstest/client, and nfstest/kernel for the build inputs.
