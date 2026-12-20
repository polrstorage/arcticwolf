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

    # Clippy's configuration (the calls shipping code may not make)
    COPY clippy.toml ./

    # Cargo's configuration: `--cfg tokio_unstable`, which every build of
    # the crate needs (.cargo/config.toml says why)
    COPY .cargo/config.toml .cargo/config.toml

    # Copy XDR protocol specifications
    COPY xdr ./xdr

    # Copy source code
    COPY src ./src

    # Copy Rust integration tests
    COPY tests ./tests

    # The example configuration, which a unit test loads as shipped
    COPY arcticwolf.example.toml ./

# TEST_RUN_NOTE: the RUNs that execute the tests (+test, +mutants) are
# `--privileged` and give every test binary a TMPDIR on a tmpfs. Files are
# to be named by their kernel handle (name_to_handle_at(2) and
# open_by_handle_at(2)): opening one needs CAP_DAC_READ_SEARCH, which
# Earthly cannot grant alone, and a filesystem that can decode handles,
# which the container's overlayfs cannot. Every export a test creates is a
# tempfile::TempDir, which follows TMPDIR. Only the test binaries get it,
# through a cargo runner: rustc and cargo-mutants' copies of the tree stay
# on disk, where they do not fill the tmpfs (memory). Earthly runs
# `--privileged` only with `-P`, which `make test` and ci/mutants.sh pass.
# +build and +lint stay unprivileged; +test compiles unprivileged too.
# An export is not built where handles do not work: the server's own
# startup check refuses it (src/fsal/local/handles/startup.rs), and
# src/fsal/local/test_environment.rs checks the environment; both name
# what is missing.
test-env:
    FROM +common
    # The filesystems' own tools, for the tests that make real volumes on
    # loop devices (src/fsal/local/handles.rs) to see what identity each
    # gives its file handles; and dmsetup, for the tests that cut the power
    # under one (src/test_volumes.rs, `Flakey`: a device-mapper `flakey`
    # target, whose module, dm-flakey, is the host kernel's).
    RUN apt-get update \
        && apt-get install -y --no-install-recommends e2fsprogs xfsprogs btrfs-progs dosfstools \
            dmsetup \
        && rm -rf /var/lib/apt/lists/*
    RUN printf '%s\n' '[target."cfg(all())"]' \
            'runner = ["env", "TMPDIR=/run/test-tmp"]' \
            >>"${CARGO_HOME}/config.toml"

release-source:
    # Keep the release build small enough for BuildKit's native snapshotter.
    FROM rust:1.91-slim-bookworm
    WORKDIR /src
    COPY --dir Cargo.toml Cargo.lock build.rs clippy.toml src xdr ./
    COPY .cargo/config.toml .cargo/config.toml

# STAMP_NOTE: the commit a build is made from is stamped in its binaries
# (src/build_info.rs, `--version`). The build copies no .git, so it comes
# from Earthly's own EARTHLY_GIT_HASH, as VERGEN_GIT_SHA, which build.rs's
# vergen takes in place of git's answer. Declared only in the step that
# compiles, after the dependencies' layers, which a new commit would
# otherwise rebuild. Empty when Earthly cannot read the tree as git: the
# binaries then say `unknown`.
release-compile:
    FROM +release-source
    ARG EARTHLY_GIT_HASH
    RUN cargo install xdrgen --version 0.4.4 --jobs 4 \
        && if [ -n "$EARTHLY_GIT_HASH" ]; then export VERGEN_GIT_SHA="$EARTHLY_GIT_HASH"; fi \
        && cargo build --locked --release --jobs 4

release-compile-with-proxy:
    FROM +release-source
    # The commit's stamp: see STAMP_NOTE above.
    ARG EARTHLY_GIT_HASH
    RUN --mount type=secret,id=build_ca,target=/run/build-ca.pem \
        --mount type=secret,id=HTTP_PROXY,target=/run/build-http-proxy \
        --mount type=secret,id=HTTPS_PROXY,target=/run/build-https-proxy \
        --mount type=secret,id=NO_PROXY,target=/run/build-no-proxy \
        if [ -f /run/build-ca.pem ]; then export CARGO_HTTP_CAINFO=/run/build-ca.pem; fi; \
        if [ -f /run/build-http-proxy ]; then export HTTP_PROXY="$(cat /run/build-http-proxy)"; fi; \
        if [ -f /run/build-https-proxy ]; then export HTTPS_PROXY="$(cat /run/build-https-proxy)"; fi; \
        if [ -f /run/build-no-proxy ]; then export NO_PROXY="$(cat /run/build-no-proxy)"; fi; \
        if [ -n "$EARTHLY_GIT_HASH" ]; then export VERGEN_GIT_SHA="$EARTHLY_GIT_HASH"; fi; \
        cargo install xdrgen --version 0.4.4 --jobs 4 \
        && cargo build --locked --release --jobs 4

# earthly +build
build:
    ARG RELEASE_TARGET=release-compile
    FROM +${RELEASE_TARGET}
    SAVE ARTIFACT target/release/arcticwolf AS LOCAL build/release/arcticwolf
    SAVE ARTIFACT target/release/arcticwolfctl AS LOCAL build/release/arcticwolfctl

# earthly -P +test
# Privileged, with TMPDIR on a tmpfs: see TEST_RUN_NOTE above.
test:
    FROM +test-env
    # Compiled unprivileged: build scripts and proc macros run without
    # capabilities. The privileged RUN runs what is built (and rustdoc,
    # which gathers the doctests; no build script runs there).
    RUN cargo test --no-run
    # What tests/test_docs.rs reads: every Markdown file (docs/ among
    # them), and every path they name. After the build, so that a change to
    # a document reruns the tests and compiles nothing. nfstest/kernel/out/ (a kernel, when one was
    # built) is left out: .gitignore says it is made, not kept.
    COPY *.md Makefile Earthfile LICENSE .gitignore ./
    COPY --dir ci deploy docs .github ./
    COPY --dir nfstest/client nfstest/config nfstest/scripts nfstest/server ./nfstest/
    COPY nfstest/kernel/Dockerfile nfstest/kernel/apple-container.config ./nfstest/kernel/
    COPY --if-exists .cargo/mutants.toml .cargo/mutants.toml
    RUN --privileged --mount=type=tmpfs,target=/run/test-tmp cargo test

# earthly +lint
lint:
    FROM +common
    RUN rustup component add clippy rustfmt
    RUN cargo fmt -- --check
    RUN cargo clippy -- -D warnings
    # The test code, which clippy above does not see (its deny set, `unwrap`
    # and the rest, is for what ships): the compiler's own warnings only,
    # an unused import among them. A `RUSTFLAGS` replaces the flags of
    # .cargo/config.toml, so it says `--cfg tokio_unstable` again.
    RUN RUSTFLAGS="-D warnings --cfg tokio_unstable" cargo check --tests

# earthly -P --secret-file mutants_diff=<diff> +mutants --ARGS="--in-diff /tmp/mutants.diff" --UNTIL=<seconds since the epoch>
# Mutation testing. Run it through `make mutants` (ci/mutants.sh), which
# prepares the diff and trims the output.
mutants:
    FROM +test-env
    RUN cargo install cargo-mutants --locked --version 27.1.0
    COPY --if-exists .cargo/mutants.toml .cargo/mutants.toml
    COPY ci/mutants-run.sh ci/mutants-run.sh
    ARG ARGS=""
    ARG UNTIL=""
    # ci/mutants-run.sh runs cargo-mutants, says which tests each mutant
    # meets, and runs again what timed out, until UNTIL at the latest;
    # ci/mutants.sh takes the verdict from the output.
    # Privileged, with TMPDIR on a tmpfs, like +test (see TEST_RUN_NOTE).
    # Unlike +test it cannot compile unprivileged first: cargo-mutants
    # builds and tests every mutant in this one command, so the build
    # scripts and proc macros of each mutant's build run privileged too.
    RUN --no-cache --privileged --mount=type=tmpfs,target=/run/test-tmp \
        --mount=type=secret,id=mutants_diff,target=/tmp/mutants.diff \
        UNTIL="$UNTIL" ci/mutants-run.sh $ARGS

# earthly -P +measure
# What READ, WRITE and COMMIT cost (src/measure.rs), run whole: through
# `make measure`. Privileged, with TMPDIR on a tmpfs, like +test; the
# filesystems it measures are on the container's own disk (ci/measure.sh).
# Built for release, and with strace, which counts the system calls of a
# request: neither is in the tests' own image.
measure:
    FROM +test-env
    RUN apt-get update \
        && apt-get install -y --no-install-recommends strace \
        && rm -rf /var/lib/apt/lists/*
    RUN cargo test --release --lib --no-run
    COPY ci/measure.sh ci/measure.sh
    RUN --no-cache --privileged --mount=type=tmpfs,target=/run/test-tmp ci/measure.sh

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
    # The commit's stamp: see STAMP_NOTE above. The release workflow
    # (ci/release.sh) holds the image's binaries to it.
    ARG EARTHLY_GIT_HASH
    RUN if [ -n "$EARTHLY_GIT_HASH" ]; then export VERGEN_GIT_SHA="$EARTHLY_GIT_HASH"; fi; \
        cargo build --release
    EXPOSE 111 2049
    ENTRYPOINT ["./target/release/arcticwolf"]
    SAVE IMAGE ${IMAGE_REPO}/arcticwolf:${IMAGE_TAG}

# The client-level NFS test is `make verify` on a Linux host (ci/nfstest.sh:
# the server image in a k3s pod, a real Linux NFS client). The Apple
# `container` flow (`make nfstest`, nfstest/) is deprecated: it has not been
# run since file handles became the kernel's.
