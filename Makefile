EARTHLY ?= earthly

# Docker image configuration (used by the Earthly `image` target only)
IMAGE_NAME ?= arcticwolf
IMAGE_REPO ?= freezevicente
IMAGE_TAG ?= latest

# Integration test orchestration (Apple `container`). DEPRECATED: see
# nfstest-notice below.
NFSTEST ?= ./nfstest/scripts/nfstest.py

# Test configuration
TESTCASE ?= read,write

# Default target
.DEFAULT_GOAL := help

.PHONY: help build test lint verify xfstests guards mutants measure image lockfile \
        nfstest nfstest-notice nfstest-build nfstest-kernel nfstest-up nfstest-down clean

# Show available targets and their descriptions
help:
	@echo "Available targets:"
	@echo "  build           - Build release binaries (Earthly)"
	@echo "  test            - Run unit tests (Earthly)"
	@echo "  lint            - Run clippy and rustfmt checks (Earthly)"
	@echo "  verify          - lint + test + NFS integration test, one verdict per stage"
	@echo "  xfstests        - xfstests' auto group over NFSv3 (the nightly run; most of an hour)"
	@echo "  guards          - list what the current change does to the checks themselves"
	@echo "  mutants         - list changes to the code that no unit test would notice"
	@echo "  measure         - time READ, WRITE, COMMIT and a large listing; count system calls"
	@echo "  lockfile        - Regenerate Cargo.lock from Cargo.toml"
	@echo "  nfstest         - DEPRECATED: NFS integration test on Apple containers"
	@echo "                    (unverified since kernel file handles; use make verify)"
	@echo "  nfstest-build   - DEPRECATED: build server + client images"
	@echo "  nfstest-kernel  - DEPRECATED: build the NFS-enabled client kernel"
	@echo "  nfstest-up      - DEPRECATED: start the server container"
	@echo "  nfstest-down    - DEPRECATED: stop and remove test containers"
	@echo "  clean           - Stop containers and remove build artifacts"
	@echo ""
	@echo "Examples:"
	@echo "  make nfstest                     # Run default tests (read,write)"
	@echo "  make nfstest TESTCASE=read       # Run only read test"
	@echo "  make nfstest TESTCASE=read,write # Run read and write tests"

# Configure the proxy CA for both Docker Hub pulls and Cargo in Codex Cloud.
build:
	@set -eu; \
	if [ -n "$${CODEX_PROXY_CERT:-}" ]; then \
		ca_bundle=/etc/ssl/certs/ca-certificates.crt; \
		config=$$(mktemp); \
		trap 'rm -f "$$config"' EXIT; \
		printf '%s\n' 'global:' '  disable_analytics: true' \
			"  buildkit_additional_args: ['-v', '$$ca_bundle:/run/build-ca.pem:ro', '-e', 'SSL_CERT_FILE=/run/build-ca.pem']" > "$$config"; \
		set -- "$$@" --config "$$config" --secret-file "build_ca=$$ca_bundle"; \
		case "$${HTTP_PROXY:-} $${HTTPS_PROXY:-}" in \
			*://proxy:*) \
				proxy_ip=$$(getent ahostsv4 proxy | awk 'NR == 1 { print $$1 }'); \
				test -n "$$proxy_ip"; \
				HTTP_PROXY=$$(printf '%s' "$${HTTP_PROXY:-}" | sed "s|://proxy:|://$$proxy_ip:|"); \
				HTTPS_PROXY=$$(printf '%s' "$${HTTPS_PROXY:-}" | sed "s|://proxy:|://$$proxy_ip:|"); \
				export HTTP_PROXY HTTPS_PROXY ;; \
		esac; \
		for name in HTTP_PROXY HTTPS_PROXY NO_PROXY; do \
			if printenv "$$name" > /dev/null; then \
				set -- "$$@" --secret "$$name"; \
			else \
				set -- "$$@" --secret-file "$$name=/dev/null"; \
			fi; \
		done; \
		$(EARTHLY) "$$@" +build --RELEASE_TARGET=release-compile-with-proxy; \
	else \
		$(EARTHLY) +build; \
	fi

# Run unit tests. -P lets the test RUN be privileged (see the Earthfile).
test:
	$(EARTHLY) -P +test

# Run clippy and rustfmt checks
lint:
	$(EARTHLY) +lint

# Run what CI runs (lint, test, ci/nfstest.sh) and print a verdict per stage.
# The nfstest stage needs a Linux host that already has k3s; narrow the run
# with e.g. `make verify STAGES="lint test"`.
verify:
	@./ci/verify.sh $(STAGES)

# xfstests' auto group against NFSv3 mounts of the server, held to
# ci/xfstests.known-failures: what .github/workflows/xfstests-nightly.yml
# runs every night. Like the nfstest stage of verify, it needs a Linux host
# that already has k3s. See ci/nfstest.sh (xfstests).
xfstests:
	@./ci/verify.sh xfstests

# List edits to lint levels, #[allow]s, tolerated-failure lists, tests and
# CI scripts between BASE (default upstream/main, else origin/main) and
# the working tree.
guards:
	@./ci/guards.sh $(BASE)

# Mutation testing of the lines changed since BASE (default upstream/main,
# else origin/main), or of everything in FILES. What it lists is either a
# missing test or an equivalent mutant. CI runs it on pull requests, in
# eight shards. SHARD=k/n runs one shard, k from 0 to n-1 (cargo-mutants'
# --shard), e.g. `make mutants SHARD=1/4`. See ci/mutants.sh.
mutants:
	@MUTANTS_SHARD="$(SHARD)" ./ci/mutants.sh $(FILES) $(BASE)

# What READ, WRITE and COMMIT cost through the handlers, and listing a
# directory of 100,000 entries, on ext4, XFS and btrfs, and the system
# calls a READ and a WRITE make: src/measure.rs, run
# whole by ci/measure.sh. A measurement, not a check: `make test` runs the
# same code small, so that it keeps working.
measure:
	$(EARTHLY) -P +measure

# Regenerate Cargo.lock from Cargo.toml
lockfile:
	$(EARTHLY) +lockfile

# Build published Docker image (Earthly)
image:
	${EARTHLY} +image --IMAGE_REPO=$(IMAGE_REPO) --IMAGE_TAG=$(IMAGE_TAG)

# The Apple-container flow is deprecated: say so before doing anything.
nfstest-notice:
	@echo "NOTICE: the Apple-container integration test is DEPRECATED. It has not been run"
	@echo "since the server's file handles became the kernel's: the server now needs"
	@echo "CAP_DAC_READ_SEARCH and its exports on a filesystem that decodes kernel file"
	@echo "handles (not overlayfs). This flow asks for the capability only (the exports"
	@echo "stay on the image's root filesystem) and makes a handle key when its server"
	@echo "container starts, unverified; whoever runs it repairs it. The supported"
	@echo "client-level test is 'make verify' on a Linux host."
	@echo ""

# Build the NFS-enabled kernel for the client container (cached after first run)
nfstest-kernel: nfstest-notice
	@$(NFSTEST) build-kernel

# Build server + client images
nfstest-build: nfstest-notice
	@$(NFSTEST) build-images

# Start the server container
nfstest-up: nfstest-notice
	@$(NFSTEST) start-server

# Stop and remove test containers
nfstest-down: nfstest-notice
	@$(NFSTEST) stop

# Run the full integration test on Apple containers
nfstest: nfstest-notice nfstest-kernel nfstest-build
	@$(NFSTEST) test --testcase=$(TESTCASE)

# Clean build artifacts and stop running test containers
clean: nfstest-down
	rm -rf target build
