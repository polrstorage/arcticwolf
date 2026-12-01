# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Arctic Wolf is a Rust-based NFSv3 server implementing RFC 1813 (NFSv3), RFC 5531 (RPC), and RFC 1833 (PORTMAP). It provides a clean, layered architecture with a Filesystem Abstraction Layer (FSAL) for different storage backends.

## Build Commands

**Important:** Always use `make` commands for building and testing. Do not run `cargo` or `earthly` directly.

```bash
make build    # Build in container (Earthly)
make test     # Run unit tests (Earthly)
make lint     # Run clippy + rustfmt (Earthly)
make verify   # lint + test + ci/nfstest.sh on a Linux host: one verdict per stage
make guards   # what the current change does to the checks themselves
make mutants  # changes to the code that no unit test would notice
make nfstest  # Full NFS integration test on Apple `container`
```

The tests (`make test`, `make verify`, `make mutants`) run in a privileged
Earthly `RUN` (`earthly -P`), and each test binary gets a `TMPDIR` on a tmpfs.
Opening a file by its kernel handle (`open_by_handle_at(2)`) needs
`CAP_DAC_READ_SEARCH`, and the container's overlayfs cannot decode handles.
In a test build an export elsewhere is not built, and the error says why.

### Integration test (Apple `container`)

`make nfstest` runs the end-to-end NFSv3 test entirely on Apple's `container`
runtime — no Docker, Earthly, or QEMU. It boots the Arctic Wolf server and an
`nfstest_posix` client as two containers on the default `192.168.64.0/24`
bridge; the client mounts the server's `/data` export and runs the upstream
POSIX read/write suite. Build inputs live under `nfstest/`:

- `nfstest/server/Dockerfile` — server image (`container build`).
- `nfstest/client/Dockerfile` — nfstest client image; CI builds the same one
  with docker in `ci/nfstest.sh`.
- `nfstest/kernel/` — a Linux kernel `Image` rebuilt from Apple's own kernel
  config with `CONFIG_NFS_FS=y` (the default Apple kernel has no NFS client).
  `make nfstest-kernel` builds it once and caches it in `nfstest/kernel/out/`.
- `nfstest/scripts/nfstest.py` — orchestration (build / start-server /
  run-test / stop) driven via the `container` CLI.

Override the POSIX test cases with `make nfstest TESTCASE=read,write`.

## Git Conventions

Every commit must be signed off (Developer Certificate of Origin). Always
create commits with `git commit -s` so a `Signed-off-by:` trailer is added.
When amending, use `git commit --amend -s`.

## Architecture

### Layer Structure

```
XDR Specifications (xdr/v3/*.x)
    ↓ (xdrgen generates Rust types via build.rs)
Protocol Middleware (src/protocol/v3/)
    ↓ (wraps XDR with serialization helpers)
RPC Server (src/rpc/server.rs)
    ↓ (TCP listener, RFC 5531 record marking)
Protocol Dispatchers (src/{portmap,mount,nfs}/dispatcher.rs)
    ↓ (routes by program/procedure number)
Protocol Handlers (individual operation files)
    ↓ (business logic per NFS operation)
FSAL (src/fsal/)
    ↓ (filesystem abstraction trait)
```

### Key Patterns

**One Operation Per File**: Each NFS procedure has its own module (e.g., `src/nfs/getattr.rs`, `src/nfs/read.rs`).

**Protocol Middleware**: `src/protocol/v3/nfs.rs` provides `NfsMessage` with serialization helpers and FSAL-to-XDR conversions.

**FSAL Trait**: `src/fsal/mod.rs` defines the `Filesystem` trait. `src/fsal/local/mod.rs` implements the local filesystem backend.

### XDR Code Generation

`build.rs` runs `xdrgen` on `.x` files in `xdr/v3/` to generate Rust types. It post-processes output to remove `Copy` trait from union types containing `Box<T>`.

## Critical Design Note: XDR Unions vs Structs

NFS optional attributes use **unions** not structs:
- **Struct**: Always serializes all fields (fixed size)
- **Union**: Only serializes discriminator + active value (variable size)

Using structs for optional fields causes "failed to fill whole buffer" errors with real Linux NFS clients. See `xdr/v3/nfs.x` for correct patterns (e.g., `set_mode3`, `set_size3`).

## Adding a New NFS Operation

1. Update `xdr/v3/nfs.x` if new types needed
2. Create `src/nfs/operation_name.rs` with handler
3. Register in `src/nfs/dispatcher.rs` (match proc number)
4. Add FSAL method to `src/fsal/mod.rs` trait if needed
5. Implement in `src/fsal/local/mod.rs`
6. Add tests in the handler's own `#[cfg(test)]` module (run by `make test`);
   behaviour a real client must observe goes in `ci/nfstest.sh verify`

## Configuration Schema

Server configuration is loaded from `/etc/arcticwolf/config.toml` (or `--config <path>`).
The schema is enforced by three layers:

- `#[serde(deny_unknown_fields)]` on the top-level `Config` and on the tagged
  `BackendConfig` enum rejects unknown keys at the outer and backend layers. The
  `ExportConfig` struct itself cannot carry the attribute (it uses
  `#[serde(flatten)]` for `backend`), but typos at the export level still fail
  fast via cascade: serde routes any key not matched by `ExportConfig`'s direct
  fields through the flatten buffer into `BackendConfig`, whose
  `deny_unknown_fields` then errors out.
- `Config::load()` additionally wraps deserialization in `serde_ignored` to
  catch unknown keys in the non-flattened sections (`[server]`, `[logging]`)
  whose structs intentionally allow `#[serde(default)]`-style partial overrides
  and so cannot use `deny_unknown_fields`. `serde_ignored` cannot see flatten
  leftovers, so it complements rather than replaces the cascade above.
- `Config::validate()` then enforces invariants (uid != 0, unique uid, unique
  name, name starts with `/`, local backend path is absolute) before the server
  starts.

Any of these layers rejecting input causes a fail-fast startup error rather
than silent fallback.

### `[[exports]]`

Each NFS export is one entry in the `exports` array. At least one entry is required.

Required fields:

- `name` — export path advertised to clients (e.g. `"/data"`). Must start with `/` and
  be unique across all exports.
- `uid` — `u32` in the range `1..=u32::MAX` (i.e. non-zero). Must be unique across
  exports. The value is encoded into the first 4 bytes of every file handle this
  export hands out, so collisions would make handles ambiguous. `0` is reserved as an
  invalid sentinel and is rejected.
- `backend` — storage backend discriminator. Currently only `"local"` is supported.
  The field is deserialized as a tagged enum (`#[serde(tag = "backend")]`) so adding
  S3/Ceph/etc. later only requires a new enum variant — the TOML shape stays the same.
- backend-specific keys — sit alongside the keys above. For `backend = "local"`:
  - `path` — absolute path on the server's local filesystem.

  The local backend needs `/proc` mounted where the daemon runs: it holds each
  object by a descriptor and reaches it through `/proc/self/fd`, so that a path
  swapped under a request is never followed. It tries this on the export root
  when the export is built, and without `/proc` startup fails saying so.

Optional fields:

- `read_only` — if `true`, deny writes against this export. Defaults to `false`.
- `squash` — identity mapping applied to every caller, same meaning as in
  `exportfs(8)`: `"root"` (default) maps uid 0 / gid 0 to `anonuid`/`anongid`,
  `"all"` maps every caller, `"none"` trusts the `AUTH_SYS` credential as sent.
  `AUTH_NONE` callers are always anonymous.
- `anonuid`, `anongid` — the ids that squashed and anonymous callers act as.
  Default `65534` (`nobody`/`nogroup`).

### Startup validation (fail-fast)

`Config::validate()` rejects:

- empty `exports` list
- any `uid == 0`
- duplicate `uid` across exports
- duplicate `name` across exports
- `name` not starting with `/`

### Removed: `[fsal]`

The single-export `[fsal]` section from earlier versions has been removed. Because the
top-level `Config` carries `#[serde(deny_unknown_fields)]`, a config file that still
contains `[fsal]` will fail to parse with an "unknown field" error rather than being
silently ignored.

### Minimal example

```toml
[server]
bind_address = "0.0.0.0"
nfs_port = 2049
mount_port = 0

[[exports]]
name = "/data"
uid = 1
backend = "local"
path = "/srv/nfs/data"
```

See `arcticwolf.example.toml` for a fuller annotated example.

## Code Quality Guidelines

### Checks that stand in for review comments

`make lint` denies, in everything that ships (library and binaries; test code
is exempt): `unwrap`/`expect`, `panic!`/`unreachable!`/`todo!`, indexing and
slicing that can panic, `unsafe` blocks without a `// SAFETY:` comment, and
`#[allow]`/`#[expect]` without a `reason`. Return the error instead: a request
must not be able to take the daemon down. Prefer
`#[expect(lint, reason = "...")]` over `#[allow]`, so the exemption fails the
build once it is no longer needed.

`tests/test_architecture.rs` fails when a protocol layer names the OS directly
or the FSAL imports a protocol layer.

`tests/test_rfc1813_coverage.rs` holds every status code RFC 1813 lists for a
procedure (`tests/rfc1813/errors.txt`) against that handler's own tests. A
status with no test is either owed (`known-gaps.txt`) or exempt with a reason
(`exempt.txt`); a new handler test for a listed gap removes its line. The
file formats are in `tests/rfc1813/README.md`.

When a review finds a class of mistake, add the lint or test that catches it
rather than another paragraph here.

`make mutants` breaks the lines a change touched, one small edit at a time, and
lists the edits every unit test survives; CI runs it on every pull request.
Each line it prints is either a missing test, or an edit that makes no
difference; record the second kind in `.cargo/mutants.toml` with the reason.

A change may also edit the checks themselves: a lint level, a new `#[allow]`,
a line added to `ci/nfstest-posix.known-failures`, `tests/rfc1813/`,
`tests/handle-object-types/known-failures.txt`,
`tests/entry-names/known-failures.txt` or `.cargo/mutants.toml`, a removed
test, a CI script. That can be right, but it must not go unseen: run
`make guards` and put what it prints in the pull request description.

### Logging Initialization Order
Do not use `tracing::info!` or other tracing macros before `tracing_subscriber::init()` - messages will be silently dropped. Use `println!` or `eprintln!` for output before tracing is initialized.

### Handle Invalid User Input Explicitly
Avoid silent fallbacks with `.parse().unwrap_or(default)`. Instead, warn users about invalid configuration:
```rust
let value = match input.parse() {
    Ok(v) => v,
    Err(_) => {
        eprintln!("Warning: Invalid value '{}', falling back to default", input);
        default
    }
};
```

### Avoid Redundant Output
Review startup messages to ensure each piece of information is shown only once. Don't print the same value in multiple places.

### Config Fields Must Be Used or Validated
If a config field is displayed but not used to control behavior, users will be misled. Either:
- Remove the field if not needed
- Validate and error on unsupported values
- Actually use the field to control behavior

