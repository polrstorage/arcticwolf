//! Layering rules from CLAUDE.md, checked against the source tree.
//!
//! Each rule names what a layer may not reach for and what to do instead,
//! so a failure reads as a fix rather than as a prohibition.

use std::fs;
use std::path::{Path, PathBuf};

struct Rule {
    /// Directories under `src/` the rule applies to.
    layers: &'static [&'static str],
    forbidden: &'static [&'static str],
    instead: &'static str,
}

const RULES: &[Rule] = &[
    Rule {
        layers: &["nfs", "nlm", "nsm", "mount", "portmap", "protocol", "rpc"],
        forbidden: &[
            "std::fs",
            "tokio::fs",
            "std::os::unix",
            "std::path",
            "libc::",
            "nix::",
        ],
        instead: "storage is reached only through the FSAL traits in \
                  src/fsal/mod.rs: add or extend a method there and implement \
                  it in the backend, which is where paths, descriptors and \
                  syscalls live",
    },
    Rule {
        layers: &["fsal"],
        forbidden: &[
            "crate::nfs",
            "crate::nlm",
            "crate::nsm",
            "crate::mount",
            "crate::portmap",
            "crate::rpc",
            "crate::admin",
            "crate::protocol",
        ],
        instead: "the FSAL sits below the protocol layers and knows nothing \
                  about them (src/fsal/access.rs, the permission decision, is \
                  what NFSv3 and NFSv4 both judge with): move the shared type \
                  into src/fsal/ and let the upper layer import it",
    },
    Rule {
        layers: &["nlm", "nsm"],
        forbidden: &["crate::nfs"],
        instead: "NLM and NFSv3 are two front ends over one backend: what both \
                  need (the caller as an export squashes it, the permission \
                  gate) lives below both, in src/squash.rs and src/fsal/, and \
                  NFSv4 will need it too",
    },
    Rule {
        layers: &["locks"],
        forbidden: &[
            "crate::nfs",
            "crate::nlm",
            "crate::nsm",
            "crate::mount",
            "crate::portmap",
            "crate::rpc",
            "crate::protocol",
            "std::fs",
            "tokio::fs",
            "std::os",
            "std::path",
            "libc::",
            "nix::",
            "rustix::",
        ],
        instead: "the lock books are NLM's and NFSv4's both, and decide nothing \
                  a backend holds: a protocol type is turned into theirs at the \
                  front end, and what touches storage is the arbiter's \
                  (src/fsal/locks.rs)",
    },
];

/// The lines of `source` that end up in a release build, with their
/// 1-based line numbers: no comments, no `#[cfg(test)]` items.
///
/// A `#[cfg(test)] mod` ends the file because clippy's
/// `items_after_test_module` keeps test modules last.
fn production_lines(source: &str) -> Vec<(usize, &str)> {
    let mut kept = Vec::new();
    let mut lines = source.lines().enumerate().peekable();
    while let Some((index, line)) = lines.next() {
        let code = line.trim_start();
        if code == "#[cfg(test)]" {
            let module = |next: &str| {
                let next = next.trim_start();
                let next = next.strip_prefix("pub(crate) ").unwrap_or(next);
                next.strip_prefix("pub ")
                    .unwrap_or(next)
                    .starts_with("mod ")
            };
            match lines.peek() {
                Some((_, next)) if module(next) => break,
                _ => {
                    lines.next();
                    continue;
                }
            }
        }
        if code.starts_with("//") {
            continue;
        }
        kept.push((index + 1, line));
    }
    kept
}

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn layers_only_reach_what_they_are_allowed_to() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();

    for rule in RULES {
        for layer in rule.layers {
            let mut files = Vec::new();
            rust_files(&root.join("src").join(layer), &mut files);
            assert!(!files.is_empty(), "no sources under src/{layer}");

            for file in files {
                let source = fs::read_to_string(&file).unwrap();
                let shown = file.strip_prefix(root).unwrap().display().to_string();
                for (number, line) in production_lines(&source) {
                    for needle in rule.forbidden {
                        if line.contains(needle) {
                            violations.push(format!(
                                "{shown}:{number}: `{needle}` in src/{layer}: {}",
                                rule.instead
                            ));
                        }
                    }
                }
            }
        }
    }

    assert!(violations.is_empty(), "\n{}\n", violations.join("\n"));
}

/// Where shipped code decodes XDR from a peer: the protocol middleware
/// (src/protocol), and the `AUTH_SYS` credential (src/rpc/auth.rs). Each
/// argument decoder there is a `deserialize_*` that
/// src/protocol/test_truncated.rs holds to refusing arguments cut short,
/// and to refusing them as `GarbageArgs`, which is answered GARBAGE_ARGS.
const DECODES_XDR: [&str; 2] = ["src/protocol/", "src/rpc/auth.rs"];

/// What decodes XDR: a type's `unpack`, the trait's, or one of
/// xdr-codec's readers.
fn decodes_xdr(line: &str) -> Option<&'static str> {
    ["::unpack(", "Unpack::unpack", "xdr_codec::unpack_"]
        .into_iter()
        .find(|needle| line.contains(needle))
}

/// A handler that decoded its arguments itself, as PATHCONF did with
/// `fhandle3::unpack`, would read them strictly but answer a failure
/// PROG_UNAVAIL, and no truncation test would hold it: arguments are
/// decoded by a `NfsMessage`, `MountMessage` or `PortmapMessage`
/// `deserialize_*`.
#[test]
fn xdr_is_decoded_only_in_the_protocol_middleware() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut wrong = Vec::new();
    for file in files {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        if DECODES_XDR.iter().any(|allowed| shown.starts_with(allowed)) {
            continue;
        }
        let source = fs::read_to_string(&file).unwrap();
        for (number, line) in production_lines(&source) {
            if let Some(needle) = decodes_xdr(line) {
                wrong.push(format!("{shown}:{number}: `{needle}`"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{}\n\nDecode arguments with a `deserialize_*` of src/protocol/v3, \
         which src/protocol/test_truncated.rs then needs a case for.\n",
        wrong.join("\n")
    );
}

#[test]
fn decodes_xdr_sees_each_form() {
    for line in [
        "let (object, _) = fhandle3::unpack(&mut cursor)?;",
        "let (v, _) = xdr_codec::Unpack::unpack(input)?;",
        "xdr_codec::unpack_opaque_flex(input, Some(4))",
    ] {
        assert!(decodes_xdr(line).is_some(), "{line}");
    }
    assert_eq!(decodes_xdr("value.pack(&mut buf)?;"), None);
    assert_eq!(
        decodes_xdr("NfsMessage::deserialize_getattr3args(data)?"),
        None
    );
}

#[test]
fn production_lines_drops_comments_and_test_code() {
    let source = "\
use crate::fsal::Filesystem;
// std::fs in a comment
#[cfg(test)]
use std::fs;
fn handler() {}

#[cfg(test)]
mod tests {
    use std::fs;
}
";
    assert_eq!(
        production_lines(source),
        vec![
            (1, "use crate::fsal::Filesystem;"),
            (5, "fn handler() {}"),
            (6, ""),
        ]
    );
    let visible = "fn f() {}\n#[cfg(test)]\npub(crate) mod tests {\n    use std::fs;\n}\n";
    assert_eq!(production_lines(visible), vec![(1, "fn f() {}")]);
}

/// The process umask is set in one place, `startup::clear_umask`, which
/// `main` calls first, and nowhere else: not in shipping code, not in a
/// test. It is process-global: set anywhere else, it cuts the modes of
/// whatever another thread creates meanwhile, a client's new object in the
/// daemon, or a file a test checks the mode of in the test binary. A test
/// that needs another umask gets a child started under it
/// (`test_children::under_umasks`, where `sh` sets the child's own).
///
/// Shipping code is held to it by clippy too (`disallowed-methods` in
/// clippy.toml), which knows a call by what it calls however it is
/// named. This check reads the text of every file, test code included,
/// which clippy is not run on: the name `umask` may appear in code (not in
/// a comment or a string) once, in src/startup.rs. So an import, a
/// renaming import (`use libc::umask as m`) or the function taken as a
/// value is caught as a call is. What it cannot see: the umask changed
/// with no `umask` in the code (`libc::syscall(libc::SYS_umask, ..)`, an
/// `extern` block whose `link_name` is a string, a macro that pastes the
/// name together), or by a child process.
#[test]
fn the_umask_is_set_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Spelled in two parts, so that this file does not name it.
    let word = concat!("um", "ask");
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let mut named = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        for (index, code) in code_of(&source).lines().enumerate() {
            let is_ident = |c: char| c.is_alphanumeric() || c == '_';
            let found = code.match_indices(word).any(|(at, _)| {
                !code[..at].chars().next_back().is_some_and(is_ident)
                    && !code[at + word.len()..].chars().next().is_some_and(is_ident)
            });
            if found {
                named.push(format!("{shown}:{}", index + 1));
            }
        }
    }
    let [only] = named.as_slice() else {
        panic!(
            "\nthe umask is named at {named:?}; it is called once, in \
             src/startup.rs (`clear_umask`), and named nowhere else: give a \
             test another one with `test_children::under_umasks`\n"
        );
    };
    assert!(
        only.starts_with("src/startup.rs:"),
        "the umask is named at {only}, not in src/startup.rs (`clear_umask`)"
    );
}

/// `startup::clear_umask` is called by `main`, and in tests only by
/// `test_children::under_umasks`, which calls it in a child: a test that
/// called it itself would clear the umask every test in the binary
/// shares, where neither the check above nor clippy (which does not lint
/// test code) would see it.
#[test]
fn clear_umask_runs_only_in_main_or_in_a_child() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let call = "clear_umask(";
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let mut violations = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        if shown == "src/main.rs" || shown == "src/test_children.rs" {
            continue;
        }
        for (index, code) in code_of(&source).lines().enumerate() {
            let called = code
                .match_indices(call)
                .any(|(at, _)| !code[..at].ends_with("fn "));
            if called {
                violations.push(format!(
                    "{shown}:{}: `clear_umask` called outside main.rs: a test gets a \
                     cleared umask from `test_children::under_umasks`, in a child",
                    index + 1
                ));
            }
        }
    }
    assert!(violations.is_empty(), "\n{}\n", violations.join("\n"));
}

/// `main` tells the allocator its arenas (`startup::settle_arenas`), as
/// a test's own child does in its place (`test_children::alone`): without
/// the call, a thread that starts while requests are served may open a
/// file that no budget counts, and no test of the library would say so.
#[test]
fn main_tells_the_allocator_its_arenas() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(root.join("src/main.rs")).unwrap();
    assert!(
        code_of(&source).contains("startup::settle_arenas()"),
        "src/main.rs no longer calls startup::settle_arenas()"
    );
}

/// The names through which a thread or a process is given another
/// identity, a raw system call is made, or the process is ended at once:
/// what only `src/fsal/local/handles/as_caller.rs` may name.
const IDENTITY: [&str; 29] = [
    "setuid",
    "seteuid",
    "setreuid",
    "setresuid",
    "setfsuid",
    "setgid",
    "setegid",
    "setregid",
    "setresgid",
    "setfsgid",
    "setgroups",
    "initgroups",
    "SYS_setuid",
    "SYS_setreuid",
    "SYS_setresuid",
    "SYS_setfsuid",
    "SYS_setgid",
    "SYS_setregid",
    "SYS_setresgid",
    "SYS_setfsgid",
    "SYS_setgroups",
    "set_thread_uid",
    "set_thread_gid",
    "set_thread_res_uid",
    "set_thread_res_gid",
    "set_thread_groups",
    "syscall",
    "capset",
    "abort",
];

/// Every line of `source`, outside comments and strings, that names one
/// of [`IDENTITY`] as a word of its own, with its 1-based number and the
/// name. `abort` counts where it is the process's (`process::abort`): a
/// task's `abort` is another matter.
fn identity_named_in(source: &str) -> Vec<(usize, &'static str)> {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut named = Vec::new();
    for (index, code) in code_of(source).lines().enumerate() {
        for word in IDENTITY {
            let found = code.match_indices(word).any(|(at, _)| {
                let before = &code[..at];
                let alone = !before.chars().next_back().is_some_and(is_ident)
                    && !code[at + word.len()..].chars().next().is_some_and(is_ident);
                alone && (word != "abort" || before.ends_with("process::"))
            });
            if found {
                named.push((index + 1, word));
            }
        }
    }
    named
}

/// A thread is given another identity in one place,
/// `src/fsal/local/handles/as_caller.rs`, for the one system call that
/// makes an object, with the raw calls, which change that thread alone;
/// and that file alone may end the process on the spot, when a thread
/// cannot take the server's identity back. Anywhere else, a call of the C
/// library's `setuid(3)` family would change every thread of the daemon
/// while they serve, and an identity left on a thread would serve the next
/// request as a client; in a test, it would be the identity of every test
/// after it on that thread (a test that needs another identity gets a
/// child with one: `src/test_children.rs`).
///
/// Shipping code is held to it by clippy too (`disallowed-methods` in
/// clippy.toml). This check reads the text of every file, test code
/// included, which clippy is not run on. What it cannot see: a name made
/// at compile time, a call through an `extern` block of one's own, or a
/// child process.
#[test]
fn a_thread_is_given_another_identity_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let only = "src/fsal/local/handles/as_caller.rs";
    let mut elsewhere = Vec::new();
    let mut there = 0;
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        for (line, name) in identity_named_in(&source) {
            if shown == only {
                there += 1;
            } else {
                elsewhere.push(format!("{shown}:{line}: {name}"));
            }
        }
    }
    assert!(
        elsewhere.is_empty(),
        "\nan identity is put on a thread, a raw system call made or the process ended \
         only in {only}:\n{}\n",
        elsewhere.join("\n")
    );
    // The three calls, the capabilities read, and the end of the process.
    assert!(there >= 5, "{only} names {there}: has it moved?");
}

/// The check above sees a call, an import and a raw call number, and
/// takes neither a longer name nor a task's `abort` for one.
#[test]
fn identity_named_in_sees_calls_and_not_longer_names() {
    let source = "use libc::setuid;\n\
                  let rc = unsafe { libc::syscall(libc::SYS_setresgid, -1, gid, -1) };\n\
                  fn keep_setgid() {} // setuid\n\
                  let text = \"setgroups\"; task.abort();\n\
                  std::process::abort();\n\
                  nix::unistd::setgroups(&[]);\n";
    let named = identity_named_in(source);
    assert_eq!(
        named,
        [
            (1, "setuid"),
            (2, "SYS_setresgid"),
            (2, "syscall"),
            (5, "abort"),
            (6, "setgroups"),
        ]
    );
}

/// The local backend goes to tokio's blocking pool in one place,
/// `src/fsal/local/pool.rs`, which opens a call's objects by their handles
/// and does its work on them in the one trip, and counts the trips for
/// the test that holds every call to one
/// (`every_backend_call_makes_one_trip_to_the_pool`). That count is the
/// task's own: a trip made on another task, or waited for from inside a
/// trip, is not in it. So the source is held here too:
///
/// - `spawn_blocking` (or `block_in_place`) only in pool.rs, test code
///   included: anywhere else it is a trip nothing counts;
/// - in the backend's shipping code, one `.on_pool(` or `.on_worker(` (the
///   door of the read-only calls, which makes the same one trip when it
///   has no place on a worker) for each method of the `Filesystem` trait:
///   a second in a method is a second trip;
/// - `blocking(`, the trip that opens nothing, only for the sweep of the
///   files kept open and their sync at shutdown: two calls, in
///   src/fsal/local/mod.rs;
/// - no `block_on` in the backend's shipping code: a trip waited for from
///   inside another holds two threads of the pool for one request, which
///   the pool's size does not count (`startup::blocking_threads`: one
///   such call at a time for each request).
///
/// What it cannot see: the pool reached through a name that does not say
/// so, or a trip made in a helper that a method calls.
#[test]
fn the_local_backend_reaches_the_blocking_pool_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    // How often `word` is called in `line`, not as the end of a longer name.
    let calls = |line: &str, word: &str| {
        line.match_indices(word)
            .filter(|(at, _)| !line[..*at].chars().next_back().is_some_and(is_ident))
            .count()
    };
    let mut files = Vec::new();
    rust_files(&root.join("src/fsal/local"), &mut files);
    // The files of the modules src/fsal/local/mod.rs declares for tests
    // alone (`#[cfg(test)]` and then `mod name;`): none of them ships.
    let backend = fs::read_to_string(root.join("src/fsal/local/mod.rs")).unwrap();
    let lines: Vec<&str> = backend.lines().map(str::trim).collect();
    let test_files: Vec<String> = lines
        .windows(2)
        .filter(|pair| pair[0] == "#[cfg(test)]")
        .filter_map(|pair| pair[1].strip_prefix("mod ")?.strip_suffix(';'))
        .map(|name| format!("src/fsal/local/{name}.rs"))
        .collect();
    assert!(
        test_files.len() >= 4,
        "the backend's test modules: {test_files:?}"
    );
    let only = "src/fsal/local/pool.rs";
    let mut elsewhere = Vec::new();
    let mut there = 0;
    let (mut on_pool, mut blocking, mut block_on) = (0, Vec::new(), Vec::new());
    let mut on_worker = 0;
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&source);
        let ships = !test_files.contains(&shown);
        for (index, line) in code.lines().enumerate() {
            if !(line.contains("spawn_blocking") || line.contains("block_in_place")) {
                continue;
            }
            if shown == only {
                there += 1;
            } else {
                elsewhere.push(format!("{shown}:{}", index + 1));
            }
        }
        if !ships {
            continue;
        }
        for (number, line) in production_lines(&code) {
            on_pool += line.matches(".on_pool(").count();
            on_worker += line.matches(".on_worker(").count();
            for _ in 0..calls(line, "blocking(") {
                blocking.push(format!("{shown}:{number}"));
            }
            if line.contains("block_on") {
                block_on.push(format!("{shown}:{number}"));
            }
        }
    }
    let trait_source = fs::read_to_string(root.join("src/fsal/mod.rs")).unwrap();
    let methods = methods_of(&trait_source, "Filesystem").len();
    assert_eq!(
        on_pool + on_worker,
        methods,
        "the local backend has {on_pool} `.on_pool(` and {on_worker} `.on_worker(` for the \
         {methods} methods of `Filesystem`: one each, every call one trip at most"
    );
    let in_mod = |at: &String| at.starts_with("src/fsal/local/mod.rs:");
    assert!(
        blocking.len() == 2 && blocking.iter().all(in_mod),
        "`blocking(` is called at {blocking:?}: only by the sweep of the files kept open and \
         their sync at shutdown (`Shared`), two calls in src/fsal/local/mod.rs; a backend \
         call goes to the pool through `on_pool`, once"
    );
    assert!(
        block_on.is_empty(),
        "`block_on` in the local backend at {block_on:?}: a trip waited for from inside \
         another holds two threads of the pool for one request"
    );
    assert!(
        elsewhere.is_empty(),
        "\nthe local backend goes to the blocking pool only through {only} \
         (`LocalFilesystem::on_pool`, `blocking`), which keeps a call to one trip and counts it:\n{}\n",
        elsewhere.join("\n")
    );
    assert_eq!(
        there, 1,
        "{only} names the pool {there} times: has it moved?"
    );
}

/// The door of the read-only calls (`LocalFilesystem::on_worker`, in
/// src/fsal/local/pool.rs) runs a call on the runtime worker that asks, where
/// it must not wait for a sync nor hold a section. So it is held to them:
///
/// - in `impl Filesystem for LocalFilesystem`, the methods that go through
///   it are those of READING, and all of them, but `readdir` (a listing has
///   no bound); every other method, each of CHANGING among them, makes its
///   trip with `.on_pool(`, and each method takes one way or the other once;
/// - `.on_worker(` is called nowhere else in shipping code;
/// - the door is opened, and a call marked as made on a worker
///   (`durable::on_a_worker`), in src/fsal/local/pool.rs alone, where the
///   runtime that hands the watch of the sockets over is made
///   (`enable_eager_driver_handoff`, named nowhere else in the crate).
#[test]
fn the_door_of_the_read_only_calls_is_theirs_alone() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let backend = code_of(&fs::read_to_string(root.join("src/fsal/local/mod.rs")).unwrap());
    let start = backend
        .find("impl Filesystem for LocalFilesystem {")
        .expect("the backend's impl of Filesystem");
    let block = &backend[start..];
    let block = &block[..block.find("\n}\n").expect("the end of the impl")];
    let mut through_door = Vec::new();
    let mut wrong = Vec::new();
    for method in block.split("\n    async fn ").skip(1) {
        let name: String = method
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let (door, pool) = (
            method.matches(".on_worker(").count(),
            method.matches(".on_pool(").count(),
        );
        if door + pool != 1 {
            wrong.push(format!(
                "{name}: {door} `.on_worker(` and {pool} `.on_pool(`"
            ));
        }
        if door > 0 {
            through_door.push(name);
        }
    }
    through_door.sort();
    let mut reading: Vec<String> = READING
        .iter()
        .filter(|name| **name != "readdir")
        .map(|name| name.to_string())
        .collect();
    reading.sort();
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(
        through_door, reading,
        "the methods of `Filesystem` that go through the door of the read-only calls: \
         those of READING but `readdir`, and nothing else"
    );

    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let calls = |line: &str, word: &str| {
        line.match_indices(word)
            .filter(|(at, _)| !line[..*at].chars().next_back().is_some_and(is_ident))
            .count()
    };
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let (mut door_calls, mut elsewhere) = (0, Vec::new());
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&source);
        for (index, line) in code.lines().enumerate() {
            if line.contains("enable_eager_driver_handoff") && shown != "src/fsal/local/pool.rs" {
                elsewhere.push(format!("{shown}:{}: the runtime's hand-off", index + 1));
            }
        }
        for (number, line) in production_lines(&code) {
            door_calls += line.matches(".on_worker(").count();
            let marked = calls(line, "on_a_worker(") > 0 && !line.contains("fn on_a_worker(");
            if marked && shown != "src/fsal/local/pool.rs" {
                elsewhere.push(format!("{shown}:{number}: a call marked as on a worker"));
            }
        }
    }
    assert_eq!(
        door_calls,
        through_door.len(),
        "`.on_worker(` outside the backend's methods"
    );
    assert!(elsewhere.is_empty(), "{elsewhere:?}");
}

/// The daemon runs on the runtime made in one place,
/// `fsal::local::daemon_runtime` (src/fsal/local/pool.rs), the one that
/// hands the watch of the sockets over before a worker runs a backend call
/// and opens the door of the read-only calls on its workers. A runtime made
/// anywhere else in what ships would serve the same requests with the door
/// closed, only slower, which no other test sees:
///
/// - `new_multi_thread`, `Runtime::new` and `#[tokio::main]` appear in
///   shipping code only in src/fsal/local/pool.rs, but for the admin
///   client, src/bin/arcticwolfctl.rs, which serves nothing;
/// - src/main.rs builds its runtime with `daemon_runtime(`.
#[test]
fn the_daemon_runs_on_the_runtime_made_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let (only, client) = ("src/fsal/local/pool.rs", "src/bin/arcticwolfctl.rs");
    let test_files = test_files(&files);
    let mut elsewhere = Vec::new();
    for file in files.iter().filter(|file| !test_files.contains(file)) {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&fs::read_to_string(file).unwrap());
        for (number, line) in production_lines(&code) {
            let makes = ["new_multi_thread", "Runtime::new(", "tokio::main"]
                .iter()
                .any(|word| line.contains(word));
            if makes && shown != only && shown != client {
                elsewhere.push(format!("{shown}:{number}: {}", line.trim()));
            }
        }
    }
    assert!(
        elsewhere.is_empty(),
        "a runtime made outside `daemon_runtime`: {elsewhere:?}"
    );
    let main = code_of(&fs::read_to_string(root.join("src/main.rs")).unwrap());
    let builds = production_lines(&main)
        .iter()
        .filter(|(_, line)| line.contains("daemon_runtime("))
        .count();
    assert_eq!(
        builds, 1,
        "src/main.rs builds its runtime with `daemon_runtime(`"
    );
}

/// The server connects out from one place, src/rpc/outbound.rs, which
/// calls a host only on an address a connection or a record gave
/// (its doc), and to one place more, the Kubernetes API of a server whose
/// state is in a Secret, from src/fsal/state/kubernetes/api.rs: its
/// address is the pod's environment's, never a client's to choose, and
/// the connection is made inside hyper-util, so what is looked for is that
/// crate's name (and hyper-rustls'). No other shipping code opens a socket
/// towards another host (`TcpStream::connect`, a `TcpSocket`'s
/// `.connect(`, a `connect` of rustix or socket2), and a host to call
/// (`Callee::new(`) is made only in src/nlm/reach.rs, from a client's own
/// address and the server address it reached, or from the operator's own
/// `[locks] notify_name`, never from a request's body. A `UdpSocket` is
/// named in src/rpc/datagram.rs alone, which answers and never calls: it
/// sends in one place, `Datagram::answer`, to a request's own source.
#[test]
fn only_the_outbound_client_connects_out() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let test_files = test_files(&files);
    // `.connect(` is a `TcpSocket`'s (the listeners' sockets are made
    // with `TcpSocket` too, and never connect); a Unix socket's is
    // `UnixStream::connect(`, the admin client's, which is no host.
    let connects = [
        "TcpStream::connect",
        ".connect(",
        "UdpSocket",
        "socket2",
        "net::connect",
        "hyper_util",
        "hyper_rustls",
    ];
    let api = "src/fsal/state/kubernetes/api.rs";
    let mut api_connects = false;
    let mut wrong = Vec::new();
    for file in files.iter().filter(|file| !test_files.contains(file)) {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&fs::read_to_string(file).unwrap());
        for (number, line) in production_lines(&code) {
            let connecting = connects.iter().find(|word| line.contains(*word));
            if shown == api && connecting.is_some_and(|word| word.starts_with("hyper_")) {
                api_connects = true;
                continue;
            }
            if let Some(word) = connecting
                && shown != "src/rpc/outbound.rs"
                && (*word, shown.as_str()) != ("UdpSocket", "src/rpc/datagram.rs")
            {
                wrong.push(format!("{shown}:{number}: `{word}`"));
            }
            if line.contains("Callee::new(") && shown != "src/nlm/reach.rs" {
                wrong.push(format!("{shown}:{number}: `Callee::new(`"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "\nconnecting out, or a host to call made, outside src/rpc/outbound.rs and \
         src/nlm/reach.rs (and {api} for the Kubernetes API):\n{}\n",
        wrong.join("\n")
    );
    assert!(
        api_connects,
        "{api} no longer names hyper-util: update this test"
    );
    let outbound = code_of(&fs::read_to_string(root.join("src/rpc/outbound.rs")).unwrap());
    assert!(
        production_lines(&outbound)
            .iter()
            .any(|(_, line)| line.contains(".connect(")),
        "src/rpc/outbound.rs no longer connects with `.connect(`: update this test"
    );
    let datagram = code_of(&fs::read_to_string(root.join("src/rpc/datagram.rs")).unwrap());
    let sends: Vec<&str> = production_lines(&datagram)
        .iter()
        .map(|(_, line)| line.trim())
        .filter(|line| line.contains("send"))
        .collect();
    assert!(
        matches!(sends[..], [one] if one.contains("self.socket.send_to(room, self.from)")),
        "src/rpc/datagram.rs sends anything but a reply in its request's own bytes, to \
         where the request came from: {sends:?}"
    );
}

/// The files of the modules declared for tests alone (`#[cfg(test)]` and
/// then `mod name;`) among `files`: none of them ships.
fn test_files(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut test_files = Vec::new();
    for file in files {
        let source = fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let dir = match file.file_name().and_then(|name| name.to_str()) {
            Some("mod.rs" | "lib.rs" | "main.rs") => file.parent().unwrap().to_path_buf(),
            _ => file.with_extension(""),
        };
        for pair in lines.windows(2) {
            if pair[0] != "#[cfg(test)]" {
                continue;
            }
            let declared = pair[1]
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            if let Some(name) = declared
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
            {
                test_files.push(dir.join(format!("{name}.rs")));
                test_files.push(dir.join(name).join("mod.rs"));
            }
        }
    }
    test_files
}

/// The code of a Rust source, line for line: comments, and the contents of
/// string and character literals (raw ones too), blanked out, every
/// newline kept so that line numbers stay.
fn code_of(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut code = String::new();
    let mut at = 0;
    // Everything from `from` up to `to` blanked, its newlines kept.
    let blank = |code: &mut String, from: usize, to: usize| {
        for c in &chars[from..to.min(chars.len())] {
            code.push(if *c == '\n' { '\n' } else { ' ' });
        }
    };
    while at < chars.len() {
        let rest: String = chars[at..chars.len().min(at + 3)].iter().collect();
        let after_ident = at > 0 && (chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
        if rest.starts_with("//") {
            let end = chars[at..]
                .iter()
                .position(|c| *c == '\n')
                .map_or(chars.len(), |n| at + n);
            blank(&mut code, at, end);
            at = end;
        } else if rest.starts_with("/*") {
            let end = source_find(&chars, at + 2, "*/").map_or(chars.len(), |n| n + 2);
            blank(&mut code, at, end);
            at = end;
        } else if chars[at] == 'r' && !after_ident && matches!(chars.get(at + 1), Some('"' | '#')) {
            let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
            if chars.get(at + 1 + hashes) != Some(&'"') {
                code.push('r');
                at += 1;
                continue;
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let end = source_find(&chars, at + 2 + hashes, &close)
                .map_or(chars.len(), |n| n + close.len());
            blank(&mut code, at, end);
            at = end;
        } else if chars[at] == '"' {
            let mut end = at + 1;
            while end < chars.len() && chars[end] != '"' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            blank(&mut code, at, end + 1);
            at = end + 1;
        } else if chars[at] == '\'' && chars.get(at + 1) == Some(&'\\') {
            // An escaped character: its closing quote comes after the
            // character escaped, which may be a quote itself.
            let end = chars
                .get(at + 3..)
                .and_then(|rest| rest.iter().position(|c| *c == '\''))
                .map_or(chars.len(), |n| at + 3 + n + 1);
            blank(&mut code, at, end);
            at = end;
        } else if chars[at] == '\'' && chars.get(at + 2) == Some(&'\'') {
            blank(&mut code, at, at + 3);
            at += 3;
        } else {
            code.push(chars[at]);
            at += 1;
        }
    }
    code
}

/// Where `needle` next starts in `chars`, from `from` on.
fn source_find(chars: &[char], from: usize, needle: &str) -> Option<usize> {
    let needle: Vec<char> = needle.chars().collect();
    (from..chars.len()).find(|at| chars[*at..].starts_with(&needle))
}

#[test]
fn code_of_blanks_comments_and_literals() {
    let source = [
        r#"let a = f("x \" // y", b); // c"#,
        r##"let q = '"'; let e = '\''; let r = r#"a " b"#; /* d"##,
        "e */ g",
    ]
    .join("\n");
    let blank = |n: usize| " ".repeat(n);
    let code = [
        format!("let a = f({}, b); {}", blank(11), blank(4)),
        format!(
            "let q = {}; let e = {}; let r = {}; {}",
            blank(3),
            blank(4),
            blank(10),
            blank(4)
        ),
        format!("{} g", blank(4)),
    ]
    .join("\n");
    assert_eq!(code_of(&source), code);
}

/// Where a name or a link's text is bytes: below the protocol edge, which
/// takes them from a request as the bytes they are (src/protocol/v3 and
/// `entry_name`/`lookup_name` in src/nfs/error.rs) and hands on an
/// `EntryName`, a `LookupName` or a `LinkText` (src/fsal/name.rs).
const NAMES_ARE_BYTES: [&str; 2] = ["src/fsal/", "src/nfs/"];

/// The lines there that turn bytes into text and are about no name or
/// text of a client's, each with why.
const TEXT_THAT_IS_NO_NAME: [(&str, &str, &str); 1] = [(
    "src/fsal/local/handles/volume.rs",
    "entry.file_name().to_string_lossy()",
    "the kernel's names of a btrfs volume's devices, for an error text",
)];

/// What turns bytes into text: a name so turned is no longer the bytes
/// the client sent (`from_utf8_lossy`, `to_string_lossy` replace what is
/// not UTF-8), or is refused for no reason of the protocol's
/// (`from_utf8`, `to_str`).
fn turns_into_text(line: &str) -> Option<&'static str> {
    [
        "from_utf8_lossy",
        "from_utf8",
        "to_string_lossy",
        "to_str(",
        "::to_str",
    ]
    .into_iter()
    .find(|needle| line.contains(needle))
}

/// `code` (from [`code_of`]) with every item under `#[cfg(test)]` (or
/// `#[cfg(any(test, ...))]`) blanked, its newlines kept: an item ends at
/// its first `;` outside braces, or at the brace that closes its first.
fn shipping(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let mut kept: Vec<char> = Vec::with_capacity(chars.len());
    let mut at = 0;
    let tests: [Vec<char>; 2] = ["#[cfg(test)]", "#[cfg(any(test"].map(|a| a.chars().collect());
    while at < chars.len() {
        if !tests
            .iter()
            .any(|attribute| chars[at..].starts_with(attribute))
        {
            kept.push(chars[at]);
            at += 1;
            continue;
        }
        // Past the attribute itself first.
        let mut end = at;
        while end < chars.len() && chars[end] != ']' {
            end += 1;
        }
        end = (end + 1).min(chars.len());
        // Braces, and the parentheses and brackets a `;` may be in.
        let (mut depth, mut nest) = (0, 0);
        while end < chars.len() {
            let c = chars[end];
            end += 1;
            match c {
                '{' => depth += 1,
                '}' if depth == 1 => break,
                '}' => depth -= 1,
                '(' | '[' => nest += 1,
                ')' | ']' => nest -= 1,
                ';' if depth == 0 && nest == 0 => break,
                _ => {}
            }
        }
        for c in &chars[at..end] {
            kept.push(if *c == '\n' { '\n' } else { ' ' });
        }
        at = end;
    }
    kept.into_iter().collect()
}

/// Below the protocol edge a name and a link's text are bytes from the
/// request to the system call, as nfsd keeps them: no production line
/// turns one into text. What is left to write one into a log or an error
/// with is its type's `Display`, which escapes it (`Escaped`,
/// src/fsal/name.rs): `{}` of the bytes does not compile, and `{:?}`
/// writes numbers. A link's text with a newline in it, written raw,
/// started a log line of the client's choosing.
#[test]
fn a_name_is_never_turned_into_text_below_the_edge() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let test_files = test_files(&files);
    let mut wrong = Vec::new();
    let mut exempt_seen = Vec::new();
    for file in files.iter().filter(|file| !test_files.contains(file)) {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        if !NAMES_ARE_BYTES.iter().any(|layer| shown.starts_with(layer)) {
            continue;
        }
        let source = fs::read_to_string(file).unwrap();
        let code = shipping(&code_of(&source));
        let source_lines: Vec<&str> = source.lines().collect();
        for (number, line) in code.lines().enumerate() {
            let Some(needle) = turns_into_text(line) else {
                continue;
            };
            let written = source_lines[number];
            let exempt = TEXT_THAT_IS_NO_NAME
                .iter()
                .find(|(path, text, _)| shown == *path && written.contains(text));
            match exempt {
                Some(exempt) => exempt_seen.push(exempt.1),
                None => wrong.push(format!("{shown}:{}: `{needle}`", number + 1)),
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{}\n\nA name or a link's text stays bytes below the protocol edge: \
         keep the `EntryName`, `LookupName` or `LinkText`, and write it with \
         `{{}}`, its `Display`, which escapes it (src/fsal/name.rs).\n",
        wrong.join("\n")
    );
    // Each exemption still names a line that is there.
    for (path, text, why) in TEXT_THAT_IS_NO_NAME {
        assert!(
            exempt_seen.contains(&text),
            "{path}: `{text}` ({why}) is no longer there: take it off the list"
        );
    }
}

#[test]
fn the_names_rule_sees_each_form() {
    for (line, needle) in [
        ("let s = String::from_utf8(bytes)?;", "from_utf8"),
        ("let s = std::str::from_utf8(&name)?;", "from_utf8"),
        (
            "let s = String::from_utf8_lossy(entry.name);",
            "from_utf8_lossy",
        ),
        (
            "let s = os.to_string_lossy().into_owned();",
            "to_string_lossy",
        ),
        ("let s = path.to_str().unwrap();", "to_str("),
        (
            "let s = path.file_name().and_then(OsStr::to_str);",
            "::to_str",
        ),
    ] {
        assert_eq!(turns_into_text(line), Some(needle), "{line}");
    }
    for line in [
        "let name = EntryName::new(&bytes)?;",
        "calls::open(dir, name.as_bytes())",
        "debug!(\"{}\", name);",
    ] {
        assert_eq!(turns_into_text(line), None, "{line}");
    }

    let source = "\
fn shipped() { a.to_str(); }
#[cfg(test)]
fn for_tests() {
    b.to_str();
}
#[cfg(test)]
use std::fs;
#[cfg(any(test, feature = \"test-util\"))]
pub mod collect {
    fn name() { c.to_str() }
}
fn also_shipped() {}
";
    let kept = shipping(&code_of(source));
    assert_eq!(kept.lines().count(), source.lines().count());
    let lines: Vec<&str> = kept
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines,
        ["fn shipped() { a.to_str(); }", "fn also_shipped() {}"]
    );
}

/// No child of a test binary runs code of the test's between its fork and
/// its exec (`pre_exec`): while it does, it holds a copy of every
/// descriptor of the test binary, and a test that closed and removed an
/// object finds it still opening. A child needing a uid or a namespace of
/// its own gets it from `setpriv(1)` or `unshare(1)` after their exec. And
/// the library's tests start the test binary again only through
/// `src/test_children.rs`, which starts children so that none is between
/// fork and exec while a test opens by handle.
#[test]
fn no_child_runs_code_between_fork_and_exec() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Spelled in two parts, so that this file does not name them.
    let pre_exec = concat!("pre_", "exec(");
    let current_exe = concat!("current_", "exe()");
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let mut violations = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        for (index, line) in source.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if line.contains(pre_exec) {
                violations.push(format!(
                    "{shown}:{}: `pre_exec`: do what the child needs after its exec \
                     (setpriv(1), unshare(1)); see src/test_children.rs",
                    index + 1
                ));
            }
            let library = shown.starts_with("src/") && shown != "src/test_children.rs";
            if line.contains(current_exe) && library {
                violations.push(format!(
                    "{shown}:{}: the test binary started again outside \
                     src/test_children.rs: use its `rerun`",
                    index + 1
                ));
            }
        }
    }
    assert!(violations.is_empty(), "\n{}\n", violations.join("\n"));
}

/// The names through which a `tracing` subscriber is installed, or a
/// dispatcher registered (which changes how every later reload recomputes
/// what is wanted), spelled in parts so that this file does not name them.
/// Names, not call spellings: an import renamed (`set_default as
/// install`) still names `set_default` where it is imported.
const INSTALLS: &[&str] = &[
    concat!("set_", "default"),
    concat!("with_", "default"),
    concat!("set_global_", "default"),
    concat!("SubscriberInit", "Ext"),
    concat!("fmt::", "init"),
    concat!("try_", "init"),
    concat!(".", "init()"),
    concat!("with_", "subscriber"),
    concat!("tracing::", "dispatcher"),
    concat!("tracing_core::", "dispatcher"),
    concat!("Dispatch", "::"),
    concat!("tracing::", "Dispatch"),
    concat!("tracing_core::", "Dispatch"),
];

/// Every line of `source`, outside comments, that names one of
/// [`INSTALLS`], with its 1-based number and the name.
fn installs_in(source: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        for install in INSTALLS {
            if code.contains(install) {
                found.push((index + 1, *install));
            }
        }
    }
    found
}

/// A `tracing` subscriber is installed in two places only: `src/main.rs`,
/// for the daemon, and `src/test_tracing.rs`, for a test that runs in a
/// process of its own (`crate::test_children::alone_test`). Whether an
/// event reaches a subscriber is decided by state the whole process
/// shares, which any thread recomputes on a reload; with a subscriber
/// installed for one thread of a test binary (`set_default`), another
/// test's reload could make its events vanish.
///
/// What still slips through: a name built at compile time (`concat!`,
/// as here), a macro from another crate that installs one where it
/// expands (none is a dependency), a glob import of a module that holds
/// one (`use tracing::subscriber::*;` then a bare call), and a dependency
/// installing one by itself.
#[test]
fn subscribers_are_installed_only_where_no_other_test_runs() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let allowed = ["src/main.rs", "src/test_tracing.rs"];
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let mut violations = Vec::new();
    for file in files {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        if allowed.contains(&shown.as_str()) || shown == "tests/test_architecture.rs" {
            continue;
        }
        let instead = if shown.starts_with("tests/") {
            "an integration test cannot run alone: move the test into the \
             library, beside the code it tests, as a \
             `crate::test_children::alone_test!` that installs it with \
             `Alone::install` (src/test_tracing.rs)"
        } else {
            "write the test as a `crate::test_children::alone_test!` and \
             install it with `Alone::install` (src/test_tracing.rs)"
        };
        let source = fs::read_to_string(&file).unwrap();
        for (number, install) in installs_in(&source) {
            violations.push(format!(
                "{shown}:{number}: `{install}` installs a subscriber: {instead}"
            ));
        }
    }
    assert!(violations.is_empty(), "\n{}\n", violations.join("\n"));
}

/// The check above sees the installs a test is likeliest to write.
#[test]
fn installs_in_sees_renamed_and_trait_installs() {
    let probes = [
        concat!("    tracing_subscriber::fmt::", "init();"),
        concat!(
            "    use tracing::subscriber::set_",
            "default as install;\n    let _g = install(subscriber);"
        ),
        concat!(
            "    tracing_subscriber::util::SubscriberInit",
            "Ext::init(subscriber);"
        ),
        concat!(
            "    let _g = tracing::dispatcher::set_",
            "default(&tracing::Dispatch",
            "::new(s));"
        ),
    ];
    for probe in probes {
        assert!(!installs_in(probe).is_empty(), "not seen: {probe}");
    }
    assert!(
        installs_in(concat!("// set_", "default in a comment")).is_empty(),
        "a comment is not an install"
    );
}

/// The NFSv3 procedures that change something (RFC 1813 1.6 lists them,
/// and SETATTR changes attributes): the files of their handlers.
const MODIFYING: &[&str] = &[
    "create", "mkdir", "mknod", "symlink", "remove", "rmdir", "rename", "link", "setattr", "write",
    "commit",
];

/// Where, in the code of `source` that ships, a success is spelled out
/// rather than had from a `Durable`: NFS3_OK named as anything but what a
/// status is compared with (`== nfsstat3::NFS3_OK`), or a zero written
/// out as a status word could be (`0i32`, `0u32`, `0_i32`, `0_u32`).
///
/// What it does not see: a zero status made some other way (`0`, cast or
/// computed; `nfsstat3::try_from(0)`), a success built elsewhere (in
/// `crate::protocol`, from a status a handler passes it, which this does
/// check where it is chosen), and a handler that answers a success after
/// a change made through another module. It is a backstop; the types are
/// the check (`Durable`, `durable_ok`).
fn ok_named_in(source: &str) -> Vec<usize> {
    let code = code_of(source);
    let mut named = Vec::new();
    for (number, line) in production_lines(&code) {
        for (at, _) in line.match_indices("NFS3_OK") {
            if !line[..at].trim_end().ends_with("== nfsstat3::") {
                named.push(number);
            }
        }
        let zero = ["0i32", "0u32", "0_i32", "0_u32"].iter().any(|literal| {
            line.match_indices(literal).any(|(at, _)| {
                !line[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
        });
        if zero && !named.contains(&number) {
            named.push(number);
        }
    }
    named
}

/// What a modifying procedure's success is had from: the `Durable` the
/// backend answered the change with (`crate::nfs::durable_ok`), but for
/// WRITE, whose answer is a `Written` (`crate::nfs::written_ok`): the one
/// answer that says how far the data got and carries the write verifier
/// (`src/fsal/durable.rs`). WRITE is held to its own type, not let off.
/// CREATE, MKDIR, SYMLINK and MKNOD answer through one reply of the four
/// (`crate::nfs::making::made_reply`), which answers from the `Durable`
/// the backend made the object with ([`MADE_BY_ONE_REPLY`]).
fn success_of(name: &str) -> (&'static str, &'static str) {
    if name == "write" {
        ("super::written_ok(", "Written")
    } else if MADE_BY_ONE_REPLY.contains(&name) {
        ("made_reply(", "Durable")
    } else {
        ("super::durable_ok(", "Durable")
    }
}

/// The creating procedures, which answer through
/// `crate::nfs::making::made_reply`.
const MADE_BY_ONE_REPLY: [&str; 4] = ["create", "mkdir", "symlink", "mknod"];

/// A modifying procedure answers its success only once the backend has
/// put the change on stable storage: from the `Durable` the backend
/// answered it with (`crate::nfs::durable_ok`; WRITE: from its `Written`,
/// [`success_of`]), never by naming NFS3_OK itself. A reply built from
/// the status alone would answer a change no sync has reached
/// (`src/fsal/durable.rs`).
#[test]
fn a_modifying_procedure_answers_success_only_from_a_durable_change() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();
    for name in MODIFYING {
        let shown = format!("src/nfs/{name}.rs");
        let source = fs::read_to_string(root.join(&shown)).unwrap();
        let (call, answer) = success_of(name);
        for number in ok_named_in(&source) {
            violations.push(format!(
                "{shown}:{number}: NFS3_OK named: answer a success with \
                 `{call}&done)`, `done` the `{answer}` the backend \
                 answered the change with"
            ));
        }
        let code = code_of(&source);
        if !code.contains(call) {
            violations.push(format!(
                "{shown}: answers no success from a `{answer}` (`{call}`)"
            ));
        }
        for (other, _) in ["write", "commit"].map(success_of) {
            if other != call && code.contains(other) {
                violations.push(format!(
                    "{shown}: answers a success with `{other}`, which is another \
                     procedure's"
                ));
            }
        }
    }
    // The one reply of the creating procedures answers from the `Durable`,
    // and names NFS3_OK nowhere.
    let making = fs::read_to_string(root.join("src/nfs/making.rs")).unwrap();
    if !code_of(&making).contains("super::durable_ok(&made)") {
        violations.push("src/nfs/making.rs: answers no success from the `Durable`".to_string());
    }
    for number in ok_named_in(&making) {
        violations.push(format!("src/nfs/making.rs:{number}: NFS3_OK named"));
    }
    assert!(violations.is_empty(), "\n{}\n", violations.join("\n"));
}

/// The check above tells a status compared with NFS3_OK from one made of
/// it, and sees no NFS3_OK in a comment, a string or a test.
#[test]
fn ok_named_in_tells_a_comparison_from_a_status() {
    let source = concat!(
        "fn reply() {\n",
        "    if status == nfsstat3::NFS3_OK {}\n",
        "    // NFS3_OK in a comment\n",
        "    let said = \"NFS3_OK in a string\";\n",
        "    reply(nfsstat3::NFS3_OK);\n",
        "    0i32.pack(&mut buf);\n",
        "    let ten = 10i32;\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn t() { reply(nfsstat3::NFS3_OK); }\n",
        "}\n",
    );
    assert_eq!(ok_named_in(source), vec![5, 6]);
}

/// The methods of a trait in `source`, `trait <name>`, with what each
/// answers (the text between `->` and the `;` that ends its declaration).
fn methods_of(source: &str, name: &str) -> Vec<(String, String)> {
    let code = code_of(source);
    let start = code
        .find(&format!("trait {name}"))
        .unwrap_or_else(|| panic!("no trait {name}"));
    let mut depth = 0;
    let mut end = start;
    for (at, c) in code[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = start + at;
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &code[start..end];
    let mut methods = Vec::new();
    for (at, _) in body.match_indices("fn ") {
        let rest = &body[at + 3..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        // To the `;` or `{` that ends it, outside any brackets (a
        // `[u8; 8]` among its arguments).
        let mut depth = 0i64;
        let end = rest
            .char_indices()
            .find(|(_, c)| {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth -= 1,
                    _ => {}
                }
                depth == 0 && matches!(c, ';' | '{')
            })
            .map_or(rest.len(), |(at, _)| at);
        let declared = &rest[..end];
        let answers = declared.rfind("->").map_or(String::new(), |at| {
            declared[at + 2..].split_whitespace().collect()
        });
        methods.push((name, answers));
    }
    methods
}

/// The methods of `Filesystem` that change nothing.
const READING: &[&str] = &[
    "lookup",
    "getattr",
    "read",
    "readdir",
    "readlink",
    "fs_stats",
    "read_checked",
    "lookup_checked",
    "look",
];

/// The methods of `Filesystem` that change something.
const CHANGING: &[&str] = &[
    "write",
    "setattr",
    "create",
    "create_exclusive",
    "remove",
    "mkdir",
    "rmdir",
    "rename",
    "symlink",
    "link",
    "commit",
    "mknod",
    "write_checked",
    "commit_checked",
    "remove_checked",
    "rmdir_checked",
    "create_checked",
    "mkdir_checked",
    "symlink_checked",
    "mknod_checked",
    "rename_checked",
    "link_checked",
    "setattr_checked",
];

/// What the operation of a backend method answers, as the rules below
/// hold it: the method's answer, or for a checked call
/// (`Result<Result<T>, Stopped>`, `Result<Checked<T>, Stopped>` or
/// `Result<Changed<T>, Stopped>`, what it answers once its gate let it
/// through) `Result<T>`, and of a pair or a triple, its first: what the
/// call it checks answers.
fn operation_answer(answers: &str) -> String {
    let inner = [
        ("Result<Result<", ">,Stopped>"),
        ("Result<Checked<", ">,Stopped>"),
        ("Result<Changed<", ">,Stopped>"),
        ("Result<Renamed<", ">,StoppedAt>"),
        ("Result<Linked<", ">,StoppedAt>"),
    ]
    .iter()
    .find_map(|(start, end)| answers.strip_prefix(start)?.strip_suffix(end));
    let Some(inner) = inner else {
        return answers.to_string();
    };
    let first = match inner.strip_prefix('(') {
        Some(tuple) => {
            let mut depth = 0i64;
            let end = tuple
                .char_indices()
                .find(|(_, c)| {
                    match c {
                        '<' | '(' => depth += 1,
                        '>' | ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0 && *c == ','
                })
                .map_or(tuple.len(), |(at, _)| at);
            &tuple[..end]
        }
        None => inner,
    };
    format!("Result<{first}>")
}

/// `CamelCase` of a `snake_case` name.
fn camel(name: &str) -> String {
    name.split('_')
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or(String::new(), |first| {
                first.to_uppercase().chain(chars).collect()
            })
        })
        .collect()
}

/// Every method of the FSAL's `Filesystem` trait, as its source declares
/// them, is listed as one that changes something or one that does not; one
/// that changes something answers a `Durable` (`src/fsal/durable.rs`: its
/// change is on stable storage before it answers), one that does not, none;
/// and each has its `faulty::Op`, which the tables of what each operation
/// syncs and how a power cut tests it are matches over
/// (`src/fsal/local/sync_tests.rs`, `crash_tests.rs`). So a method added
/// to the trait fails here until it is put in one list, and, changing
/// something, until it answers a `Durable` and has the tables' cases.
#[test]
fn every_method_of_the_backend_is_classified_and_a_change_answers_durable() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(root.join("src/fsal/mod.rs")).unwrap();
    let methods = methods_of(&source, "Filesystem");
    assert!(!methods.is_empty(), "no methods read from the trait");
    let mut wrong = Vec::new();
    for (name, answers) in &methods {
        // A checked call is held to the rules of the call it checks, for
        // what its operation answers.
        let answers = &operation_answer(answers);
        let operation = name.strip_suffix("_checked").unwrap_or(name);
        if operation != name && !methods.iter().any(|(other, _)| other == operation) {
            wrong.push(format!("Filesystem::{name} checks no method of Filesystem"));
        }
        let changing = CHANGING.contains(&name.as_str());
        if !changing && !READING.contains(&name.as_str()) {
            wrong.push(format!(
                "Filesystem::{name} is neither in READING nor in CHANGING \
                 (tests/test_architecture.rs): say whether it changes anything"
            ));
        }
        // A write answers a `Written`, which only `src/fsal/durable.rs`
        // makes, from the sync that put the data on stable storage; and
        // nothing else answers one.
        let written = answers == "Result<Written>";
        if written != (operation == "write") {
            wrong.push(format!(
                "Filesystem::{name} answers {answers}: `write`, and only it, answers \
                 a Written"
            ));
        }
        let durable = answers.starts_with("Result<Durable<") || written;
        if changing && !durable {
            wrong.push(format!(
                "Filesystem::{name} changes something and answers {answers}: \
                 it answers a Durable, made once its change is synced"
            ));
        }
        if !changing && durable {
            wrong.push(format!(
                "Filesystem::{name} changes nothing and answers {answers}"
            ));
        }
    }
    for listed in READING.iter().chain(CHANGING) {
        if !methods.iter().any(|(name, _)| name == listed) {
            wrong.push(format!("{listed} is listed and is no method of Filesystem"));
        }
    }
    // `faulty::Op`, one variant per method.
    let faulty = code_of(&fs::read_to_string(root.join("src/fsal/faulty.rs")).unwrap());
    let start = faulty.find("pub enum Op {").unwrap();
    let end = start + faulty[start..].find('}').unwrap();
    let variants: Vec<String> = faulty[start + "pub enum Op {".len()..end]
        .split(',')
        .map(|variant| variant.trim().to_string())
        .filter(|variant| !variant.is_empty())
        .collect();
    let wanted: Vec<String> = methods.iter().map(|(name, _)| camel(name)).collect();
    for variant in &wanted {
        if !variants.contains(variant) {
            wrong.push(format!("faulty::Op has no {variant}"));
        }
    }
    for variant in &variants {
        if !wanted.contains(variant) {
            wrong.push(format!("faulty::Op::{variant} is no method of Filesystem"));
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// What a checked call's operation answers is read as the call it checks
/// answers.
#[test]
fn operation_answer_reads_a_checked_call_as_its_operation() {
    assert_eq!(operation_answer("Result<Written>"), "Result<Written>");
    assert_eq!(
        operation_answer("Result<Result<Written>,Stopped>"),
        "Result<Written>"
    );
    assert_eq!(
        operation_answer("Result<Result<(Vec<u8>,FileAttributes)>,Stopped>"),
        "Result<Vec<u8>>"
    );
    assert_eq!(
        operation_answer("Result<Checked<(Durable<Verifier>,Option<FileAttributes>)>,Stopped>"),
        "Result<Durable<Verifier>>"
    );
    assert_eq!(
        operation_answer("Result<Changed<Durable<()>>,Stopped>"),
        "Result<Durable<()>>"
    );
    assert_eq!(
        operation_answer("Result<Renamed<Durable<()>>,StoppedAt>"),
        "Result<Durable<()>>"
    );
    assert_eq!(
        operation_answer("Result<Linked<Durable<()>>,StoppedAt>"),
        "Result<Durable<()>>"
    );
}

/// The methods of `Filesystem` that act on a handle, judge no gate of
/// their own and may still be called by a handler: the fetches that take
/// any kind of object, whose failure is that of the handle and nothing
/// else, answered by `classify_handle_error` (src/nfs/error.rs).
const FETCHES: &[&str] = &["getattr", "look", "fs_stats"];

/// The other calls that open a handle and judge no gate, and the files of
/// the NFS layer that make them, with how many times.
///
/// `listing::list` (src/fsal/listing.rs) calls `Filesystem::readdir`, which
/// opens the directory again after the gate's look at it: a failure of that
/// second open is answered by `dir_reply::status_of` as one of the listing.
/// To be closed by a READDIR whose gate is judged in the same call.
const UNCHECKED: &[(&str, &[(&str, usize)])] = &[(
    "listing::list(",
    &[("src/nfs/readdir.rs", 1), ("src/nfs/readdirplus.rs", 1)],
)];

/// No shipped line of the NFS layer makes an unchecked call of the
/// backend but where [`UNCHECKED`] lists it. A handler serving a client
/// calls what judges the caller on the object it acts on, and says apart
/// an object that could not be had: a method that answers a `Stopped`
/// (`read_checked` and the others, `readlink`), or one of [`FETCHES`]. The
/// methods are read from the trait, so that one added to it is refused
/// here until it does. The forwarders of `stale.rs`, which pass every call
/// of the trait on, are not handlers.
#[test]
fn no_handler_makes_an_unchecked_call() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(root.join("src/fsal/mod.rs")).unwrap();
    let mut needles: Vec<(String, &[(&str, usize)])> = methods_of(&source, "Filesystem")
        .into_iter()
        .filter(|(name, answers)| {
            let stops = answers.ends_with(",Stopped>") || answers.ends_with(",StoppedAt>");
            !stops && !FETCHES.contains(&name.as_str())
        })
        .map(|(name, _)| (format!(".{name}("), [].as_slice()))
        .collect();
    assert!(
        needles.iter().any(|(needle, _)| needle == ".read("),
        "the unchecked methods were not read from the trait: {needles:?}"
    );
    needles.extend(UNCHECKED.iter().map(|(call, by)| (call.to_string(), *by)));
    let mut files = Vec::new();
    rust_files(&root.join("src/nfs"), &mut files);
    let mut wrong = Vec::new();
    for (needle, allowed) in &needles {
        let mut found = Vec::new();
        for file in &files {
            let shown = file.strip_prefix(root).unwrap().display().to_string();
            if shown == "src/nfs/stale.rs" {
                continue;
            }
            let code = code_of(&fs::read_to_string(file).unwrap());
            let calls: Vec<usize> = production_lines(&code)
                .into_iter()
                .filter(|(_, line)| line.contains(needle.as_str()))
                .map(|(number, _)| number)
                .collect();
            let listed = allowed.iter().find(|(name, _)| *name == shown);
            let listed = listed.map_or(0, |(_, count)| *count);
            if listed != calls.len() {
                wrong.push(format!(
                    "{shown}: `{needle}` at lines {calls:?}, where {listed} are listed"
                ));
            }
            found.push(shown);
        }
        for (name, _) in allowed.iter() {
            if !found.iter().any(|shown| shown == name) {
                wrong.push(format!("{name} is listed for `{needle}` and is no file"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The NFSv3 handlers of the procedures whose backend call judges their
/// gate on the object it acts on, in one trip to the pool, make that call
/// and no other of their object: neither the unchecked operation, nor a
/// gate of their own before it (`access_check`'s, a GETATTR), which would
/// be a second look at the object, and a second trip.
#[test]
fn the_checked_procedures_call_only_the_checked_operation() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // (handler, the checked call it makes, what it must not call)
    let handlers: &[(&str, &str, &[&str])] = &[
        (
            "src/nfs/read.rs",
            ".read_checked(",
            &[".read(", ".getattr("],
        ),
        (
            "src/nfs/write.rs",
            ".write_checked(",
            &[".write(", ".getattr("],
        ),
        (
            "src/nfs/commit.rs",
            ".commit_checked(",
            &[".commit(", ".getattr("],
        ),
        (
            "src/nfs/lookup.rs",
            ".lookup_checked(",
            &[".lookup(", ".getattr("],
        ),
        (
            "src/nfs/readlink.rs",
            // The one form there is: it takes the gate.
            ".readlink(",
            &[".getattr(", ".look("],
        ),
        (
            "src/nfs/remove.rs",
            ".remove_checked(",
            &[".remove(", ".getattr(", ".lookup(", "check_sticky("],
        ),
        (
            "src/nfs/rmdir.rs",
            ".rmdir_checked(",
            &[".rmdir(", ".getattr(", ".lookup(", "check_sticky("],
        ),
        (
            "src/nfs/create.rs",
            ".create_checked(",
            &[
                ".create(",
                ".create_exclusive(",
                ".getattr(",
                ".lookup(",
                ".setattr(",
            ],
        ),
        (
            "src/nfs/mkdir.rs",
            ".mkdir_checked(",
            &[".mkdir(", ".getattr(", ".setattr("],
        ),
        (
            "src/nfs/symlink.rs",
            ".symlink_checked(",
            &[".symlink(", ".getattr(", ".setattr("],
        ),
        (
            "src/nfs/mknod.rs",
            ".mknod_checked(",
            &[".mknod(", ".getattr(", ".setattr("],
        ),
        (
            "src/nfs/rename.rs",
            ".rename_checked(",
            &[
                ".rename(",
                ".getattr(",
                ".lookup(",
                "check_sticky(",
                "entry_attrs(",
                "check_moved_directory(",
            ],
        ),
        (
            "src/nfs/link.rs",
            ".link_checked(",
            &[".link(", ".getattr(", ".lookup("],
        ),
        (
            "src/nfs/setattr.rs",
            ".setattr_checked(",
            &[".setattr(", ".getattr(", "check_setattr("],
        ),
    ];
    let gates = ["require(", "require_io(", "attributes(", "require_read("];
    let mut wrong = Vec::new();
    for (file, checked, unchecked) in handlers {
        let code = code_of(&fs::read_to_string(root.join(file)).unwrap());
        let shipped: Vec<(usize, &str)> = production_lines(&code);
        let calls = |needle: &str| {
            shipped
                .iter()
                .filter(|(_, line)| line.contains(needle))
                .count()
        };
        if calls(checked) != 1 {
            wrong.push(format!(
                "{file}: {} calls of `{checked}`, not one",
                calls(checked)
            ));
        }
        for needle in unchecked.iter().chain(gates.iter()) {
            for (number, line) in &shipped {
                if line.contains(needle) {
                    wrong.push(format!("{file}:{number}: `{}`", line.trim()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The check above reads a trait's methods and what each answers.
#[test]
fn methods_of_reads_a_trait() {
    let source = concat!(
        "pub trait Filesystem: Send {\n",
        "    /// A comment, -> not code.\n",
        "    async fn lookup(&self, name: &str) -> Result<FileHandle>;\n",
        "    async fn write(&self, data: &[u8], verifier: [u8; 8])\n",
        "        -> Result<Durable<u32>>;\n",
        "    fn defaulted(&self) -> Result<()> { Ok(()) }\n",
        "}\n",
        "fn after() -> u8 { 0 }\n",
    );
    let methods = methods_of(source, "Filesystem");
    let names: Vec<(&str, &str)> = methods
        .iter()
        .map(|(name, answers)| (name.as_str(), answers.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("lookup", "Result<FileHandle>"),
            ("write", "Result<Durable<u32>>"),
            ("defaulted", "Result<()>"),
        ]
    );
    assert_eq!(camel("create_exclusive"), "CreateExclusive");
}

/// A write answered before it is synced is made in one place, the
/// function that writes without syncing (`Written::unsynced`, which takes
/// the verifier read before the data went in): no other code can answer
/// data as written that no sync has reached. And the NFSv3 handlers of
/// WRITE and COMMIT name no `stable_how` themselves: what `committed`
/// says is the backend's answer, turned into the protocol's word in
/// `src/protocol/v3/nfs.rs`.
#[test]
fn an_unsynced_write_is_answered_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut found = Vec::new();
    for file in files {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&fs::read_to_string(&file).unwrap());
        for (number, line) in production_lines(&code) {
            let unsynced = line.contains("Written::unsynced(")
                && shown != "src/fsal/local/handles/open_files.rs";
            let level = line.contains("stable_how::")
                && ["src/nfs/write.rs", "src/nfs/commit.rs"].contains(&shown.as_str());
            if unsynced || level {
                found.push(format!("{shown}:{number}: {}", line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "\n{}\n", found.join("\n"));
}

/// One sync answers several requests in one place: what a sync came to is
/// made into what its requests are answered from (`SyncsFailed::counting`,
/// which makes a `Covering`) only by the files kept open, where a request
/// is covered only by a sync that started after its data was in. No other
/// code can hand a sync that worked to a request it did not cover.
#[test]
fn a_sync_is_shared_out_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut found = Vec::new();
    for file in files {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&fs::read_to_string(&file).unwrap());
        for (number, line) in production_lines(&code) {
            if line.contains(".counting(") {
                found.push(format!("{shown}:{number}"));
            }
        }
    }
    // Once, where a sync of a file kept open ends.
    assert_eq!(found.len(), 1, "`counting` is called in {found:?}");
    assert!(found[0].starts_with("src/fsal/local/handles/open_files.rs:"));
}

/// `Durable::unchanged` (an answer that no sync made, for a request that
/// changed nothing) is named in two places only:
///
/// - `src/fsal/by_parts.rs`: CREATE UNCHECKED of a name taken by what is
///   no regular file (`left_as_found`), which nfsd does not sync either,
///   and the checked SETATTR by parts whose change comes to nothing;
/// - once in the local backend, in `setattr_held`, for its checked
///   SETATTR whose change comes to nothing (`Filesystem::setattr_checked`
///   says why nothing is owed): one occurrence, inside that function.
#[test]
fn an_unchanged_answer_is_made_in_one_place() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut found = Vec::new();
    let mut in_setattr_held = Vec::new();
    for file in files {
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        let code = code_of(&fs::read_to_string(&file).unwrap());
        // The function a line is in: the last line before it that starts
        // a function at the top of the file.
        let mut function = "";
        for (number, line) in production_lines(&code) {
            if line.starts_with("fn ") || line.starts_with("pub fn ") {
                function = line;
            }
            if !line.contains("Durable::unchanged(") || shown == "src/fsal/by_parts.rs" {
                continue;
            }
            if shown == "src/fsal/local/mod.rs" && function.starts_with("fn setattr_held(") {
                in_setattr_held.push(number);
            } else {
                found.push(format!("{shown}:{number}"));
            }
        }
    }
    assert!(found.is_empty(), "Durable::unchanged named in {found:?}");
    assert_eq!(
        in_setattr_held.len(),
        1,
        "Durable::unchanged in setattr_held at lines {in_setattr_held:?}"
    );
}

/// The functions of the export router (src/fsal/multi_export.rs) that read
/// its exports by uid or by name, each with why it may. Every handle and
/// every name a caller sends reaches an export through `entry_for_handle`
/// or `entry_for_name`, with the caller, and those ask the export's rules
/// on it (`crate::clients`): a host it does not list, a port it does not
/// take. Every other reader is no caller's.
const READS_EXPORTS: &[(&str, &str)] = &[
    ("struct ExportsSnapshot", "where they are kept"),
    (
        "judged",
        "a caller's handle, its rules asked (`entry_for_handle`, `peek_for_handle`)",
    ),
    ("entry_for_name", "a caller's MNT, its rules asked"),
    (
        "names",
        "whether any export lists an address: the lists alone",
    ),
    ("volume_of", "startup's banner"),
    ("volume_warning_of", "startup's banner"),
    ("descriptors_to_come", "startup's connection budget"),
    ("build_sharing", "startup builds the exports"),
    ("resolve_selector", "the admin socket's selector"),
    ("add_export", "the admin socket"),
    ("remove_export", "the admin socket"),
    ("dry_run_add", "the admin socket"),
    ("update_export", "the admin socket"),
    (
        "list_exports",
        "EXPORT and the admin socket: every export to every caller",
    ),
    ("export_metrics", "the admin socket's counters"),
];

/// The item a line of Rust is in, as far as a line can tell: the last
/// `fn` named, or the last `struct` opened.
fn item_of<'a>(line: &'a str, item: &'a str) -> &'a str {
    let code = line.trim_start();
    let code = code.strip_prefix("pub(crate) ").unwrap_or(code);
    let code = code.strip_prefix("pub ").unwrap_or(code);
    if let Some(rest) = code.strip_prefix("struct ") {
        let name = rest
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .next();
        return name.map_or(item, |name| {
            &line[line.find("struct ").unwrap_or(0)..][..7 + name.len()]
        });
    }
    match line.find("fn ") {
        Some(at)
            if line[..at]
                .trim_start()
                .chars()
                .all(|c| c.is_alphanumeric() || c == ' ' || c == '(' || c == ')') =>
        {
            let rest = &line[at + 3..];
            let end = rest
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            &rest[..end]
        }
        _ => item,
    }
}

#[test]
fn an_export_is_reached_from_a_caller_only_through_its_rules() {
    let source = fs::read_to_string("src/fsal/multi_export.rs").unwrap();
    let mut item = "";
    let mut found = Vec::new();
    for (at, line) in production_lines(&source) {
        item = item_of(line, item);
        let reads = line.contains("by_uid") || line.contains("by_name");
        if reads && !READS_EXPORTS.iter().any(|(allowed, _)| *allowed == item) {
            found.push(format!("src/fsal/multi_export.rs:{at}: in `{item}`"));
        }
    }
    assert!(
        found.is_empty(),
        "these read the exports by uid or by name outside the functions that ask the export's \
         rules on the caller: reach an export through `ExportsSnapshot::entry_for_handle` or \
         `entry_for_name`, or, for a call no NFS, MOUNT or NLM caller reaches, name the \
         function in READS_EXPORTS with why:\n{}",
        found.join("\n")
    );
}

#[test]
fn item_of_names_the_function_or_the_struct() {
    assert_eq!(item_of("    fn entry_for_handle(", ""), "entry_for_handle");
    assert_eq!(item_of("    pub fn names(&self) -> bool {", "x"), "names");
    assert_eq!(item_of("    async fn across(", "x"), "across");
    assert_eq!(
        item_of("struct ExportsSnapshot {", "x"),
        "struct ExportsSnapshot"
    );
    assert_eq!(
        item_of("        let by_uid = 1;", "add_export"),
        "add_export"
    );
}

/// The layers that answer a client, or the operator: what they answer an
/// error with is chosen by the error's type.
const ANSWERS: [&str; 8] = [
    "nfs", "mount", "nlm", "nsm", "portmap", "rpc", "admin", "protocol",
];

/// What looks into a text: a call on it.
const LOOKS_INTO: [&str; 13] = [
    ".contains(",
    ".starts_with(",
    ".ends_with(",
    ".find(",
    ".rfind(",
    ".matches(",
    ".split(",
    ".split_once(",
    ".strip_prefix(",
    ".strip_suffix(",
    ".eq(",
    ".eq_ignore_ascii_case(",
    ".cmp(",
];

/// The calls whose argument is, or makes, their value: of any other, what
/// it is handed is not what it answers.
const PASSES_ON: [&str; 7] = [
    "format",
    "Some",
    "Ok",
    "from",
    "map",
    "map_or_else",
    "unwrap_or_else",
];

/// One function of a source: its code ([`code_of`], [`shipping`]) and its
/// text, character for character, and the names in it that stand for an
/// error and for an error's words.
struct Spoken<'a> {
    code: &'a [char],
    text: &'a [char],
    errors: Vec<String>,
    words: Vec<String>,
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The identifiers of `code`, each with where it starts.
fn idents(code: &[char]) -> Vec<(usize, String)> {
    let mut found: Vec<(usize, String)> = Vec::new();
    for (at, c) in code.iter().enumerate().filter(|(_, c)| is_ident(**c)) {
        match found.last_mut() {
            Some((start, name)) if *start + name.chars().count() == at => name.push(*c),
            _ => found.push((at, c.to_string())),
        }
    }
    found
}

/// Where the bracket `code[from]` opens is closed; the end when it is not.
fn closed(code: &[char], from: usize) -> usize {
    let mut depth = 0usize;
    for (at, c) in code.iter().enumerate().skip(from) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth <= 1 => return at,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    code.len()
}

/// Where an expression that starts at `from` ends: at the first of `ends`
/// outside its brackets, or at the bracket that closes around it.
fn expression_end(code: &[char], from: usize, ends: &[&str]) -> usize {
    let mut at = from;
    while at < code.len() {
        let rest = &code[at..];
        if ends
            .iter()
            .any(|end| rest.starts_with(&end.chars().collect::<Vec<_>>()))
        {
            return at;
        }
        match code[at] {
            '(' | '[' | '{' => at = closed(code, at) + 1,
            ')' | ']' | '}' => return at,
            _ => at += 1,
        }
    }
    code.len()
}

/// Where the expression that ends before `end` starts: the chain of names,
/// calls, macros and fields a method is called on.
fn receiver_start(code: &[char], end: usize) -> usize {
    let mut at = end;
    let blank = |mut at: usize| {
        while at > 0 && code[at - 1].is_whitespace() {
            at -= 1;
        }
        at
    };
    loop {
        at = blank(at);
        while at > 0 && matches!(code[at - 1], '?' | ')' | ']') {
            at -= 1;
            if code[at] == '?' {
                continue;
            }
            let mut depth = 1;
            while at > 0 && depth > 0 {
                at -= 1;
                match code[at] {
                    ')' | ']' | '}' => depth += 1,
                    '(' | '[' | '{' => depth -= 1,
                    _ => {}
                }
            }
        }
        if at > 0 && code[at - 1] == '!' {
            at -= 1;
        }
        while at > 0 && is_ident(code[at - 1]) {
            at -= 1;
        }
        let before = blank(at);
        if code[..before].ends_with(&['.']) {
            at = before - 1;
        } else if code[..before].ends_with(&[':', ':']) {
            at = before - 2;
        } else {
            return at;
        }
    }
}

/// Every place `needle` is in `code`.
fn places(code: &[char], needle: &str) -> Vec<usize> {
    let needle: Vec<char> = needle.chars().collect();
    (0..code.len())
        .filter(|at| code[*at..].starts_with(&needle))
        .collect()
}

impl<'a> Spoken<'a> {
    /// The names of the function `code`: an error by what it is called
    /// (`e`, `err`, `error`, `cause`), by its type, by an `Err(name)`, by a
    /// closure that is handed one, or had from another's chain; an error's
    /// words by what is assigned to it.
    fn of(code: &'a [char], text: &'a [char]) -> Self {
        let mut spoken = Self {
            code,
            text,
            errors: ["e", "err", "error", "cause"].map(String::from).to_vec(),
            words: Vec::new(),
        };
        let shown = |from: usize, to: usize| code[from..to].iter().collect::<String>();
        let named = idents(code);
        for (at, name) in &named {
            let end = at + name.chars().count();
            // `name: &anyhow::Error`, of an argument, a closure's or a `let`.
            let typed = code[end..].starts_with(&[':']) && !code[end..].starts_with(&[':', ':']);
            if typed {
                let to = expression_end(code, end + 1, &[",", "|", "=", ";"]);
                if shown(end, to).contains("Error") {
                    spoken.errors.push(name.clone());
                }
            }
            if name == "Err" && code[end..].starts_with(&['(']) {
                let inside = idents(&code[end..closed(code, end)]);
                spoken
                    .errors
                    .extend(inside.last().map(|(_, name)| name.clone()));
            }
        }
        for call in ["map_err(|", "unwrap_or_else(|", "or_else(|"] {
            for at in places(code, call) {
                let first = idents(&code[at + call.len()..]).into_iter().next();
                spoken.errors.extend(first.map(|(_, name)| name));
            }
        }
        // Closures over an error's chain are handed its causes.
        for at in places(code, ".chain(") {
            if !spoken.names_an_error(receiver_start(code, at), at) {
                continue;
            }
            let end = expression_end(code, at, &[";"]);
            for opened in places(&code[at..end], "(|") {
                let first = idents(&code[at + opened..end]).into_iter().next();
                spoken.errors.extend(first.map(|(_, name)| name));
            }
        }
        // `let name = ...;` and `for name in ... {`, in their order.
        for (index, (at, keyword)) in named.iter().enumerate() {
            let mut names = named[index + 1..].iter().filter(|(_, name)| name != "mut");
            let (Some((_, name)), true) = (names.next(), matches!(keyword.as_str(), "let" | "for"))
            else {
                continue;
            };
            let (from, to) = if keyword == "let" {
                let from = expression_end(code, *at, &["="]);
                // Not into a block: its value is one of many things in it.
                (from, expression_end(code, from, &[";", "{"]))
            } else {
                let open = code[*at..].iter().position(|c| *c == '{');
                (*at, open.map_or(code.len(), |open| at + open))
            };
            if spoken.says(from, to) {
                spoken.words.push(name.clone());
            } else if spoken.names_an_error(from, to)
                && [".chain(", ".source(", ".root_cause(", ".downcast"]
                    .iter()
                    .any(|had| shown(from, to).contains(had))
            {
                spoken.errors.push(name.clone());
            }
        }
        spoken
    }

    /// Whether `code[from..to]` names an error, in the captures of a
    /// format string (`{error:#}`) too.
    fn names_an_error(&self, from: usize, to: usize) -> bool {
        let captured = places(&self.text[from..to], "{").into_iter().any(|at| {
            let first = idents(&self.text[from + at + 1..to]).into_iter().next();
            // The very next character, in a literal: blank in the code.
            first.is_some_and(|(start, name)| {
                start == 0 && self.code[from + at] == ' ' && self.errors.contains(&name)
            })
        });
        let named = idents(&self.code[from..to]);
        captured || named.iter().any(|(_, name)| self.errors.contains(name))
    }

    /// `code[from..to]` without what it hands to calls that are not among
    /// [`PASSES_ON`]: what is left makes its value.
    fn value(&self, from: usize, to: usize) -> Vec<(usize, usize)> {
        let (mut pieces, mut start, mut at) = (Vec::new(), from, from);
        while at < to {
            let before: String = self.code[from..at].iter().collect();
            let called = before.trim_end_matches('!').rsplit(|c| !is_ident(c)).next();
            let called = called.unwrap_or_default();
            if self.code[at] == '(' && !called.is_empty() && !PASSES_ON.contains(&called) {
                pieces.push((start, at + 1));
                start = closed(self.code, at).min(to);
                at = start;
            }
            at += 1;
        }
        pieces.push((start, to));
        pieces
    }

    /// Whether `code[from..to]` is an error's words: a name that holds
    /// them, or an error made text.
    fn says(&self, from: usize, to: usize) -> bool {
        let pieces = self.value(from, to);
        let any = |is: &dyn Fn(usize, usize) -> bool| pieces.iter().any(|(a, b)| is(*a, *b));
        let holds = any(&|a, b| {
            let named = idents(&self.code[a..b]);
            named.iter().any(|(_, name)| self.words.contains(name))
        });
        let made_text = any(&|a, b| {
            let code: String = self.code[a..b].iter().collect();
            code.contains(".to_string(") || code.contains("format!(")
        });
        holds || (made_text && any(&|a, b| self.names_an_error(a, b)))
    }

    /// Where the function looks into an error's words, or compares them.
    fn read(&self) -> Vec<usize> {
        let code = self.code;
        let mut found = Vec::new();
        for call in LOOKS_INTO {
            let on_words = |at: &usize| self.says(receiver_start(code, *at), *at);
            found.extend(places(code, call).into_iter().filter(on_words));
        }
        // A regular expression, or a set of words, is asked of them.
        for call in [".is_match(", "matches!("] {
            for at in places(code, call) {
                let from = at + call.len();
                if self.says(from, expression_end(code, from, &[","])) {
                    found.push(at);
                }
            }
        }
        for operator in ["==", "!="] {
            for at in places(code, operator) {
                let end = expression_end(code, at + 2, &["{", ";", ",", "&&", "||"]);
                if self.says(receiver_start(code, at), at) || self.says(at + 2, end) {
                    found.push(at);
                }
            }
        }
        for (at, _) in idents(code).iter().filter(|(_, name)| name == "match") {
            let from = at + "match".len();
            if self.says(from, expression_end(code, from, &["{"])) {
                found.push(*at);
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

/// The lines (1-based) of the shipping code of `source` that look into an
/// error's words: function by function, so that a name means what it means
/// in its own.
fn error_words_read(source: &str) -> Vec<usize> {
    let text: Vec<char> = source.chars().collect();
    let code: Vec<char> = shipping(&code_of(source)).chars().collect();
    assert_eq!(code.len(), text.len(), "code_of keeps every character");
    let mut starts: Vec<usize> = idents(&code)
        .into_iter()
        .filter(|(_, name)| name == "fn")
        .map(|(at, _)| at)
        .collect();
    starts.push(code.len());
    let mut lines = Vec::new();
    for ends in starts.windows(2) {
        let (from, to) = (ends[0], ends[1]);
        let spoken = Spoken::of(&code[from..to], &text[from..to]);
        for at in spoken.read() {
            let line = text[..from + at].iter().filter(|c| **c == '\n').count() + 1;
            lines.push(line);
        }
    }
    lines.dedup();
    lines
}

/// What is answered for an error is chosen by its type, never by its
/// words: they carry names the client chose, they change with a context
/// added far below, and an errno the words do not name is answered IO.
/// LOOKUP and READLINK answered a refusal of the kernel, and a server
/// short of memory, NFS3ERR_IO that way, and CREATE and MKNOD could be
/// told by a file's name (issue #28).
///
/// This reads the text of the code. It sees an error made text
/// (`to_string`, `format!`) and looked into, compared or matched in the
/// same function, directly or through a name it is given. It does not see
/// words handed to another function that looks into them there.
#[test]
fn no_answer_is_chosen_by_an_errors_words() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut wrong = Vec::new();
    for layer in ANSWERS {
        let mut files = Vec::new();
        rust_files(&root.join("src").join(layer), &mut files);
        assert!(!files.is_empty(), "no sources under src/{layer}");
        let test_files = test_files(&files);
        for file in files.iter().filter(|file| !test_files.contains(file)) {
            let source = fs::read_to_string(file).unwrap();
            let shown = file.strip_prefix(root).unwrap().display().to_string();
            let lines: Vec<&str> = source.lines().collect();
            for number in error_words_read(&source) {
                wrong.push(format!("{shown}:{number}: {}", lines[number - 1].trim()));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{}\n\nThese read an error's words. Answer by its type: for a status, a \
         function of src/nfs/error.rs; elsewhere `downcast_ref` along its `chain()`. \
         Where a backend says a thing in words alone, have it say it by type (the OS \
         error with its errno, `HandleError`, `Refused`, `Boundary`).\n",
        wrong.join("\n")
    );
}

/// Each way a handler read an error's words before issue #28 was closed,
/// and the ways near them; and what is honest: a name, a path, a set, an
/// error's type, its words shown and not read.
#[test]
fn error_words_read_sees_each_form_and_no_honest_one() {
    for read in [
        // As ACCESS, FSINFO and LOOKUP did.
        r#"if e.to_string().contains("not found") {}"#,
        "let s = if fine {} else if\n e\n .to_string()\n .contains(\"Not a directory\") {};",
        // As READLINK did.
        r#"let error_str = format!("{:?}", error); if error_str.contains("No such") {}"#,
        // As CREATE, `classify_handle_error` and MKNOD did.
        r#"let said = e.to_string(); let s = if said.contains("No space") { 1 } else { 2 };"#,
        r#"let m = error.to_string().to_lowercase(); if a(m.contains("exists")) {}"#,
        // Others.
        r#"if format!("{error:#}").starts_with("Invalid") {}"#,
        r#"if format!("{:#}", failure.source).contains(NEEDLE) && let Err(failure) = x {}"#,
        r#"let Err(why) = done else { return }; let t = why.to_string(); if t == "stale" {}"#,
        r#"if "stale" != e.to_string() {}"#,
        r#"let said = x.unwrap_or_else(|e| e.to_string()); if said == "gone" {}"#,
        r#"match e.to_string().as_str() { "stale" => 1, _ => 2 }"#,
        r#"let said = e.to_string(); match &said[..] { "stale" => 1, _ => 2 }"#,
        r#"if matches!(e.to_string().as_str(), "stale" | "gone") {}"#,
        r#"let said = e.to_string(); if STALE.is_match(&said) {}"#,
        r#"let said = e.to_string(); if WORDS.iter().any(|w| said.contains(w)) {}"#,
        r#"if e.chain().any(|c| c.to_string().contains("not found")) {}"#,
        r#"for part in e.chain() { if part.to_string().ends_with("gone") {} }"#,
        r#"let root = e.root_cause(); if root.to_string().contains("gone") {}"#,
        r#"done.map_err(|lost| if lost.to_string().contains("x") { 1 } else { 2 })"#,
    ] {
        let source = format!("fn answer(x: X) {{\n{read}\n}}\n");
        assert!(!error_words_read(&source).is_empty(), "{read}");
    }
    let typed = "fn f(it: &anyhow::Error) -> bool {\n    it.to_string().contains(\"gone\")\n}\n";
    assert_eq!(error_words_read(typed), [2]);

    for honest in [
        r#"if path.contains("//") || name.starts_with(b".") {}"#,
        "let named = name.to_string(); if named.contains('/') {}",
        "if [stale, perm].contains(&status) {}",
        "let said = e.to_string(); if seen.contains(&said) {}",
        r#"debug!("LOOKUP failed: {}", e); if names.contains(name) {}"#,
        r#"let shown = format!("{path}: {e}"); warn!("{shown}"); if path == "/" {}"#,
        "if e.chain().any(|cause| cause.is::<Gone>()) {}",
        "let io = e.downcast_ref::<Os>(); if io.kind() == NotFound {}",
        "let status = io_error_status(&e); if status == NFS3ERR_STALE {}",
        "let r = refuse(&e.to_string()); match send(&mut to, &r).await { Ok(()) => 1, _ => 2 }",
        "let r = refuse(format!(\"{e}\")); if r == sent {}",
        "let n = read(x).map_err(|e| Lost(e.to_string()))?; if n == 0 {}",
        "let s = match x { Ok(s) => s, Err(e) => { log(e.to_string()); 5 } }; if s == 5 {}",
        r#"// if e.to_string().contains("not found")"#,
        r#"let help = "if e.to_string().contains(x)";"#,
    ] {
        let source = format!("fn answer(x: X) {{\n{honest}\n}}\n");
        assert_eq!(error_words_read(&source), [0usize; 0], "{honest}");
    }
    // One function's words are not another's, and test code is not read.
    let apart = "\
fn a() { let said = e.to_string(); warn!(said) }
fn b(said: &str) -> bool { said.contains(\"x\") }
#[cfg(test)]
mod tests {
    fn c() { assert!(e.to_string().contains(\"x\")); }
}
";
    assert_eq!(error_words_read(apart), [0usize; 0]);
}

/// Where the FSAL makes an `io::Error` of another's kind, with why.
const MAKES_ONE_OF_A_KIND: [(&str, &str, &str); 2] = [
    (
        "src/fsal/mod.rs",
        "copy_of",
        "an error with no number to copy",
    ),
    (
        "src/fsal/local/handles.rs",
        "wrap",
        "the error itself is kept, as the cause",
    ),
];

/// The lines of `source` that ship and make an `io::Error` of another's
/// kind (`Error::new(x.kind(), ..)`, `Error::from(x.kind())`), each with
/// the function it is in.
fn makes_one_of_a_kind(source: &str) -> Vec<(usize, String)> {
    let code: Vec<char> = shipping(&code_of(source)).chars().collect();
    let mut found = Vec::new();
    for needle in ["Error::new(", "Error::from("] {
        for at in places(&code, needle) {
            let from = at + needle.chars().count();
            let end = expression_end(&code, from, &[",", ")"]);
            let first: String = code[from..end].iter().filter(|c| **c != ' ').collect();
            if !first.trim().ends_with(".kind()") {
                continue;
            }
            let before: String = code[..at].iter().collect();
            let item = before.lines().fold("", |item, line| item_of(line, item));
            found.push((before.matches('\n').count() + 1, item.to_string()));
        }
    }
    found.sort();
    found
}

/// The kind of an OS error is less than the error: EPERM has the kind of
/// EACCES, ENOSYS that of EOPNOTSUPP, and ENFILE, ENOKEY, ENXIO and ENODEV
/// have none, so an error made again of its kind and its words is answered
/// another status than the call's own. A borrowed one is copied by
/// `crate::fsal::copy_of`, which keeps its number.
#[test]
fn the_backend_copies_an_os_error_by_its_number() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src/fsal"), &mut files);
    let test_files = test_files(&files);
    let mut wrong = Vec::new();
    let mut allowed = Vec::new();
    for file in files.iter().filter(|file| !test_files.contains(file)) {
        let source = fs::read_to_string(file).unwrap();
        let shown = file.strip_prefix(root).unwrap().display().to_string();
        for (number, item) in makes_one_of_a_kind(&source) {
            if MAKES_ONE_OF_A_KIND
                .iter()
                .any(|(file, function, _)| (*file, *function) == (shown.as_str(), item.as_str()))
            {
                allowed.push(item);
            } else {
                wrong.push(format!("{shown}:{number}: in `{item}`"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "these copy an OS error by its kind, which loses its number: use \
         `crate::fsal::copy_of`:\n{}",
        wrong.join("\n")
    );
    assert_eq!(allowed.len(), MAKES_ONE_OF_A_KIND.len(), "{allowed:?}");
}

#[test]
fn makes_one_of_a_kind_sees_each_form() {
    let source = "\
fn copied(e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), e.to_string())
}
fn over_lines(error: &io::Error) -> io::Error {
    std::io::Error::new(
        error.kind(),
        error.to_string(),
    )
}
fn bare(e: &io::Error) -> io::Error {
    io::Error::from(e.kind())
}
fn honest(e: io::Error) -> io::Error {
    // io::Error::new(e.kind(), \"a comment\")
    if e.kind() == io::ErrorKind::NotFound {
        return io::Error::new(io::ErrorKind::PermissionDenied, e);
    }
    io::Error::from(io::ErrorKind::InvalidInput)
}
#[cfg(test)]
mod tests {
    fn t(e: io::Error) { io::Error::new(e.kind(), \"x\"); }
}
";
    let found = makes_one_of_a_kind(source);
    let named: Vec<_> = found
        .iter()
        .map(|(at, item)| (*at, item.as_str()))
        .collect();
    assert_eq!(named, [(2, "copied"), (5, "over_lines"), (11, "bare")]);
}
