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
        layers: &["nfs", "mount", "portmap", "protocol", "rpc"],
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
            "crate::mount",
            "crate::portmap",
            "crate::rpc",
            "crate::admin",
        ],
        instead: "the FSAL sits below the protocol layers and knows nothing \
                  about them: move the shared type into src/fsal/ and let the \
                  upper layer import it",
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
            match lines.peek() {
                Some((_, next)) if next.trim_start().starts_with("mod ") => break,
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
