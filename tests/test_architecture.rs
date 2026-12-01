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
