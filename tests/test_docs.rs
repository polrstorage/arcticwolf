//! The documents name what is there.
//!
//! `README.md` and `ARCHITECTURE.md` went stale while the tree moved on
//! under them: paths that were gone, modules that were never named, a port
//! the server had not used for months, a test suite that was no longer
//! run. Each test here holds one of those, against the tree itself rather
//! than a copy of it:
//!
//! - every path of the repository a document names exists, in every
//!   Markdown file of the repository;
//! - every relative link a document makes leads to a file that exists,
//!   and its `#fragment` to a heading of that file;
//! - every test a document names by its name is a function of the tree;
//! - `ARCHITECTURE.md` names every module of the crate and every binary;
//! - a port any document names is a default of the configuration, and
//!   `ARCHITECTURE.md` names each default;
//! - each client suite `docs/support.md` names is a step CI runs, and each
//!   suite CI runs is named there.
//!
//! Earthly's `+test` copies the documents (`*.md` and `docs/`) and what
//! they name (Earthfile); a path that exists in the checkout and not there
//! is a missing COPY.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The directories of the repository a path in a document starts with.
const ROOTS: [&str; 9] = [
    "src/", "tests/", "ci/", "xdr/", "deploy/", "nfstest/", "docs/", ".cargo/", ".github/",
];

/// What `.gitignore` leaves out of the repository: a path under one of
/// these is made by a build (`nfstest/kernel/out/`) and need not exist.
fn ignored() -> Vec<String> {
    read(".gitignore")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.trim_start_matches('/')
                .trim_end_matches('/')
                .to_string()
        })
        .collect()
}

fn is_ignored(path: &str, ignored: &[String]) -> bool {
    ignored
        .iter()
        .any(|entry| path == entry || path.starts_with(&format!("{entry}/")))
}

/// Every Markdown file of the repository, relative to its root.
fn markdown_files() -> Vec<String> {
    fn walk(dir: &Path, ignored: &[String], found: &mut Vec<String>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let relative = path.strip_prefix(root()).unwrap().display().to_string();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if is_ignored(&relative, ignored)
                || [".git", ".claude", "target"].contains(&name.as_str())
            {
                continue;
            }
            if path.is_dir() {
                walk(&path, ignored, found);
            } else if name.ends_with(".md") {
                found.push(relative);
            }
        }
    }
    let mut found = Vec::new();
    walk(root(), &ignored(), &mut found);
    for must in ["README.md", "ARCHITECTURE.md", "CLAUDE.md"] {
        assert!(
            found.iter().any(|f| f == must),
            "{must} not found: {found:?}"
        );
    }
    found
}

/// The paths of the repository `text` names: words that start with one of
/// [`ROOTS`], and bare names of Markdown files (`TODO.md`). A `{a,b}` in a
/// path is expanded; a `*` or a `<placeholder>` stands for any part of a
/// name. Each with its 1-based line.
fn named_paths(text: &str) -> Vec<(usize, String)> {
    let part = |c: char| c.is_ascii_alphanumeric() || "_./{},*<>-".contains(c);
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        for word in line.split(|c: char| !part(c)) {
            let word = word.trim_end_matches(['.', ',']);
            let rooted = ROOTS.iter().any(|r| word.starts_with(r));
            let bare_md = !word.contains('/')
                && word.ends_with(".md")
                && word.len() > 3
                && !word.contains(['*', '<', '{']);
            if rooted || bare_md {
                for path in expand(word) {
                    found.push((number + 1, path));
                }
            }
        }
    }
    found
}

/// `a/{b,c}/d` as `a/b/d` and `a/c/d`.
fn expand(word: &str) -> Vec<String> {
    match (word.find('{'), word.find('}')) {
        (Some(open), Some(close)) if open < close => {
            let (head, rest) = word.split_at(open);
            let (inner, tail) = rest[1..].split_at(close - open - 1);
            let tail = &tail[1..];
            inner
                .split(',')
                .flat_map(|choice| expand(&format!("{head}{choice}{tail}")))
                .collect()
        }
        _ => vec![word.trim_end_matches(',').to_string()],
    }
}

/// Whether one name matches one part of a pattern, where `*` and a
/// `<placeholder>` stand for any run of characters.
fn matches(pattern: &str, name: &str) -> bool {
    let mut literal = Vec::new();
    let mut rest = pattern;
    let mut current = String::new();
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '*' => literal.push(std::mem::take(&mut current)),
            '<' => {
                literal.push(std::mem::take(&mut current));
                rest = rest.split_once('>').map_or("", |(_, after)| after);
            }
            _ => current.push(c),
        }
    }
    literal.push(current);
    let (first, others) = literal.split_first().unwrap();
    let Some(mut left) = name.strip_prefix(first.as_str()) else {
        return false;
    };
    let Some((last, middle)) = others.split_last() else {
        return left.is_empty();
    };
    for piece in middle {
        match left.find(piece.as_str()) {
            Some(at) => left = &left[at + piece.len()..],
            None => return false,
        }
    }
    left.ends_with(last.as_str())
}

/// Whether `path`, relative to the root, exists; its parts may hold
/// wildcards (see [`matches`]).
fn exists(path: &str) -> bool {
    let mut candidates = vec![root().to_path_buf()];
    for part in path.split('/').filter(|part| !part.is_empty()) {
        let wild = part.contains(['*', '<']);
        candidates = candidates
            .into_iter()
            .flat_map(|dir| {
                if wild {
                    fs::read_dir(&dir)
                        .map(|entries| {
                            entries
                                .filter_map(Result::ok)
                                .filter(|e| matches(part, &e.file_name().to_string_lossy()))
                                .map(|e| e.path())
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                } else {
                    let next = dir.join(part);
                    if next.exists() {
                        vec![next]
                    } else {
                        Vec::new()
                    }
                }
            })
            .collect();
    }
    !candidates.is_empty()
}

/// A path that stands for any file, such as the handler of a procedure, is
/// written with a `<placeholder>` (`src/nfs/<procedure>.rs`), which
/// [`exists`] takes as any name: no path is exempt. A bare name of a
/// Markdown file is looked for beside the document too (`clients.md` in
/// `docs/support.md`).
#[test]
fn every_path_a_document_names_exists() {
    let ignored = ignored();
    let mut missing = Vec::new();
    for document in markdown_files() {
        let beside = |path: &str| match document.rsplit_once('/') {
            Some((dir, _)) if !path.contains('/') => exists(&format!("{dir}/{path}")),
            _ => false,
        };
        for (number, path) in named_paths(&read(&document)) {
            if !is_ignored(&path, &ignored) && !exists(&path) && !beside(&path) {
                missing.push(format!("{document}:{number}: {path}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "\nThese paths are named and not there (renamed, removed, or not copied \
         into Earthly's +test):\n{}\n",
        missing.join("\n")
    );
}

#[test]
fn the_path_rule_sees_each_form() {
    let named =
        |text: &str| -> Vec<String> { named_paths(text).into_iter().map(|(_, p)| p).collect() };
    assert_eq!(named("see `src/rpc/server.rs`."), ["src/rpc/server.rs"]);
    assert_eq!(
        named("Dispatchers (src/{portmap,mount}/dispatcher.rs)"),
        ["src/portmap/dispatcher.rs", "src/mount/dispatcher.rs"]
    );
    assert_eq!(named("├── TODO.md   # plans"), ["TODO.md"]);
    assert!(named("fs/nfsd/vfs.c and /etc/arcticwolf/config.toml").is_empty());
    assert!(matches("test_admin_*.rs", "test_admin_audit.rs"));
    assert!(matches("<procedure>.rs", "read.rs"));
    assert!(!matches("test_admin_*.rs", "test_docs.rs"));
    assert!(!matches("mod.rs", "mod.rsx"));
    assert!(exists("tests/test_admin_*.rs"));
    assert!(exists("src/nfs/<procedure>.rs"));
    assert!(!exists("src/mount/dispatcher.rs"));
}

/// The tests `text` names: a name in backticks of five words or more
/// joined by `_`, as the tests here are named (a system call or a kernel
/// function, `open_by_handle_at`, has fewer). Each with its 1-based line.
fn tests_named(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        for (index, piece) in line.split('`').enumerate() {
            let quoted = index % 2 == 1;
            let identifier = !piece.is_empty()
                && piece.starts_with(|c: char| c.is_ascii_lowercase())
                && piece
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if quoted && identifier && piece.split('_').filter(|w| !w.is_empty()).count() >= 5 {
                found.push((number + 1, piece.to_string()));
            }
        }
    }
    found
}

/// Every name of a function under `src/` and `tests/`.
fn function_names() -> Vec<String> {
    fn walk(dir: &Path, names: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, names);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = fs::read_to_string(&path).unwrap();
                for (at, _) in source.match_indices("fn ") {
                    let name: String = source[at + 3..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    names.push(name);
                }
            }
        }
    }
    let mut names = Vec::new();
    walk(&root().join("src"), &mut names);
    walk(&root().join("tests"), &mut names);
    names
}

#[test]
fn every_test_a_document_names_exists() {
    let functions = function_names();
    let mut missing = Vec::new();
    for document in markdown_files() {
        for (number, name) in tests_named(&read(&document)) {
            if !functions.contains(&name) {
                missing.push(format!("{document}:{number}: {name}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "\nThese tests are named and are no function under src/ or tests/ \
         (renamed or removed):\n{}\n",
        missing.join("\n")
    );
}

#[test]
fn tests_named_sees_each_form() {
    let named =
        |text: &str| -> Vec<String> { tests_named(text).into_iter().map(|(_, n)| n).collect() };
    assert_eq!(
        named("held by `a_name_is_never_turned_into_text_below_the_edge`."),
        ["a_name_is_never_turned_into_text_below_the_edge"]
    );
    assert_eq!(
        named("`one_two_three_four_five` and `six_seven_eight_nine_ten`"),
        ["one_two_three_four_five", "six_seven_eight_nine_ten"]
    );
    assert!(named("`open_by_handle_at`, `max_connections`, `src/rpc/server.rs`").is_empty());
    assert!(named("a_name_is_never_turned_into_text_below_the_edge, not quoted").is_empty());
    assert!(named("`Tests::not_one_two_three_four` `NOT_ONE_TWO_THREE_FOUR`").is_empty());
    assert!(
        function_names()
            .iter()
            .any(|n| n == "tests_named_sees_each_form")
    );
}

/// The modules `src/lib.rs` declares, by name.
fn crate_modules() -> Vec<String> {
    read("src/lib.rs")
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let line = line.strip_suffix(';')?;
            let (_, name) = line.rsplit_once("mod ")?;
            let head = line.strip_suffix(name)?.trim_end().strip_suffix("mod")?;
            ["", "pub", "pub(crate)"]
                .contains(&head.trim())
                .then(|| name.trim().to_string())
        })
        .collect()
}

#[test]
fn the_architecture_names_every_module_and_binary() {
    let architecture = read("ARCHITECTURE.md");
    let modules = crate_modules();
    assert!(modules.len() > 10, "src/lib.rs read wrong: {modules:?}");
    let mut unnamed: Vec<String> = modules
        .iter()
        .filter(|m| {
            !architecture.contains(&format!("src/{m}.rs"))
                && !architecture.contains(&format!("src/{m}/"))
        })
        .map(|m| format!("module `{m}` (src/{m}.rs or src/{m}/)"))
        .collect();
    let mut binaries = vec!["src/main.rs".to_string(), "src/lib.rs".to_string()];
    for entry in fs::read_dir(root().join("src/bin")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        binaries.push(format!("src/bin/{name}"));
    }
    unnamed.extend(
        binaries
            .into_iter()
            .filter(|b| !architecture.contains(b.as_str())),
    );
    assert!(
        unnamed.is_empty(),
        "\nARCHITECTURE.md does not name:\n{}\nSay in a line what each is.\n",
        unnamed.join("\n")
    );
}

/// Every number a document gives as a port: `port 2049`, `Port: 4000`.
fn ports_named(text: &str) -> Vec<(usize, u32)> {
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let lower = line.to_lowercase();
        for (at, _) in lower.match_indices("port") {
            let before = lower[..at].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let rest = &lower[at + 4..];
            if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let after = rest.trim_start_matches([' ', ':']);
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                found.push((number + 1, digits.parse().unwrap()));
            }
        }
    }
    found
}

#[test]
fn the_ports_the_documents_name_are_the_defaults() {
    let server = arcticwolf::config::ServerConfig::default();
    let defaults = [
        arcticwolf::config::PORTMAP_PORT,
        server.nfs_port,
        server.nlm_port,
        server.nsm_port(),
    ];
    let mut wrong = Vec::new();
    for document in markdown_files() {
        for (number, port) in ports_named(&read(&document)) {
            if !defaults.iter().any(|d| u32::from(*d) == port) {
                wrong.push(format!("{document}:{number}: port {port}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "\nnot a default port ({defaults:?}):\n{}\n",
        wrong.join("\n")
    );
    let architecture: Vec<u32> = ports_named(&read("ARCHITECTURE.md"))
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    for default in defaults {
        assert!(
            architecture.contains(&u32::from(default)),
            "ARCHITECTURE.md does not say the default port {default}"
        );
    }
}

#[test]
fn ports_named_sees_each_form() {
    assert_eq!(
        ports_named("Port: 4000 and port 111"),
        [(1, 4000), (1, 111)]
    );
    assert_eq!(
        ports_named("| NFS | 3 | RFC 1813 | 4000 |\nreported port 2049"),
        [(2, 2049)]
    );
    assert!(ports_named("ports of 1024 or more; nfs_port = 2049; ports (below 1024)").is_empty());
    assert!(ports_named("support 16 groups; portmapper 2; report 3").is_empty());
}

/// The client suites, by the name a reader knows them by, and the
/// `ci/nfstest.sh` step that runs each.
const SUITES: [(&str, &str); 4] = [
    ("nfstest_posix", "posix"),
    ("cthon04", "cthon04"),
    ("pjdfstest", "pjdfstest"),
    ("xfstests", "xfstests"),
];

/// The steps of `ci/nfstest.sh` that run no suite: they set up, check the
/// client by hand (`verify`), check the pod's probes after the suites
/// (`probes`), or clean up.
const NOT_SUITES: [&str; 10] = [
    "selftest",
    "setup",
    "deploy",
    "verify",
    "probes",
    "logs",
    "cleanup",
    "xfstests-deploy",
    "xfstests-logs",
    "xfstests-cleanup",
];

/// The document that names the client suites CI runs.
const SUITES_DOCUMENT: &str = "docs/support.md";

#[test]
fn the_suites_the_support_page_names_are_the_ones_ci_runs() {
    // A step is a `run: ./ci/nfstest.sh <step>`; a comment that names the
    // script says no `./`.
    let mut steps = Vec::new();
    for entry in fs::read_dir(root().join(".github/workflows")).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        for (at, call) in text.match_indices("run: ./ci/nfstest.sh ") {
            let after = &text[at + call.len()..];
            let step: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            steps.push(step);
        }
    }
    assert!(
        !steps.is_empty(),
        "no ci/nfstest.sh step found in .github/workflows"
    );
    let support = read(SUITES_DOCUMENT);
    let mut wrong = Vec::new();
    for step in &steps {
        if NOT_SUITES.contains(&step.as_str()) {
            continue;
        }
        match SUITES.iter().find(|(_, s)| s == step) {
            Some((name, _)) if !support.contains(name) => wrong.push(format!(
                "CI runs `ci/nfstest.sh {step}`, and {SUITES_DOCUMENT} does not name {name}"
            )),
            Some(_) => {}
            None => wrong.push(format!(
                "CI runs `ci/nfstest.sh {step}`, which this test does not know: a suite (SUITES, \
                 and say it in {SUITES_DOCUMENT}) or not one (NOT_SUITES)"
            )),
        }
    }
    for (name, step) in SUITES {
        if support.contains(name) && !steps.iter().any(|s| s == step) {
            wrong.push(format!(
                "{SUITES_DOCUMENT} names {name}, and no workflow runs `ci/nfstest.sh {step}`"
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The lines of `text` outside fenced code blocks, each with its 1-based
/// number.
fn prose(text: &str) -> Vec<(usize, &str)> {
    let mut fenced = false;
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if !fenced {
            found.push((number + 1, line));
        }
    }
    found
}

/// The anchor GitHub gives a heading (github-slugger): the text in lower
/// case, without each character that is not a letter, a digit, `_`, `-`
/// or a space, and each space a `-`.
fn anchor(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || "_- ".contains(*c))
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// The anchors of the headings of `text`, in order: a heading whose anchor
/// was taken already gets `-1`, `-2`, ... as on GitHub.
fn anchors(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut taken = std::collections::HashMap::new();
    for (_, line) in prose(text) {
        let level = line.chars().take_while(|c| *c == '#').count();
        let Some(title) = line[level..].strip_prefix(' ') else {
            continue;
        };
        if !(1..=6).contains(&level) {
            continue;
        }
        let base = anchor(title.trim_end_matches('#'));
        let count = taken.entry(base.clone()).or_insert(0);
        found.push(match *count {
            0 => base,
            n => format!("{base}-{n}"),
        });
        *count += 1;
    }
    found
}

/// The targets of the relative links of `text`, `[words](target)`, each
/// with the 1-based line of its `](`. A link to a site or a mail address,
/// and one in code, is left out.
fn links(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (number, line) in prose(text) {
        for piece in line.split('`').step_by(2) {
            let mut rest = piece;
            while let Some(at) = rest.find("](") {
                let after = &rest[at + 2..];
                let Some(end) = after.find(')') else { break };
                let target = after[..end].split_whitespace().next().unwrap_or("");
                let target = target.trim_start_matches('<').trim_end_matches('>');
                if !target.is_empty() && !target.contains("://") && !target.starts_with("mailto:") {
                    found.push((number, target.to_string()));
                }
                rest = &after[end + 1..];
            }
        }
    }
    found
}

/// A link is resolved as GitHub does: beside the document, or from the
/// root when it starts with `/`; a bare `#fragment` is the document
/// itself. A fragment is held to the headings of a Markdown file only
/// (`src/x.rs#L10` is a line, not a heading).
#[test]
fn every_link_a_document_makes_leads_somewhere() {
    let mut broken = Vec::new();
    for document in markdown_files() {
        let dir = Path::new(&document).parent().unwrap();
        for (number, target) in links(&read(&document)) {
            let (file, fragment) = match target.split_once('#') {
                Some((file, fragment)) => (file, Some(fragment)),
                None => (target.as_str(), None),
            };
            let path = match file {
                "" => PathBuf::from(&document),
                _ => match file.strip_prefix('/') {
                    Some(rooted) => PathBuf::from(rooted),
                    None => dir.join(file),
                },
            };
            let full = root().join(&path);
            if !full.exists() {
                broken.push(format!(
                    "{document}:{number}: {target}: no {}",
                    path.display()
                ));
                continue;
            }
            let markdown = path.extension().is_some_and(|e| e == "md");
            if let Some(fragment) = fragment.filter(|_| markdown) {
                let text = fs::read_to_string(&full).unwrap();
                if !anchors(&text).iter().any(|a| a == fragment) {
                    broken.push(format!(
                        "{document}:{number}: {target}: no heading of {} has the anchor #{fragment}",
                        path.display()
                    ));
                }
            }
        }
    }
    assert!(
        broken.is_empty(),
        "\nThese links lead nowhere (a file renamed or moved, a heading \
         reworded, or a file not copied into Earthly's +test):\n{}\n",
        broken.join("\n")
    );
}

#[test]
fn the_link_rule_sees_each_form() {
    let targets = |text: &str| -> Vec<String> { links(text).into_iter().map(|(_, t)| t).collect() };
    assert_eq!(
        targets("see [Locks](clients.md#locks)."),
        ["clients.md#locks"]
    );
    assert_eq!(
        links("x ([Mounting from a\n  Linux client](clients.md#mounting); y"),
        [(2, "clients.md#mounting".to_string())]
    );
    assert_eq!(
        targets("[a](../README.md \"title\") and [b](<docs/x.md>), [c](#here)"),
        ["../README.md", "docs/x.md", "#here"]
    );
    assert!(targets("[site](https://example.com) `[code](not.md)` [m](mailto:a@b.c)").is_empty());
    assert!(targets("```\n[fenced](not.md)\n```").is_empty());
    assert_eq!(
        anchor("Mounting from a Linux client"),
        "mounting-from-a-linux-client"
    );
    assert_eq!(
        anchor("`[server] state_dir` and `[locks]`: locks between clients"),
        "server-state_dir-and-locks-locks-between-clients"
    );
    assert_eq!(
        anchors("# A\n## A\n```\n# not a heading\n```\n#not one\n### B-c d ##"),
        ["a", "a-1", "b-c-d"]
    );
}
