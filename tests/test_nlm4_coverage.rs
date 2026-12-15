//! Which of the statuses an NLM version 4 lock procedure may answer are
//! asserted by a test: the check `tests/test_rfc1813_coverage.rs` is for
//! NFSv3, for TEST, LOCK, CANCEL and UNLOCK.
//!
//! `tests/nlm4/errors.txt` holds the statuses of each procedure (its
//! sources are in its header). A cell (procedure, status) counts as tested
//! when the test module of `src/nlm/<procedure>.rs` names `NLM4_<status>`
//! outside a comment; every other cell is on record, in `known-gaps.txt`
//! while its test is owed or in `exempt.txt` with a reason. The formats
//! are those of `tests/rfc1813/README.md`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

type Cell = (String, String);

/// The words of every line of `path` that is neither blank nor a comment,
/// with the 1-based line number.
fn data_lines(path: &Path) -> Vec<(usize, Vec<String>)> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|(index, line)| {
            (
                index + 1,
                line.split_whitespace().map(str::to_string).collect(),
            )
        })
        .collect()
}

/// The statuses the test module of a handler names, comments aside.
fn asserted_statuses(source: &str) -> BTreeSet<String> {
    let tests = source
        .find("#[cfg(test)]\nmod ")
        .map_or("", |start| &source[start..]);
    tests
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split("NLM4_").skip(1))
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                .collect::<String>()
        })
        .filter(|status| !status.is_empty())
        .collect()
}

/// What is wrong with the record in `dir` against the handlers' sources
/// under `root`; nothing when every cell is tested or on record once.
fn problems(root: &Path, dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let mut cells: BTreeSet<Cell> = BTreeSet::new();
    let mut tested: BTreeSet<Cell> = BTreeSet::new();
    for (_, words) in data_lines(&dir.join("errors.txt")) {
        let procedure = &words[0];
        let handler = format!("src/nlm/{}.rs", procedure.to_lowercase());
        let source =
            fs::read_to_string(root.join(&handler)).unwrap_or_else(|e| panic!("{handler}: {e}"));
        let asserted = asserted_statuses(&source);
        for status in &words[1..] {
            let cell = (procedure.clone(), status.clone());
            if asserted.contains(status) {
                tested.insert(cell.clone());
            }
            cells.insert(cell);
        }
    }
    let mut gaps: BTreeSet<Cell> = BTreeSet::new();
    for (number, words) in data_lines(&dir.join("known-gaps.txt")) {
        match words.as_slice() {
            [procedure, status] if cells.contains(&(procedure.clone(), status.clone())) => {
                gaps.insert((procedure.clone(), status.clone()));
            }
            _ => problems.push(format!(
                "known-gaps.txt:{number}: expected `<procedure> <status>` naming a cell of errors.txt"
            )),
        }
    }
    let mut exempt: BTreeSet<Cell> = BTreeSet::new();
    for (number, words) in data_lines(&dir.join("exempt.txt")) {
        let [procedure, status, _reason, ..] = words.as_slice() else {
            problems.push(format!(
                "exempt.txt:{number}: expected `<procedure> <status> <reason>`"
            ));
            continue;
        };
        let matching: Vec<Cell> = cells
            .iter()
            .filter(|(p, s)| s == status && (procedure == "*" || p == procedure))
            .cloned()
            .collect();
        if matching.is_empty() {
            problems.push(format!(
                "exempt.txt:{number}: {procedure} {status} names no cell of errors.txt"
            ));
        }
        for cell in matching {
            if procedure != "*" && tested.contains(&cell) {
                problems.push(format!(
                    "{} {}: tested, so not exempt: delete its line from exempt.txt",
                    cell.0, cell.1
                ));
            }
            exempt.insert(cell);
        }
    }
    for cell in &cells {
        let (procedure, status) = cell;
        if tested.contains(cell) {
            if gaps.contains(cell) {
                problems.push(format!(
                    "{procedure} {status}: tested now, delete its line from known-gaps.txt"
                ));
            }
        } else if gaps.contains(cell) && exempt.contains(cell) {
            problems.push(format!(
                "{procedure} {status}: listed in both known-gaps.txt and exempt.txt"
            ));
        } else if !gaps.contains(cell) && !exempt.contains(cell) {
            problems.push(format!(
                "{procedure} {status}: no test in src/nlm/{}.rs asserts NLM4_{status}. Add one; \
                 if it has to wait, add `{procedure} {status}` to tests/nlm4/known-gaps.txt",
                procedure.to_lowercase()
            ));
        }
    }
    problems
}

#[test]
fn every_nlm_status_is_tested_or_on_record() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let problems = problems(root, &root.join("tests/nlm4"));
    assert!(problems.is_empty(), "\n{}\n", problems.join("\n"));
}

/// The check fails a cell nobody tests and nobody recorded, and one
/// recorded as owed that a test asserts: it is not a list that only
/// grows.
#[test]
fn the_check_fails_an_untested_cell_and_a_gap_that_is_closed() {
    let root = tempfile_dir("nlm4-coverage");
    let src = root.join("src/nlm");
    let dir = root.join("tests/nlm4");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dir).unwrap();
    let test_module = "#[cfg(test)]\nmod tests {\n    // NLM4_FBIG in a comment\n    \
                       assert_eq!(x, NLM4_DENIED_NOLOCKS);\n}\n";
    fs::write(src.join("unlock.rs"), test_module).unwrap();
    fs::write(
        dir.join("errors.txt"),
        "# a comment\nUNLOCK DENIED_NOLOCKS FBIG GRANTED\n",
    )
    .unwrap();
    fs::write(dir.join("exempt.txt"), "UNLOCK GRANTED a reason\n").unwrap();
    fs::write(dir.join("known-gaps.txt"), "UNLOCK DENIED_NOLOCKS\n").unwrap();
    let found = problems(&root, &dir);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with("UNLOCK DENIED_NOLOCKS: tested now"));
    assert!(found[1].starts_with("UNLOCK FBIG: no test"));
    fs::remove_dir_all(&root).unwrap();
}

/// A directory of the test's own under the system's temporary one.
fn tempfile_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}
