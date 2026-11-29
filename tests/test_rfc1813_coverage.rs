//! Which of the status codes RFC 1813 lists for a procedure that
//! procedure's own handler tests assert.
//!
//! `tests/rfc1813/errors.txt` holds the RFC's lists. A cell (procedure,
//! status) counts as tested when the test module of
//! `src/nfs/<procedure>.rs` names the status. Every other cell is on
//! record: in `known-gaps.txt` while its test is owed, in `exempt.txt`
//! with a reason when none is expected. A gap that gets its test leaves
//! the list in the same change, so the list only shrinks.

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
            let words = line.split_whitespace().map(str::to_string).collect();
            (index + 1, words)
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
        .flat_map(|line| line.split("NFS3ERR_").skip(1))
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                .collect::<String>()
        })
        .filter(|status| !status.is_empty())
        .collect()
}

#[test]
fn every_rfc_status_is_tested_or_on_record() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("tests/rfc1813");
    let mut problems = Vec::new();

    let mut rfc: BTreeSet<Cell> = BTreeSet::new();
    let mut tested: BTreeSet<Cell> = BTreeSet::new();
    for (_, words) in data_lines(&dir.join("errors.txt")) {
        let procedure = &words[0];
        let handler = format!("src/nfs/{}.rs", procedure.to_lowercase());
        let source =
            fs::read_to_string(root.join(&handler)).unwrap_or_else(|e| panic!("{handler}: {e}"));
        let asserted = asserted_statuses(&source);
        for status in &words[1..] {
            let cell = (procedure.clone(), status.clone());
            if asserted.contains(status) {
                tested.insert(cell.clone());
            }
            rfc.insert(cell);
        }
    }

    let mut gaps: BTreeSet<Cell> = BTreeSet::new();
    for (number, words) in data_lines(&dir.join("known-gaps.txt")) {
        match words.as_slice() {
            [procedure, status] if rfc.contains(&(procedure.clone(), status.clone())) => {
                gaps.insert((procedure.clone(), status.clone()));
            }
            _ => problems.push(format!(
                "known-gaps.txt:{number}: expected `<procedure> <status>` naming a cell of errors.txt"
            )),
        }
    }

    // Cells exempted by name, and cells exempted through a `*` line.
    let mut exempt_named: BTreeSet<Cell> = BTreeSet::new();
    let mut exempt_any: BTreeSet<Cell> = BTreeSet::new();
    for (number, words) in data_lines(&dir.join("exempt.txt")) {
        let [procedure, status, _reason, ..] = words.as_slice() else {
            problems.push(format!(
                "exempt.txt:{number}: expected `<procedure> <status> <reason>`"
            ));
            continue;
        };
        if procedure == "*" {
            let matching: Vec<Cell> = rfc.iter().filter(|(_, s)| s == status).cloned().collect();
            if matching.is_empty() {
                problems.push(format!(
                    "exempt.txt:{number}: no procedure in errors.txt lists {status}"
                ));
            }
            exempt_any.extend(matching);
        } else if rfc.contains(&(procedure.clone(), status.clone())) {
            exempt_named.insert((procedure.clone(), status.clone()));
        } else {
            problems.push(format!(
                "exempt.txt:{number}: {procedure} {status} is not a cell of errors.txt"
            ));
        }
    }

    for cell in &rfc {
        let (procedure, status) = cell;
        let exempt = exempt_named.contains(cell) || exempt_any.contains(cell);
        let handler = format!("src/nfs/{}.rs", procedure.to_lowercase());
        if tested.contains(cell) {
            if gaps.contains(cell) {
                problems.push(format!(
                    "{procedure} {status}: tested now, delete its line from tests/rfc1813/known-gaps.txt"
                ));
            }
            if exempt_named.contains(cell) {
                problems.push(format!(
                    "{procedure} {status}: tested, so not exempt: delete its line from tests/rfc1813/exempt.txt"
                ));
            }
        } else if gaps.contains(cell) && exempt {
            problems.push(format!(
                "{procedure} {status}: listed in both known-gaps.txt and exempt.txt"
            ));
        } else if !gaps.contains(cell) && !exempt {
            problems.push(format!(
                "{procedure} {status}: no test in {handler} asserts NFS3ERR_{status}. Add one that \
                 drives the handler into that status; if it has to wait, add `{procedure} {status}` \
                 to tests/rfc1813/known-gaps.txt"
            ));
        }
    }

    assert!(problems.is_empty(), "\n{}\n", problems.join("\n"));
}

#[test]
fn asserted_statuses_reads_only_the_test_module() {
    let source = "\
fn handler() -> nfsstat3 { nfsstat3::NFS3ERR_IO }

#[cfg(test)]
mod tests {
    // should be NFS3ERR_NOTEMPTY one day
    fn t() {
        assert_eq!(status, nfsstat3::NFS3ERR_NOT_SYNC as i32);
        assert_eq!(other, nfsstat3::NFS3ERR_ACCES as i32);
    }
}
";
    let expected: BTreeSet<String> = ["ACCES", "NOT_SYNC"].map(String::from).into();
    assert_eq!(asserted_statuses(source), expected);
}
