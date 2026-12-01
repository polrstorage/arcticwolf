//! Which of the status codes RFC 1813 lists for a procedure are asserted
//! by a test.
//!
//! `tests/rfc1813/errors.txt` holds the RFC's lists. A cell (procedure,
//! status) counts as tested when the test module of
//! `src/nfs/<procedure>.rs` names the status, or when the table across
//! procedures below (`handle_table`), which this test runs itself, sees
//! the procedure answer it in every place a handle goes. Every other cell
//! is on record: in `known-gaps.txt` while its test is owed, in
//! `exempt.txt` with a reason when none is expected. A gap that gets its
//! test leaves the list in the same change, so the list only shrinks.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

type Cell = (String, String);

/// What every procedure that takes a handle answers for a handle that
/// reaches no object, in every place a handle goes: sent to a real
/// server, through the dispatcher, by this test. Its procedures are the
/// lines of `errors.txt` that list the status (the procedure's number is
/// its line's place there, the RFC's order), so a procedure the RFC adds
/// a handle status to is one the table has to have a request for.
///
/// - `BADHANDLE`: malformed handles (told without the key and the
///   export): a uid alone, a uid and the version byte, a handle of the
///   export cut to the format's overhead, one of version 9, 64 bytes of
///   0xAB after a uid, each under the export's uid and under two uids
///   that name no export; and an empty handle and one of three bytes.
/// - `STALE`: a handle whose object was removed; one whose signature does
///   not verify; one whose uid names no export.
///
/// A cell is proven only by replies: at least one in every handle place
/// of the procedure, and every one of them the status. The handles of
/// each status are of a fixed number, by type. A procedure with no
/// request here, or one that answered another status, is a failure of
/// `make test`, not a cell left open.
mod handle_table {
    use std::collections::BTreeSet;

    use arcticwolf::config::{BackendConfig, DEFAULT_ANON_ID, ExportConfig, Handles, Squash};
    use arcticwolf::fsal::{ExportRegistry, HandleKey, MultiExportFilesystem};
    use arcticwolf::metrics::Metrics;
    use arcticwolf::protocol::v3::nfs::nfsstat3;
    use arcticwolf::protocol::v3::rpc::RpcMessage;
    use arcticwolf::rpc::auth::Credentials;

    use super::Cell;

    /// One XDR item of a request's arguments.
    enum Part {
        /// A handle: the one tried, or, where another is tried, a good
        /// handle of the kind this place takes.
        Handle(Good),
        Name(&'static str),
        Words(&'static [u32]),
    }

    #[derive(Clone, Copy)]
    enum Good {
        Directory,
        File,
    }

    /// An sattr3 that sets nothing.
    const SATTR: &[u32] = &[0, 0, 0, 0, 0, 0];

    /// The arguments of `procedure`, by its name in `errors.txt`.
    fn arguments(procedure: &str) -> Option<Vec<Part>> {
        use Good::{Directory as D, File as F};
        use Part::{Handle as H, Name as N, Words as W};
        Some(match procedure {
            "GETATTR" | "READLINK" | "FSSTAT" | "FSINFO" | "PATHCONF" => vec![H(F)],
            "SETATTR" => vec![H(F), W(SATTR), W(&[0])],
            "LOOKUP" | "REMOVE" | "RMDIR" => vec![H(D), N("x")],
            "ACCESS" => vec![H(F), W(&[0x3f])],
            "READ" => vec![H(F), W(&[0, 0, 100])],
            "WRITE" => vec![H(F), W(&[0, 0, 1, 2]), N("w")],
            "CREATE" => vec![H(D), N("new"), W(&[0]), W(SATTR)],
            "MKDIR" => vec![H(D), N("new"), W(SATTR)],
            "SYMLINK" => vec![H(D), N("new"), W(SATTR), N("x")],
            "MKNOD" => vec![H(D), N("new"), W(&[7]), W(SATTR)],
            "RENAME" => vec![H(D), N("x"), H(D), N("y")],
            "LINK" => vec![H(F), H(D), N("y")],
            "READDIR" => vec![H(D), W(&[0, 0, 0, 0, 4096])],
            "READDIRPLUS" => vec![H(D), W(&[0, 0, 0, 0, 4096, 4096])],
            "COMMIT" => vec![H(F), W(&[0, 0, 0])],
            _ => return None,
        })
    }

    fn opaque(wire: &mut Vec<u8>, bytes: &[u8]) {
        wire.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(bytes);
        wire.resize(wire.len().next_multiple_of(4), 0);
    }

    /// `parts` on the wire, with `tried` in the handle place `at` and the
    /// good handles elsewhere.
    fn wire(parts: &[Part], at: usize, tried: &[u8], good: &Stage) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut place = 0;
        for part in parts {
            match part {
                Part::Handle(kind) => {
                    let handle = match (place == at, kind) {
                        (true, _) => tried,
                        (false, Good::Directory) => &good.dir[..],
                        (false, Good::File) => &good.file[..],
                    };
                    opaque(&mut wire, handle);
                    place += 1;
                }
                Part::Name(name) => opaque(&mut wire, name.as_bytes()),
                Part::Words(words) => {
                    for word in *words {
                        wire.extend_from_slice(&word.to_be_bytes());
                    }
                }
            }
        }
        wire
    }

    /// An export `/t` (uid 1) with a directory `d` and a file `f`, its
    /// handles, and the handles to try.
    struct Stage {
        _dir: tempfile::TempDir,
        backend: MultiExportFilesystem,
        dir: Vec<u8>,
        file: Vec<u8>,
        tried: Tried,
    }

    /// The handles tried, by the status each has to be answered with. Of
    /// a fixed number each, by type: a set cannot shrink, or be emptied,
    /// without the build failing.
    struct Tried {
        /// Every malformed shape under the export's uid (1) and under two
        /// that name no export (999, 0), and two too short for a uid.
        badhandle: [(String, Vec<u8>); 17],
        /// Its object removed; its signature broken; a uid of no export.
        stale: [(String, Vec<u8>); 3],
    }

    /// The statuses the table proves.
    const STATUSES: [&str; 2] = ["BADHANDLE", "STALE"];

    impl Tried {
        /// The handles of `status`, and the status they are answered.
        fn of(&self, status: &str) -> Option<(&[(String, Vec<u8>)], u32)> {
            match status {
                "BADHANDLE" => Some((&self.badhandle, nfsstat3::NFS3ERR_BADHANDLE as u32)),
                "STALE" => Some((&self.stale, nfsstat3::NFS3ERR_STALE as u32)),
                _ => None,
            }
        }
    }

    /// Whether the replies prove a cell: a handle place at least, at
    /// least one reply in every place, and every reply `wanted`.
    pub fn held(replies: &[Vec<u32>], wanted: u32) -> bool {
        !replies.is_empty()
            && replies
                .iter()
                .all(|place| !place.is_empty() && place.iter().all(|&said| said == wanted))
    }

    async fn answer(backend: &MultiExportFilesystem, procedure: u32, arguments: &[u8]) -> u32 {
        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, procedure, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        let reply = arcticwolf::nfs::dispatch(
            &call,
            arguments,
            backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        u32::from_be_bytes(reply[24..28].try_into().unwrap())
    }

    async fn lookup(backend: &MultiExportFilesystem, dir: &[u8], name: &str) -> Vec<u8> {
        let mut arguments = Vec::new();
        opaque(&mut arguments, dir);
        opaque(&mut arguments, name.as_bytes());
        let words = [0x0a0b_0c0d_u32, 0, 2, 100_003, 3, 3, 0, 0, 0, 0];
        let header: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let call = RpcMessage::deserialize_call(&header).unwrap();
        let reply = arcticwolf::nfs::dispatch(
            &call,
            &arguments,
            backend,
            &Metrics::new(),
            &Credentials::root(),
        )
        .await
        .unwrap();
        assert_eq!(&reply[24..28], &[0, 0, 0, 0], "LOOKUP {name}");
        let length = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
        reply[32..32 + length].to_vec()
    }

    impl Stage {
        async fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            std::fs::create_dir(dir.path().join("d")).unwrap();
            std::fs::write(dir.path().join("f"), b"f").unwrap();
            std::fs::write(dir.path().join("gone"), b"gone").unwrap();
            let export = ExportConfig {
                name: "/t".to_string(),
                uid: 1,
                read_only: false,
                squash: Squash::None,
                anonuid: DEFAULT_ANON_ID,
                anongid: DEFAULT_ANON_ID,
                backend: BackendConfig::Local {
                    path: dir.path().to_path_buf(),
                    handles: Handles::Kernel,
                },
            };
            let backend =
                MultiExportFilesystem::build_from_config(&[export], HandleKey::for_test()).unwrap();
            let root = backend.root_handle_for("/t").unwrap();
            let d = lookup(&backend, &root, "d").await;
            let file = lookup(&backend, &root, "f").await;
            let gone = lookup(&backend, &root, "gone").await;
            std::fs::remove_file(dir.path().join("gone")).unwrap();

            // The malformed shapes, each with the uid given: the uid
            // alone; the uid and version 1 (five bytes); the root cut to
            // the format's overhead (25); the root with version 9; 64
            // bytes of 0xAB after the uid.
            type Shape = Box<dyn Fn(u32) -> Vec<u8>>;
            let cut = root[4..25].to_vec();
            let rest = root[5..].to_vec();
            let shapes: [(&str, Shape); 5] = [
                (
                    "a uid alone",
                    Box::new(|uid: u32| uid.to_be_bytes().to_vec()),
                ),
                (
                    "a uid and version 1",
                    Box::new(|uid: u32| [&uid.to_be_bytes()[..], &[1]].concat()),
                ),
                (
                    "cut to 25 bytes",
                    Box::new(move |uid: u32| [&uid.to_be_bytes()[..], &cut[..]].concat()),
                ),
                (
                    "of version 9",
                    Box::new(move |uid: u32| [&uid.to_be_bytes()[..], &[9], &rest[..]].concat()),
                ),
                (
                    "of 64 bytes of 0xAB",
                    Box::new(|uid: u32| [&uid.to_be_bytes()[..], &[0xAB; 60]].concat()),
                ),
            ];
            let uids: [u32; 3] = [1, 999, 0];
            let short: [(&str, Vec<u8>); 2] =
                [("empty", vec![]), ("of three bytes", vec![0, 0, 1])];
            let badhandle = std::array::from_fn(|at| match shapes.get(at / uids.len()) {
                Some((what, shape)) => {
                    let uid = uids[at % uids.len()];
                    (format!("{what}, uid {uid}"), shape(uid))
                }
                None => {
                    let (what, handle) = &short[at - shapes.len() * uids.len()];
                    (what.to_string(), handle.clone())
                }
            });
            let mut signature = file.clone();
            if let Some(last) = signature.last_mut() {
                *last ^= 1;
            }
            let mut no_export = file.clone();
            no_export[..4].copy_from_slice(&999u32.to_be_bytes());
            let stale = [
                ("of an object removed".to_string(), gone),
                ("of a signature broken".to_string(), signature),
                ("of a uid of no export".to_string(), no_export),
            ];
            let tried = Tried { badhandle, stale };
            Self {
                _dir: dir,
                backend,
                dir: d,
                file,
                tried,
            }
        }
    }

    /// The cells the table proves, given `procedures`: the data lines of
    /// `errors.txt`, in order; and what failed.
    pub fn proven(procedures: &[Vec<String>]) -> (BTreeSet<Cell>, Vec<String>) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let stage = Stage::new().await;
            let mut proven = BTreeSet::new();
            let mut problems = Vec::new();
            for (number, words) in procedures.iter().enumerate() {
                let Some((procedure, statuses)) = words.split_first() else {
                    continue;
                };
                for status in STATUSES {
                    if !statuses.iter().any(|listed| listed == status) {
                        continue;
                    }
                    let Some(parts) = arguments(procedure) else {
                        problems.push(format!(
                            "{procedure} {status}: the table in tests/test_rfc1813_coverage.rs \
                             has no request of {procedure}"
                        ));
                        continue;
                    };
                    let Some((handles, wanted)) = stage.tried.of(status) else {
                        problems.push(format!("{procedure} {status}: no handles to try"));
                        continue;
                    };
                    let places = parts
                        .iter()
                        .filter(|part| matches!(part, Part::Handle(_)))
                        .count();
                    let mut replies = Vec::new();
                    for at in 0..places {
                        let mut here = Vec::new();
                        for (what, handle) in handles {
                            let arguments = wire(&parts, at, handle, &stage);
                            let number = u32::try_from(number).unwrap();
                            let said = answer(&stage.backend, number, &arguments).await;
                            if said != wanted {
                                problems.push(format!(
                                    "{procedure} {status}: a handle {what} in place {} of {places} \
                                     answered {said}, not {wanted}",
                                    at + 1
                                ));
                            }
                            here.push(said);
                        }
                        replies.push(here);
                    }
                    if held(&replies, wanted) {
                        proven.insert((procedure.clone(), status.to_string()));
                    } else if replies
                        .iter()
                        .all(|place| place.iter().all(|&s| s == wanted))
                    {
                        problems.push(format!(
                            "{procedure} {status}: no reply in some handle place, so not proven"
                        ));
                    }
                }
            }
            (proven, problems)
        })
    }
}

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

    let procedures: Vec<Vec<String>> = data_lines(&dir.join("errors.txt"))
        .into_iter()
        .map(|(_, words)| words)
        .collect();
    let (by_the_table, table_problems) = handle_table::proven(&procedures);
    problems.extend(table_problems);

    let mut rfc: BTreeSet<Cell> = BTreeSet::new();
    let mut tested: BTreeSet<Cell> = by_the_table;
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

/// The table proves a cell only for a procedure it sends requests of: one
/// it has no request for is a failure, not a cell left open.
#[test]
fn the_table_fails_a_procedure_it_has_no_request_for() {
    let lines = |lines: &[&[&str]]| -> Vec<Vec<String>> {
        lines
            .iter()
            .map(|words| words.iter().map(|w| w.to_string()).collect())
            .collect()
    };
    let (proven, problems) = handle_table::proven(&lines(&[
        &["NULL"],
        &["GETATTR", "IO", "BADHANDLE"],
        &["NEWPROC", "STALE"],
    ]));
    let expected: BTreeSet<Cell> = [("GETATTR".to_string(), "BADHANDLE".to_string())].into();
    assert_eq!(proven, expected);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("NEWPROC STALE: "), "{problems:?}");
}

/// A cell is proven by replies, and only by them: no handle place, a
/// place where no handle was tried, or one reply of another status, and
/// it is not. (The handles tried are of a fixed number for each status,
/// by type: deleting one does not build.)
#[test]
fn a_cell_needs_a_reply_in_every_handle_place() {
    use handle_table::held;
    let stale = 70;
    assert!(held(&[vec![stale, stale]], stale));
    assert!(held(&[vec![stale], vec![stale]], stale));
    assert!(!held(&[], stale), "no handle place");
    assert!(!held(&[vec![]], stale), "no handle tried");
    assert!(
        !held(&[vec![stale], vec![]], stale),
        "none in the second place"
    );
    assert!(!held(&[vec![stale, 5]], stale), "one answered IO");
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
