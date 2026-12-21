//! `--version` of both binaries: `<name> <version> (<commit>)`, the
//! package's version and the commit the build was made from, or `unknown`
//! when the build had none (`arcticwolf::build_info`). The release
//! workflow's stage (ci/release.sh) holds the published image's binaries
//! to the same line, with the commit it was built from.

use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::Duration;

/// How long a `--version` is waited for before the test fails.
const DEADLINE: Duration = Duration::from_secs(30);

fn version_of(binary: &str) -> Output {
    let (tx, rx) = mpsc::channel();
    let binary = binary.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(Command::new(binary).arg("--version").output());
    });
    rx.recv_timeout(DEADLINE)
        .expect("--version answered within the deadline")
        .expect("the binary ran")
}

fn holds_the_stamp(name: &str, binary: &str) {
    let out = version_of(binary);
    assert!(out.status.success(), "{name} --version: {out:?}");
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(
        printed,
        format!("{name} {}\n", arcticwolf::build_info::version_line())
    );

    let rest = printed
        .trim_end()
        .strip_prefix(&format!("{name} {} (", env!("CARGO_PKG_VERSION")))
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or_else(|| panic!("{name} --version: {printed:?}"));
    assert!(
        rest == "unknown" || (rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_hexdigit())),
        "{name} --version names a full commit id or unknown: {printed:?}"
    );
}

#[test]
fn the_daemon_says_its_version_and_commit() {
    holds_the_stamp("arcticwolf", env!("CARGO_BIN_EXE_arcticwolf"));
}

#[test]
fn the_admin_client_says_its_version_and_commit() {
    holds_the_stamp("arcticwolfctl", env!("CARGO_BIN_EXE_arcticwolfctl"));
}
