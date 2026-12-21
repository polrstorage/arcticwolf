//! What a build of Arctic Wolf says it is: the package's version and the
//! commit it was built from. One stamp for every place that reports it:
//! `arcticwolf --version`, `arcticwolfctl --version`, and the admin
//! `version` command's `daemon_version` and `build_commit`.
//!
//! The version is `Cargo.toml`'s. The commit is `VERGEN_GIT_SHA`, which
//! `build.rs` has vergen emit: from `git rev-parse HEAD` when the build
//! runs in a git work tree, or from a `VERGEN_GIT_SHA` set in the build's
//! environment, which vergen takes in place of git's answer
//! (vergen-gitcl 9.1.0, `Gitcl::inner_add_git_map_entries` and
//! `add_default_entries`, through `vergen_lib::add_default_map_entry`).
//! The Earthfile sets it from Earthly's `EARTHLY_GIT_HASH`, since the
//! image's build copies no `.git`. A build with neither says `unknown`.

use std::sync::LazyLock;

/// The package's version, from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// vergen's value for a variable it could not find out (vergen-lib
/// 9.1.0, `constants::VERGEN_IDEMPOTENT_DEFAULT`).
const VERGEN_DEFAULT: &str = "VERGEN_IDEMPOTENT_OUTPUT";

/// The commit this build was made from, or `"unknown"`.
pub fn commit() -> &'static str {
    known_or_unknown(option_env!("VERGEN_GIT_SHA"))
}

/// What `--version` prints after the program's name:
/// `<version> (<commit>)`.
pub fn version_line() -> &'static str {
    static LINE: LazyLock<String> = LazyLock::new(|| format!("{VERSION} ({})", commit()));
    LINE.as_str()
}

/// A vergen value, or `"unknown"` for one that is unset, empty, or
/// vergen's placeholder for a value it could not find out.
pub fn known_or_unknown(value: Option<&'static str>) -> &'static str {
    match value {
        Some(v) if !v.is_empty() && v != VERGEN_DEFAULT => v,
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_kept_and_a_missing_one_is_unknown() {
        assert_eq!(known_or_unknown(Some("abc123")), "abc123");
        assert_eq!(known_or_unknown(None), "unknown");
        assert_eq!(known_or_unknown(Some("")), "unknown");
        assert_eq!(known_or_unknown(Some(VERGEN_DEFAULT)), "unknown");
    }

    #[test]
    fn the_version_line_is_the_version_then_the_commit() {
        assert_eq!(
            version_line(),
            format!("{} ({})", env!("CARGO_PKG_VERSION"), commit())
        );
        let commit = commit();
        assert!(
            commit == "unknown"
                || (commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit())),
            "the commit is a full id or unknown: {commit}"
        );
    }
}
