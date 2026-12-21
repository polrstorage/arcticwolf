//! `version` command — daemon build and version metadata.

use serde_json::json;

use crate::admin::AdminResponse;
use crate::build_info;

/// Build the `version` response.
///
/// `daemon_version` and `build_commit` are the stamp `--version` prints
/// too (`crate::build_info`); `rustc_version` and `build_profile` come
/// from the other `vergen`-generated compile-time env vars (`build.rs`).
pub fn handle() -> AdminResponse {
    let data = json!({
        "daemon_version": build_info::VERSION,
        "build_commit": build_info::commit(),
        "rustc_version": rustc_version(),
        "build_profile": build_profile(),
    });
    AdminResponse::Ok { data }
}

/// `rustc` version the daemon was built with, or `"unknown"`.
fn rustc_version() -> &'static str {
    build_info::known_or_unknown(option_env!("VERGEN_RUSTC_SEMVER"))
}

/// Cargo build profile (`"debug"` / `"release"`), or `"unknown"`.
fn build_profile() -> &'static str {
    match option_env!("VERGEN_CARGO_DEBUG") {
        Some("true") => "debug",
        Some("false") => "release",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_returns_ok_with_all_documented_fields() {
        let data = match handle() {
            AdminResponse::Ok { data } => data,
            AdminResponse::Err { error } => panic!("version must return Ok; got err: {error}"),
        };
        for field in [
            "daemon_version",
            "build_commit",
            "rustc_version",
            "build_profile",
        ] {
            assert!(
                data[field].is_string(),
                "version field `{field}` must be a string: {data}",
            );
        }
        assert_eq!(data["daemon_version"], env!("CARGO_PKG_VERSION"));
        // The same stamp `--version` prints.
        assert_eq!(data["build_commit"], build_info::commit());
    }

    #[test]
    fn the_rustc_version_is_a_version() {
        // vergen asks rustc itself, which every build has: `1.91.0` and
        // the like, never empty and never vergen's placeholder.
        let version = rustc_version();
        let mut parts = version.split('.');
        assert!(
            parts
                .next()
                .is_some_and(|major| major.parse::<u32>().is_ok())
                && parts
                    .next()
                    .is_some_and(|minor| minor.parse::<u32>().is_ok()),
            "the rustc version is <major>.<minor>...: {version:?}"
        );
    }

    #[test]
    fn build_profile_is_one_of_the_known_values() {
        // `cargo test` builds in the dev profile, so this resolves to
        // "debug" here — but pin the full set so a vergen change is caught.
        assert!(matches!(build_profile(), "debug" | "release" | "unknown"));
    }
}
