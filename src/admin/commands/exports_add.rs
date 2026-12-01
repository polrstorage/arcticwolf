//! `exports add` command — install a new export at runtime.
//!
//! Delegates the heavy lifting to [`MultiExportFilesystem::add_export`],
//! which handles input validation, duplicate detection (active + retired
//! uids), and atomic snapshot rebuild. `dry_run = true` re-uses
//! [`MultiExportFilesystem::dry_run_add`] for the same checks without
//! touching the live snapshot, so operators can pre-flight an `add`
//! before committing.

use serde_json::json;

use crate::admin::{AdminContext, AdminResponse};
use crate::config::ExportConfig;

/// `exports add <config>` — add or pre-flight an export.
pub fn handle(context: &AdminContext, config: &ExportConfig, dry_run: bool) -> AdminResponse {
    if dry_run {
        return match context.filesystem.dry_run_add(config) {
            // Echo the requested name/uid back in a `would_add` block so
            // the dry-run shape is symmetric with `would_remove` /
            // `would_update`. The values come straight from the request
            // — `dry_run_add` validated them as a precondition for `Ok`.
            Ok(()) => AdminResponse::Ok {
                data: json!({
                    "dry_run": true,
                    "would_succeed": true,
                    "would_add": { "name": config.name, "uid": config.uid },
                }),
            },
            Err(err) => AdminResponse::error(format!("exports add (dry-run): {err:#}")),
        };
    }

    match context.filesystem.add_export(config) {
        Ok(()) => {
            // What startup warns of for an export, the operator who added
            // this one is told too: in the reply, and in the log.
            let warning = context.filesystem.volume_warning_of(config.uid);
            if let Some(warning) = &warning {
                tracing::warn!("export {}: {warning}", config.name);
            }
            AdminResponse::Ok {
                data: match warning {
                    Some(warning) => json!({
                        "name": config.name,
                        "uid": config.uid,
                        "warnings": [warning],
                    }),
                    None => json!({
                        "name": config.name,
                        "uid": config.uid,
                    }),
                },
            }
        }
        Err(err) => AdminResponse::error(format!("exports add: {err:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackendConfig;
    use crate::fsal::ExportRegistry;

    fn cfg(name: &str, uid: u32, path: std::path::PathBuf, read_only: bool) -> ExportConfig {
        ExportConfig {
            name: name.to_string(),
            uid,
            read_only,
            squash: Default::default(),
            anonuid: crate::config::DEFAULT_ANON_ID,
            anongid: crate::config::DEFAULT_ANON_ID,
            backend: BackendConfig::Local {
                path,
                handles: crate::config::Handles::Kernel,
            },
        }
    }

    #[test]
    fn dry_run_returns_would_succeed_without_mutating() {
        let (context, tmp, _log_guard) = AdminContext::for_test();
        // The for_test snapshot has one export, uid 1, name "/data".
        let new_dir = tempfile::tempdir().expect("tempdir");
        let new = cfg("/extra", 7, new_dir.path().to_path_buf(), false);
        let resp = handle(&context, &new, /*dry_run=*/ true);
        match resp {
            AdminResponse::Ok { data } => {
                assert_eq!(data["dry_run"], true);
                assert_eq!(data["would_succeed"], true);
                // Symmetric with would_remove/would_update.
                assert_eq!(data["would_add"]["name"], "/extra");
                assert_eq!(data["would_add"]["uid"], 7);
            }
            AdminResponse::Err { error } => panic!("dry-run must succeed; got: {error}"),
        }
        // State unchanged: still exactly one export.
        assert_eq!(context.filesystem.list_exports().len(), 1);
        // Keep tmp alive.
        drop(tmp);
    }

    #[test]
    fn dry_run_rejects_duplicate_uid() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let new_dir = tempfile::tempdir().expect("tempdir");
        // uid 1 already taken by the seeded /data export.
        let dup = cfg("/other", 1, new_dir.path().to_path_buf(), false);
        match handle(&context, &dup, /*dry_run=*/ true) {
            AdminResponse::Err { error } => {
                assert!(error.contains("already in use"), "got: {error}")
            }
            AdminResponse::Ok { .. } => panic!("duplicate uid must be rejected"),
        }
    }

    #[test]
    fn real_add_mutates_snapshot() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let new_dir = tempfile::tempdir().expect("tempdir");
        let new = cfg("/extra", 8, new_dir.path().to_path_buf(), false);
        match handle(&context, &new, /*dry_run=*/ false) {
            AdminResponse::Ok { data } => {
                assert_eq!(data["name"], "/extra");
                assert_eq!(data["uid"], 8);
                assert_eq!(data.get("warnings"), None, "{data}");
            }
            AdminResponse::Err { error } => panic!("add must succeed; got: {error}"),
        }
        assert_eq!(context.filesystem.list_exports().len(), 2);
    }

    crate::test_volumes::volume_test! {
    /// A btrfs export added at run time whose identity cannot be checked to
    /// be the volume's own (no `/sys/fs/btrfs` to read) is added, and the
    /// reply carries the warning startup would print for it.
    fn a_btrfs_export_added_unchecked_is_warned_about_in_the_reply() {
        let base = tempfile::TempDir::with_prefix("loop-volume-").unwrap();
        let volume = crate::test_volumes::Volume::make("btrfs", base.path(), "btrfs");
        let uuid = volume.blkid();
        // An empty directory where btrfs's sysfs was, in this namespace.
        let masked = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "none", "/sys/fs/btrfs"])
            .status()
            .unwrap();
        assert!(masked.success());
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let new = cfg("/btrfs", 9, volume.at.clone(), false);
        match handle(&context, &new, /*dry_run=*/ false) {
            AdminResponse::Ok { data } => {
                assert_eq!(data["uid"], 9);
                let warnings = data["warnings"].as_array().unwrap();
                assert_eq!(warnings.len(), 1, "{data}");
                assert!(
                    warnings[0].as_str().unwrap().starts_with(&format!(
                        "btrfs could not be asked whether the identity {uuid} is the \
                         volume's own"
                    )),
                    "{data}"
                );
            }
            AdminResponse::Err { error } => panic!("add must succeed; got: {error}"),
        }
        assert_eq!(context.filesystem.list_exports().len(), 2);
    }
    }
}
