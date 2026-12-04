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
use crate::fsal::ExportRegistry;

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

    // Each export holds its root and its canary open, descriptors for
    // good (`fsal::local::DESCRIPTORS_PER_EXPORT`): the connection budget
    // is lowered to what the descriptors then allow,
    // and the export refused only when that would leave fewer than the
    // connections open (`startup::ConnectionPlan`).
    let plan = context.connection_plan.get();
    let _changing = plan.map(|plan| plan.changing());
    let exports = context.filesystem.list_exports().len() + 1;
    if let Some(plan) = plan {
        if let Err(err) = plan.room_for(exports) {
            return AdminResponse::error(format!("exports add: {err:#}"));
        }
        let connections = plan.exports_now(exports);
        tracing::info!(
            "export {}: the server now holds at most {connections} connections",
            config.name
        );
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
        Err(err) => {
            if let Some(plan) = plan {
                plan.exports_now(exports - 1);
            }
            AdminResponse::error(format!("exports add: {err:#}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackendConfig;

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

    /// No shared requests (`[server] max_shared_requests = 0`): what the
    /// descriptors allow is then a connection for every five.
    const ALONE: crate::startup::Configured = crate::startup::Configured {
        connections: None,
        shared: Some(0),
    };

    /// The context with a connection plan as `main.rs` sets it: a limit
    /// of 1025 descriptors, 20 open at startup with its one export, and a
    /// budget of 191 connections, with no shared requests.
    fn planned() -> (
        std::sync::Arc<AdminContext>,
        tempfile::TempDir,
        crate::admin::context::TestLogFilterGuard,
        std::sync::Arc<crate::rpc::connections::ConnectionBudget>,
    ) {
        let (context, tmp, guard) = AdminContext::for_test();
        let budget = crate::startup::budget_from(Some(1025), 20, None, ALONE).unwrap();
        assert_eq!(budget.connections, 191);
        let connections = std::sync::Arc::new(crate::rpc::connections::ConnectionBudget::new(191));
        let plan = crate::startup::ConnectionPlan::new(budget, 1, connections.clone());
        context.connection_plan.set(plan).unwrap();
        (context, tmp, guard, connections)
    }

    /// An export added at run time holds its descriptors more
    /// (`fsal::local::DESCRIPTORS_PER_EXPORT`, two): it is taken,
    /// and the connection budget lowered to what the descriptors then
    /// allow; one removed raises it again.
    #[test]
    fn an_export_added_lowers_the_connection_budget() {
        let (context, _tmp, _log_guard, connections) = planned();
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        for (at, dir) in dirs.iter().enumerate() {
            let new = cfg(
                &format!("/extra{at}"),
                10 + at as u32,
                dir.path().to_path_buf(),
                false,
            );
            assert!(matches!(
                handle(&context, &new, false),
                AdminResponse::Ok { .. }
            ));
        }
        // (1025 - 20 open - 2 * 2 - 8) / 5 - 8.
        assert_eq!(connections.max(), 190);
        let removed = crate::admin::commands::exports_remove::handle(
            &context,
            &crate::fsal::multi_export::ExportSelector::Uid(10),
            false,
        );
        assert!(matches!(removed, AdminResponse::Ok { .. }));
        assert_eq!(connections.max(), 191);
    }

    /// An export the filesystem refuses (its uid taken) gives back the
    /// budget lowered for it. At a limit of 1023, an export's two
    /// descriptors take a connection: (1023 - 20 - 8) / 5 - 8 is 191,
    /// with two more 190.
    #[test]
    fn an_export_refused_gives_the_budget_back() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let budget = crate::startup::budget_from(Some(1023), 20, None, ALONE).unwrap();
        let connections = std::sync::Arc::new(crate::rpc::connections::ConnectionBudget::new(191));
        let plan = crate::startup::ConnectionPlan::new(budget, 1, connections.clone());
        context.connection_plan.set(plan).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let taken = cfg("/extra", 1, dir.path().to_path_buf(), false);
        assert!(matches!(
            handle(&context, &taken, false),
            AdminResponse::Err { .. }
        ));
        assert_eq!(connections.max(), 191);
        let new = cfg("/extra", 10, dir.path().to_path_buf(), false);
        assert!(matches!(
            handle(&context, &new, false),
            AdminResponse::Ok { .. }
        ));
        assert_eq!(connections.max(), 190);
    }

    /// An export is refused, saying why and what to raise, only when the
    /// budget it leaves is below the connections open: with 191 open the
    /// first is taken (the budget stays 191), the second refused, and
    /// taken once fewer are open.
    #[test]
    fn an_export_is_refused_only_when_the_descriptors_cannot_take_it() {
        let (context, _tmp, _log_guard, connections) = planned();
        let open = connections.hold_places(191);
        assert_eq!(open.len(), 191);
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        let first = cfg("/extra0", 10, dirs[0].path().to_path_buf(), false);
        assert!(matches!(
            handle(&context, &first, false),
            AdminResponse::Ok { .. }
        ));
        let second = cfg("/extra1", 11, dirs[1].path().to_path_buf(), false);
        match handle(&context, &second, false) {
            AdminResponse::Err { error } => assert_eq!(
                error,
                "exports add: the descriptor limit (RLIMIT_NOFILE Some(1025)) cannot take \
                 another export: with 3 exports it leaves room for 190 connections, and 191 \
                 are open (the server needs at least 3); raise the limit (LimitNOFILE=) and \
                 restart, or remove an export"
            ),
            AdminResponse::Ok { data } => panic!("taken: {data}"),
        }
        assert_eq!(context.filesystem.list_exports().len(), 2);
        assert_eq!(connections.max(), 191);
        drop(open);
        assert!(matches!(
            handle(&context, &second, false),
            AdminResponse::Ok { .. }
        ));
        assert_eq!(connections.max(), 190);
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
