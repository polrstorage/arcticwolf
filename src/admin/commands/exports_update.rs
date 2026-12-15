//! `exports update` command — mutate a live export: `read_only`,
//! `clients`, `insecure_ports`, each optional
//! ([`ExportChange`](crate::fsal::multi_export::ExportChange)). A change
//! holds from each client's next call.

use serde_json::{Value, json};

use crate::admin::{AdminContext, AdminResponse};
use crate::fsal::multi_export::{ExportChange, ExportSelector, UpdatedExport};

/// The fields as they were (`from`) and are, or would be (`to`).
fn from_to(updated: &UpdatedExport) -> (Value, Value) {
    (
        json!({
            "read_only": updated.prev_read_only,
            "clients": updated.prev_clients,
            "insecure_ports": updated.prev_insecure_ports,
        }),
        json!({
            "read_only": updated.new_read_only,
            "clients": updated.new_clients,
            "insecure_ports": updated.new_insecure_ports,
        }),
    )
}

/// `exports update <selector> [--read-only] [--clients] [--insecure-ports]`
/// — update or pre-flight.
pub fn handle(
    context: &AdminContext,
    selector: &ExportSelector,
    change: &ExportChange,
    dry_run: bool,
) -> AdminResponse {
    if dry_run {
        return match context.filesystem.dry_run_update(selector, change) {
            Ok(would) => {
                let (from, to) = from_to(&would);
                AdminResponse::Ok {
                    data: json!({
                        "dry_run": true,
                        "would_succeed": true,
                        "would_update": {
                            "uid": would.uid,
                            "name": would.name,
                            "from": from,
                            "to": to,
                        },
                    }),
                }
            }
            Err(err) => AdminResponse::error(format!("exports update (dry-run): {err:#}")),
        };
    }

    // `update_export` describes the swap from the snapshot it stored: no
    // second `load()`, no window between a prefetch and the mutation.
    match context.filesystem.update_export(selector, change) {
        Ok(updated) => AdminResponse::Ok {
            data: json!({
                "uid": updated.uid,
                "name": updated.name,
                "read_only": updated.new_read_only,
                "clients": updated.new_clients,
                "insecure_ports": updated.new_insecure_ports,
            }),
        },
        Err(err) => AdminResponse::error(format!("exports update: {err:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::ClientList;
    use crate::fsal::ExportRegistry;

    fn read_only(value: bool) -> ExportChange {
        ExportChange {
            read_only: Some(value),
            ..Default::default()
        }
    }

    #[test]
    fn dry_run_returns_from_to_diff_without_mutating() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let sel = ExportSelector::Name("/data".to_string());
        match handle(&context, &sel, &read_only(true), /*dry_run=*/ true) {
            AdminResponse::Ok { data } => {
                assert_eq!(data["dry_run"], true);
                assert_eq!(data["would_update"]["uid"], 1);
                assert_eq!(data["would_update"]["from"]["read_only"], false);
                assert_eq!(data["would_update"]["to"]["read_only"], true);
            }
            AdminResponse::Err { error } => panic!("dry-run must succeed; got: {error}"),
        }
        // State unchanged.
        let infos = context.filesystem.list_exports();
        assert!(!infos[0].read_only);
    }

    #[test]
    fn real_update_flips_read_only() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let sel = ExportSelector::Name("/data".to_string());
        match handle(&context, &sel, &read_only(true), /*dry_run=*/ false) {
            AdminResponse::Ok { data } => {
                assert_eq!(data["read_only"], true);
            }
            AdminResponse::Err { error } => panic!("update must succeed; got: {error}"),
        }
        let infos = context.filesystem.list_exports();
        assert!(infos[0].read_only);
    }

    /// The clients and the port rule ride the update, and nothing else
    /// changes with them.
    #[test]
    fn an_update_changes_the_clients_and_the_port_rule() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let sel = ExportSelector::Name("/data".to_string());
        let change = ExportChange {
            clients: ClientList::try_from(vec!["192.0.2.0/24".to_string()]).ok(),
            insecure_ports: Some(true),
            ..Default::default()
        };
        match handle(&context, &sel, &change, false) {
            AdminResponse::Ok { data } => {
                assert_eq!(data["clients"], json!(["192.0.2.0/24"]));
                assert_eq!(data["insecure_ports"], true);
                assert_eq!(data["read_only"], false);
            }
            AdminResponse::Err { error } => panic!("update must succeed; got: {error}"),
        }
        let infos = context.filesystem.list_exports();
        assert_eq!(infos[0].clients, ["192.0.2.0/24"]);
        assert!(infos[0].insecure_ports);
        assert!(!infos[0].read_only);
        // A change of nothing is refused.
        match handle(&context, &sel, &ExportChange::default(), false) {
            AdminResponse::Err { error } => assert!(error.contains("no fields"), "{error}"),
            AdminResponse::Ok { .. } => panic!("an empty change must error"),
        }
    }

    #[test]
    fn update_missing_export_errors() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let sel = ExportSelector::Uid(999);
        match handle(&context, &sel, &read_only(true), false) {
            AdminResponse::Err { error } => {
                assert!(error.contains("No export with uid"), "got: {error}")
            }
            AdminResponse::Ok { .. } => panic!("missing export must error"),
        }
    }
}
