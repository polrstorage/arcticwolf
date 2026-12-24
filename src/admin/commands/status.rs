//! `status` command — a daemon health snapshot.

use serde_json::json;

use crate::admin::{AdminContext, AdminResponse};

/// Build the `status` response from the live daemon context.
///
/// The reported ports come from [`AdminContext::server_metadata`], which is
/// resolved after `bind(2)` — so a configured port of `0` (dynamic
/// allocation) is reported as the concrete port in use. `log_level` is read
/// live from the tracing filter, so it reflects any `log-level set`
/// applied since startup rather than the configured value.
///
/// `locks` is `off`, `on` or `frozen` (`crate::locks::frozen`), the last by
/// what the gauge `nlm_locks.frozen` of `metrics` is made of, with
/// `locks_frozen_seconds`: how long that has been so, null when it is not.
pub fn handle(context: &AdminContext) -> AdminResponse {
    let log_level = context
        .log_filter
        .current()
        .unwrap_or_else(|_| "unknown".to_string());
    let frozen = context.metrics.nlm_locks.frozen_for();
    let locks = match (frozen, context.locks.get()) {
        (Some(_), _) => "frozen",
        (None, Some(_)) => "on",
        (None, None) => "off",
    };
    let data = json!({
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": context.start_time.elapsed().as_secs(),
        "bind_address": context.config.server.bind_address,
        "nfs_port": context.server_metadata.nfs_port,
        "mount_port": context.server_metadata.mount_port,
        "portmap_port": context.server_metadata.portmap_port,
        "log_level": log_level,
        "locks": locks,
        "locks_frozen_seconds": frozen.map(|frozen| frozen.as_secs()),
        "export_count": context.filesystem.list_exports().len(),
    });
    AdminResponse::Ok { data }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_returns_ok_with_all_documented_fields() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let data = match handle(&context) {
            AdminResponse::Ok { data } => data,
            AdminResponse::Err { error } => panic!("status must return Ok; got err: {error}"),
        };
        for field in [
            "daemon_version",
            "uptime_seconds",
            "bind_address",
            "nfs_port",
            "mount_port",
            "portmap_port",
            "log_level",
            "locks",
            "locks_frozen_seconds",
            "export_count",
        ] {
            assert!(
                data.get(field).is_some(),
                "status response missing `{field}`: {data}",
            );
        }
        assert_eq!(data["daemon_version"], env!("CARGO_PKG_VERSION"));
        assert!(data["uptime_seconds"].is_u64());
        assert_eq!(data["log_level"], "info");
        assert_eq!(
            data["export_count"], 1,
            "the for_test context defines exactly one export",
        );
    }

    /// The locks are off, on, or frozen and for how long, and on again.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn status_says_that_the_locks_are_frozen_and_for_how_long() {
        let (context, _tmp, _log_guard) = AdminContext::for_test();
        let locks = || match handle(&context) {
            AdminResponse::Ok { data } => {
                let frozen_for = data["locks_frozen_seconds"].as_u64();
                (data["locks"].as_str().unwrap().to_string(), frozen_for)
            }
            AdminResponse::Err { error } => panic!("{error}"),
        };
        assert_eq!(locks(), ("off".into(), None));
        assert!(context.locks.set(std::sync::Weak::new()).is_ok());
        assert_eq!(locks(), ("on".into(), None));
        context.metrics.nlm_locks.freeze(true);
        tokio::time::advance(std::time::Duration::from_secs(90)).await;
        assert_eq!(locks(), ("frozen".into(), Some(90)));
        context.metrics.nlm_locks.freeze(false);
        assert_eq!(locks(), ("on".into(), None));
    }
}
