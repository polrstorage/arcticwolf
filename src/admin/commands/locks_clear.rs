//! `locks clear` command — free everything one client holds and waits for.
//!
//! What it frees, why a whole client, and what becomes of the client's
//! record: `crate::locks::operator`.

use serde_json::json;
use tracing::info;

use super::locks_list::locks_of;
use crate::admin::{AdminContext, AdminResponse};
use crate::locks::operator::{Had, NotCleared};
use crate::locks::records::Forgotten;
use crate::nlm::edge;

/// `locks clear <client>` — clear `named`, as `locks list` shows it, or
/// say what that would free.
pub async fn handle(context: &AdminContext, named: &str, dry_run: bool) -> AdminResponse {
    let refused = |why: &str| AdminResponse::error(format!("locks clear: {why}"));
    let Some(locks) = locks_of(context) else {
        return refused("locks are off (no [server] state_dir or state_secret)");
    };
    let Some(client) = edge::from_operator(named) else {
        return refused(&format!(
            "{named:?} names no client: give one as `locks list` shows it, <address>/<name>"
        ));
    };
    let done = if dry_run {
        locks.would_clear(&client).await.map(|had| (had, None))
    } else {
        let cleared = locks.clear(&client).await;
        context.metrics.nlm_locks.keep(locks.books().counts());
        cleared.map(|(had, record)| (had, Some(record)))
    };
    let (Had { held, waiting }, record) = match done {
        Ok(done) => done,
        Err(NotCleared::InGrace) => {
            return refused(
                "the grace period after the server's start is on, in which a client may take \
                 its locks back: try again when it is over (45 s at most, and as long again as the \
                 locks are frozen in them)",
            );
        }
        Err(NotCleared::HasNothing) => {
            return refused(&format!("{named} holds no lock and waits for none"));
        }
        Err(NotCleared::StillHeld(released)) => {
            return refused(&format!(
                "not all that {named} holds could be freed ({released:?}): see `locks list`, \
                 and try again"
            ));
        }
    };
    let Some(record) = record else {
        return AdminResponse::Ok {
            data: json!({
                "dry_run": true,
                "would_succeed": true,
                "would_clear": { "client": named, "held": held, "waiting": waiting },
            }),
        };
    };
    let kept = match record {
        Forgotten::Gone => None,
        Forgotten::InUse => Some("it asked for a lock meanwhile".to_string()),
        Forgotten::Failed(error) => Some(format!("it could not be removed: {error}")),
    };
    info!(
        "Locks: an operator cleared {}: {held} held, {waiting} waiting",
        edge::shown(&client)
    );
    AdminResponse::Ok {
        data: json!({
            "client": named,
            "held": held,
            "waiting": waiting,
            "record_kept": kept,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::Value;

    use super::*;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;

    const NAME_A: &str = "192.0.2.10/client-a";

    fn ok(response: AdminResponse) -> Value {
        match response {
            AdminResponse::Ok { data } => data,
            AdminResponse::Err { error } => panic!("{error}"),
        }
    }

    fn error(response: AdminResponse) -> String {
        match response {
            AdminResponse::Err { error } => error,
            AdminResponse::Ok { data } => panic!("{data}"),
        }
    }

    /// A clear frees what the client holds and waits for, on every file,
    /// and nothing of a client that shares its address or its name; the
    /// gauge follows. The client's later UNLOCK of what it no longer has
    /// is granted, and it can lock again.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn it_frees_all_of_the_one_client_named() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Stage::on_state(dir.path());
        let locks = s.admin();
        let (context, _tmp, _guard) = AdminContext::for_test();
        assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());
        let (f, g) = (
            s.file("f", 1000, 0o644).await,
            s.file("g", 1000, 0o644).await,
        );
        let same_name = Host { name: A.name, ..B };
        let same_address = Host { name: B.name, ..A };
        for (who, file, at) in [
            (A.process(0), &f, 0),
            (A.process(1), &g, 0),
            (same_name.process(0), &f, 1),
            (same_address.process(0), &f, 2),
        ] {
            assert_eq!(s.lock(who, file, (at, 1), WRITE).await, NLM4_GRANTED);
        }
        assert_eq!(s.lock(A.process(0), &f, (1, 1), WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.records_on_disk(), 3);

        let dry = ok(handle(&context, NAME_A, true).await);
        let what = json!({ "client": NAME_A, "held": 2, "waiting": 1 });
        assert_eq!(
            dry,
            json!({ "dry_run": true, "would_succeed": true, "would_clear": what })
        );
        assert_eq!((s.counts().locks, s.counts().waiters), (4, 1));

        let done = ok(handle(&context, NAME_A, false).await);
        let expected = json!({ "client": NAME_A, "held": 2, "waiting": 1, "record_kept": null });
        assert_eq!(done, expected);
        assert_eq!((s.counts().locks, s.counts().waiters), (2, 0));
        assert_eq!(s.records_on_disk(), 2);
        let gauge = context.metrics.snapshot_json(0, Vec::new());
        assert_eq!(gauge["nlm_locks"]["held"], 2);

        assert_eq!(s.unlock(A.process(0), &f, (0, 1)).await, NLM4_GRANTED);
        assert_eq!(s.lock(A.process(0), &f, (0, 1), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.records_on_disk(), 3, "recorded anew");
    }

    /// A dry run counts what is held and what is waited for each by itself,
    /// and a client that has either is one to clear: one of each, one held
    /// alone, one waited for alone.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn a_dry_run_counts_the_held_and_the_waiting() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Stage::on_state(dir.path());
        let locks = s.admin();
        let (context, _tmp, _guard) = AdminContext::for_test();
        assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());
        let f = s.file("f", 1000, 0o644).await;
        let would = async |client: &str| {
            let dry = ok(handle(&context, client, true).await);
            let count = |key: &str| dry["would_clear"][key].as_u64().unwrap();
            (count("held"), count("waiting"))
        };
        assert_eq!(s.lock(B.process(0), &f, (1, 1), WRITE).await, NLM4_GRANTED);
        assert_eq!(would("192.0.2.11/client-b").await, (1, 0));
        assert_eq!(s.lock(A.process(0), &f, (1, 1), WAIT).await, NLM4_BLOCKED);
        assert_eq!(would(NAME_A).await, (0, 1));
        assert_eq!(s.lock(A.process(1), &f, (0, 1), WRITE).await, NLM4_GRANTED);
        assert_eq!(would(NAME_A).await, (1, 1));
    }

    /// What is refused changes nothing: locks off, a name of no client, a
    /// client that has nothing, and any clear in the grace period.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn what_it_refuses() {
        let (context, _tmp, _guard) = AdminContext::for_test();
        let off = error(handle(&context, NAME_A, false).await);
        assert!(off.contains("locks are off"), "{off}");

        let dir = tempfile::TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
        s.restart();
        assert_eq!(s.lock(A.process(0), &f, ALL, RECLAIM).await, NLM4_GRANTED);
        let locks = s.admin();
        assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());
        for dry_run in [true, false] {
            let grace = error(handle(&context, NAME_A, dry_run).await);
            assert!(grace.contains("grace period"), "{grace}");
        }
        s.at(60);
        let unread = error(handle(&context, "client-a", false).await);
        assert!(unread.contains("names no client"), "{unread}");
        let nothing = error(handle(&context, "192.0.2.10/client-b", false).await);
        assert!(nothing.contains("holds no lock"), "{nothing}");
        assert_eq!((s.counts().locks, s.records_on_disk()), (1, 1));
    }

    /// A cleared client gets nothing back by a reclaim: not after the
    /// clear, and after a restart it is not among those told, which alone
    /// makes a Linux client reclaim.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn a_cleared_client_is_not_told_of_a_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        for (who, at) in [(A.process(0), 0), (B.process(0), 1)] {
            assert_eq!(s.lock(who, &f, (at, 1), WRITE).await, NLM4_GRANTED);
        }
        let (context, _tmp, _guard) = AdminContext::for_test();
        let locks = s.admin();
        assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());
        ok(handle(&context, NAME_A, false).await);
        let late = s.lock(A.process(0), &f, (0, 1), RECLAIM).await;
        assert_eq!(late, NLM4_DENIED_GRACE_PERIOD);
        drop(locks);
        s.restart();
        let told: Vec<String> = s.on().clients.iter().map(edge::shown).collect();
        assert_eq!(told, ["NLM client 192.0.2.11 \"client-b\""]);
    }

    /// A record that cannot be removed is said, the locks freed all the
    /// same; the sweep tries again.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn a_record_that_stays_is_said() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Stage::on_state(dir.path());
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
        let clients = dir.path().join("clients");
        let record = std::fs::read_dir(&clients).unwrap().next().unwrap();
        let record = record.unwrap().path();
        // A directory in its place: unlink(2) refuses it, for root too.
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        let (context, _tmp, _guard) = AdminContext::for_test();
        let locks = s.admin();
        assert!(context.locks.set(Arc::downgrade(&locks)).is_ok());
        let data = ok(handle(&context, NAME_A, false).await);
        let kept = data["record_kept"].as_str().unwrap();
        assert!(kept.contains("could not be removed"), "{data}");
        assert_eq!(s.counts().locks, 0);
    }
}
