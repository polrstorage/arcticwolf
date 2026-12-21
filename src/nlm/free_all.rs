//! FREE_ALL (procedure 23): a client that restarted asks for every lock
//! and share it held to be released (XNFS chapter 14, NLM_FREE_ALL: "The
//! server will discard all file-sharing reservations and file locks
//! currently being held on behalf of the client"), for clients without a
//! status monitor. A Linux client sends SM_NOTIFY instead (`crate::nsm`).
//!
//! Everything goes, whatever state it was taken in: "The state field is
//! unused and should be set to 0" (the same page), and nfsd decodes it and
//! looks at it no more (fs/lockd/svc4proc.c, `nlm4svc_proc_free_all`:
//! `nlmsvc_free_host_resources`, v6.12).
//!
//! The client is the caller's address with the name it gives, so that no
//! other host's locks go; a host no export lists was refused before this
//! (`crate::rpc::server`). From a port of 1024 or more nothing is
//! released: any user of the client's host can send from one, and the call
//! names no export whose rule on ports would refuse it, as an UNLOCK does.
//! nfsd asks no port here.

use bytes::BytesMut;
use tracing::info;

use crate::clients::RESERVED_PORTS;
use crate::protocol::v3::nlm::{NlmMessage, nlm4_notify};
use crate::protocol::v3::rpc::rpc_call_msg;

use super::edge;
use super::service::On;

/// Answered void, all the result can say (RFC 1813 6.2), once the release
/// is over; with locks off nothing is held.
pub async fn handle(call: &rpc_call_msg, args: &nlm4_notify, on: Option<&On<'_>>) -> BytesMut {
    if let Some(on) = on
        && on.peer.port() < RESERVED_PORTS
        && let Some(client) = edge::client(on.peer.address(), &args.name)
        && on.service.books().knows(&client)
    {
        let books = on.service.books();
        let freed = books.release_client(&client, None).await;
        on.metrics.nlm_locks.keep(books.counts());
        info!(
            "Locks: {} asks for all it holds to be released ({freed:?})",
            edge::shown(&client)
        );
    }
    NlmMessage::reply_void(call.xid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nlm::Procedure;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;
    use crate::protocol::v3::rpc::{RpcMessage, serialize_call};
    use crate::rpc::auth::Credentials;
    use crate::rpc::peer::Peer;

    /// FREE_ALL, its state 0, releases every lock of the caller, its
    /// reclaims among them, whatever state each was taken in; those of
    /// another host stay, of its name or not; from an unreserved port, or
    /// with a name of no client there, nothing goes.
    #[tokio::test]
    async fn free_all_releases_the_callers_only() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let twin = Host { name: A.name, ..B };
        s.in_grace(true);
        let reclaimed = s.lock(A.process(0), &f, (0, 1), RECLAIM).await;
        assert_eq!(reclaimed, NLM4_GRANTED);
        s.in_grace(false);
        for (who, at) in [(A.process(1), 1), (B.process(0), 2), (twin.process(0), 3)] {
            assert_eq!(s.lock(who, &f, (at, 1), WRITE).await, NLM4_GRANTED);
        }
        let named = |name: &str| nlm4_notify {
            name: name.into(),
            state: 0,
        };
        s.send(Procedure::FreeAll, named(B.name), A.process(0))
            .await;
        let (service, backend) = (s.service(), s.backend.as_ref());
        let on = On {
            service: &service,
            backend,
            cred: &Credentials::Anonymous,
            peer: Peer::new((A.address.parse::<std::net::IpAddr>().unwrap(), 1024).into()),
            metrics: &s.metrics,
        };
        let call = serialize_call(9, crate::nlm::NLM_PROGRAM, crate::nlm::NLM_V4, 23).unwrap();
        let call = RpcMessage::deserialize_call(&call).unwrap();
        handle(&call, &named(A.name), Some(&on)).await;
        assert_eq!(s.counts().locks, 4);
        s.send(Procedure::FreeAll, named(A.name), A.process(0))
            .await;
        assert_eq!(s.counts().locks, 2);
        let held = s.metrics.snapshot_json(0, vec![]);
        assert_eq!(held["nlm_locks"]["held"], 2);
        assert_eq!(s.lock(B.process(1), &f, (0, 2), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(A.process(1), &f, (2, 1), WRITE).await, NLM4_DENIED);
        assert_eq!(s.lock(A.process(1), &f, (3, 1), WRITE).await, NLM4_DENIED);
    }
}
