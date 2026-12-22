//! NOTIFY (procedure 6): a client says that it started again.
//!
//! What goes is what the lock books hold for the NLM client of the
//! sender's address and the name it gives, taken in an older state than
//! the one it gives, under the guard a LOCK with a new state is under
//! ([`crate::nlm::service::LockService::restarted`]): one function, so
//! that the two cannot drift apart.
//!
//! - A notice sent again (`sm-notify` sends until it is answered: after
//!   2 s, then twice as long each time, for 15 minutes) releases nothing
//!   the client took since: that has the state the notice gives.
//! - What a client reclaimed after a restart of this server is of the
//!   state its record keeps: a notice of that state, arriving late,
//!   releases nothing, and one of a higher state all of it.
//! - A client known by reclaimed locks alone, whose record has no state
//!   (`crate::nlm::service`, "Open"), is left as it is: a late notice
//!   cannot be told from one of a new restart.
//! - A name or an address the books do not know is common, and no fault:
//!   `sm-notify` sends a second notice with the short name when the
//!   host's has a domain (nfs-utils 2.6.4 utils/statd/sm-notify.c).
//!
//! The answer, void, means that it is done: a release the books refused
//! or an arbiter failed is not answered, and `sm-notify` sends again.

use bytes::BytesMut;
use tracing::{debug, info, warn};

use super::Monitor;
use crate::locks::Released;
use crate::nlm::edge;
use crate::nlm::service::Restart;
use crate::protocol::v3::nsm::{NsmMessage, stat_chge};
use crate::protocol::v3::rpc::rpc_call_msg;
use crate::rpc::peer::Peer;

/// A notice received.
pub struct Notice {
    xid: u32,
    told: stat_chge,
    from: Peer,
}

impl Notice {
    pub(super) fn new(call: &rpc_call_msg, told: stat_chge, from: Peer) -> Self {
        Self {
            xid: call.xid,
            told,
            from,
        }
    }
}

/// Releases what `notice` says is nobody's, and returns its answer; `None`
/// when it is not done.
pub async fn handle(monitor: &Monitor, notice: Notice) -> Option<BytesMut> {
    let Notice { xid, told, from } = notice;
    let state = told.state;
    // A name too long for the books is of no client they know.
    let client = edge::client(from.address(), &told.mon_name);
    let restart = match &client {
        Some(client) => monitor.service.restarted(client, state).await,
        None => Restart::Unknown,
    };
    let books = monitor.service.books();
    monitor.metrics.nlm_locks.keep(books.counts());
    let who = client.as_ref().map(edge::shown).unwrap_or_default();
    let kind = match restart {
        Restart::Released(Released::Done) => {
            info!("Locks: {who} started again (state {state}): what it held before is released");
            "released"
        }
        Restart::Released(failed) => {
            warn!("Locks: {who} started again (state {state}): not all released ({failed:?})");
            "not_released"
        }
        Restart::OnlyReclaims => {
            info!(
                "Locks: {who} says it started again (state {state}): it holds only locks it \
                 reclaimed, its record has no state to compare, and it keeps them"
            );
            "only_reclaims"
        }
        Restart::NotNewer => {
            debug!("A notice of state {state} from {who}: nothing it holds is older");
            "not_newer"
        }
        Restart::Unknown => {
            debug!("A notice of state {state} from {from}: no client here ({who})");
            "unknown_client"
        }
    };
    monitor.metrics.nsm.add(kind);
    (kind != "not_released").then(|| NsmMessage::reply_void(xid))
}
