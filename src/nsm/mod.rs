//! The Network Status Monitor, program 100024, version 1 (XNFS Version
//! 3W, chapter 11), over UDP: the server's side of a client's restart.
//!
//! # What it is for
//!
//! A Linux client that starts again runs `sm-notify` (from rpc.statd),
//! which sends SM_NOTIFY to each server its lock manager had monitored:
//! its host name as `mon_name`, and its new state number. What the client
//! held before is nobody's, and [`notify`] has the lock books release it.
//! No other host is monitored here, and no name is resolved: the other
//! procedures are answered as rpc.statd answers a caller that is not on
//! its own host (nfs-utils 2.6.4 utils/statd, the function named), and
//! change nothing.
//!
//! | Procedure | Answer | Basis |
//! |---|---|---|
//! | 0 NULL | void | RFC 5531 section 12.1 |
//! | 1 STAT | STAT_FAIL, the server's state number | XNFS, SM_STAT: "In many current implementations of the NSM it will always return a STAT_FAIL status". stat.c, `sm_stat_1_svc` says STAT_SUCC for a name that resolves, whoever asks: not followed |
//! | 2 MON | STAT_FAIL, state -1 | monitor.c, `sm_mon_1_svc`: "Reject any remote callers", "State is undefined for STAT_FAIL" |
//! | 3 UNMON | the server's state number | monitor.c, `sm_unmon_1_svc` |
//! | 4 UNMON_ALL | the server's state number | monitor.c, `sm_unmon_all_1_svc` (whose answer to a remote caller is what the last local one left) |
//! | 5 SIMU_CRASH | void, and nothing done | simu.c, `sm_simu_crash_1_svc` |
//! | 6 NOTIFY | void, once what it releases is released | [`notify`] |
//!
//! # Who is answered
//!
//! NSM has no authentication: `sm-notify` sends AUTH_NONE, and a UDP
//! source address can be forged. So a call of anything but NULL is held to
//! what the network can say of its sender ([`Monitor::refused`]):
//!
//! - its host is one some export lists, as for every NFS and NLM call
//!   (`crate::rpc::server`, `route_rpc_call`): AUTH_BADCRED otherwise;
//! - its port is reserved (under 1024), as `sm-notify`'s is (nfs-utils
//!   support/nsm/rpc.c and utils/statd/sm-notify.c, `smn_bindresvport`):
//!   AUTH_TOOWEAK otherwise.
//!
//! What is left: a host that can send from a listed client's address and
//! a reserved port, and knows its host name, can have its locks released.
//! It could as well send that client's UNLOCKs (AUTH_SYS trusts the
//! network the same way), and an IP forged over UDP needs no answer.
//!
//! # A server at an IPv6 address
//!
//! `sm-notify` asks the portmapper of an IPv6 server with rpcbind's
//! GETADDR (nfs-utils support/nsm/rpc.c, `nsm_xmit_rpcbind`,
//! `nsm_xmit_getaddr`), of a version of the program not served here: it
//! is answered PROG_MISMATCH, and its notice does not arrive.
//! Read, not measured.

mod mon;
pub mod notify;
mod null;
mod simu_crash;
mod stat;
mod unmon;
mod unmon_all;

use std::sync::Arc;

use bytes::BytesMut;

use crate::clients::RESERVED_PORTS;
use crate::fsal::multi_export::Served;
use crate::metrics::Metrics;
use crate::nlm::service::LockService;
use crate::protocol::v3::nsm::NsmMessage;
use crate::protocol::v3::rpc::{GarbageArgs, auth_stat, rpc_call_msg};
use crate::rpc::peer::Peer;
use notify::Notice;

/// The port the status monitor listens on, over UDP, unless `[server]
/// nsm_port` says otherwise: the one after the lock manager's
/// ([`crate::nlm::DEFAULT_NLM_PORT`]), below Linux's ephemeral range as
/// that is. rpc.statd has no fixed port, and a client asks the portmapper.
pub const DEFAULT_NSM_PORT: u16 = 4046;

crate::rpc::programs::procedure_enum! {
/// The procedures of NSM version 1, under their numbers: all of them.
pub enum Procedure {
    Null = 0,
    Stat = 1,
    Mon = 2,
    Unmon = 3,
    UnmonAll = 4,
    SimuCrash = 5,
    Notify = 6,
}
}

/// The status monitor of a server with locks on.
pub struct Monitor {
    service: Arc<LockService>,
    exports: Arc<dyn Served>,
    /// The server's own state number.
    state: i32,
    pub(crate) metrics: Arc<Metrics>,
}

/// What a call comes to.
pub enum Answered {
    Reply(BytesMut),
    /// A notice, answered once [`notify::handle`] is done with it.
    Notice(Notice),
}

impl Monitor {
    pub fn new(
        service: Arc<LockService>,
        exports: Arc<dyn Served>,
        state: i32,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            service,
            exports,
            state,
            metrics,
        }
    }

    /// Why a call of the procedure numbered `procedure` from `peer` is
    /// not looked at, counted (the module's doc, "Who is answered").
    pub fn refused(&self, procedure: u32, peer: Peer) -> Option<auth_stat> {
        let (kind, stat) = if procedure == Procedure::Null as u32 {
            return None;
        } else if !self.exports.names(peer.address()) {
            ("unlisted_host", auth_stat::AUTH_BADCRED)
        } else if peer.port() >= RESERVED_PORTS {
            ("unreserved_port", auth_stat::AUTH_TOOWEAK)
        } else {
            return None;
        };
        self.metrics.nsm.add(kind);
        tracing::debug!("An NSM call from {peer} is refused: {kind}");
        Some(stat)
    }

    /// Executes `procedure`, the call `call` with arguments `args` from
    /// `peer`. Arguments that do not decode are the only error.
    pub fn handle(
        &self,
        procedure: Procedure,
        call: &rpc_call_msg,
        args: &[u8],
        peer: Peer,
    ) -> Result<Answered, GarbageArgs> {
        let state = self.state;
        Ok(Answered::Reply(match procedure {
            Procedure::Null => null::handle(call),
            Procedure::Stat => stat::handle(call, &NsmMessage::deserialize_sm_name(args)?, state),
            Procedure::Mon => mon::handle(call, &NsmMessage::deserialize_mon(args)?),
            Procedure::Unmon => unmon::handle(call, &NsmMessage::deserialize_mon_id(args)?, state),
            Procedure::UnmonAll => {
                unmon_all::handle(call, &NsmMessage::deserialize_my_id(args)?, state)
            }
            Procedure::SimuCrash => simu_crash::handle(call),
            Procedure::Notify => {
                let told = NsmMessage::deserialize_stat_chge(args)?;
                return Ok(Answered::Notice(Notice::new(call, told, peer)));
            }
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests;
