//! The Network Lock Manager, program 100021, version 4 (RFC 1813
//! Appendix II section 6; XNFS Version 3W, chapters 9, 10 and 14).
//!
//! # Locks on and off
//!
//! A listener's lock calls are decided as its [`Locks`] says. With locks
//! on ([`Locks::On`], a [`service::LockService`]), TEST, LOCK, CANCEL and
//! UNLOCK are decided by the lock books (`crate::locks`), as
//! `service`'s doc says; SHARE, UNSHARE and NM_LOCK are answered as with
//! locks off (NM_LOCK is a lock nobody would be told of at a restart).
//! A server builds a service only on state it keeps (`[server] state_dir`
//! or `state_secret`, `crate::startup::locks`; `service`, "No half NLM"); every
//! listener of one without has locks off, which this doc goes on to
//! describe.
//!
//! With locks off, every lock call is decoded in full and decided by
//! [`arbiter::NoLocks`]: a call that asks for a lock or a share is
//! answered "no locks available", NLM4_DENIED_NOLOCKS, and one that gives
//! one up (CANCEL, UNLOCK, UNSHARE) NLM4_GRANTED, since nothing is held.
//! A Linux client turns the first into ENOLCK at once from `flock`,
//! `F_SETLK`, `F_SETLKW` and `F_GETLK`, and sends nothing afterwards
//! (measured on Linux 6.8 and 7.0, `ci/nfstest.sh verify`). A blocking
//! lock call killed while its reply is slow makes it send one CANCEL,
//! answered GRANTED, and nothing after (measured on both, with the server
//! stopped for 6 s). Before this module the server registered no
//! lock manager, and a lock call on a mount without `nolock` never
//! returned: the client's lockd asks the portmapper again every three
//! seconds while it answers 0 (fs/lockd/host.c, `nlm_bind_host`: a hard
//! call with `RPC_CLNT_CREATE_AUTOBIND`), and only SIGKILL reliably ended
//! the process.
//!
//! # No RPC-level refusal
//!
//! A call of NLM version 4 that decodes is never refused at the RPC
//! level (PROG_UNAVAIL, PROC_UNAVAIL, SYSTEM_ERR). The Linux client answers
//! a LOCK that failed at the RPC level with an UNLOCK sent asynchronously
//! (`nlmclnt_lock`, fs/lockd/clntproc.c: `out_unlock`), and
//! `nlmclnt_unlock_callback` restarts that UNLOCK at once on every RPC
//! error but EACCES and EIO, with no delay: PROG_UNAVAIL (EPFNOSUPPORT)
//! made one client send about 25,000 UNLOCKs a second until its mount
//! went (measured on 6.8), and PROC_UNAVAIL (EOPNOTSUPP) and PROG_MISMATCH
//! (EPROTONOSUPPORT) take the same branch. The function is the same in
//! v6.8, v6.12 and v7.0.
//!
//! The types hold it: the dispatcher's only error is [`GarbageArgs`],
//! which the server answers GARBAGE_ARGS; a lock procedure's reply is
//! made from the [`arbiter::Answer`] by encoders that cannot fail
//! (`crate::protocol::v3::nlm`); and `every_procedure_is_answered_with_a_reply_not_a_refusal`
//! holds it for every procedure of the version.
//!
//! One RPC-level refusal is the caller's, not the call's: a host that no
//! export lists is answered AUTH_BADCRED for every call but NULL, as
//! nfsd's `lockd_authenticate` answers it (`crate::rpc::server`,
//! `route_rpc_call`). It does not loop (read in v6.12 and v7.0, the same
//! in both): `rpc_decode_header` (net/sunrpc/clnt.c) sends the call
//! twice more (`tk_garb_retry`, 2: net/sunrpc/sched.c,
//! `rpc_init_task_statistics`) and then fails it with EACCES, which is
//! one of the two errors on which `nlmclnt_unlock_callback` stops; a
//! LOCK so failed sends its UNLOCK, which ends the same way.
//!
//! Arguments that do not decode are answered GARBAGE_ARGS, as everywhere
//! (`crate::protocol::v3::rpc::GarbageArgs`). The Linux client sends the
//! call twice more and then fails it with EIO (net/sunrpc/clnt.c,
//! `rpc_decode_header`: `tk_garb_retry`); EIO is one of the two errors
//! on which `nlmclnt_unlock_callback` stops, so that does not loop.
//!
//! # The one call not answered
//!
//! A reclaim (LOCK with `reclaim`) while the lock books are frozen
//! (`crate::locks::frozen`): the server cannot say yes, for the lock may be
//! another server's to give by now, and any no makes a Linux client drop
//! the lock for good (`nlmclnt_reclaim`, fs/lockd/clntproc.c: "failed to
//! reclaim lock"; "grace period" too: `nlmclnt_call`, "spurious grace
//! period reject"). Left without a reply, the client sends it again until
//! there is one: its lockd's calls are hard (fs/lockd/host.c,
//! `nlm_bind_host`: `RPC_CLNT_CREATE_HARDRTRY`, 10 s and longer apart). It
//! reclaims one lock after another, so one call waits, not one for each.
//! nfsd too leaves a LOCK without a reply where it can say nothing yet
//! (fs/lockd/svclock.c, `nlmsvc_lock`: `nlm_drop_reply`; all v7.0).
//!
//! # What each procedure is answered
//!
//! What a Linux client sends: TEST, LOCK, CANCEL and UNLOCK, and nothing
//! else (fs/lockd/clntproc.c; GRANTED_RES only to a server that sent it
//! GRANTED_MSG). The rest is for other clients, or is a server's call to
//! a client.
//!
//! | Procedure | Answer | Basis |
//! |---|---|---|
//! | 0 NULL | void | RFC 1813 6.2; nfsd `nlm4svc_proc_null` |
//! | 1 TEST | NLM4_DENIED_NOLOCKS | Measured: `F_GETLK` fails ENOLCK at once (`nlmclnt_test`: `nlm_stat_to_errno`). nfsd's lockd with no NFS server behind it: the same (fs/lockd/svc4proc.c, `nlm4svc_retrieve_args`) |
//! | 2 LOCK | NLM4_DENIED_NOLOCKS | Measured: ENOLCK at once from `flock`, `F_SETLK`, `F_SETLKW`. The call itself succeeded, so `nlmclnt_lock` leaves by `out`, not `out_unlock`: no UNLOCK follows |
//! | 3 CANCEL | NLM4_GRANTED | Nothing is queued, so nothing is left to cancel: what a running nfsd answers for a block it does not have (fs/lockd/svclock.c, `nlmsvc_cancel_blocked`: `nlm_granted`). Sent when a blocking LOCK is interrupted before its answer (`nlmclnt_lock` sets `resp->status = nlm_lck_blocked` before the call, then `nlmclnt_cancel`). Measured on 6.8 and 7.0, the server stopped for 6 s and the process killed meanwhile: with NOLOCKS, `nlmclnt_cancel_callback` sent it again 3 times, 30 s apart, with "lockd: unexpected unlock status: 2" in the kernel log; with GRANTED, once |
//! | 4 UNLOCK | NLM4_GRANTED | Nothing is held, and unlocking a range not held succeeds (POSIX; nfsd `nlmsvc_unlock`: `nlm_granted`). Sent for a lock the client's VFS holds (`nlmclnt_unlock`: none here) or after a lock call ended in an RPC error or a signal (`out_unlock`). `nlmclnt_unlock_callback` takes GRANTED without a word; it restarts only on NLM4_DENIED_GRACE_PERIOD and RPC errors |
//! | 5 GRANTED | NLM4_DENIED | A server's callback to a client whose lock came free. This server asked nobody for a lock, so no request of its own matches: what a Linux lockd answers a GRANTED that matches no blocked request (fs/lockd/clntlock.c, `nlmclnt_grant`). Ganesha answers it a void reply, without the `nlm4_res` the procedure returns (src/MainNFSD/nfs_worker_thread.c: `nlm4_Unsupported`, which is `nlm_Null`); not followed |
//! | 6-10 TEST_MSG, LOCK_MSG, CANCEL_MSG, UNLOCK_MSG, GRANTED_MSG | void, and no `_RES` call | The asynchronous forms: the answer goes back as a `_RES` call to the client (XNFS chapter 10: "it must expect an NLM_LOCK_RES call from the server"), which this server does not make: it calls a client only with GRANTED ([`grant`]), NSM's notices and its probe. The arguments are decoded and the call is answered void, the reply nfsd sends after its `_RES` call (`nlm4svc_callback`; Ganesha sends no reply, `NFS_REQ_DROP`). No Linux client sends these. macOS's lockd sends only these, and waits for the `_RES` call, sending again for good (read in Apple's NFS sources by the review, rpc.lockd `kern.c`, `test_request`: `clnt_call(cli, NLM4_TEST_MSG, ...)`; not measured). By default it uses UDP, which this server does not serve, so by default nothing changes for it; with its lockd set to TCP, its lock calls would wait where they failed before. macOS clients mount with local locks (docs/clients.md, "Locks") until the `_RES` calls exist |
//! | 11-15 TEST_RES, LOCK_RES, CANCEL_RES, UNLOCK_RES, GRANTED_RES | void | Answers to `_MSG` calls this server never makes: nothing to match them to. nfsd answers void (`nlm4svc_proc_null` for 11-14; `nlm4svc_proc_granted_res` finds no block); Ganesha `nlm_Null` for 11-14 and `nlm4_Granted_Res` for 15, which finds no block. Decoded in full here, where nfsd ignores the arguments of 11-14 |
//! | 16-19 | PROC_UNAVAIL | Not procedures of version 4 (RFC 1813 6.2 lists 0-15 and 20-23). nfsd's 16 is a private call from its own rpc.statd, taken from loopback only (`nlm4svc_proc_sm_notify`), and it answers 17-19 PROC_UNAVAIL (`nlm4svc_proc_unused`). No client sends them |
//! | 20 SHARE | NLM4_DENIED_NOLOCKS | DOS share reservations (XNFS chapter 9), sent by PC clients only. nfsd as for TEST |
//! | 21 UNSHARE | NLM4_GRANTED | No share is held to release: nfsd answers `nlm_granted` when none matches ("X/Open spec says return success even if there was no corresponding share", fs/lockd/svcshare.c, `nlmsvc_unshare_file`) |
//! | 22 NM_LOCK | NLM4_DENIED_NOLOCKS | LOCK for a client without a status monitor (XNFS chapter 9, "Non-monitored Locks"): answered as LOCK |
//! | 23 FREE_ALL | void | A client that restarted (XNFS chapter 14, NLM_FREE_ALL): with locks on, all it holds is released ([`free_all`]); with locks off it holds none |
//! | 24 and up | PROC_UNAVAIL | Past the version's table, as nfsd (net/sunrpc/svc.c, `svc_generic_init_request`: `vs_nproc`, 24) |
//!
//! # Versions 1 and 3
//!
//! The NFSv2 lock manager. A call of either is answered PROG_MISMATCH 4
//! to 4 (`crate::rpc::programs`). The Linux client would make that an
//! EPROTONOSUPPORT, `nlmclnt_call` an EINVAL, and the UNLOCK that follows
//! a loop as above. It cannot be sent here: the client asks for version 1
//! only for an NFSv2 mount (fs/lockd/clntlock.c, `nlmclnt_init`:
//! `nfs_version == 2 ? 1 : 4`) and for version 3 never, and an NFSv2
//! mount of this server fails at its first call (NFS is answered
//! PROG_MISMATCH 3 to 3).
//!
//! # The status monitor
//!
//! With locks on, program 100024 is served over UDP (`crate::nsm`): a
//! client that restarted says so there, and what it held is released. With
//! locks off it is not: a GETPORT for it is answered 0, and since the
//! server calls no status monitor and records nobody, nothing is lost by
//! it. A Linux client calls only its own rpc.statd before a LOCK
//! (fs/lockd/mon.c, `nsm_monitor`); it is that statd, after its host
//! restarts, whose `sm-notify` asks this server's portmapper for 100024
//! over UDP (measured: the design, section 1.3), which a server with locks
//! off does not listen on: the notification goes unanswered, and
//! `sm-notify` gives up on it after 15 minutes (nfs-utils utils/statd/sm-notify.c). There
//! are no locks it could have freed.

pub mod arbiter;
pub mod cancel;
pub mod edge;
pub mod free_all;
pub mod grant;
pub mod granted;
pub mod lock;
pub mod notify;
pub mod null;
pub mod reach;
#[cfg(test)]
mod restart_tests;
pub mod results;
pub mod routed;
pub mod service;
pub mod share;
#[cfg(test)]
pub(crate) mod stage;
pub mod test;
pub mod unlock;
pub mod unshare;

use std::sync::Arc;

use bytes::BytesMut;
use tracing::debug;

use crate::fsal::NfsBackend;
use crate::metrics::Metrics;
use crate::protocol::v3::nlm::NlmMessage;
use crate::protocol::v3::rpc::{GarbageArgs, rpc_call_msg};
use crate::rpc::auth::Credentials;
use crate::rpc::peer::Peer;
use service::{LockService, On};

/// How a listener's lock calls are decided.
#[derive(Clone, Default)]
pub enum Locks {
    /// Refused: [`arbiter::NoLocks`], from the decoded call alone,
    /// nothing asked of the backend.
    #[default]
    Off,
    /// Decided by the lock books.
    On(Arc<LockService>),
}

/// A call, as its handler is given it: the message, the credential it
/// came with, and the peer it came from.
#[derive(Clone, Copy)]
pub struct Call<'a> {
    pub msg: &'a rpc_call_msg,
    pub cred: &'a Credentials,
    pub peer: Peer,
}

/// NLM program number (RFC 1813 Appendix II section 6).
pub const NLM_PROGRAM: u32 = 100021;

/// NLM version 4, the lock manager of NFSv3.
pub const NLM_V4: u32 = 4;

/// The port the lock manager listens on unless `[server] nlm_port` says
/// otherwise: 4045, the port Solaris and illumos give `lockd` in their
/// `/etc/services` (illumos usr/src/cmd/cmd-inet/etc/services; lockd binds
/// the service by that name, usr/src/cmd/fs.d/nfs/lib/nfs_tbind.c,
/// `serv_name_to_port_name`). IANA registers no port for the lock
/// manager (4045 is "npp" there, which nothing here uses), and Linux
/// lockd and nfs-utils pin none (`[lockd] port=0` in nfs.conf: chosen
/// by the kernel). It is below Linux's ephemeral range (32768-60999 by
/// default), so an outgoing connection on the same host cannot be
/// holding it when the server binds it.
pub const DEFAULT_NLM_PORT: u16 = 4045;

crate::rpc::programs::procedure_enum! {
/// The procedures of NLM version 4 (RFC 1813 Appendix II section 6.2),
/// under their numbers: all of them. Any other number (16 to 19, which
/// the RFC does not list, and 24 on) is answered PROC_UNAVAIL before
/// this module is called (`crate::rpc::programs`).
pub enum Procedure {
    Null = 0,
    Test = 1,
    Lock = 2,
    Cancel = 3,
    Unlock = 4,
    Granted = 5,
    TestMsg = 6,
    LockMsg = 7,
    CancelMsg = 8,
    UnlockMsg = 9,
    GrantedMsg = 10,
    TestRes = 11,
    LockRes = 12,
    CancelRes = 13,
    UnlockRes = 14,
    GrantedRes = 15,
    Share = 20,
    Unshare = 21,
    NmLock = 22,
    FreeAll = 23,
}
}

impl Procedure {
    /// Its name in the RFC, lowercase: the key of its counter in the
    /// admin `metrics` command.
    pub fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Test => "test",
            Self::Lock => "lock",
            Self::Cancel => "cancel",
            Self::Unlock => "unlock",
            Self::Granted => "granted",
            Self::TestMsg => "test_msg",
            Self::LockMsg => "lock_msg",
            Self::CancelMsg => "cancel_msg",
            Self::UnlockMsg => "unlock_msg",
            Self::GrantedMsg => "granted_msg",
            Self::TestRes => "test_res",
            Self::LockRes => "lock_res",
            Self::CancelRes => "cancel_res",
            Self::UnlockRes => "unlock_res",
            Self::GrantedRes => "granted_res",
            Self::Share => "share",
            Self::Unshare => "unshare",
            Self::NmLock => "nm_lock",
            Self::FreeAll => "free_all",
        }
    }
}

/// Executes `procedure`, of NLM version 4, the call `call` with arguments
/// `args`, lock calls decided by `locks` on `backend`. The program,
/// version and procedure were checked by the RPC layer
/// (`crate::rpc::programs`).
///
/// The arguments are decoded here, and nowhere else: that is the only
/// error, `GarbageArgs`, answered GARBAGE_ARGS. A handler is given
/// decoded arguments and returns the reply's bytes, with no way to fail
/// ("No RPC-level refusal", above). `None`: no reply is to be sent ("The
/// one call not answered").
pub async fn handle_nlm_call(
    procedure: Procedure,
    asked: Call<'_>,
    args: &[u8],
    backend: &dyn NfsBackend,
    locks: &Locks,
    metrics: &Metrics,
) -> Result<Option<BytesMut>, GarbageArgs> {
    let (call, peer) = (asked.msg, asked.peer);
    debug!(
        "NLM call: proc={procedure:?}, xid={}, from {peer}",
        call.xid
    );
    metrics.nlm_ops.record(procedure);
    let on = match locks {
        Locks::Off => None,
        Locks::On(service) => Some(On {
            service,
            backend,
            cred: asked.cred,
            peer,
            metrics,
        }),
    };
    let on = on.as_ref();
    let testargs = || NlmMessage::deserialize_testargs(args);
    let lockargs = || NlmMessage::deserialize_lockargs(args);
    let cancargs = || NlmMessage::deserialize_cancargs(args);
    let unlockargs = || NlmMessage::deserialize_unlockargs(args);
    let shareargs = || NlmMessage::deserialize_shareargs(args);
    Ok(Some(match procedure {
        Procedure::Null => null::handle(call),
        Procedure::Test => test::handle(call, &testargs()?, on).await,
        Procedure::Lock => return Ok(lock::handle(call, &lockargs()?, on).await),
        Procedure::Cancel => cancel::handle(call, &cancargs()?, on).await,
        Procedure::Unlock => unlock::handle(call, &unlockargs()?, on).await,
        Procedure::Granted => granted::handle(call, &testargs()?),
        Procedure::TestMsg => test::handle_msg(call, &testargs()?),
        Procedure::LockMsg => lock::handle_msg(call, &lockargs()?),
        Procedure::CancelMsg => cancel::handle_msg(call, &cancargs()?),
        Procedure::UnlockMsg => unlock::handle_msg(call, &unlockargs()?),
        Procedure::GrantedMsg => granted::handle_msg(call, &testargs()?),
        Procedure::TestRes => {
            results::handle_testres(call, &NlmMessage::deserialize_testres(args)?)
        }
        Procedure::LockRes
        | Procedure::CancelRes
        | Procedure::UnlockRes
        | Procedure::GrantedRes => results::handle_res(call, &NlmMessage::deserialize_res(args)?),
        Procedure::Share => share::handle(call, &shareargs()?),
        Procedure::Unshare => unshare::handle(call, &shareargs()?),
        Procedure::NmLock => lock::handle_unmonitored(call, &lockargs()?),
        Procedure::FreeAll => {
            free_all::handle(call, &NlmMessage::deserialize_notify(args)?, on).await
        }
    }))
}

/// For tests: the arguments of `procedure` as a Linux client would send
/// them (the design's section 1.3: `caller_name` the hostname, `oh`
/// "<svid>@<hostname>", a four-byte cookie), and the words of the result
/// this server answers them with, after the reply's header.
#[cfg(test)]
pub(crate) fn as_a_client_sends(procedure: Procedure) -> (Vec<u8>, Vec<u32>) {
    use crate::protocol::v3::nlm::*;
    use xdr_codec::Pack;
    let cookie = netobj(vec![0x35, 0x12, 0, 0]);
    let cookie_words = [4, 0x3512_0000];
    let alock = nlm4_lock {
        caller_name: lm_name(b"client-a".to_vec()),
        fh: netobj((1..=36).collect()),
        oh: netobj(b"0@client-a".to_vec()),
        svid: 0,
        l_offset: 0,
        l_len: 0,
    };
    let share = nlm4_shareargs {
        cookie: cookie.clone(),
        share: nlm4_share {
            caller_name: lm_name(b"pc".to_vec()),
            fh: alock.fh.clone(),
            oh: netobj(b"pc-owner".to_vec()),
            mode: fsh4_mode::fsm_DW,
            access: fsh4_access::fsa_RW,
        },
        reclaim: false,
    };
    let test = nlm4_testargs {
        cookie: cookie.clone(),
        exclusive: true,
        alock: alock.clone(),
    };
    let lock = nlm4_lockargs {
        cookie: cookie.clone(),
        block: false,
        exclusive: true,
        alock: alock.clone(),
        reclaim: false,
        state: 3,
    };
    let cancel = nlm4_cancargs {
        cookie: cookie.clone(),
        block: true,
        exclusive: true,
        alock: alock.clone(),
    };
    let unlock = nlm4_unlockargs {
        cookie: cookie.clone(),
        alock,
    };
    let res = nlm4_res {
        cookie: cookie.clone(),
        stat: nlm4_stat {
            stat: nlm4_stats::NLM4_GRANTED,
        },
    };
    let testres = nlm4_testres {
        cookie,
        test_stat: nlm4_testrply::NLM4_GRANTED,
    };
    let notify = nlm4_notify {
        name: b"pc".to_vec(),
        state: 5,
    };
    let mut wire = Vec::new();
    let status = |stat: nlm4_stats| -> Vec<u32> {
        let mut words = cookie_words.to_vec();
        words.push(stat as u32);
        words
    };
    let nolocks = status(nlm4_stats::NLM4_DENIED_NOLOCKS);
    let granted = status(nlm4_stats::NLM4_GRANTED);
    let expected = match procedure {
        Procedure::Null => Vec::new(),
        Procedure::Test => {
            test.pack(&mut wire).unwrap();
            nolocks
        }
        Procedure::Lock | Procedure::NmLock => {
            lock.pack(&mut wire).unwrap();
            nolocks
        }
        Procedure::Cancel => {
            cancel.pack(&mut wire).unwrap();
            granted
        }
        Procedure::Unlock => {
            unlock.pack(&mut wire).unwrap();
            granted
        }
        Procedure::Granted => {
            test.pack(&mut wire).unwrap();
            status(nlm4_stats::NLM4_DENIED)
        }
        Procedure::TestMsg | Procedure::GrantedMsg => {
            test.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::LockMsg => {
            lock.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::CancelMsg => {
            cancel.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::UnlockMsg => {
            unlock.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::TestRes => {
            testres.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::LockRes
        | Procedure::CancelRes
        | Procedure::UnlockRes
        | Procedure::GrantedRes => {
            res.pack(&mut wire).unwrap();
            Vec::new()
        }
        Procedure::Share => {
            share.pack(&mut wire).unwrap();
            let mut words = nolocks;
            words.push(0);
            words
        }
        Procedure::Unshare => {
            share.pack(&mut wire).unwrap();
            let mut words = granted;
            words.push(0);
            words
        }
        Procedure::FreeAll => {
            notify.pack(&mut wire).unwrap();
            Vec::new()
        }
    };
    (wire, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::rpc::RpcMessage;

    fn call(proc_: u32) -> rpc_call_msg {
        let mut bytes = Vec::new();
        for word in [41u32, 0, 2, NLM_PROGRAM, NLM_V4, proc_, 0, 0, 0, 0] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        RpcMessage::deserialize_call(&bytes).unwrap()
    }

    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect()
    }

    /// The numbers of RFC 1813 Appendix II section 6.2 (and XNFS chapter
    /// 14, `NLM4_VERS`), written out: each finds its procedure, and each
    /// procedure is its number. A rotated or swapped number in the enum
    /// fails here.
    #[test]
    fn the_numbers_are_the_rfcs() {
        let rfc = [
            (0, Procedure::Null),
            (1, Procedure::Test),
            (2, Procedure::Lock),
            (3, Procedure::Cancel),
            (4, Procedure::Unlock),
            (5, Procedure::Granted),
            (6, Procedure::TestMsg),
            (7, Procedure::LockMsg),
            (8, Procedure::CancelMsg),
            (9, Procedure::UnlockMsg),
            (10, Procedure::GrantedMsg),
            (11, Procedure::TestRes),
            (12, Procedure::LockRes),
            (13, Procedure::CancelRes),
            (14, Procedure::UnlockRes),
            (15, Procedure::GrantedRes),
            (20, Procedure::Share),
            (21, Procedure::Unshare),
            (22, Procedure::NmLock),
            (23, Procedure::FreeAll),
        ];
        assert_eq!(rfc.len(), Procedure::ALL.len());
        for (number, procedure) in rfc {
            assert_eq!(Procedure::from_number(number), Some(procedure), "{number}");
            assert_eq!(procedure as u32, number, "{procedure:?}");
        }
    }

    /// Each procedure is found under its RFC number; the four numbers
    /// the RFC leaves out, and the first past the table, find none.
    #[test]
    fn each_procedure_is_found_under_its_number() {
        assert_eq!(Procedure::ALL.len(), 20);
        for &procedure in Procedure::ALL {
            assert_eq!(Procedure::from_number(procedure as u32), Some(procedure));
        }
        assert_eq!(Procedure::from_number(15), Some(Procedure::GrantedRes));
        assert_eq!(Procedure::from_number(20), Some(Procedure::Share));
        assert_eq!(Procedure::from_number(23), Some(Procedure::FreeAll));
        for number in [16, 17, 18, 19, 24] {
            assert_eq!(Procedure::from_number(number), None, "{number}");
        }
    }

    /// What the dispatcher answers `procedure` with `args`, locks off,
    /// on a backend of an empty export (which locks off never asks).
    async fn off(
        procedure: Procedure,
        args: &[u8],
        metrics: &Metrics,
    ) -> Result<BytesMut, GarbageArgs> {
        let tmp = tempfile::tempdir().unwrap();
        let export = crate::config::ExportConfig::local("/data", 1, tmp.path());
        let key = crate::fsal::HandleKey::for_test();
        let backend = crate::fsal::MultiExportFilesystem::build_from_config(&[export], key)
            .unwrap()
            .serving(crate::clients::Client::IN_PROCESS);
        let msg = call(procedure as u32);
        let asked = Call {
            msg: &msg,
            cred: &Credentials::Anonymous,
            peer: Peer::IN_PROCESS,
        };
        let reply = handle_nlm_call(procedure, asked, args, &backend, &Locks::Off, metrics);
        Ok(reply.await?.expect("a reply"))
    }

    /// Every procedure of the version, given the arguments a client
    /// sends, is answered with a reply of its own (the header of an
    /// accepted SUCCESS, then its result, as the table in this module
    /// says); none ends in an error, which the server would answer at
    /// the RPC level. Each is counted under its own name.
    #[tokio::test]
    async fn every_procedure_is_answered_with_a_reply_not_a_refusal() {
        for &procedure in Procedure::ALL {
            let metrics = Metrics::new();
            let (args, expected) = as_a_client_sends(procedure);
            let reply = off(procedure, &args, &metrics).await;
            let reply = words(&reply.unwrap());
            assert_eq!(reply[..6], [41, 1, 0, 0, 0, 0], "{procedure:?}");
            assert_eq!(reply[6..], expected[..], "{procedure:?}");
            assert_eq!(metrics.nlm_ops.count(procedure), 1, "{procedure:?}");
        }
    }

    /// Arguments cut short are the one error, `GarbageArgs`, for every
    /// procedure that takes any; NULL takes none, and is answered.
    #[tokio::test]
    async fn arguments_cut_short_are_garbage_args_and_nothing_else() {
        for &procedure in Procedure::ALL {
            let (args, _) = as_a_client_sends(procedure);
            for cut in [0, 4, args.len().saturating_sub(1)] {
                if cut >= args.len() {
                    continue;
                }
                let short = &args[..cut];
                let answered = off(procedure, short, &Metrics::new()).await;
                assert!(answered.is_err(), "{procedure:?} cut to {cut}");
            }
        }
        let null = off(Procedure::Null, &[], &Metrics::new()).await;
        assert!(null.is_ok());
    }
}
