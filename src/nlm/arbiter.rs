//! Who decides a lock call, and what it can answer.
//!
//! [`Arbiter::decide`] is the one question the NLM handlers ask: each is
//! given its decoded call, asks once, and encodes what it was answered;
//! no handler decides a lock itself. Today the arbiter is [`NoLocks`].
//!
//! It is the NLM front end's seam, not the backend's: it is synchronous,
//! cannot fail or defer, and speaks NLM's types, and the FSAL may not
//! import `crate::nlm` (tests/test_architecture.rs), so a storage backend
//! cannot implement it. The lock table to come sits under it, with
//! owner, range and file types of its own that know no protocol (NFSv4
//! is to use them too), and an arbiter of its own that a backend keeping
//! locks itself (a distributed filesystem) can replace. The NLM arbiter
//! then turns a call into a question to that table and its answer into
//! an [`Answer`].
//!
//! What it can answer is an [`Answer`], which becomes an NLM status and
//! nothing else: there is no answer that makes a handler refuse the call
//! at the RPC level (`super`, "No RPC-level refusal").

use crate::protocol::v3::nlm::{
    nlm4_cancargs, nlm4_holder, nlm4_lockargs, nlm4_shareargs, nlm4_stats, nlm4_testargs,
    nlm4_testrply, nlm4_unlockargs,
};

/// A lock call, decoded, as the arbiter is asked it.
#[derive(Clone, Copy, Debug)]
pub enum LockCall<'a> {
    /// TEST: would this lock be granted, and if not, whose is in the way.
    Test(&'a nlm4_testargs),
    /// LOCK, and NM_LOCK (`monitored: false`): a lock for a client that
    /// runs no status monitor, which is not told of a restart (XNFS
    /// chapter 9, "Non-monitored Locks").
    Lock {
        args: &'a nlm4_lockargs,
        monitored: bool,
    },
    /// CANCEL: a blocked LOCK the client no longer waits for.
    Cancel(&'a nlm4_cancargs),
    /// UNLOCK.
    Unlock(&'a nlm4_unlockargs),
    /// SHARE: a DOS share reservation.
    Share(&'a nlm4_shareargs),
    /// UNSHARE.
    Unshare(&'a nlm4_shareargs),
}

/// What the arbiter answers a lock call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Granted; for TEST, nothing is in the way. NLM4_GRANTED.
    Granted,
    /// A lock of another owner is in the way: TEST names it, every other
    /// call is answered NLM4_DENIED.
    Conflict(nlm4_holder),
    /// Not granted, for this reason.
    Not(NotGranted),
}

/// Why a lock call is not granted, when it is not for a conflict: each
/// an NLM status but NLM4_GRANTED and NLM4_DENIED, which [`Answer`] says
/// by its other arms (RFC 1813 section 6.1.4, `nlm4_stats`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotGranted {
    /// NLM4_DENIED_NOLOCKS: the server could not allocate what the call
    /// needs. A Linux client fails the call with ENOLCK
    /// (fs/lockd/clntproc.c, `nlm_stat_to_errno`).
    NoLocks,
    /// NLM4_BLOCKED: a blocking request is queued.
    Blocked,
    /// NLM4_DENIED_GRACE_PERIOD: only reclaims are taken yet.
    GracePeriod,
    /// NLM4_DEADLCK.
    Deadlock,
    /// NLM4_ROFS.
    ReadOnly,
    /// NLM4_STALE_FH.
    StaleHandle,
    /// NLM4_FBIG: an offset or length the server cannot take.
    TooBig,
    /// NLM4_FAILED.
    Failed,
}

impl NotGranted {
    /// Its NLM status.
    pub fn status(self) -> nlm4_stats {
        match self {
            Self::NoLocks => nlm4_stats::NLM4_DENIED_NOLOCKS,
            Self::Blocked => nlm4_stats::NLM4_BLOCKED,
            Self::GracePeriod => nlm4_stats::NLM4_DENIED_GRACE_PERIOD,
            Self::Deadlock => nlm4_stats::NLM4_DEADLCK,
            Self::ReadOnly => nlm4_stats::NLM4_ROFS,
            Self::StaleHandle => nlm4_stats::NLM4_STALE_FH,
            Self::TooBig => nlm4_stats::NLM4_FBIG,
            Self::Failed => nlm4_stats::NLM4_FAILED,
        }
    }

    /// Its arm of TEST's reply.
    fn test_reply(self) -> nlm4_testrply {
        match self {
            Self::NoLocks => nlm4_testrply::NLM4_DENIED_NOLOCKS,
            Self::Blocked => nlm4_testrply::NLM4_BLOCKED,
            Self::GracePeriod => nlm4_testrply::NLM4_DENIED_GRACE_PERIOD,
            Self::Deadlock => nlm4_testrply::NLM4_DEADLCK,
            Self::ReadOnly => nlm4_testrply::NLM4_ROFS,
            Self::StaleHandle => nlm4_testrply::NLM4_STALE_FH,
            Self::TooBig => nlm4_testrply::NLM4_FBIG,
            Self::Failed => nlm4_testrply::NLM4_FAILED,
        }
    }
}

impl Answer {
    /// The status every call but TEST is answered.
    pub fn status(&self) -> nlm4_stats {
        match self {
            Self::Granted => nlm4_stats::NLM4_GRANTED,
            Self::Conflict(_) => nlm4_stats::NLM4_DENIED,
            Self::Not(why) => why.status(),
        }
    }

    /// What TEST is answered.
    pub fn test_reply(&self) -> nlm4_testrply {
        match self {
            Self::Granted => nlm4_testrply::NLM4_GRANTED,
            Self::Conflict(holder) => nlm4_testrply::NLM4_DENIED(holder.clone()),
            Self::Not(why) => why.test_reply(),
        }
    }
}

/// Decides lock calls: the one thing a lock handler asks.
pub trait Arbiter: Send + Sync {
    /// What `call` is answered.
    fn decide(&self, call: LockCall<'_>) -> Answer;
}

/// The arbiter of a server that keeps no locks. It is what a server set
/// up without a place for its lock state answers for good.
///
/// - A call that asks for something (TEST, LOCK, NM_LOCK, SHARE) is
///   answered "no locks available", NLM4_DENIED_NOLOCKS: what a Linux
///   client turns into ENOLCK at once (`super`, the table); what nfsd's
///   lockd answers when no NFS server has given it a way to open files
///   (fs/lockd/svc4proc.c, `nlm4svc_retrieve_args`: `!nlmsvc_ops`); what
///   the XNFS gives for a server without the resources (chapter 14:
///   "the server could not allocate the necessary resources").
/// - A call that gives something up (CANCEL, UNLOCK, UNSHARE) is answered
///   NLM4_GRANTED: nothing is queued or held, so nothing is left to give
///   up, which is what a running nfsd answers for a block or a lock it
///   does not have (fs/lockd/svclock.c, `nlmsvc_cancel_blocked` and
///   `nlmsvc_unlock`: `nlm_granted`; `nlmsvc_unshare_file` in
///   svcshare.c: `nlm_granted` when no share matches), and what POSIX
///   says of unlocking a range that is not held. Measured on Linux 6.8
///   and 7.0: a blocking lock call killed while its reply was slow made
///   the client send CANCEL, which NOLOCKS made it send three times more,
///   30 s apart (`nlmclnt_cancel_callback`), with "lockd: unexpected
///   unlock status: 2" in its kernel log; GRANTED made it send one.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoLocks;

impl Arbiter for NoLocks {
    fn decide(&self, call: LockCall<'_>) -> Answer {
        match call {
            LockCall::Test(_) | LockCall::Lock { .. } | LockCall::Share(_) => {
                Answer::Not(NotGranted::NoLocks)
            }
            LockCall::Cancel(_) | LockCall::Unlock(_) | LockCall::Unshare(_) => Answer::Granted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::nlm::netobj;

    const EVERY: [NotGranted; 8] = [
        NotGranted::NoLocks,
        NotGranted::Blocked,
        NotGranted::GracePeriod,
        NotGranted::Deadlock,
        NotGranted::ReadOnly,
        NotGranted::StaleHandle,
        NotGranted::TooBig,
        NotGranted::Failed,
    ];

    /// Each answer is its own status, and TEST's arm of the same status;
    /// no two reasons share one, and none is GRANTED or DENIED.
    #[test]
    fn each_answer_is_its_status_and_tests_arm() {
        let holder = nlm4_holder {
            exclusive: true,
            svid: 7,
            oh: netobj(b"7@host".to_vec()),
            l_offset: 1,
            l_len: 2,
        };
        assert_eq!(Answer::Granted.status(), nlm4_stats::NLM4_GRANTED);
        assert_eq!(Answer::Granted.test_reply(), nlm4_testrply::NLM4_GRANTED);
        let conflict = Answer::Conflict(holder.clone());
        assert_eq!(conflict.status(), nlm4_stats::NLM4_DENIED);
        assert_eq!(conflict.test_reply(), nlm4_testrply::NLM4_DENIED(holder));
        let expected = [
            (
                nlm4_stats::NLM4_DENIED_NOLOCKS,
                nlm4_testrply::NLM4_DENIED_NOLOCKS,
            ),
            (nlm4_stats::NLM4_BLOCKED, nlm4_testrply::NLM4_BLOCKED),
            (
                nlm4_stats::NLM4_DENIED_GRACE_PERIOD,
                nlm4_testrply::NLM4_DENIED_GRACE_PERIOD,
            ),
            (nlm4_stats::NLM4_DEADLCK, nlm4_testrply::NLM4_DEADLCK),
            (nlm4_stats::NLM4_ROFS, nlm4_testrply::NLM4_ROFS),
            (nlm4_stats::NLM4_STALE_FH, nlm4_testrply::NLM4_STALE_FH),
            (nlm4_stats::NLM4_FBIG, nlm4_testrply::NLM4_FBIG),
            (nlm4_stats::NLM4_FAILED, nlm4_testrply::NLM4_FAILED),
        ];
        for (why, (stat, arm)) in EVERY.into_iter().zip(expected) {
            assert_eq!(Answer::Not(why).status(), stat, "{why:?}");
            assert_eq!(Answer::Not(why).test_reply(), arm, "{why:?}");
        }
    }
}
