//! CANCEL (procedure 3) and CANCEL_MSG (8): a blocked LOCK the client no
//! longer waits for. A Linux client sends CANCEL when a blocking LOCK is
//! interrupted before it is answered or after NLM4_BLOCKED
//! (fs/lockd/clntproc.c, `nlmclnt_lock`: `resp->status` is
//! `nlm_lck_blocked` until a reply says otherwise, then
//! `nlmclnt_cancel`): measured, with the server stopped for 6 s and the
//! process killed meanwhile.
//!
//! With locks on, CANCEL is answered NLM4_DENIED in one case: no waiter
//! is left, and the owner holds that range in that mode. That is a
//! request granted at an ask whose answer the client did not read (it
//! was signalled first, `resp->status` still BLOCKED from the ask before).
//! DENIED makes `nlmclnt_cancel` return -ENOLCK, and `nlmclnt_lock` then
//! sends UNLOCK of it (`out_unlock`); GRANTED would have it return with
//! the lock held at the server and in no table of the client's, which
//! nothing would ever release. nfsd answers the same case, a block no
//! longer waiting, DENIED (fs/lockd/svclock.c, `nlmsvc_cancel_blocked`:
//! `nlmsvc_unlink_block` nonzero).

use bytes::BytesMut;

use super::arbiter::{Answer, LockCall, NoLocks, NotGranted};
use super::edge;
use super::service::On;
use crate::locks::{Cancelled, Conflict};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_cancargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// CANCEL: answered as nothing is queued with locks off, decided by the
/// books with locks `on`; answered `nlm4_res` with the call's cookie.
pub async fn handle(call: &rpc_call_msg, args: &nlm4_cancargs, on: Option<&On<'_>>) -> BytesMut {
    let answer = match on {
        None => NoLocks.decide(LockCall::Cancel(args)),
        Some(on) => decide(on, args).await.unwrap_or_else(Answer::Not),
    };
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// Grace first, then the range and owner, the object named with no
/// permission asked (`super::service`, "Giving up"), then the books.
async fn decide(on: &On<'_>, args: &nlm4_cancargs) -> Result<Answer, NotGranted> {
    let books = on.service.books();
    if books.in_grace() {
        return Err(NotGranted::GracePeriod);
    }
    let (owner, range) = on.named(&args.alock)?;
    let object = on.object(&args.alock.fh.0)?;
    let mode = edge::mode(args.exclusive);
    let cancelled = books.cancel(&object, &owner, range, mode).await;
    on.metrics.nlm_locks.keep(books.counts());
    Ok(match cancelled {
        Cancelled::Waiter | Cancelled::Nothing => Answer::Granted,
        Cancelled::Held => Answer::Conflict(edge::holder(&Conflict::Ours(owner, range, mode))),
    })
}

/// CANCEL_MSG: answered void; its CANCEL_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_cancargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}

#[cfg(test)]
mod tests {
    use crate::nlm::edge::LAST_BYTE;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;

    /// CANCEL takes the waiter out: NLM4_GRANTED, and it is no longer in
    /// the way of the one behind it.
    #[tokio::test]
    async fn a_cancel_leaves_no_waiter() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b, c) = (A.process(0), B.process(0), B.process(1));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.lock(c, &f, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.cancel(b, &f, ALL, true).await, NLM4_GRANTED);
        assert_eq!(s.counts().waiters, 1);
        s.unlock(a, &f, ALL).await;
        assert_eq!(s.lock(c, &f, ALL, WAIT).await, NLM4_GRANTED);
    }

    /// CANCEL of nothing queued and nothing held is NLM4_GRANTED.
    #[tokio::test]
    async fn a_cancel_of_nothing_is_granted() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.cancel(A.process(0), &f, ALL, true).await, NLM4_GRANTED);
    }

    /// A queued request granted at its retry, whose client was signalled
    /// before it read that answer and sends CANCEL: NLM4_DENIED, so that
    /// the client sends UNLOCK (`nlmclnt_cancel`, `out_unlock`); after
    /// that UNLOCK a third owner can lock.
    #[tokio::test]
    async fn a_cancel_of_a_request_granted_meanwhile_is_denied() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b, c) = (A.process(0), B.process(0), A.process(1));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.unlock(a, &f, ALL).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_GRANTED);
        assert_eq!(s.cancel(b, &f, ALL, true).await, NLM4_DENIED);
        assert_eq!(s.lock(c, &f, ALL, WRITE).await, NLM4_DENIED, "still held");
        assert_eq!(s.unlock(b, &f, ALL).await, NLM4_GRANTED);
        assert_eq!(s.lock(c, &f, ALL, WRITE).await, NLM4_GRANTED);
    }

    /// In the grace period CANCEL is NLM4_DENIED_GRACE_PERIOD, before
    /// anything is looked at; past `OFFSET_MAX` NLM4_FBIG.
    #[tokio::test]
    async fn a_cancel_in_grace_is_grace_period_and_past_the_end_fbig() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.cancel(a, &f, (LAST_BYTE, 2), true).await, NLM4_FBIG);
        s.in_grace(true);
        assert_eq!(
            s.cancel(a, &vec![1], ALL, true).await,
            NLM4_DENIED_GRACE_PERIOD
        );
    }

    /// CANCEL asks no permission and does not look at the file: a waiter
    /// whose file was closed to its owner and removed meanwhile is still
    /// taken out. A forged handle is NLM4_STALE_FH, a malformed one
    /// NLM4_FAILED.
    #[tokio::test]
    async fn a_cancel_asks_no_permission_and_refuses_a_bad_handle() {
        let s = Stage::new();
        let f = s.file("f", 2000, 0o666).await;
        let (a, b) = (A.process(0).as_uid(2000), B.process(0));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        std::fs::remove_file(s.path("f")).unwrap();
        assert_eq!(s.cancel(b, &f, ALL, true).await, NLM4_GRANTED);
        assert_eq!(s.counts().waiters, 0);
        let mut forged = f.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(s.cancel(b, &forged, ALL, true).await, NLM4_STALE_FH);
        assert_eq!(s.cancel(b, &vec![0, 0, 0, 1], ALL, true).await, NLM4_FAILED);
    }

    /// An owner too long for the books is "no locks available".
    #[tokio::test]
    async fn an_owner_the_books_cannot_hold_is_no_locks() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let mut alock = A.process(0).alock(&f, 0, 0);
        alock.oh = crate::protocol::v3::nlm::netobj(vec![7; 1024]);
        let args = crate::protocol::v3::nlm::nlm4_cancargs {
            cookie: crate::protocol::v3::nlm::netobj(vec![1, 2, 3, 4]),
            block: true,
            exclusive: true,
            alock,
        };
        let reply = s
            .send(crate::nlm::Procedure::Cancel, args, A.process(0))
            .await;
        assert_eq!(reply[8..], (NLM4_DENIED_NOLOCKS as u32).to_be_bytes());
    }
}
