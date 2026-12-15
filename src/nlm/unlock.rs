//! UNLOCK (procedure 4) and UNLOCK_MSG (9). A Linux client sends UNLOCK
//! of the whole file at a close, and after a lock call that ended in an
//! RPC error or a signal (fs/lockd/clntproc.c, `nlmclnt_unlock`,
//! `nlmclnt_lock`: `out_unlock`).

use bytes::BytesMut;

use super::arbiter::{Answer, LockCall, NoLocks, NotGranted};
use super::service::{On, released};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_unlockargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// UNLOCK: answered as nothing is held with locks off, decided by the
/// books with locks `on`; answered `nlm4_res` with the call's cookie.
pub async fn handle(call: &rpc_call_msg, args: &nlm4_unlockargs, on: Option<&On<'_>>) -> BytesMut {
    let answer = match on {
        None => NoLocks.decide(LockCall::Unlock(args)),
        Some(on) => decide(on, args).await.unwrap_or_else(Answer::Not),
    };
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// Grace first, then the range and owner, the object named with no
/// permission asked (`super::service`, "Giving up"), then the books: the
/// owner's locks over the range, in every mode.
async fn decide(on: &On<'_>, args: &nlm4_unlockargs) -> Result<Answer, NotGranted> {
    let books = on.service.books();
    if books.in_grace() {
        return Err(NotGranted::GracePeriod);
    }
    let (owner, range) = on.named(&args.alock)?;
    let object = on.object(&args.alock.fh.0)?;
    let outcome = books.unlock(&object, &owner, range).await;
    on.metrics.nlm_locks.keep(books.counts());
    Ok(released(outcome))
}

/// UNLOCK_MSG: answered void; its UNLOCK_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_unlockargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}

#[cfg(test)]
mod tests {
    use crate::nlm::edge::LAST_BYTE;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;

    /// UNLOCK of the whole file, as a close sends it, releases a lock of a
    /// byte range; UNLOCK of what is not held is NLM4_GRANTED.
    #[tokio::test]
    async fn an_unlock_of_the_whole_file_releases_a_byte_range() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, (100, 10), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &f, (300, 1), READ).await, NLM4_GRANTED);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 0);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED, "nothing held");
        assert_eq!(s.lock(a, &f, (0, 1), WRITE).await, NLM4_DENIED, "b's kept");
    }

    /// An UNLOCK of part of a lock leaves the rest held.
    #[tokio::test]
    async fn an_unlock_of_part_of_a_lock_keeps_the_rest() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        s.lock(a, &f, (0, 100), WRITE).await;
        assert_eq!(s.unlock(a, &f, (10, 10)).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, (10, 10), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, (9, 1), WRITE).await, NLM4_DENIED);
    }

    /// UNLOCK asks no permission and does not look at the file: a lock on
    /// a file removed since is released. In the grace period it is
    /// NLM4_DENIED_GRACE_PERIOD; past `OFFSET_MAX` NLM4_FBIG; a forged
    /// handle NLM4_STALE_FH and a malformed one NLM4_FAILED.
    #[tokio::test]
    async fn an_unlock_of_a_removed_file_releases_it() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        s.lock(a, &f, ALL, WRITE).await;
        std::fs::remove_file(s.path("f")).unwrap();
        assert_eq!(s.unlock(a, &f, (LAST_BYTE, 2)).await, NLM4_FBIG);
        let mut forged = f.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(s.unlock(a, &forged, ALL).await, NLM4_STALE_FH);
        assert_eq!(s.unlock(a, &vec![0, 0, 0, 1], ALL).await, NLM4_FAILED);
        s.in_grace(true);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.counts().locks, 1);
        s.in_grace(false);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 0);
        assert_eq!(
            s.metrics.snapshot_json(0, Vec::new())["nlm_locks"]["held"],
            0
        );
    }

    /// An UNLOCK whose release the arbiter fails is NLM4_DENIED_NOLOCKS,
    /// as nfsd answers an unlock the VFS failed (`nlmsvc_unlock`): the
    /// lock is still held and owed, and the books release it at the next
    /// call on the file, after which another client's lock is granted.
    #[tokio::test]
    async fn an_unlock_the_arbiter_fails_is_no_locks_and_owed() {
        use crate::fsal::faulty::ArbiterCall;
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        s.backend.fail_arbiter(ArbiterCall::Release);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_DENIED_NOLOCKS);
        assert_eq!((s.counts().locks, s.counts().owed), (1, 1));
        let metrics = s.metrics.snapshot_json(0, Vec::new());
        assert_eq!(metrics["nlm_locks"]["owed"], 1);
        s.backend.heal_arbiter(ArbiterCall::Release);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!((s.counts().locks, s.counts().owed), (1, 0));
    }

    /// An owner too long for the books is "no locks available".
    #[tokio::test]
    async fn an_owner_the_books_cannot_hold_is_no_locks() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let mut alock = A.process(0).alock(&f, 0, 0);
        alock.oh = crate::protocol::v3::nlm::netobj(vec![7; 1024]);
        let args = crate::protocol::v3::nlm::nlm4_unlockargs {
            cookie: crate::protocol::v3::nlm::netobj(vec![1, 2, 3, 4]),
            alock,
        };
        let reply = s
            .send(crate::nlm::Procedure::Unlock, args, A.process(0))
            .await;
        assert_eq!(reply[8..], (NLM4_DENIED_NOLOCKS as u32).to_be_bytes());
    }
}
