//! TEST (procedure 1) and TEST_MSG (6): whether a lock would be granted,
//! and if not, whose lock is in the way. A Linux client sends TEST for
//! `F_GETLK` (fs/lockd/clntproc.c, `nlmclnt_test`).

use bytes::BytesMut;

use super::arbiter::{Answer, LockCall, NoLocks};
use super::edge;
use super::service::{On, answer, test_gate};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_testargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// TEST: refused with locks off, decided by the books with locks `on`;
/// answered `nlm4_testres` with the call's cookie.
pub async fn handle(call: &rpc_call_msg, args: &nlm4_testargs, on: Option<&On<'_>>) -> BytesMut {
    let answer = match on {
        None => NoLocks.decide(LockCall::Test(args)),
        Some(on) => decide(on, args).await.unwrap_or_else(Answer::Not),
    };
    NlmMessage::reply_testres(call.xid, &args.cookie, &answer.test_reply())
}

/// The range and owner, a regular file the caller may read
/// ([`test_gate`]), then the books (`super::service`, the order).
async fn decide(on: &On<'_>, args: &nlm4_testargs) -> Result<Answer, super::arbiter::NotGranted> {
    let (owner, range) = on.named(&args.alock)?;
    let handle = &args.alock.fh.0;
    let (object, _) = on.looked(handle, &test_gate(on, handle)).await?;
    let mode = edge::mode(args.exclusive);
    let outcome = on.service.books().test(&object, &owner, range, mode).await;
    on.counted(&outcome);
    Ok(answer(outcome))
}

/// TEST_MSG: answered void; its TEST_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_testargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}

#[cfg(test)]
mod tests {
    use crate::fsal::faulty::Op;
    use crate::nlm::Procedure;
    use crate::nlm::edge::LAST_BYTE;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_testrply::*;
    use crate::protocol::v3::nlm::{netobj, nlm4_holder, nlm4_testargs};

    /// Nothing in the way is NLM4_GRANTED; a lock of another owner in the
    /// way is NLM4_DENIED with its holder, field by field: its mode, its
    /// `svid` and `oh` as its client sent them, its offset and length.
    #[tokio::test]
    async fn a_test_names_the_holder_field_by_field() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(7), B.process(0));
        assert_eq!(s.test(b, &f, ALL, true).await, NLM4_GRANTED);
        assert_eq!(
            s.lock(a, &f, (100, 50), WRITE).await,
            crate::protocol::v3::nlm::nlm4_stats::NLM4_GRANTED
        );
        let holder = nlm4_holder {
            exclusive: true,
            svid: 7,
            oh: netobj(b"7@client-a".to_vec()),
            l_offset: 100,
            l_len: 50,
        };
        assert_eq!(s.test(b, &f, (120, 1), false).await, NLM4_DENIED(holder));
        assert_eq!(s.test(b, &f, (150, 0), true).await, NLM4_GRANTED);
        assert_eq!(s.test(a, &f, ALL, true).await, NLM4_GRANTED, "its own");
        assert_eq!(s.counts().locks, 1, "a test takes nothing");
    }

    /// A lock to the end of the file is answered with length 0, and a
    /// shared one as not exclusive.
    #[tokio::test]
    async fn a_holder_to_the_end_is_answered_with_length_zero() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        s.lock(A.process(1), &f, (5, 0), READ).await;
        let NLM4_DENIED(holder) = s.test(B.process(0), &f, ALL, true).await else {
            panic!("not denied");
        };
        assert_eq!(
            (holder.exclusive, holder.l_offset, holder.l_len),
            (false, 5, 0)
        );
    }

    /// In the grace period a TEST is NLM4_DENIED_GRACE_PERIOD (nfsd's
    /// `nlmsvc_testlock`).
    #[tokio::test]
    async fn a_test_in_grace_is_grace_period() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        s.in_grace(true);
        assert_eq!(
            s.test(A.process(0), &f, ALL, true).await,
            NLM4_DENIED_GRACE_PERIOD
        );
    }

    /// A TEST asks read permission whatever its mode: an exclusive test of
    /// a file the caller may only read is answered; one it may not read
    /// is NLM4_FAILED, as are a directory and an I/O error; a stale
    /// handle is NLM4_STALE_FH; past `OFFSET_MAX` NLM4_FBIG.
    #[tokio::test]
    async fn a_test_asks_read_permission_and_a_regular_file() {
        let s = Stage::new();
        let readable = s.file("readable", 2000, 0o644).await;
        let closed = s.file("closed", 2000, 0o600).await;
        let a = A.process(0);
        assert_eq!(s.test(a, &readable, ALL, true).await, NLM4_GRANTED);
        assert_eq!(s.test(a, &closed, ALL, false).await, NLM4_FAILED);
        assert_eq!(s.test(a, &s.root(), ALL, false).await, NLM4_FAILED);
        assert_eq!(
            s.test(a, &readable, (LAST_BYTE + 1, 0), false).await,
            NLM4_FBIG
        );
        let mut forged = readable.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(s.test(a, &forged, ALL, false).await, NLM4_STALE_FH);
        s.backend.fail(Op::Look, std::io::ErrorKind::Other);
        assert_eq!(s.test(a, &readable, ALL, false).await, NLM4_FAILED);
    }

    /// A host name too long for the books is "no locks available".
    #[tokio::test]
    async fn a_name_the_books_cannot_hold_is_no_locks() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let mut alock = A.process(0).alock(&f, 0, 0);
        alock.caller_name = crate::protocol::v3::nlm::lm_name(vec![b'n'; 1024]);
        let args = nlm4_testargs {
            cookie: netobj(vec![1, 2, 3, 4]),
            exclusive: true,
            alock,
        };
        let reply = s.send(Procedure::Test, args, A.process(0)).await;
        let stat = crate::protocol::v3::nlm::nlm4_stats::NLM4_DENIED_NOLOCKS as u32;
        assert_eq!(reply[8..], stat.to_be_bytes());
    }
}
