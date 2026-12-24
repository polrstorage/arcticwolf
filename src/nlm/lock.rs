//! LOCK (procedure 2), LOCK_MSG (7) and NM_LOCK (22): a lock. A Linux
//! client sends LOCK for `flock`, `F_SETLK` and `F_SETLKW`, `block` set
//! for the waiting ones (fs/lockd/clntproc.c, `nlmclnt_lock`); NM_LOCK is
//! for a client without a status monitor (XNFS chapter 9).

use bytes::BytesMut;

use super::arbiter::{Answer, LockCall, NoLocks, NotGranted};
use super::edge;
use super::service::{On, answer, lock_gate};
use crate::locks::{Outcome, Request};
use crate::protocol::v3::nlm::{NlmMessage, nlm4_lockargs};
use crate::protocol::v3::rpc::rpc_call_msg;

/// LOCK: refused with locks off, decided by the books with locks `on`;
/// answered `nlm4_res` with the call's cookie. `None`, no reply, for a
/// reclaim while the books are frozen (`super`, "The one call not
/// answered").
pub async fn handle(
    call: &rpc_call_msg,
    args: &nlm4_lockargs,
    on: Option<&On<'_>>,
) -> Option<BytesMut> {
    let answer = match on {
        None => NoLocks.decide(LockCall::Lock {
            args,
            monitored: true,
        }),
        Some(on) => match decide(on, args).await {
            Ok(Outcome::Frozen) if args.reclaim => return None,
            Ok(outcome) => answer(outcome),
            Err(refused) => Answer::Not(refused),
        },
    };
    Some(NlmMessage::reply_res(
        call.xid,
        &args.cookie,
        answer.status(),
    ))
}

/// NM_LOCK: refused, with locks on too. A lock for a client that runs no
/// status monitor is one nobody could be told of at a restart ("no half
/// NLM", `super::service`); no Linux client sends it.
pub fn handle_unmonitored(call: &rpc_call_msg, args: &nlm4_lockargs) -> BytesMut {
    let answer = NoLocks.decide(LockCall::Lock {
        args,
        monitored: false,
    });
    NlmMessage::reply_res(call.xid, &args.cookie, answer.status())
}

/// The range and owner, the object as [`lock_gate`] lets it through, the
/// client's state number (`super::service`, "The client's state number"),
/// then the books.
async fn decide(on: &On<'_>, args: &nlm4_lockargs) -> Result<Outcome, NotGranted> {
    let (owner, range) = on.named(&args.alock)?;
    let mode = edge::mode(args.exclusive);
    let handle = &args.alock.fh.0;
    let gate = lock_gate(mode, on.backend.is_read_only(handle), on, handle);
    let looked = on.looked(handle, &gate).await;
    if args.reclaim && looked.is_err() {
        on.service.books().reclaim_refused(owner.client());
    }
    let (object, file) = looked?;
    let epoch = on.epoch(&owner, args.state).await;
    let request = Request {
        object,
        file,
        owner,
        epoch,
        range,
        mode,
        blocking: args.block,
        reclaim: args.reclaim,
        contact: edge::contact(on.peer),
        ticket: edge::ticket(on.peer, handle),
    };
    Ok(on.lock(request).await)
}

/// LOCK_MSG: answered void; its LOCK_RES is not sent (`super`, the
/// table).
pub fn handle_msg(call: &rpc_call_msg, _args: &nlm4_lockargs) -> BytesMut {
    NlmMessage::reply_void(call.xid)
}

#[cfg(test)]
mod tests {
    use crate::config::Squash;
    use crate::fsal::faulty::Op;
    use crate::locks::Bounds;
    use crate::nlm::Procedure;
    use crate::nlm::edge::LAST_BYTE;
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;
    use crate::protocol::v3::nlm::{netobj, nlm4_lockargs};

    /// A lock of a free range is granted; asked again by its owner it is
    /// granted again and nothing changes; another owner's is denied.
    #[tokio::test]
    async fn a_second_lock_of_a_held_range_changes_nothing() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, (0, 10), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &f, (0, 10), WRITE).await, NLM4_GRANTED);
        assert_eq!((s.counts().locks, s.counts().clients), (1, 1));
        assert_eq!(s.lock(b, &f, (5, 1), WRITE).await, NLM4_DENIED);
        assert_eq!(s.lock(b, &f, (10, 0), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.metrics.nlm_locks.count("granted"), 3);
        assert_eq!(s.metrics.nlm_locks.count("denied"), 1);
        let json = s.metrics.snapshot_json(0, Vec::new());
        assert_eq!(json["nlm_locks"]["held"], 2);
        assert_eq!(json["nlm_locks"]["clients"], 2);
    }

    /// `l_len` 0 is the rest of the file, not an empty range: a lock of
    /// it is in the way of a byte far out.
    #[tokio::test]
    async fn a_length_of_zero_locks_to_the_end_of_the_file() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(
            s.lock(A.process(0), &f, (100, 0), WRITE).await,
            NLM4_GRANTED
        );
        let far = (LAST_BYTE, 1);
        assert_eq!(s.lock(B.process(0), &f, far, WRITE).await, NLM4_DENIED);
        assert_eq!(
            s.lock(B.process(0), &f, (0, 100), WRITE).await,
            NLM4_GRANTED
        );
    }

    /// Two shared locks of two clients live together; an exclusive one
    /// is asked as exclusive, and so meets a shared one.
    #[tokio::test]
    async fn an_exclusive_lock_is_asked_as_exclusive() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o666).await;
        assert_eq!(s.lock(A.process(0), &f, ALL, READ).await, NLM4_GRANTED);
        assert_eq!(s.lock(B.process(0), &f, ALL, READ).await, NLM4_GRANTED);
        assert_eq!(s.lock(B.process(1), &f, ALL, WRITE).await, NLM4_DENIED);
    }

    /// A blocking request in the way is queued and answered BLOCKED; its
    /// client asking again (every 30 s) finds its entry, so there is one
    /// waiter; once the holder unlocks, the next ask is GRANTED.
    #[tokio::test]
    async fn a_queued_request_is_blocked_then_granted_at_its_next_ask() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.at(30);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.counts().waiters, 1, "the same entry");
        assert_eq!(s.metrics.nlm_locks.count("queued"), 2);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        s.at(60);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_GRANTED);
        assert_eq!((s.counts().waiters, s.counts().locks), (0, 1));
    }

    /// While the books are frozen LOCK and TEST are "grace period", on
    /// which the client asks again, whether it waits or not; a reclaim is
    /// not answered; CANCEL and UNLOCK are as ever. The answers after the
    /// thaw are those of books that lost nothing.
    #[tokio::test]
    async fn frozen_books_put_a_lock_off_and_leave_a_reclaim_unanswered() {
        use crate::protocol::v3::nlm::nlm4_testrply;
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        assert_eq!(s.lock(a, &f, (0, 10), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.frozen(true);
        for asking in [WRITE, READ, WAIT] {
            let answer = s.lock(b, &f, ALL, asking).await;
            assert_eq!(answer, NLM4_DENIED_GRACE_PERIOD);
        }
        let test = s.test(b, &f, ALL, true).await;
        assert_eq!(test, nlm4_testrply::NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.metrics.nlm_locks.count("frozen"), 4);
        assert_eq!(s.asked(a, &f, (0, 10), RECLAIM).await, None);
        assert_eq!(s.metrics.nlm_restart.count("reclaims_refused"), 0);
        assert_eq!((s.counts().locks, s.counts().waiters), (1, 1));
        assert_eq!(s.cancel(b, &f, ALL, true).await, NLM4_GRANTED);
        assert_eq!(s.unlock(a, &f, (5, 5)).await, NLM4_GRANTED);
        s.frozen(false);
        assert_eq!(s.lock(b, &f, (5, 0), WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, ALL, WRITE).await, NLM4_DENIED);
        // Late, and of a lock its owner holds: granted.
        assert_eq!(s.lock(a, &f, (0, 5), RECLAIM).await, NLM4_GRANTED);
    }

    /// Where NLM cannot tell the client that its lock came free
    /// (`crate::nlm::grant`, "Who is not told"), the unlock gives it to
    /// nobody: whoever asks next takes it, and the waiter is granted at
    /// its own next ask.
    #[tokio::test]
    async fn an_unlock_gives_the_lock_to_no_waiter() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b, c) = (A.process(0), B.process(0), B.process(1));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.unlock(a, &f, ALL).await;
        assert_eq!((s.counts().locks, s.counts().waiters), (0, 1));
        assert_eq!(s.lock(c, &f, ALL, WRITE).await, NLM4_GRANTED);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.unlock(c, &f, ALL).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_GRANTED);
    }

    /// Where NLM can tell its clients, the unlock gives the lock to the
    /// waiter: another client is denied, and told so by TEST; the waiter's
    /// next ask is granted. What NLM is handed with it is all a GRANTED
    /// needs: the owner, the range, the file handle and the address the
    /// waiter's LOCK reached.
    #[tokio::test]
    async fn an_unlock_grants_the_first_waiter_before_it_asks() {
        use crate::locks::ClientName;
        use crate::locks::offers::{Offered, Offers};
        use crate::nlm::edge;
        use crate::protocol::v3::nlm::nlm4_testrply;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Heard(Mutex<Vec<Offered>>);
        impl Offers for Heard {
            fn can_tell(&self, _client: &ClientName) -> bool {
                true
            }
            fn offered(&self, offer: &Offered) {
                self.0.lock().unwrap().push(offer.clone());
            }
        }
        let heard = Arc::new(Heard::default());
        let s = Stage::telling(false, Squash::None, Bounds::default(), heard.clone());
        let f = s.file("f", 1000, 0o644).await;
        let (a, b, c) = (A.process(0), B.process(7), A.process(1));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, (5, 0), WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
        assert_eq!(s.lock(c, &f, ALL, WRITE).await, NLM4_DENIED);
        let sent = b.alock(&f, 5, 0);
        let named = match s.test(c, &f, ALL, true).await {
            nlm4_testrply::NLM4_DENIED(holder) => holder,
            other => panic!("{other:?}"),
        };
        assert_eq!((named.svid, &named.oh), (sent.svid, &sent.oh));
        let offer = heard.0.lock().unwrap()[0].clone();
        let conflict = crate::locks::Conflict::Ours(offer.owner, offer.range, offer.mode);
        assert_eq!(edge::holder(&conflict), named);
        assert_eq!((named.l_offset, named.l_len), (5, 0));
        let reached = SERVER.parse().unwrap();
        assert_eq!(edge::from_ticket(&offer.ticket), Some((reached, f.clone())));
        assert_eq!(s.lock(b, &f, (5, 0), WAIT).await, NLM4_GRANTED);
        assert_eq!((s.counts().locks, s.counts().waiters), (1, 0));
    }

    /// A waiter whose client stops asking is dropped 75 s after its last
    /// ask (two and a half polls), when the file is next looked at.
    #[tokio::test]
    async fn a_waiter_that_stops_asking_is_dropped_after_75_seconds() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let (a, b, c) = (A.process(0), B.process(0), B.process(1));
        s.lock(a, &f, ALL, WRITE).await;
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_BLOCKED);
        s.at(74);
        assert_eq!(s.lock(c, &f, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.counts().waiters, 2);
        s.at(75);
        assert_eq!(s.lock(c, &f, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.counts().waiters, 1, "b's dropped, c's kept");
    }

    /// Two owners, each holding what the other waits for: the second to
    /// wait is answered NLM4_DEADLCK.
    #[tokio::test]
    async fn a_wait_that_closes_a_cycle_is_a_deadlock() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let g = s.file("g", 1000, 0o644).await;
        let (a, b) = (A.process(0), B.process(0));
        s.lock(a, &f, ALL, WRITE).await;
        s.lock(b, &g, ALL, WRITE).await;
        assert_eq!(s.lock(a, &g, ALL, WAIT).await, NLM4_BLOCKED);
        assert_eq!(s.lock(b, &f, ALL, WAIT).await, NLM4_DEADLCK);
    }

    /// In the grace period only a reclaim is granted, with state 0 as a
    /// Linux client sends it; after it a reclaim is refused the same way.
    #[tokio::test]
    async fn only_a_reclaim_in_grace_and_no_reclaim_after_it() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        s.in_grace(true);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_GRACE_PERIOD);
        assert_eq!(s.lock(a, &f, ALL, RECLAIM).await, NLM4_GRANTED);
        s.in_grace(false);
        let b = B.process(0);
        assert_eq!(
            s.lock(b, &f, (0, 1), RECLAIM).await,
            NLM4_DENIED_GRACE_PERIOD
        );
        assert_eq!(s.metrics.nlm_locks.count("grace_period"), 2);
    }

    /// Over a bound of the books' the answer is "no locks available".
    #[tokio::test]
    async fn over_a_bound_is_no_locks() {
        let bounds = Bounds {
            locks: 1,
            ..Bounds::default()
        };
        let s = Stage::with(false, Squash::None, bounds);
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.lock(A.process(0), &f, (0, 1), WRITE).await, NLM4_GRANTED);
        let over = s.lock(A.process(1), &f, (5, 1), WRITE).await;
        assert_eq!(over, NLM4_DENIED_NOLOCKS);
    }

    /// The arbiter failing a lock is "no locks available", as nfsd
    /// answers a lock the VFS refuses for another reason than a conflict;
    /// nothing is held, and once it answers again the lock is granted.
    #[tokio::test]
    async fn the_arbiter_failing_is_no_locks() {
        use crate::fsal::faulty::ArbiterCall;
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        s.backend.fail_arbiter(ArbiterCall::Acquire);
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_DENIED_NOLOCKS);
        assert_eq!(s.counts().locks, 0);
        assert_eq!(s.metrics.nlm_locks.count("failed"), 1);
        s.backend.heal_arbiter(ArbiterCall::Acquire);
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_GRANTED);
    }

    /// Past `OFFSET_MAX` is NLM4_FBIG, before the handle is looked at.
    #[tokio::test]
    async fn past_the_last_byte_is_fbig() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &f, (LAST_BYTE, 2), WRITE).await, NLM4_FBIG);
        assert_eq!(
            s.lock(a, &vec![1, 2], (LAST_BYTE + 1, 0), WRITE).await,
            NLM4_FBIG
        );
    }

    /// A handle whose object is gone, or whose signature does not verify,
    /// is NLM4_STALE_FH; a malformed one, a directory, a look that fails
    /// with an I/O error, NLM4_FAILED (nfsd's `nlm_fopen`).
    #[tokio::test]
    async fn a_handle_that_reaches_no_file_is_stale_and_anything_else_failed() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        let mut forged = f.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(s.lock(a, &forged, ALL, WRITE).await, NLM4_STALE_FH);
        std::fs::remove_file(s.path("f")).unwrap();
        assert_eq!(s.lock(a, &f, ALL, WRITE).await, NLM4_STALE_FH);
        assert_eq!(s.lock(a, &vec![0, 0, 0, 1], ALL, WRITE).await, NLM4_FAILED);
        assert_eq!(s.lock(a, &s.root(), ALL, WRITE).await, NLM4_FAILED);
        let g = s.file("g", 1000, 0o644).await;
        s.backend.fail(Op::Look, std::io::ErrorKind::Other);
        assert_eq!(s.lock(a, &g, ALL, WRITE).await, NLM4_FAILED);
        assert_eq!(s.counts().locks, 0);
    }

    /// A shared lock needs read permission (or ownership, or execute); an
    /// exclusive one write permission or ownership (v7.0's rule). The
    /// caller is the process's uid, as the export's squash leaves it.
    #[tokio::test]
    async fn a_lock_asks_read_for_shared_and_write_for_exclusive() {
        let s = Stage::new();
        let readable = s.file("readable", 2000, 0o644).await;
        let closed = s.file("closed", 2000, 0o600).await;
        let program = s.file("program", 2000, 0o711).await;
        let mine = s.file("mine", 1000, 0o000).await;
        let a = A.process(0);
        assert_eq!(s.lock(a, &readable, ALL, READ).await, NLM4_GRANTED);
        assert_eq!(s.lock(a, &readable, (0, 1), WRITE).await, NLM4_FAILED);
        assert_eq!(s.lock(a, &closed, ALL, READ).await, NLM4_FAILED);
        assert_eq!(s.lock(a, &program, ALL, READ).await, NLM4_GRANTED);
        assert_eq!(
            s.lock(a, &mine, ALL, WRITE).await,
            NLM4_GRANTED,
            "the owner"
        );
        let owner = a.as_uid(2000);
        assert_eq!(s.lock(owner, &closed, ALL, WRITE).await, NLM4_GRANTED);
    }

    /// Root squashed to nobody asks as nobody: a file only its owner may
    /// write is not locked exclusively by a squashed root.
    #[tokio::test]
    async fn root_is_squashed_before_the_permission_is_asked() {
        let root = A.process(0).as_uid(0);
        let s = Stage::of(false, Squash::Root);
        let f = s.file("f", 2000, 0o644).await;
        assert_eq!(s.lock(root, &f, ALL, WRITE).await, NLM4_FAILED);
        let t = Stage::of(false, Squash::None);
        let f = t.file("f", 2000, 0o644).await;
        assert_eq!(t.lock(root, &f, ALL, WRITE).await, NLM4_GRANTED);
    }

    /// A read-only export refuses an exclusive lock and serves a shared
    /// one, as `nfsd_permission` answers a write there.
    #[tokio::test]
    async fn a_read_only_export_refuses_an_exclusive_lock() {
        let s = Stage::of(true, Squash::None);
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_FAILED);
        assert_eq!(s.lock(A.process(0), &f, ALL, READ).await, NLM4_GRANTED);
    }

    /// An ACL that lets a caller read where the mode bits do not lets it
    /// take a shared lock: the gate reads the ACL, as for ACCESS.
    #[tokio::test]
    async fn a_reader_only_the_acl_lets_in_takes_a_shared_lock() {
        let s = Stage::new();
        let f = s.file("f", 2000, 0o640).await;
        let reader = A.process(0).as_uid(4321);
        assert_eq!(s.lock(reader, &f, ALL, READ).await, NLM4_FAILED);
        let none = u32::MAX;
        let mut acl = 2u32.to_le_bytes().to_vec();
        let entries = [
            (1u16, 6u16, none),
            (2, 4, 4321),
            (4, 4, none),
            (0x10, 4, none),
            (0x20, 0, none),
        ];
        for (tag, perm, id) in entries {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let flags = rustix::fs::XattrFlags::empty();
        rustix::fs::setxattr(&s.path("f"), "system.posix_acl_access", &acl, flags).unwrap();
        assert_eq!(s.lock(reader, &f, ALL, READ).await, NLM4_GRANTED);
        assert_eq!(s.lock(reader, &f, (0, 1), WRITE).await, NLM4_FAILED);
    }

    fn lockargs(alock: crate::protocol::v3::nlm::nlm4_lock) -> nlm4_lockargs {
        nlm4_lockargs {
            cookie: netobj(vec![1, 2, 3, 4]),
            block: false,
            exclusive: true,
            alock,
            reclaim: false,
            state: 3,
        }
    }

    /// An owner too long for the books is "no locks available".
    #[tokio::test]
    async fn names_the_books_cannot_hold_are_no_locks() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let mut args = lockargs(A.process(0).alock(&f, 0, 0));
        args.alock.oh = netobj(vec![7; 1024]);
        let reply = s.send(Procedure::Lock, args, A.process(0)).await;
        assert_eq!(reply[8..], (NLM4_DENIED_NOLOCKS as u32).to_be_bytes());
    }

    /// One host name at two addresses is two clients, and two names at
    /// one address are two: none shares the other's locks.
    #[tokio::test]
    async fn clients_are_told_apart_by_address_and_by_name() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let same_name = Host {
            address: B.address,
            name: A.name,
        };
        let same_address = Host {
            address: A.address,
            name: B.name,
        };
        assert_eq!(s.lock(A.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
        let named = s.lock(same_name.process(0), &f, ALL, WRITE).await;
        assert_eq!(named, NLM4_DENIED);
        let addressed = s.lock(same_address.process(0), &f, ALL, WRITE).await;
        assert_eq!(addressed, NLM4_DENIED);
        let other_svid = s.lock(A.process(1), &f, ALL, WRITE).await;
        assert_eq!(other_svid, NLM4_DENIED);
    }

    /// A reclaim (state 0) is kept when the client then locks with its
    /// state 3, twice (the same number releases nothing); a LOCK with
    /// state 5 (it restarted) releases all three before it is decided; a
    /// LOCK with state 2 after that releases nothing, a reclaim taken
    /// meanwhile neither.
    #[tokio::test]
    async fn a_higher_state_number_releases_what_the_client_held_before() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let g = s.file("g", 1000, 0o644).await;
        let a = A.process(0);
        let state = |state| Asking { state, ..WRITE };
        s.in_grace(true);
        assert_eq!(s.lock(a, &f, (0, 1), RECLAIM).await, NLM4_GRANTED);
        s.in_grace(false);
        assert_eq!(s.lock(a, &f, (5, 1), state(3)).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 2, "the reclaimed lock is kept");
        assert_eq!(s.lock(a, &f, (7, 1), state(3)).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 3, "the same number releases nothing");
        assert_eq!(s.lock(B.process(0), &f, (0, 1), WRITE).await, NLM4_DENIED);
        assert_eq!(s.lock(a, &g, ALL, state(5)).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 1, "only the new one");
        assert_eq!(s.lock(B.process(0), &f, ALL, WRITE).await, NLM4_GRANTED);
        // A lower number releases nothing, not even a reclaim (epoch 0).
        let h = s.file("h", 1000, 0o644).await;
        s.in_grace(true);
        assert_eq!(s.lock(a, &h, (0, 1), RECLAIM).await, NLM4_GRANTED);
        s.in_grace(false);
        assert_eq!(s.lock(a, &h, (5, 1), state(2)).await, NLM4_GRANTED);
        assert_eq!(s.counts().locks, 4, "state 2 released nothing");
        assert_eq!(s.lock(B.process(0), &g, ALL, WRITE).await, NLM4_DENIED);
        assert_eq!(s.lock(B.process(0), &h, (0, 1), WRITE).await, NLM4_DENIED);
    }

    crate::test_children::alone_test! {
    crate::test_children::Setup::Plain,
    /// A client is logged once when its record is written (not at its
    /// second lock, nor at a lock after it dropped all it held) and once
    /// when it is forgotten; each line names it by its address and its
    /// `caller_name`, escaped, so that a newline in that name makes no
    /// line of its own.
    fn a_client_is_logged_when_recorded_and_when_forgotten(alone) {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Capture(buf.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        alone.install(subscriber);
        let logged = || String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let with = |words: &str| {
            logged()
                .lines()
                .filter(|line| line.contains(words))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            use crate::locks::Clock;
            let dir = tempfile::TempDir::new().unwrap();
            let s = Stage::on_state(dir.path());
            let f = s.file("f", 1000, 0o644).await;
            let odd = Host {
                address: "192.0.2.12",
                name: "odd\nInjected: a line of its own",
            };
            let (a, b) = (odd.process(0), B.process(0));
            assert_eq!(s.lock(a, &f, (0, 1), WRITE).await, NLM4_GRANTED);
            let shown = r#"NLM client 192.0.2.12 "odd\nInjected: a line of its own""#;
            assert_eq!(with("recorded").len(), 1);
            assert!(with("recorded")[0].contains(shown), "{:?}", with("recorded"));
            assert_eq!(s.lock(a, &f, (5, 1), WRITE).await, NLM4_GRANTED);
            assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
            assert_eq!(s.lock(a, &f, (0, 1), WRITE).await, NLM4_GRANTED);
            assert_eq!(s.lock(b, &f, (0, 1), WRITE).await, NLM4_DENIED);
            assert_eq!(with("recorded").len(), 2, "b's, and none more of a's");
            assert!(with("recorded")[1].contains(B.address));
            assert_eq!(s.unlock(a, &f, ALL).await, NLM4_GRANTED);
            s.at(300);
            assert_eq!(s.on().records.sweep(s.clock.now()).await, 2);
            assert_eq!(with("forgotten").len(), 2);
            assert!(with("forgotten").iter().any(|line| line.contains(shown)));
            assert!(
                !logged().lines().any(|line| line.starts_with("Injected")),
                "{}",
                logged()
            );
        });
    }
    }

    /// NM_LOCK is refused with locks on too: nobody would be told of a
    /// restart.
    #[tokio::test]
    async fn an_unmonitored_lock_is_refused() {
        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let args = lockargs(A.process(0).alock(&f, 0, 0));
        let reply = s.send(Procedure::NmLock, args, A.process(0)).await;
        assert_eq!(reply[8..], (NLM4_DENIED_NOLOCKS as u32).to_be_bytes());
        assert_eq!(s.counts().locks, 0);
    }
}
