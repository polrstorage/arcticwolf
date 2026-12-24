//! Locks on: TEST, LOCK, CANCEL and UNLOCK decided by the lock books
//! (`crate::locks::Books`).
//!
//! A [`LockService`] is built around books, and books need a place that
//! records a client before its first lock (`crate::locks::ClientRecords`)
//! and a grace period (`crate::locks::Grace`); their durable forms are
//! `crate::locks::restart`'s, on the server's kept state, with the probe of
//! `super::reach`. A server builds one only on such state, with the
//! notices of `super::notify` at startup (`crate::startup::locks`,
//! `[server] state_dir` or `state_secret`); without one every listener has
//! `super::Locks::Off`. "No half NLM": a server that grants locks and
//! forgets them at a restart without telling anyone is worse than one
//! that refuses.
//!
//! A client is named in the log when its record is written and when it
//! is forgotten (`crate::locks::records`, through [`super::edge::shown`]).
//!
//! # Each call, in nfsd's order
//!
//! 1. CANCEL and UNLOCK: NLM4_DENIED_GRACE_PERIOD in the grace period,
//!    before anything else (fs/lockd/svc4proc.c, `__nlm4svc_proc_cancel`,
//!    `__nlm4svc_proc_unlock`).
//! 2. The range: NLM4_FBIG past `OFFSET_MAX`; the client and the owner:
//!    NLM4_DENIED_NOLOCKS for names the books cannot hold
//!    (`nlm4svc_retrieve_args`; `super::edge`).
//! 3. The object. TEST and LOCK ask the backend's `look` with a gate
//!    ([`lock_gate`], [`test_gate`]), as nfsd opens the file
//!    (fs/nfsd/lockd.c, `nlm_fopen`); CANCEL and UNLOCK only name it
//!    (`Locking::lock_object`), see "Giving up". A handle that is stale,
//!    or not this server's, or of an export that does not list the
//!    caller's host, is NLM4_STALE_FH; every other failure and refusal (a
//!    malformed handle, not a regular file, no permission, a read-only
//!    export, an I/O error, a port the export does not take) is
//!    NLM4_FAILED: `nlm_fopen` answers `nfserr_stale` with
//!    `nlm4_stale_fh` and everything else with `nlm4_failed`, and nfsd
//!    asks the export's rules of a lock call as of any other
//!    (fs/nfsd/nfsfh.c, `nfsd_set_fh_dentry`: no export for the client
//!    is `nfserr_stale`; `nfsd_setuser_and_check_port`: `nfserr_perm`;
//!    v6.12 and v7.0) ([`refused`]).
//! 4. The books, whose outcome is the answer ([`answer`], [`released`]).
//!
//! # Waiting
//!
//! A blocking LOCK in the way of another lock is NLM4_BLOCKED and queued.
//! It is granted at its client's next ask with nothing in its way. Unless
//! `[locks] tell_waiters` is `false`, the books give a lock that comes free
//! to the first waiter whose client can be told, and the client is told
//! with GRANTED (`super::grant`, which says who cannot be), made from what
//! they keep with the waiter (`super::edge::ticket`).
//!
//! # Frozen
//!
//! While the books are frozen (`crate::locks::frozen`: the server's state
//! may be another server's soon), LOCK and TEST are answered "grace
//! period", on which a Linux client asks again every 5 s, for as long as it
//! takes, and its application waits: also for a lock asked for without
//! waiting (`F_SETLK`), and for `F_GETLK` (fs/lockd/clntproc.c,
//! `nlmclnt_call`, v6.12 and v7.0). lockd answers a TEST so too when it
//! cannot know (svclock.c, `nlmsvc_testlock`, in the grace period). CANCEL
//! and UNLOCK are decided as ever, unlike in the grace period: they only
//! give up. A reclaim is not answered (`super`, "The one call not
//! answered"). A LOCK of a client that cannot be recorded for now, the
//! Kubernetes API not answering, comes to the same before that.
//!
//! # Giving up
//!
//! CANCEL and UNLOCK ask no permission and no `look`: the handle is
//! verified (its signature and its export, `lock_object`), and that is
//! all. nfsd opens the file for them too, with read permission, so a
//! lock whose file was made unreadable to its owner, or removed, since
//! it was taken could never be given up there. That is safe here because
//! an owner is its peer's address, its `caller_name`, its `svid` and its
//! `oh` (`super::edge`): a call can release or cancel only what that
//! owner holds or waits for. nfsd itself says permissions may have
//! changed after the open, in v7.0's `nlm_fopen`, for the owner override
//! it adds there.
//!
//! # The client's state number
//!
//! A LOCK carries the client's NSM state (fs/lockd/clntproc.c,
//! `nlmclnt_lock`: `nsm_local_state`, which its statd raises at each of
//! its restarts: fs/lockd/mon.c, `nsm_monitor`); a reclaim carries 0
//! (`nlmclnt_reclaim` zeroes the request) and is taken as of the highest
//! state the client locked with, which its record keeps across a restart
//! of the server (`crate::locks::records`). A LOCK with a state `s` other
//! than 0, from a client the books know at a nonzero epoch `p < s`, first
//! releases everything that client took at an epoch below `s`: it
//! restarted, and what it held before is nobody's (design 4.1). The
//! notice its `sm-notify` sends as it starts (`crate::nsm::notify`) does
//! the same, by the same function ([`LockService::restarted`]). Nothing
//! else releases by state: a state of 0 never does, a number that went
//! down never does (a request of the old incarnation arriving late
//! changes nothing), and a client whose locks are all of epoch 0 keeps
//! them when it sends its first nonzero state: its reclaims, where its
//! record has no state.
//!
//! The release comes before the higher state is recorded, which is part
//! of the lock ([`Books::lock`]): if that write fails nothing is granted,
//! and what went was nobody's all the same.
//!
//! # Open
//!
//! - A client that restarts while it holds only locks it reclaimed, and
//!   whose record has no state (one written by a build before 0.1.0, or
//!   by a reclaim that was its first lock here), keeps them, its notice
//!   or not, until it locks twice with a higher state or the server
//!   restarts: a notice of an earlier restart that arrives late looks the
//!   same.
//! - A client whose statd lost its state counts from the start again. What
//!   it reclaims is known by the higher number its record keeps, and stays
//!   if it restarts, until its number has passed that one.
//! - A lock taken while the client starts, before its statd has raised
//!   the kernel's state number, carries the old one and goes with the
//!   notice, also when the server restarted in between and the client
//!   reclaimed it: its record says the old number. knfsd frees it too,
//!   with all the client has
//!   (fs/lockd/host.c, `nlm_host_rebooted`). It can happen: the
//!   unit rpc-statd.service only `Wants=rpc-statd-notify.service`, neither
//!   before nor after it, and `sm-notify` is what raises the number
//!   (nfs-utils 2.6.4 systemd/, support/nsm/file.c `nsm_get_state`).
//! - From pull request 2, carried as it is: an arbiter that loses every
//!   lock (`Revoked::All`) races a grant made meanwhile
//!   (`crate::fsal::locks::Revoked::All`), and an arbiter whose locks
//!   survive a restart (`Survival::Kept`) is refused by `Books::admit`.

use std::sync::Arc;

use tracing::info;

use crate::fsal::access::{Gate, WRITE, Want};
use crate::fsal::handle::FileHandleExt;
use crate::fsal::locks::{LockObject, Mode, Range};
use crate::fsal::{FileHandle, HandleError, NfsBackend, Requires, Unusable};
use crate::locks::{Books, ClientName, Epoch, File, Outcome, Owner, Released, Request};
use crate::metrics::Metrics;
use crate::protocol::v3::nlm::nlm4_lock;
use crate::rpc::auth::Credentials;
use crate::rpc::peer::Peer;

use super::arbiter::{Answer, NotGranted};
use super::edge;

/// The lock books, as NLM serves them. See the module's doc for who
/// builds one.
pub struct LockService {
    books: Arc<Books>,
}

impl LockService {
    pub fn new(books: Arc<Books>) -> Self {
        Self { books }
    }

    pub fn books(&self) -> &Arc<Books> {
        &self.books
    }

    /// `client` says, by a LOCK or by a notice (`crate::nsm::notify`),
    /// that its NSM state is `state`: what it took in an older one is
    /// released, if the books know it by one (the module's doc).
    pub async fn restarted(&self, client: &ClientName, state: i32) -> Restart {
        let state = epoch_of(state);
        match self.books.epoch(client) {
            Some(known) if known < state => {
                Restart::Released(self.books.release_client(client, Some(state)).await)
            }
            Some(_) => Restart::NotNewer,
            None if self.books.knows(client) => Restart::OnlyReclaims,
            None => Restart::Unknown,
        }
    }
}

/// What a client's NSM state number came to ([`LockService::restarted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// The books have nothing of the client.
    Unknown,
    /// They know it by requests of epoch 0 alone, the reclaims of a client
    /// whose record has no state: nothing to compare the number with.
    OnlyReclaims,
    /// They know it by a state as high, or higher.
    NotNewer,
    /// It restarted, and the release of what it had came to this.
    Released(Released),
}

/// The epoch of an NSM state number, an `int` on the wire.
fn epoch_of(state: i32) -> Epoch {
    Epoch(u64::from(u32::from_be_bytes(state.to_be_bytes())))
}

/// A lock call with locks on: what it is decided with.
pub struct On<'a> {
    pub service: &'a LockService,
    pub backend: &'a dyn NfsBackend,
    pub cred: &'a Credentials,
    pub peer: Peer,
    pub metrics: &'a Metrics,
}

/// The gate of a LOCK in `mode`: a regular file, and
///
/// - shared: read permission with the owner override, or execute
///   ([`Want::Read`]). Both kernels: v6.12's `nlm_fopen` asks
///   `NFSD_MAY_READ | NFSD_MAY_LOCK`, which `nfsd_permission` turns into
///   `NFSD_MAY_READ | NFSD_MAY_OWNER_OVERRIDE`, and v7.0's asks
///   `NFSD_MAY_READ | NFSD_MAY_OWNER_OVERRIDE` itself; both then allow a
///   regular file read for its execute bit ("Allow read access to
///   binaries even when mode 111").
/// - exclusive: write permission with the owner override
///   ([`Want::Io`]), refused on a read-only export: v7.0's rule
///   (`nlm_fopen`: `NFSD_MAY_WRITE | NFSD_MAY_OWNER_OVERRIDE`, the file
///   opened `O_WRONLY` by `lock_to_openmode`). v6.12 asks
///   `NFSD_MAY_WRITE | NFSD_MAY_LOCK`: `nfsd_permission` refuses a
///   read-only export for the write (`nfserr_rofs`), then `NFSD_MAY_LOCK`
///   makes the rest a read with the owner override, so a caller who may
///   only read the file is granted an exclusive lock there and refused
///   here (`flock(LOCK_EX)` on a descriptor open for reading: ENOLCK,
///   as knfsd on 7.0 answers it, measured). Decided: v7.0's, which NFSv4
///   keeps (an exclusive lock there needs an open for writing).
pub fn lock_gate(mode: Mode, read_only_export: bool, on: &On<'_>, handle: &FileHandle) -> Gate {
    let (want, read_only) = match mode {
        Mode::Shared => (Want::Read, false),
        Mode::Exclusive => (Want::Io(WRITE), read_only_export),
    };
    gate(on, handle, want, read_only)
}

/// The gate of a TEST, whatever its mode: a regular file the caller may
/// read ([`Want::Read`]). A TEST grants nothing, so it asks no more than
/// a shared lock does; nfsd asks of an exclusive TEST what it asks of an
/// exclusive LOCK (`lock_to_openmode` of the test's `F_WRLCK`).
pub fn test_gate(on: &On<'_>, handle: &FileHandle) -> Gate {
    gate(on, handle, Want::Read, false)
}

fn gate(on: &On<'_>, handle: &FileHandle, want: Want, read_only: bool) -> Gate {
    Gate {
        kind: Requires::RegularFile,
        read_only,
        who: crate::squash::identity_for(on.backend, handle, on.cred),
        want,
    }
}

/// What a lock call's object could not be had for: NLM4_STALE_FH for a
/// handle that is stale or not this server's (which a handle of an
/// export that does not list the caller is), NLM4_FAILED for every other
/// failure, a port the export does not take among them, as nfsd's
/// `nlm_fopen` (the module's doc).
pub fn refused(error: &anyhow::Error) -> NotGranted {
    match HandleError::of(error) {
        Some(Unusable::Gone | Unusable::NotOurs) => NotGranted::StaleHandle,
        Some(Unusable::Malformed | Unusable::PortNotReserved) | None => NotGranted::Failed,
    }
}

/// What the books' `outcome` of a TEST or a LOCK is answered; not of a
/// reclaim that is [`Outcome::Frozen`], which is not (`super::lock`).
pub fn answer(outcome: Outcome) -> Answer {
    match outcome {
        Outcome::Granted => Answer::Granted,
        Outcome::Denied(conflict) => Answer::Conflict(edge::holder(&conflict)),
        Outcome::Queued => Answer::Not(NotGranted::Blocked),
        Outcome::Deadlock => Answer::Not(NotGranted::Deadlock),
        Outcome::GracePeriod | Outcome::Frozen => Answer::Not(NotGranted::GracePeriod),
        // nfsd answers both "no locks": a lock or a test the VFS refuses
        // for any other reason than a conflict (fs/lockd/svclock.c,
        // `nlmsvc_lock`: "default: includes ENOLCK"; `nlmsvc_testlock`).
        Outcome::NoResources | Outcome::Failed => Answer::Not(NotGranted::NoLocks),
    }
}

/// What an UNLOCK whose release came to `released` is answered.
///
/// A release the arbiter failed is still held and owed, and the books
/// try it again at the next call on that object (`Released::Owed`). It
/// is answered NLM4_DENIED_NOLOCKS, as nfsd answers an unlock the VFS
/// failed (fs/lockd/svclock.c, `nlmsvc_unlock`): the Linux client has
/// already dropped its own lock, its `fcntl(F_UNLCK)` returns ENOLCK
/// (`nlmclnt_unlock`; a `close` ignores it), its callback logs
/// "unexpected unlock status" and nothing is sent again
/// (`nlmclnt_unlock_callback`). Decided so, over GRANTED (the same,
/// unlogged) and GRACE_PERIOD (the client sends it again every 5 s while
/// its unlock waits); this line is where it is made.
pub fn released(released: Released) -> Answer {
    match released {
        Released::Done => Answer::Granted,
        Released::Owed | Released::NoResources => Answer::Not(NotGranted::NoLocks),
    }
}

impl On<'_> {
    /// The owner and the range of `lock` (`super::edge`).
    pub fn named(&self, lock: &nlm4_lock) -> Result<(Owner, Range), NotGranted> {
        let range = edge::range(lock.l_offset, lock.l_len)?;
        let owner = edge::owner(self.peer.address(), lock)?;
        Ok((owner, range))
    }

    /// The object `handle` names, once the backend's look lets `gate`
    /// through, and the file that look saw.
    pub async fn looked(
        &self,
        handle: &FileHandle,
        gate: &Gate,
    ) -> Result<(LockObject, File), NotGranted> {
        let (attributes, subject) = self
            .backend
            .look(handle, gate)
            .await
            .map_err(|e| refused(&e))?;
        gate.judge(&subject).map_err(|_| NotGranted::Failed)?;
        let file = File {
            // A handle the backend looked at begins with an export's uid.
            export: handle.export_uid().ok_or(NotGranted::Failed)?,
            fileid: attributes.fileid,
        };
        Ok((self.object(handle)?, file))
    }

    /// The object `handle` names, with nothing asked of storage.
    pub fn object(&self, handle: &FileHandle) -> Result<LockObject, NotGranted> {
        self.backend.lock_object(handle).map_err(|e| refused(&e))
    }

    /// The epoch of a LOCK with NSM state `state`, once what its client
    /// took in an older one is released (the module's doc).
    pub async fn epoch(&self, owner: &Owner, state: i32) -> Epoch {
        if let Restart::Released(freed) = self.service.restarted(owner.client(), state).await {
            info!(
                "An NLM client locks with a new state number {state}: what it held \
                 before was released ({freed:?})"
            );
        }
        epoch_of(state)
    }

    /// LOCK: `request` decided by the books; a reclaim counted apart, as
    /// made in the grace period or after it (`nlm_restart`).
    pub async fn lock(&self, request: Request) -> Outcome {
        let reclaim = request.reclaim.then(|| !self.service.books.in_grace());
        let outcome = self.service.books.lock(request).await;
        self.counted(&outcome);
        if let Some(late) = reclaim {
            self.metrics.nlm_restart.reclaimed(&outcome, late);
        }
        outcome
    }

    /// The outcome counted, and the books' counts kept in the metrics.
    pub fn counted(&self, outcome: &Outcome) {
        self.metrics.nlm_locks.record(outcome);
        self.metrics.nlm_locks.keep(self.service.books.counts());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::locks::Mode;
    use crate::locks::{Conflict, Front};
    use crate::protocol::v3::nlm::nlm4_stats;

    /// Each outcome of the books is its status: the arbiter failing and a
    /// bound reached are both "no locks available", as nfsd answers what
    /// the VFS refuses for another reason than a conflict.
    #[test]
    fn each_outcome_is_answered_by_its_status() {
        let owner = Owner::new(ClientName::new(Front::Nlm, b"c").unwrap(), b"\0\0\0\x01").unwrap();
        let conflict = Conflict::Ours(owner, Range::WHOLE, Mode::Exclusive);
        let table = [
            (Outcome::Granted, nlm4_stats::NLM4_GRANTED),
            (Outcome::Denied(conflict), nlm4_stats::NLM4_DENIED),
            (Outcome::Queued, nlm4_stats::NLM4_BLOCKED),
            (Outcome::Deadlock, nlm4_stats::NLM4_DEADLCK),
            (Outcome::GracePeriod, nlm4_stats::NLM4_DENIED_GRACE_PERIOD),
            (Outcome::Frozen, nlm4_stats::NLM4_DENIED_GRACE_PERIOD),
            (Outcome::NoResources, nlm4_stats::NLM4_DENIED_NOLOCKS),
            (Outcome::Failed, nlm4_stats::NLM4_DENIED_NOLOCKS),
        ];
        for (outcome, status) in table {
            assert_eq!(answer(outcome.clone()).status(), status, "{outcome:?}");
        }
    }

    /// A release done is NLM4_GRANTED; one the arbiter failed (owed, and
    /// tried again by the books) and one it had no room for are
    /// NLM4_DENIED_NOLOCKS, as nfsd's `nlmsvc_unlock`.
    #[test]
    fn an_owed_release_is_no_locks() {
        assert_eq!(released(Released::Done).status(), nlm4_stats::NLM4_GRANTED);
        let nolocks = nlm4_stats::NLM4_DENIED_NOLOCKS;
        assert_eq!(released(Released::Owed).status(), nolocks);
        assert_eq!(released(Released::NoResources).status(), nolocks);
    }

    /// A lock the client takes in its new state between the look at the
    /// state it was known by and the start of the release is kept: only
    /// what is older goes.
    #[tokio::test]
    async fn a_lock_in_the_new_state_is_kept_by_a_release_about_to_start() {
        use crate::fsal::locks::Locking;
        use crate::nlm::stage::{A, Stage, WRITE, server_contact};

        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let older = s.lock(A.process(0), &f, (0, 1), WRITE).await;
        assert_eq!(older, nlm4_stats::NLM4_GRANTED);
        let client = edge::client(A.address.parse().unwrap(), A.name.as_bytes()).unwrap();
        let newer = Request {
            object: s.backend.lock_object(&f).unwrap(),
            file: File {
                export: 1,
                fileid: 1,
            },
            owner: Owner::new(client.clone(), b"new").unwrap(),
            epoch: Epoch(5),
            range: Range::from_offset(5, 1),
            mode: Mode::Exclusive,
            blocking: false,
            reclaim: false,
            contact: server_contact(),
            ticket: crate::locks::offers::Ticket::empty(),
        };
        let service = s.service();
        let (lock, restart) =
            tokio::join!(service.books().lock(newer), service.restarted(&client, 5));
        assert_eq!(lock, Outcome::Granted);
        assert_eq!(restart, Restart::Released(Released::Done));
        assert_eq!(s.counts().locks, 1, "the newer");
    }

    /// A handle that is gone or not this server's is a stale handle;
    /// a malformed one, a port the export does not take and any other
    /// failure are a failure.
    #[test]
    fn only_a_stale_handle_is_stale() {
        let stale = |e: HandleError| refused(&anyhow::Error::new(e));
        assert_eq!(stale(HandleError::not_ours("x")), NotGranted::StaleHandle);
        assert_eq!(stale(HandleError::malformed("x")), NotGranted::Failed);
        let port = HandleError::port_not_reserved("x");
        assert_eq!(stale(port), NotGranted::Failed);
        let gone = std::io::Error::from(std::io::ErrorKind::StaleNetworkFileHandle);
        assert_eq!(refused(&anyhow::Error::new(gone)), NotGranted::StaleHandle);
        let io = std::io::Error::from(std::io::ErrorKind::Other);
        assert_eq!(refused(&anyhow::Error::new(io)), NotGranted::Failed);
    }

    /// A lock call from a port its export does not take is NLM4_FAILED,
    /// whichever of the four it is, and takes nothing: nfsd asks the port
    /// of each (`nfsd_setuser_and_check_port`: `nfserr_perm`, which
    /// `nlm_fopen` answers `nlm_failed`). The same host, from a port the
    /// export takes, is granted.
    #[tokio::test]
    async fn a_lock_call_from_a_port_the_export_does_not_take_is_failed() {
        use crate::clients::{Client, RESERVED_PORTS};
        use crate::nlm::Procedure;
        use crate::nlm::stage::{A, Stage};
        use crate::protocol::v3::nlm::nlm4_stats::*;
        use crate::protocol::v3::nlm::*;
        use xdr_codec::Unpack;

        let s = Stage::new();
        let f = s.file("f", 1000, 0o644).await;
        let a = A.process(0);
        let cookie = || netobj(vec![1, 2, 3, 4]);
        let stat = |reply: Vec<u8>| {
            let (res, _) = nlm4_res::unpack(&mut std::io::Cursor::new(&reply[..])).unwrap();
            res.stat.stat
        };
        let lock = || nlm4_lockargs {
            cookie: cookie(),
            block: false,
            exclusive: true,
            alock: a.alock(&f, 0, 0),
            reclaim: false,
            state: 3,
        };
        let address: std::net::IpAddr = A.address.parse().unwrap();

        let high = s.reached_from(Client::new(address, RESERVED_PORTS));
        let test = nlm4_testargs {
            cookie: cookie(),
            exclusive: true,
            alock: a.alock(&f, 0, 0),
        };
        let reply = s.send_to(&high, Procedure::Test, test, a).await;
        let (tested, _) = nlm4_testres::unpack(&mut std::io::Cursor::new(&reply[..])).unwrap();
        assert_eq!(tested.test_stat, nlm4_testrply::NLM4_FAILED);
        let reply = s.send_to(&high, Procedure::Lock, lock(), a).await;
        assert_eq!(stat(reply), NLM4_FAILED);
        let cancel = nlm4_cancargs {
            cookie: cookie(),
            block: true,
            exclusive: true,
            alock: a.alock(&f, 0, 0),
        };
        let reply = s.send_to(&high, Procedure::Cancel, cancel, a).await;
        assert_eq!(stat(reply), NLM4_FAILED);
        let unlock = nlm4_unlockargs {
            cookie: cookie(),
            alock: a.alock(&f, 0, 0),
        };
        let reply = s.send_to(&high, Procedure::Unlock, unlock, a).await;
        assert_eq!(stat(reply), NLM4_FAILED);
        assert_eq!(s.counts().locks, 0);

        let low = s.reached_from(Client::new(address, RESERVED_PORTS - 1));
        let reply = s.send_to(&low, Procedure::Lock, lock(), a).await;
        assert_eq!(stat(reply), NLM4_GRANTED);
        assert_eq!(s.counts().locks, 1);
    }
}
