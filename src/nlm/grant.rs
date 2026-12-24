//! GRANTED, called on a client whose lock came free: NLM's side of an
//! offer (`crate::locks::offers`). `super::granted` answers the same
//! procedure when a client calls it here.
//!
//! # The call
//!
//! GRANTED (5), the synchronous form, whose reply is the client's answer:
//! to the address the client's calls came from, at the port its
//! portmapper gives for (100021, 4, tcp), from the server address its
//! LOCK reached (`super::reach`, [`Lockd`]). It carries what nfsd's does
//! (fs/lockd/svclock.c, `nlmsvc_setgrantargs`, `nlmsvc_create_block`,
//! v7.0): the `svid`, `oh`, handle and range of the LOCK, this host's name
//! as `caller_name`, and a cookie of its own of four bytes. A Linux client
//! matches it by the range, `svid`, handle and the address it comes from,
//! never by the cookie or the names (fs/lockd/clntlock.c, `nlmclnt_grant`).
//!
//! # The answers
//!
//! The books are told [`Holds::Maybe`] once the client's lock manager is
//! connected to, before a byte of the call is written; if the offer is no
//! more by then, no call is made. Then ([`after`]):
//!
//! | What came | Told the books | Then |
//! |---|---|---|
//! | granted, or a status that makes no sense here (kept, as `nlmsvc_grant_reply` keeps it) | `Yes` | |
//! | denied: it waits for no such lock | `No` | not offered to for [`NOT_MINE_FOR`] |
//! | denied, grace period: it is recovering | stays `Maybe` | again every [`GRACE_WAIT`], [`GRACE_TRIES`] times; then `No` |
//! | refused by its RPC layer: not executed | `No` | not offered to for [`UNREACHED_FOR`] |
//! | not reached within [`REACH_WITHIN`] | `No` | not offered to for [`UNREACHED_FOR`] |
//! | not sent: this host had no port, descriptor or memory for it | `No` | |
//! | written, and no reply within [`ANSWER_WITHIN`] | stays `Maybe` | again after each of [`UNANSWERED_WAITS`]; not offered to for [`SILENT_FOR`] |
//!
//! **After a call that was written and not answered, nothing is `No`.**
//! That call may have matched and only its reply been lost. The client
//! then holds the lock and waits no more, so it answers the next call
//! "denied" (`nlmclnt_grant` looks among the requests that wait), and to
//! release the lock would give it to a second client. So a later "denied"
//! or "not reached" ends the calls and leaves the offer `Maybe`: the
//! client takes it at its poll, gives it back, or is released. nfsd
//! releases there (`nlmsvc_grant_reply`, `nlm_lck_denied`).
//!
//! The calls after an unanswered one end within 75 s: by then a Linux
//! client that still waits has asked again (every 30 s), and to one that
//! does not, a call can only bring "denied".
//!
//! # While the books are frozen
//!
//! No call is written (`crate::locks::frozen`): asked before each attempt,
//! and again just before the call. The offer is kept, and told once they
//! are not. An answer to a call written before is taken as ever.
//!
//! # Who is not told
//!
//! [`Offers::can_tell`] says no, and the client's waiters are granted at
//! their own ask:
//!
//! - for a while after an answer as above (a server behind a Service or a
//!   NAT, whose address is not the one the client mounted; a lock manager
//!   whose port is closed to the server). For nothing where its own LOCK
//!   takes the offer between the last look and the release;
//! - while another client in the books has its address (a NAT host and a
//!   container behind it). The call reaches one lock manager there, which
//!   matches by address, range and `svid`, counted from 0 for each server
//!   (fs/lockd/clntproc.c, `__nlm_alloc_pid`), and reads no name: it could
//!   take the other's lock for its own. Asked again just before the call
//!   is written;
//! - while [`MOST_TOLD`] offers are being told, and while no task tells
//!   them (before [`Granter::run`], and after the server's stop).
//!
//! And of two clients that wait for the same file and exactly that range
//! with the same `svid`, one is told and the other asks ([`Offers::waits`]).
//! Containers of one machine that mount for themselves are clients of
//! their own here, with one list of waits in their kernel: `nlmclnt_grant`
//! looks at no network namespace and wakes every wait that matches, so one
//! GRANTED gave the lock to two (measured, 7.0). The second is never
//! answered BLOCKED ([`window`]), and so takes nothing for granted: it is
//! answered "grace period", keeps its place, and has the lock at its next
//! ask in its turn. [`Offers::mistakable`] checks before each call that no
//! two are told, and counts it (`guarded`) if they would be. Counted as
//! waiting, though the books do not have it: for [`ASKS_WITHIN`], one whose
//! offer was given back and that did not say it waits no more; and, for as
//! long after the server's start, any.
//!
//! # Bounds
//!
//! [`AT_ONCE`] calls in flight, one socket each
//! (`super::reach::DESCRIPTORS`), [`PER_CLIENT`] of them to one client. An
//! offer waits for a place within its [`REACH_WITHIN`], and so lies idle no
//! longer than that for a call that is not made: it is then given back,
//! and nothing is held against the client. Clients left out are
//! remembered to [`MOST_REMEMBERED`].
//!
//! # Two holes, lockd's too
//!
//! - A written GRANTED that arrives after the client took the lock by its
//!   own LOCK, unlocked it and waits for the same range again matches the
//!   new wait (`nlmclnt_grant`), though another may hold the lock by then.
//!   Kept small: the offer is looked at after the connection is made, and
//!   a call given up on is reset, so that no part of it is sent again
//!   (`crate::rpc::outbound::Registered`).
//! - A LOCK sent again and refused before the books see it (no memory for
//!   it, the file's permissions changed) while a GRANTED of the same wait
//!   matches: `nlmclnt_lock` (clntproc.c) goes by the refusal, returns an
//!   error and sends no UNLOCK, and the lock stays held for nobody until
//!   the client is released.
//!
//! # NFSv4
//!
//! The offers, and that a client told and silent keeps its lock, are
//! CB_NOTIFY_LOCK's too; the call, its matching and the list above are
//! NLM's alone.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};
use tracing::info;

use crate::fsal::locks::{LockKey, Range};
use crate::locks::frozen::LOOK;
use crate::locks::offers::{Holds, Offered, Offers, Wait};
use crate::locks::{Books, ClientName, Conflict, Owner};
use crate::metrics::Metrics;
use crate::protocol::v3::nlm::{NlmMessage, lm_name, netobj, nlm4_lock, nlm4_stats, nlm4_testargs};
use crate::rpc::outbound::CallError;

use super::edge;
use super::reach::Target;

pub mod window;
use window::Window;

/// How long an offer's call may take until it is written: a place, GETPORT
/// and the connections, with room for one lost SYN (sent again after 1 s).
/// The lock lies idle meanwhile.
pub const REACH_WITHIN: Duration = Duration::from_secs(2);

/// How long the reply may take, the call written.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(5);

/// The wait after "denied, grace period": lockd's (`nlmsvc_grant_reply`).
pub const GRACE_WAIT: Duration = Duration::from_secs(10);

/// How many times a client that answers so is called again.
pub const GRACE_TRIES: usize = 6;

/// The waits before each call that follows one not answered.
pub const UNANSWERED_WAITS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(40),
];

/// How long a client is not offered to after "denied": short, for a
/// waiter killed as its call arrives answers so too.
pub const NOT_MINE_FOR: Duration = Duration::from_secs(60);

/// The same after it could not be reached, or its RPC layer refused:
/// longer, for each attempt may hold a lock idle for [`REACH_WITHIN`].
pub const UNREACHED_FOR: Duration = Duration::from_secs(300);

/// The same after no reply came: each offer to a client that died would
/// be a lock nobody withdraws.
pub const SILENT_FOR: Duration = Duration::from_secs(60);

/// By when a client that waits has asked again: a Linux client's poll of
/// 30 s (`NLMCLNT_POLL_TIMEOUT`, fs/lockd/clntproc.c), and 5 s more.
pub const ASKS_WITHIN: Duration = Duration::from_secs(35);

/// The calls in flight at once.
pub const AT_ONCE: usize = 16;

/// The calls in flight at once to one client.
pub const PER_CLIENT: usize = 4;

/// The offers being told at once, those that wait to be told again too.
pub const MOST_TOLD: usize = 256;

/// The clients remembered as not to be offered to: past it, one more is
/// not remembered. And the waits remembered: at it, nobody is told.
pub const MOST_REMEMBERED: usize = 256;

/// What came of a call that was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Said(nlm4_stats),
    /// Not executed.
    Rejected(String),
    /// No reply that says.
    Silent(String),
}

/// What reaches a client's lock manager: `super::reach::Network`, or a
/// stand-in in tests.
#[async_trait]
pub trait Lockd: Send + Sync {
    /// `target`'s lock manager, connected to before `deadline`; on `Err`
    /// no byte of a call was sent.
    async fn lock_manager(
        &self,
        target: Target,
        deadline: Instant,
    ) -> Result<Box<dyn Reached>, CallError>;
}

/// A client's lock manager, connected to.
#[async_trait]
pub trait Reached: Send {
    /// GRANTED with `args` encoded, answered before `deadline`.
    async fn granted(self: Box<Self>, args: &[u8], deadline: Instant) -> Answer;
}

/// What one attempt to tell an offer came to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Attempt {
    /// The offer is no more: no call was made.
    Gone,
    /// No call was made, for a reason that is not the client's: what is
    /// said of it.
    NotTold(&'static str),
    /// No call was made: the books froze meanwhile.
    Frozen,
    /// No call was made, for want of something of this host's.
    NotSent,
    NotReached(String),
    Answered(Answer),
}

/// What follows an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The books are told, and it is over.
    Tell(Holds),
    /// The client is left out for so long, then the books are told `No`.
    Refused(Duration),
    Again(Duration),
    /// Over, the offer as it is.
    Leave,
}

/// How many calls of an offer went unanswered, and how many were answered
/// "grace period".
#[derive(Clone, Copy, Debug, Default)]
struct Tried {
    unanswered: usize,
    grace: usize,
}

/// What follows `attempt`, after `tried` before it: the module's table.
fn after(attempt: &Attempt, tried: Tried) -> Next {
    // The rule under the table: once unanswered, never `No`.
    let no = |next: Next| {
        if tried.unanswered == 0 {
            next
        } else {
            Next::Leave
        }
    };
    match attempt {
        Attempt::Gone => Next::Leave,
        Attempt::Frozen => Next::Again(LOOK),
        Attempt::NotTold(_) | Attempt::NotSent => no(Next::Tell(Holds::No)),
        Attempt::NotReached(_) | Attempt::Answered(Answer::Rejected(_)) => {
            no(Next::Refused(UNREACHED_FOR))
        }
        Attempt::Answered(Answer::Said(nlm4_stats::NLM4_DENIED)) => no(Next::Refused(NOT_MINE_FOR)),
        Attempt::Answered(Answer::Said(nlm4_stats::NLM4_DENIED_GRACE_PERIOD)) => {
            if tried.grace < GRACE_TRIES {
                Next::Again(GRACE_WAIT)
            } else {
                no(Next::Tell(Holds::No))
            }
        }
        Attempt::Answered(Answer::Said(_)) => Next::Tell(Holds::Yes),
        Attempt::Answered(Answer::Silent(_)) => UNANSWERED_WAITS
            .get(tried.unanswered)
            .map_or(Next::Leave, |wait| Next::Again(*wait)),
    }
}

/// One of the offers being told, until dropped.
struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

type Told = (Offered, Counted);

/// NLM's [`Offers`]: the module's doc. Given to the books when they are
/// made; [`Granter::run`] then tells the offers.
pub struct Granter {
    /// This host's name, GRANTED's `caller_name`.
    host_name: Vec<u8>,
    metrics: Arc<Metrics>,
    to_tell: UnboundedSender<Told>,
    /// Taken by [`Granter::run`].
    queue: Mutex<Option<UnboundedReceiver<Told>>>,
    /// The books while the offers are being told; none before and after.
    books: Mutex<Weak<Books>>,
    being_told: Arc<AtomicUsize>,
    /// Until when each client is not offered to.
    left_out: Mutex<HashMap<ClientName, Instant>>,
    /// The offers given back whose clients may still wait, until when.
    may_wait: Mutex<Vec<(Offered, Instant)>>,
    places: Arc<Semaphore>,
    /// The places of each client with a call, or one that waits.
    of_client: Mutex<HashMap<ClientName, Arc<Semaphore>>>,
    next_cookie: AtomicU32,
    window: Window,
}

fn unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Offers for Granter {
    fn can_tell(&self, client: &ClientName) -> bool {
        let Some(books) = unpoisoned(&self.books).upgrade() else {
            return false;
        };
        self.being_told.load(Ordering::SeqCst) < MOST_TOLD
            && !self.is_left_out(client)
            && !shares_its_address(&books, client)
            && self.may_wait_now().len() < MOST_REMEMBERED
    }

    fn mistakable(&self, key: &LockKey, owner: &Owner, range: Range, waiting: &[&Owner]) -> bool {
        let mistakable = self.one_call_wakes(key, owner, range, waiting);
        if mistakable {
            self.metrics.nlm_grants.add("guarded");
        }
        mistakable
    }

    fn waits(&self, key: &LockKey, range: Range, owner: &Owner, told: &[&Owner]) -> Wait {
        let behind = self.one_call_wakes(key, owner, range, told);
        let (wait, counted) = self.window.waits(key, range, owner, behind);
        if let Some(kind) = counted {
            self.metrics.nlm_grants.add(kind);
        }
        wait
    }

    fn lapsed(&self) {
        self.metrics.nlm_grants.add("lapsed");
    }

    fn waits_no_more(&self, key: &LockKey, range: Range, owner: &Owner) {
        self.window.waits_no_more(key, range, owner);
    }

    fn offered(&self, offer: &Offered) {
        self.metrics.nlm_grants.add("offers");
        self.being_told.fetch_add(1, Ordering::SeqCst);
        let counted = Counted(Arc::clone(&self.being_told));
        // Refused only once nothing tells them: it goes with the server.
        let _stopping = self.to_tell.send((offer.clone(), counted));
    }
}

/// Whether another client in `books` has `client`'s address (the module's
/// doc, "Who is not told"); so too one with no address.
fn shares_its_address(books: &Books, client: &ClientName) -> bool {
    let Some(address) = edge::address_of(client) else {
        return true;
    };
    books.any_client(|other| other != client && edge::address_of(other) == Some(address))
}

/// Ends the telling when the task that tells ends, however it does.
struct Telling<'a>(&'a Granter);

impl Drop for Telling<'_> {
    fn drop(&mut self) {
        *unpoisoned(&self.0.books) = Weak::new();
    }
}

impl Granter {
    /// Whether one GRANTED for `range` on `key` could wake both `owner`'s
    /// wait and that of one of `waiting`, or one the books do not have.
    fn one_call_wakes(
        &self,
        key: &LockKey,
        owner: &Owner,
        range: Range,
        waiting: &[&Owner],
    ) -> bool {
        let may_take = |other: &Owner| {
            other.client() != owner.client() && edge::svid(other) == edge::svid(owner)
        };
        let gone =
            |offer: &Offered| offer.key == *key && offer.range == range && may_take(&offer.owner);
        waiting.iter().any(|other| may_take(other))
            || self.may_wait_now().iter().any(|(offer, _)| gone(offer))
    }

    pub fn new(host_name: Vec<u8>, metrics: Arc<Metrics>) -> Self {
        let (to_tell, queue) = unbounded_channel();
        Self {
            host_name,
            metrics,
            to_tell,
            queue: Mutex::new(Some(queue)),
            books: Mutex::new(Weak::new()),
            being_told: Arc::default(),
            left_out: Mutex::default(),
            may_wait: Mutex::default(),
            places: Arc::new(Semaphore::new(AT_ONCE)),
            of_client: Mutex::default(),
            next_cookie: AtomicU32::new(1),
            window: Window::default(),
        }
    }

    /// Tells `books`' offers through `lockd`, from `begin` until dropped,
    /// and every call in flight with it. Once: a second returns at once.
    pub async fn run(self: Arc<Self>, books: Arc<Books>, lockd: Arc<dyn Lockd>, begin: Instant) {
        let Some(mut queue) = unpoisoned(&self.queue).take() else {
            return;
        };
        sleep_until(begin).await;
        *unpoisoned(&self.books) = Arc::downgrade(&books);
        let _telling = Telling(&self);
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some((offer, counted)) = queue.recv() => {
                    let (granter, books, lockd) =
                        (Arc::clone(&self), Arc::clone(&books), Arc::clone(&lockd));
                    tasks.spawn(async move {
                        let _counted = counted;
                        granter.tell(&books, lockd.as_ref(), &offer).await;
                    });
                }
                Some(_ended) = tasks.join_next() => {}
                else => return,
            }
        }
    }

    /// `offer` told, as often as it takes (the module's doc).
    async fn tell(&self, books: &Arc<Books>, lockd: &dyn Lockd, offer: &Offered) {
        let client = offer.owner.client();
        let call = self.call_of(offer);
        let mut tried = Tried::default();
        loop {
            books.unfrozen().thawed().await;
            let attempt = match &call {
                Some((target, args)) => {
                    let first = tried.unanswered == 0;
                    self.attempt(books, lockd, offer, (*target, args), first)
                        .await
                }
                None => Attempt::NotTold("no call can be made of it"),
            };
            self.count(&attempt);
            if matches!(attempt, Attempt::Answered(Answer::Silent(_))) {
                self.leave_out(client, SILENT_FOR, &attempt);
            }
            let holds = match after(&attempt, tried) {
                Next::Leave => return,
                Next::Again(wait) => {
                    match attempt {
                        Attempt::Answered(Answer::Silent(_)) => tried.unanswered += 1,
                        Attempt::Frozen => {}
                        _ => tried.grace += 1,
                    }
                    sleep(wait).await;
                    continue;
                }
                Next::Refused(how_long) => {
                    // Before the books are told: they go through the queue
                    // at once, and ask whether this client can be told. Not
                    // when the offer went meanwhile, to its own LOCK say:
                    // that is no refusal.
                    if !books.client_holds(&offer.key, offer.id, Holds::Maybe).await {
                        return;
                    }
                    self.leave_out(client, how_long, &attempt);
                    Holds::No
                }
                Next::Tell(holds) => holds,
            };
            // Before the books go through the queue, as `leave_out`.
            let denied = Attempt::Answered(Answer::Said(nlm4_stats::NLM4_DENIED));
            if holds == Holds::No && attempt != denied {
                let until = Instant::now() + ASKS_WITHIN;
                self.may_wait_now().push((offer.clone(), until));
            }
            books.client_holds(&offer.key, offer.id, holds).await;
            return;
        }
    }

    /// One attempt to tell `offer`; `first` when none of its calls was
    /// left unanswered.
    async fn attempt(
        &self,
        books: &Arc<Books>,
        lockd: &dyn Lockd,
        offer: &Offered,
        (target, args): (Target, &[u8]),
        first: bool,
    ) -> Attempt {
        let client = offer.owner.client();
        let deadline = Instant::now() + REACH_WITHIN;
        let Ok(Some(_place)) = timeout_at(deadline, self.place(client)).await else {
            return Attempt::NotTold("no place for its call");
        };
        // Left out by another of its offers while this one waited.
        if first && self.is_left_out(client) {
            return Attempt::NotTold("its client is left out");
        }
        let reached = match timeout_at(deadline, lockd.lock_manager(target, deadline)).await {
            Ok(Ok(reached)) => reached,
            Ok(Err(CallError::Own(_))) => return Attempt::NotSent,
            Ok(Err(why)) => return Attempt::NotReached(why.to_string()),
            Err(_) => return Attempt::NotReached("no connection in time".into()),
        };
        if shares_its_address(books, client) {
            return Attempt::NotTold("another client has its address");
        }
        if !books.client_holds(&offer.key, offer.id, Holds::Maybe).await {
            return Attempt::Gone;
        }
        if !self.window.telling(offer) {
            return Attempt::NotTold("too many were told lately");
        }
        let mistakable = books.mistakable(offer).await;
        // The last thing asked: nothing is waited for until the call is
        // written.
        let frozen = books.frozen();
        if first && (mistakable || frozen) {
            self.window.not_told(offer);
        }
        if mistakable {
            return Attempt::NotTold("another client waits under the same svid");
        }
        if frozen {
            return Attempt::Frozen;
        }
        let deadline = Instant::now() + ANSWER_WITHIN;
        let answer = timeout_at(deadline, reached.granted(args, deadline)).await;
        Attempt::Answered(answer.unwrap_or_else(|_| Answer::Silent("no reply in time".into())))
    }

    /// A place for a call to `client`: one of its own first, so that a
    /// client with many offers waits behind itself and holds no other's.
    async fn place(
        &self,
        client: &ClientName,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let own = {
            let mut of_client = unpoisoned(&self.of_client);
            of_client.retain(|_, places| Arc::strong_count(places) > 1);
            let new = || Arc::new(Semaphore::new(PER_CLIENT));
            Arc::clone(of_client.entry(client.clone()).or_insert_with(new))
        };
        let own = own.acquire_owned().await.ok()?;
        let place = Arc::clone(&self.places).acquire_owned().await.ok()?;
        Some((own, place))
    }

    /// Whom `offer` is told to, and GRANTED's arguments; `None` for an
    /// owner or a ticket that is not NLM's.
    fn call_of(&self, offer: &Offered) -> Option<(Target, Vec<u8>)> {
        let (from, handle) = edge::from_ticket(&offer.ticket)?;
        let client = edge::address_of(offer.owner.client())?;
        let cookie = self.next_cookie.fetch_add(1, Ordering::Relaxed);
        let lock = edge::holder(&Conflict::Ours(
            offer.owner.clone(),
            offer.range,
            offer.mode,
        ));
        let args = nlm4_testargs {
            cookie: netobj(cookie.to_be_bytes().to_vec()),
            exclusive: lock.exclusive,
            alock: nlm4_lock {
                caller_name: lm_name(self.host_name.clone()),
                fh: netobj(handle),
                oh: lock.oh,
                svid: lock.svid,
                l_offset: lock.l_offset,
                l_len: lock.l_len,
            },
        };
        let args = NlmMessage::serialize_testargs(&args).ok()?;
        Some((Target { client, from }, args))
    }

    /// Those of `may_wait` whose time is not over.
    fn may_wait_now(&self) -> MutexGuard<'_, Vec<(Offered, Instant)>> {
        let mut may_wait = unpoisoned(&self.may_wait);
        may_wait.retain(|(_, until)| Instant::now() < *until);
        may_wait
    }

    fn is_left_out(&self, client: &ClientName) -> bool {
        unpoisoned(&self.left_out)
            .get(client)
            .is_some_and(|until| Instant::now() < *until)
    }

    /// `client` not offered to for `how_long` from now (or longer, if it
    /// is already), after `attempt`.
    fn leave_out(&self, client: &ClientName, how_long: Duration, attempt: &Attempt) {
        let now = Instant::now();
        let mut left_out = unpoisoned(&self.left_out);
        left_out.retain(|_, until| now < *until);
        if left_out.len() < MOST_REMEMBERED || left_out.contains_key(client) {
            let until = left_out.entry(client.clone()).or_insert(now);
            *until = (*until).max(now + how_long);
        }
        drop(left_out);
        info!(
            "{}: not told that a lock it waits for came free ({attempt:?}): for {} s its \
             waiting locks are granted when it asks again (every 30 s). The server must \
             reach the client's rpcbind (TCP 111) and lock manager, from the address the \
             client mounted",
            edge::shown(client),
            how_long.as_secs()
        );
    }

    fn count(&self, attempt: &Attempt) {
        use nlm4_stats::{NLM4_DENIED, NLM4_DENIED_GRACE_PERIOD, NLM4_GRANTED};
        self.metrics.nlm_grants.add(match attempt {
            Attempt::Gone => "taken_before_told",
            Attempt::NotTold(_) => "not_told",
            // Made again, and counted then.
            Attempt::Frozen => return,
            Attempt::NotSent => "not_sent",
            Attempt::NotReached(_) => "not_reached",
            Attempt::Answered(Answer::Said(NLM4_GRANTED)) => "granted",
            Attempt::Answered(Answer::Said(NLM4_DENIED)) => "denied",
            Attempt::Answered(Answer::Said(NLM4_DENIED_GRACE_PERIOD)) => "grace_period",
            Attempt::Answered(Answer::Said(_)) => "other_status",
            Attempt::Answered(Answer::Rejected(_)) => "rejected",
            Attempt::Answered(Answer::Silent(_)) => "no_reply",
        });
    }
}

#[cfg(test)]
mod tests;
