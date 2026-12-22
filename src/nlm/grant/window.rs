//! A LOCK that comes just after a GRANTED which may have woken it.
//!
//! A Linux client queues its wait before it sends the LOCK
//! (fs/lockd/clntproc.c, `nlmclnt_lock`, v7.0), and a GRANTED wakes every
//! wait of its kernel for that file, range and `svid`, in whatever
//! container (`super`, "Who is not told"). So a wait whose LOCK was still
//! on its way when another client was told may be marked granted. Answered
//! BLOCKED, that LOCK is then taken for granted without another ask
//! (`nlmclnt_lock`: `b_status`), and two hold the lock. The server cannot
//! see whether the two share a kernel.
//!
//! [`Window::waits`] decides, in one place, what a LOCK about to be queued
//! is. It is made an *asking* waiter (`crate::locks::offers`, "Two kinds of
//! waiter") when another client was told under its file, range and `svid`
//! within [`WOKEN_WITHIN`] (counted `crossed`), or when
//! another that waits there under them is one to be told (`queued_behind`).
//! It is never answered BLOCKED then or later: every other status goes
//! before `b_status`. It is answered "grace period", on which
//! `nlmclnt_call` asks again every 5 s by itself and the application waits
//! on. That is remembered longer than its place in the queue, until it is
//! granted, cancelled, or not asked for [`WAITER_EXPIRY`].
//!
//! What stays open: a LOCK more than [`WOKEN_WITHIN`] behind its wait; a
//! server started again, which remembers none of this; and a LOCK that
//! ends in an RPC error or a signal before its first reply, which
//! `nlmclnt_lock` judges by `b_status` whatever the server says.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

use super::{edge, unpoisoned};
use crate::fsal::locks::{LockKey, Range};
use crate::locks::offers::{Offered, Wait};
use crate::locks::{ClientName, Owner, WAITER_EXPIRY};

/// How far a LOCK can be behind a GRANTED that woke its wait: the GRANTED
/// read by the client until its call is given up on
/// ([`super::ANSWER_WITHIN`], 5 s), the LOCK sent again after lockd's
/// timeout (10 s, fs/lockd/host.c, `nlm_bind_host`: `nlm_timeout`), and the
/// probe of a client new to the server before its LOCK is decided (5 s,
/// `crate::nlm::reach::PROBE_WITHIN`).
pub const WOKEN_WITHIN: Duration = Duration::from_secs(20);

/// The file, range and `svid` told lately, at once: past it nobody is told.
pub const MOST_TOLD_LATELY: usize = 16_384;

/// The LOCKs kept from being answered BLOCKED at once: one more is answered
/// "no locks available".
pub const MOST_ASKING: usize = 1024;

/// What a GRANTED is matched by.
type Matched = (LockKey, Range, Option<i32>);

/// Whether a client told `at` counts still.
fn lately(at: Instant, now: Instant) -> bool {
    now < at + WOKEN_WITHIN
}

/// Whether a LOCK last `asked` then is still waited with.
fn waits_still(asked: Instant, now: Instant) -> bool {
    now < asked + WAITER_EXPIRY
}

fn matched(offer: &Offered) -> Matched {
    (offer.key.clone(), offer.range, edge::svid(&offer.owner))
}

#[derive(Default)]
struct Seen {
    /// The clients told under each, and when last.
    told: HashMap<Matched, HashMap<ClientName, Instant>>,
    /// The LOCKs never to be answered BLOCKED, and when last asked.
    asking: HashMap<(LockKey, Range, Owner), Instant>,
}

#[derive(Default)]
pub struct Window(Mutex<Seen>);

impl Window {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        unpoisoned(&self.0)
    }

    /// `offer`'s client is about to be told: noted before the books are
    /// asked who else waits, so that a LOCK is either seen waiting there or
    /// finds this. `false`: no room, and it must not be told.
    pub fn telling(&self, offer: &Offered) -> bool {
        let now = Instant::now();
        let told = &mut self.seen().told;
        if told.len() >= MOST_TOLD_LATELY {
            told.retain(|_, clients| clients.values().any(|at| lately(*at, now)));
        }
        let matched = matched(offer);
        if told.len() >= MOST_TOLD_LATELY && !told.contains_key(&matched) {
            return false;
        }
        let clients = told.entry(matched).or_default();
        clients.retain(|_, at| lately(*at, now));
        clients.insert(offer.owner.client().clone(), now);
        true
    }

    /// `offer`'s client was not told after all, nor before.
    pub fn not_told(&self, offer: &Offered) {
        let matched = matched(offer);
        if let Some(clients) = self.seen().told.get_mut(&matched) {
            clients.remove(offer.owner.client());
        }
    }

    /// What a LOCK of `owner` for `range` on `key`, about to be queued, is
    /// to be; and what is counted of it (`nlm_grants`). `behind`: another
    /// to be told under the same waits there.
    pub fn waits(
        &self,
        key: &LockKey,
        range: Range,
        owner: &Owner,
        behind: bool,
    ) -> (Wait, Option<&'static str>) {
        let now = Instant::now();
        let mut seen = self.seen();
        let this = (key.clone(), range, owner.clone());
        if let Some(asked) = seen.asking.get_mut(&this)
            && waits_still(std::mem::replace(asked, now), now)
        {
            return (Wait::Asking, None);
        }
        let told = seen.told.get(&(key.clone(), range, edge::svid(owner)));
        let crossed = told
            .into_iter()
            .flatten()
            .any(|(client, at)| client != owner.client() && lately(*at, now));
        let counted = match (crossed, behind) {
            (true, _) => "crossed",
            (_, true) => "queued_behind",
            _ => return (Wait::Told, None),
        };
        seen.asking.retain(|_, asked| waits_still(*asked, now));
        if seen.asking.len() >= MOST_ASKING {
            return (Wait::NoRoom, Some("asking_no_room"));
        }
        seen.asking.insert(this, now);
        (Wait::Asking, Some(counted))
    }

    /// That LOCK was granted or given up.
    pub fn waits_no_more(&self, key: &LockKey, range: Range, owner: &Owner) {
        let asking = &mut self.seen().asking;
        if !asking.is_empty() {
            asking.remove(&(key.clone(), range, owner.clone()));
        }
    }
}
