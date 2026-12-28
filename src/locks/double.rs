//! A test double that plays a foreign arbiter: what the arbiter in memory
//! never does, on request. It holds ranges for somebody outside this
//! server (answered `Holder::Foreign`), names no owner when asked to (as
//! CephFS), fails a chosen call with nothing changed (the trait's
//! contract), holds a call until the test lets it go, panics in one, loses
//! a lock by itself (told by `revoked()`), says its locks survive, and
//! asks to be asked again (`Wakeups::Poll`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use tokio::sync::{Notify, Semaphore};

use crate::fsal::locks::memory::MemoryArbiter;
use crate::fsal::locks::{
    Acquired, Answer, ArbiterError, Holder, LockArbiter, LockKey, Mode, OwnerToken, Range, Revoked,
    Survival, Wakeups,
};
use crate::test_waits::within;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Call {
    Test,
    Acquire,
    Release,
}

pub(super) struct Foreign {
    inner: MemoryArbiter,
    /// Locks of somebody outside this server.
    pub(super) outside: Mutex<Vec<(LockKey, Range, Mode)>>,
    /// Answer every conflict as foreign, naming no owner.
    pub(super) anonymous: AtomicBool,
    /// Calls to fail, in turn, with nothing changed.
    pub(super) fail: Mutex<Vec<Call>>,
    /// Calls to refuse for room, in turn, with nothing changed.
    pub(super) refuse: Mutex<Vec<Call>>,
    /// Calls to panic in.
    pub(super) panic_on: Mutex<Option<Call>>,
    /// When set, each call waits for a permit, after saying it came.
    pub(super) gated: AtomicBool,
    pub(super) gate: Semaphore,
    /// Waited for by [`Foreign::entered`] alone, which has a deadline.
    entered: Notify,
    pub(super) calls: AtomicUsize,
    pub(super) lost: Mutex<Vec<Revoked>>,
    pub(super) survival: Mutex<Survival>,
    pub(super) wakeups: Mutex<Wakeups>,
}

impl Foreign {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryArbiter::default(),
            outside: Mutex::default(),
            anonymous: AtomicBool::new(false),
            fail: Mutex::default(),
            refuse: Mutex::default(),
            panic_on: Mutex::default(),
            gated: AtomicBool::new(false),
            gate: Semaphore::new(0),
            entered: Notify::new(),
            calls: AtomicUsize::new(0),
            lost: Mutex::default(),
            survival: Mutex::new(Survival::Lost),
            wakeups: Mutex::new(Wakeups::OwnReleases),
        }
    }

    /// Returns once a call has come to a gated arbiter; fails the test
    /// when none does.
    pub(super) async fn entered(&self) {
        within("a call to the arbiter", self.entered.notified()).await;
    }

    /// Free `range` of `owner` without the books asking; told by
    /// `revoked()` when `tell`.
    pub(super) async fn lose(&self, key: &LockKey, owner: &OwnerToken, range: Range, tell: bool) {
        self.inner.release(key, owner, range).await.unwrap();
        if tell {
            self.lost.lock().unwrap().push(Revoked::Range {
                key: key.clone(),
                owner: owner.clone(),
                range,
            });
        }
    }

    /// Whether `owner` holds a lock of `mode` over `range` of `key`.
    pub(super) async fn holds(
        &self,
        key: &LockKey,
        owner: &OwnerToken,
        range: Range,
        mode: Mode,
    ) -> bool {
        let other = OwnerToken::new(b"the double's own probe");
        let probe = if mode == Mode::Shared {
            Mode::Exclusive
        } else {
            Mode::Shared
        };
        matches!(
            self.inner.test(key, &other, range, probe).await.unwrap(),
            Some(Holder::Ours { owner: o, range: r, mode: m }) if o == *owner && r.contains(range) && m == mode
        )
    }

    async fn enter(&self, call: Call) -> Answer<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.gated.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.gate.acquire().await.unwrap().forget();
        }
        if *self.panic_on.lock().unwrap() == Some(call) {
            panic!("the double panics in {call:?}");
        }
        let mut fail = self.fail.lock().unwrap();
        if let Some(at) = fail.iter().position(|c| *c == call) {
            fail.remove(at);
            return Err(ArbiterError::Failed(anyhow::anyhow!("{call:?} failed")));
        }
        let mut refuse = self.refuse.lock().unwrap();
        if let Some(at) = refuse.iter().position(|c| *c == call) {
            refuse.remove(at);
            return Err(ArbiterError::NoResources);
        }
        Ok(())
    }

    fn outside_in_way(&self, key: &LockKey, range: Range, mode: Mode) -> Option<Holder> {
        let outside = self.outside.lock().unwrap();
        outside
            .iter()
            .find(|(k, r, m)| k == key && r.overlaps(range) && m.conflicts(mode))
            .map(|&(_, range, mode)| Holder::Foreign { range, mode })
    }

    fn as_seen(&self, holder: Holder) -> Holder {
        if self.anonymous.load(Ordering::SeqCst) {
            Holder::Foreign {
                range: holder.range(),
                mode: holder.mode(),
            }
        } else {
            holder
        }
    }
}

#[async_trait]
impl LockArbiter for Foreign {
    async fn test(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
    ) -> Answer<Option<Holder>> {
        self.enter(Call::Test).await?;
        if let Some(holder) = self.outside_in_way(key, range, mode) {
            return Ok(Some(holder));
        }
        Ok(self
            .inner
            .test(key, who, range, mode)
            .await?
            .map(|h| self.as_seen(h)))
    }

    async fn acquire(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
        reclaim: bool,
    ) -> Answer<Acquired> {
        self.enter(Call::Acquire).await?;
        if let Some(holder) = self.outside_in_way(key, range, mode) {
            return Ok(Acquired::Conflict(holder));
        }
        Ok(
            match self.inner.acquire(key, who, range, mode, reclaim).await? {
                Acquired::Conflict(holder) => Acquired::Conflict(self.as_seen(holder)),
                granted => granted,
            },
        )
    }

    async fn release(&self, key: &LockKey, who: &OwnerToken, range: Range) -> Answer<()> {
        self.enter(Call::Release).await?;
        self.inner.release(key, who, range).await
    }

    fn revoked(&self) -> Vec<Revoked> {
        std::mem::take(&mut *self.lost.lock().unwrap())
    }

    fn wakeups(&self) -> Wakeups {
        *self.wakeups.lock().unwrap()
    }

    fn survives(&self) -> Survival {
        *self.survival.lock().unwrap()
    }
}
