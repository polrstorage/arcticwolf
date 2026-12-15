//! The arbiter of a server whose locks nobody else holds: the local
//! backend's, one for the whole process, so that one file reached through
//! two exports is one object to lock ([`super::LockKey`] says it is).
//!
//! It keeps each object's ranges by the trait's POSIX rules, as Linux's
//! `posix_lock_inode` (fs/locks.c) does for one inode: one list, sorted
//! by first byte, where an owner's ranges never overlap and never touch
//! where they are of one mode (the form the model test holds it to).
//!
//! Every call answers at once and holds its mutex for no `await`. It
//! fails only for its bound ([`MOST_RANGES`]), on a call that would add
//! a range: an unlock that splits nothing always goes through, as the
//! whole-file unlock a client sends when a process closes or dies does.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;

use super::{
    Acquired, Answer, ArbiterError, Holder, LockArbiter, LockKey, Mode, OwnerToken, Range, Revoked,
    Survival, Wakeups,
};

/// The most ranges the arbiter holds, for every object and owner
/// together. A range costs its [`Entry`] (40 bytes on a 64-bit target)
/// and a share of its object's list and map entry; the owner's token is
/// shared with the books. Nothing can fill it before a front end serves
/// locks; the books' bounds, which come with them, are what keep a
/// client from coming near it.
pub const MOST_RANGES: usize = 1 << 16;

/// What one range costs the arbiter: its entry (40 bytes on a 64-bit
/// target, `a_range_costs_what_the_bound_says`).
pub const ENTRY_BYTES: usize = std::mem::size_of::<Entry>();

/// The arbiter in memory. See the module's doc.
pub struct MemoryArbiter {
    state: Mutex<State>,
    most: usize,
}

#[derive(Default)]
struct State {
    /// Each object's ranges, sorted by first byte; no object with none.
    objects: HashMap<LockKey, Vec<Entry>>,
    /// The ranges of every object together.
    ranges: usize,
}

/// A lock it holds, as its tests see it.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    key: LockKey,
    owner: OwnerToken,
    range: Range,
    mode: Mode,
}

/// One owner's lock of one range of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    owner: OwnerToken,
    range: Range,
    mode: Mode,
}

impl Default for MemoryArbiter {
    fn default() -> Self {
        Self::bounded(MOST_RANGES)
    }
}

impl MemoryArbiter {
    /// An arbiter that holds at most `most` ranges.
    pub fn bounded(most: usize) -> Self {
        Self {
            state: Mutex::default(),
            most,
        }
    }

    /// How many ranges it holds now.
    pub fn ranges(&self) -> usize {
        self.state().ranges
    }

    /// Every lock it holds, for its tests: no call of the trait lists
    /// locks (a backend that keeps them cannot, `Survival::Kept`).
    #[cfg(test)]
    fn held(&self) -> Vec<Held> {
        let state = self.state();
        state
            .objects
            .iter()
            .flat_map(|(key, entries)| {
                entries.iter().map(|entry| Held {
                    key: key.clone(),
                    owner: entry.owner.clone(),
                    range: entry.range,
                    mode: entry.mode,
                })
            })
            .collect()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make `key`'s ranges `after`, where they were `before` ranges, if
    /// the bound allows: never refused when they do not grow.
    fn replace(
        &self,
        state: &mut State,
        key: &LockKey,
        before: usize,
        after: Vec<Entry>,
    ) -> Answer<()> {
        let total = state.ranges - before + after.len();
        if before < after.len() && total > self.most {
            return Err(ArbiterError::NoResources);
        }
        state.ranges = total;
        if after.is_empty() {
            state.objects.remove(key);
        } else {
            state.objects.insert(key.clone(), after);
        }
        Ok(())
    }
}

/// The first lock of `entries`, by its first byte, that is in the way of
/// `who` locking `range` in `mode`.
fn in_the_way(entries: &[Entry], who: &OwnerToken, range: Range, mode: Mode) -> Option<Holder> {
    entries
        .iter()
        .find(|entry| {
            entry.owner != *who && entry.range.overlaps(range) && entry.mode.conflicts(mode)
        })
        .map(|entry| Holder::Ours {
            owner: entry.owner.clone(),
            range: entry.range,
            mode: entry.mode,
        })
}

/// `entries` once `who` holds `range` in `mode` (`Some`) or none of it
/// (`None`). Relies on the module's form: a range of the owner's that
/// touched none of its others of its mode cannot come to by a merge.
fn with(entries: &[Entry], who: &OwnerToken, range: Range, mode: Option<Mode>) -> Vec<Entry> {
    let mut after = Vec::with_capacity(entries.len() + 2);
    let mut merged = range;
    for entry in entries {
        if entry.owner != *who {
            after.push(entry.clone());
            continue;
        }
        if mode == Some(entry.mode)
            && let Some(union) = merged.union(entry.range)
        {
            merged = union;
            continue;
        }
        let (before, beyond) = entry.range.minus(range);
        for part in [before, beyond].into_iter().flatten() {
            after.push(Entry {
                range: part,
                ..entry.clone()
            });
        }
    }
    if let Some(mode) = mode {
        after.push(Entry {
            owner: who.clone(),
            range: merged,
            mode,
        });
    }
    after.sort_by_key(|entry| (entry.range.start(), entry.range.end()));
    after
}

#[async_trait]
impl LockArbiter for MemoryArbiter {
    async fn test(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
    ) -> Answer<Option<Holder>> {
        let state = self.state();
        let entries = state.objects.get(key).map_or(&[][..], Vec::as_slice);
        Ok(in_the_way(entries, who, range, mode))
    }

    /// `reclaim` changes nothing here: its locks are [`Survival::Lost`],
    /// so a reclaim is a lock like any other, which the books ask only
    /// in the grace period.
    async fn acquire(
        &self,
        key: &LockKey,
        who: &OwnerToken,
        range: Range,
        mode: Mode,
        _reclaim: bool,
    ) -> Answer<Acquired> {
        let mut state = self.state();
        let entries = state.objects.get(key).map_or(&[][..], Vec::as_slice);
        if let Some(holder) = in_the_way(entries, who, range, mode) {
            return Ok(Acquired::Conflict(holder));
        }
        let (before, after) = (entries.len(), with(entries, who, range, Some(mode)));
        self.replace(&mut state, key, before, after)?;
        Ok(Acquired::Granted)
    }

    async fn release(&self, key: &LockKey, who: &OwnerToken, range: Range) -> Answer<()> {
        let mut state = self.state();
        let Some(entries) = state.objects.get(key) else {
            return Ok(());
        };
        let (before, after) = (entries.len(), with(entries, who, range, None));
        self.replace(&mut state, key, before, after)
    }

    /// Nothing: nobody but the books frees what it holds.
    fn revoked(&self) -> Vec<Revoked> {
        Vec::new()
    }

    fn wakeups(&self) -> Wakeups {
        Wakeups::OwnReleases
    }

    fn survives(&self) -> Survival {
        Survival::Lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn range(start: u64, end: u64) -> Range {
        Range::new(start, end).unwrap()
    }

    fn owner(n: u8) -> OwnerToken {
        OwnerToken::new(&[n])
    }

    fn key(n: u8) -> LockKey {
        LockKey::new("test", &[n])
    }

    /// What `arbiter` holds of `key`, as (owner, first byte, last byte,
    /// mode), in its order.
    async fn of(arbiter: &MemoryArbiter, key: &LockKey) -> Vec<(u8, u64, u64, Mode)> {
        let mut held: Vec<_> = arbiter
            .held()
            .into_iter()
            .filter(|held| held.key == *key)
            .map(|held| {
                (
                    held.owner.as_bytes()[0],
                    held.range.start(),
                    held.range.end(),
                    held.mode,
                )
            })
            .collect();
        held.sort_by_key(|&(owner, start, end, _)| (start, end, owner));
        held
    }

    use Mode::{Exclusive as X, Shared as S};

    /// `who` locks `first..=last` of `key` in `mode`.
    async fn lock(
        arbiter: &MemoryArbiter,
        key: &LockKey,
        who: &OwnerToken,
        (first, last): (u64, u64),
        mode: Mode,
    ) -> Answer<Acquired> {
        arbiter
            .acquire(key, who, range(first, last), mode, false)
            .await
    }

    /// `who` unlocks `first..=last` of `key`.
    async fn unlock(
        arbiter: &MemoryArbiter,
        key: &LockKey,
        who: &OwnerToken,
        (first, last): (u64, u64),
    ) -> Answer<()> {
        arbiter.release(key, who, range(first, last)).await
    }

    const ALL: (u64, u64) = (0, u64::MAX);

    /// A lock of another mode inside an owner's own lock splits it in
    /// three, with every byte of the outer lock kept on its side.
    #[tokio::test]
    async fn an_owners_lock_of_another_mode_splits_its_own_with_no_byte_lost() {
        let (arbiter, k, a) = (MemoryArbiter::default(), key(0), owner(1));
        lock(&arbiter, &k, &a, (10, 19), S).await.unwrap();
        lock(&arbiter, &k, &a, (12, 15), X).await.unwrap();
        assert_eq!(
            of(&arbiter, &k).await,
            [(1, 10, 11, S), (1, 12, 15, X), (1, 16, 19, S)]
        );
        unlock(&arbiter, &k, &a, (10, 10)).await.unwrap();
        unlock(&arbiter, &k, &a, (19, 19)).await.unwrap();
        assert_eq!(
            of(&arbiter, &k).await,
            [(1, 11, 11, S), (1, 12, 15, X), (1, 16, 18, S)]
        );
        assert_eq!(arbiter.ranges(), 3);
    }

    /// An owner's locks of one mode that overlap or touch become one;
    /// across a byte of another owner's they do not.
    #[tokio::test]
    async fn an_owners_locks_merge_and_never_across_another_owners() {
        let arbiter = MemoryArbiter::default();
        let (k, a, b) = (key(0), owner(1), owner(2));
        lock(&arbiter, &k, &a, (0, 4), S).await.unwrap();
        lock(&arbiter, &k, &b, (5, 5), S).await.unwrap();
        lock(&arbiter, &k, &a, (6, 9), S).await.unwrap();
        assert_eq!(
            of(&arbiter, &k).await,
            [(1, 0, 4, S), (2, 5, 5, S), (1, 6, 9, S)]
        );
        lock(&arbiter, &k, &a, (5, 5), S).await.unwrap();
        assert_eq!(of(&arbiter, &k).await, [(1, 0, 9, S), (2, 5, 5, S)]);
        lock(&arbiter, &k, &a, (10, u64::MAX), S).await.unwrap();
        assert_eq!(of(&arbiter, &k).await, [(1, 0, u64::MAX, S), (2, 5, 5, S)]);
    }

    /// An exclusive lock is refused over another owner's shared one and a
    /// shared lock over another's exclusive one; shared over shared is
    /// granted. The holder named is the lock in the way.
    #[tokio::test]
    async fn an_exclusive_lock_and_another_owners_lock_never_share_a_byte() {
        let arbiter = MemoryArbiter::default();
        let (k, a, b) = (key(0), owner(1), owner(2));
        lock(&arbiter, &k, &a, (0, 9), S).await.unwrap();
        let in_the_way = Holder::Ours {
            owner: a.clone(),
            range: range(0, 9),
            mode: S,
        };
        assert_eq!(
            lock(&arbiter, &k, &b, (9, 20), X).await.unwrap(),
            Acquired::Conflict(in_the_way.clone())
        );
        let tested = arbiter.test(&k, &b, range(9, 9), X).await.unwrap();
        assert_eq!(tested, Some(in_the_way));
        assert_eq!(
            lock(&arbiter, &k, &b, (9, 20), S).await.unwrap(),
            Acquired::Granted
        );
        lock(&arbiter, &k, &a, (30, 30), X).await.unwrap();
        assert!(matches!(
            lock(&arbiter, &k, &b, (30, 40), S).await.unwrap(),
            Acquired::Conflict(Holder::Ours { range: r, .. }) if r == range(30, 30)
        ));
        let tested = arbiter.test(&k, &a, range(0, 100), X).await.unwrap();
        assert_eq!(tested.map(|holder| holder.range()), Some(range(9, 20)));
        let elsewhere = arbiter.test(&key(1), &b, Range::WHOLE, X).await;
        assert_eq!(elsewhere.unwrap(), None);
    }

    /// Unlocking what is not held, of an object with no lock or of
    /// another owner's range, succeeds and changes nothing.
    #[tokio::test]
    async fn unlocking_what_is_not_held_succeeds_and_changes_nothing() {
        let arbiter = MemoryArbiter::default();
        let (k, a, b) = (key(0), owner(1), owner(2));
        unlock(&arbiter, &k, &a, ALL).await.unwrap();
        lock(&arbiter, &k, &a, (0, 9), X).await.unwrap();
        unlock(&arbiter, &k, &b, ALL).await.unwrap();
        unlock(&arbiter, &k, &a, (10, 20)).await.unwrap();
        assert_eq!(of(&arbiter, &k).await, [(1, 0, 9, X)]);
        unlock(&arbiter, &k, &a, ALL).await.unwrap();
        assert_eq!(arbiter.ranges(), 0);
        assert_eq!(arbiter.held(), vec![]);
    }

    /// Over its bound a lock is refused, and an unlock that would split
    /// one, with nothing changed; an unlock that splits nothing, and a
    /// lock that adds no range, still go through.
    #[tokio::test]
    async fn over_its_bound_it_refuses_what_adds_a_range_and_nothing_else() {
        let arbiter = MemoryArbiter::bounded(2);
        let (k, a, b) = (key(0), owner(1), owner(2));
        lock(&arbiter, &k, &a, (0, 9), X).await.unwrap();
        lock(&arbiter, &key(1), &b, (0, 9), X).await.unwrap();
        assert!(matches!(
            lock(&arbiter, &k, &b, (20, 29), X).await,
            Err(ArbiterError::NoResources)
        ));
        assert!(matches!(
            unlock(&arbiter, &k, &a, (4, 4)).await,
            Err(ArbiterError::NoResources)
        ));
        assert_eq!(of(&arbiter, &k).await, [(1, 0, 9, X)]);
        assert_eq!(
            lock(&arbiter, &k, &a, (10, 19), X).await.unwrap(),
            Acquired::Granted
        );
        unlock(&arbiter, &k, &a, (0, 4)).await.unwrap();
        assert_eq!(of(&arbiter, &k).await, [(1, 5, 19, X)]);
        unlock(&arbiter, &k, &a, ALL).await.unwrap();
        assert_eq!(arbiter.ranges(), 1);
        assert_eq!(
            lock(&arbiter, &k, &b, (20, 29), X).await.unwrap(),
            Acquired::Granted
        );
    }

    /// A range costs the 40 bytes [`MOST_RANGES`] says, on the 64-bit
    /// targets the server is built for.
    #[test]
    fn a_range_costs_what_the_bound_says() {
        assert_eq!(std::mem::size_of::<Entry>(), 40);
    }

    /// The object a handle names shows its key and not its arbiter.
    #[test]
    fn a_lock_object_shows_its_key() {
        let object = super::super::LockObject {
            key: key(1),
            arbiter: std::sync::Arc::new(MemoryArbiter::default()),
        };
        let shown = format!("{object:?}");
        assert_eq!(shown, "LockObject { key: LockKey(047465737401), .. }");
    }

    /// It says what it is: nothing lost by itself, nothing freed but by
    /// the books, nothing kept across a restart.
    #[test]
    fn it_frees_only_what_the_books_free_and_keeps_nothing_across_a_restart() {
        let arbiter = MemoryArbiter::default();
        assert_eq!(arbiter.revoked(), vec![]);
        assert_eq!(arbiter.wakeups(), Wakeups::OwnReleases);
        assert_eq!(arbiter.survives(), Survival::Lost);
    }

    // ===== The model test =====

    /// A random number generator from a seed (splitmix64), so that each
    /// run of the model test makes the same calls.
    struct Seeded(u64);

    impl Seeded {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The bytes of a file as the model sees them: cells, each a range
    /// whose bytes are always locked alike, because every range a call
    /// names begins and ends on cells' edges. Twelve single bytes at the
    /// start, then everything up to the last three bytes, then each of
    /// those: splits and merges at both ends of the offsets.
    fn cells() -> Vec<Range> {
        let mut cells: Vec<Range> = (0..12).map(|at| range(at, at)).collect();
        cells.push(range(12, u64::MAX - 2));
        cells.extend((u64::MAX - 1..=u64::MAX).map(|at| range(at, at)));
        cells
    }

    /// Who holds each cell of one object, and how: an owner per byte,
    /// several where the locks are shared.
    type Cells = Vec<BTreeMap<u8, Mode>>;

    /// The cells `range` covers; it begins and ends on edges.
    fn covered(cells: &[Range], range: Range) -> std::ops::Range<usize> {
        let first = cells.iter().position(|c| c.start() == range.start());
        let first = first.unwrap();
        let last = cells.iter().position(|c| c.end() == range.end()).unwrap();
        first..last + 1
    }

    /// Who the model says is in the way of `who` locking `range` in
    /// `mode`: every (owner, mode) of another owner that conflicts.
    fn model_in_the_way(
        model: &Cells,
        cells: &[Range],
        who: u8,
        range: Range,
        mode: Mode,
    ) -> Vec<(u8, Mode)> {
        model[covered(cells, range)]
            .iter()
            .flat_map(|held| held.iter())
            .filter(|&(&other, &held)| other != who && held.conflicts(mode))
            .map(|(&other, &held)| (other, held))
            .collect()
    }

    /// A holder the arbiter named is a whole lock the model has: every
    /// cell of its range held by its owner in its mode, and neither cell
    /// beside it so held (it is one lock, not part of one), in the way of
    /// the request.
    fn assert_names_a_lock_in_the_way(
        model: &Cells,
        cells: &[Range],
        holder: &Holder,
        who: u8,
        range: Range,
        mode: Mode,
        step: &str,
    ) {
        let Holder::Ours {
            owner,
            range: held,
            mode: held_mode,
        } = holder
        else {
            panic!("{step}: a foreign holder from the arbiter in memory: {holder:?}");
        };
        let owner = owner.as_bytes()[0];
        assert_ne!(owner, who, "{step}: the owner's own lock named in its way");
        assert!(held.overlaps(range), "{step}: {holder:?} is not in the way");
        assert!(held_mode.conflicts(mode), "{step}: {holder:?} no conflict");
        let span = covered(cells, *held);
        for cell in span.clone() {
            assert_eq!(
                model[cell].get(&owner),
                Some(held_mode),
                "{step}: {holder:?} is not held"
            );
        }
        let beside = [span.start.checked_sub(1), Some(span.end)];
        for cell in beside.into_iter().flatten().filter(|&c| c < cells.len()) {
            assert_ne!(
                model[cell].get(&owner),
                Some(held_mode),
                "{step}: {holder:?} is part of a longer lock"
            );
        }
    }

    /// What the arbiter holds is the model, cell by cell, in its form: an
    /// owner's ranges of one object never overlap, and never touch where
    /// they are of one mode; the count is the ranges listed.
    async fn assert_holds_the_model(
        arbiter: &MemoryArbiter,
        models: &[Cells],
        cells: &[Range],
        step: &str,
    ) {
        let held = arbiter.held();
        assert_eq!(arbiter.ranges(), held.len(), "{step}: the count");
        for (n, model) in models.iter().enumerate() {
            let k = key(u8::try_from(n).unwrap());
            let mut seen: Cells = vec![BTreeMap::new(); cells.len()];
            let mine: Vec<&Held> = held.iter().filter(|h| h.key == k).collect();
            for (i, a) in mine.iter().enumerate() {
                for b in &mine[i + 1..] {
                    if a.owner == b.owner {
                        assert!(
                            !a.range.overlaps(b.range),
                            "{step}: {a:?} and {b:?} overlap"
                        );
                        assert!(
                            a.mode != b.mode || !a.range.touches(b.range),
                            "{step}: {a:?} and {b:?} are one lock"
                        );
                    }
                }
                for cell in covered(cells, a.range) {
                    seen[cell].insert(a.owner.as_bytes()[0], a.mode);
                }
            }
            assert_eq!(&seen, model, "{step}: object {n}");
        }
    }

    /// Random lock, unlock and test calls from fixed seeds, held step by
    /// step against a model that records who holds each byte: every
    /// answer is the model's, and what the arbiter holds after each call
    /// is the model, in the arbiter's form.
    #[tokio::test]
    async fn random_calls_are_answered_and_held_as_a_byte_by_byte_model_has_them() {
        const SEEDS: u64 = 64;
        const STEPS: usize = 300;
        const OBJECTS: usize = 2;
        const OWNERS: u64 = 3;
        let cells = cells();
        for seed in 0..SEEDS {
            let mut rng = Seeded(seed);
            let arbiter = MemoryArbiter::default();
            let mut models: Vec<Cells> = vec![vec![BTreeMap::new(); cells.len()]; OBJECTS];
            for step in 0..STEPS {
                let object = rng.below(OBJECTS as u64) as usize;
                let who = rng.below(OWNERS) as u8;
                let first = rng.below(cells.len() as u64) as usize;
                let last = first + rng.below((cells.len() - first) as u64) as usize;
                let range = range(cells[first].start(), cells[last].end());
                let mode = if rng.below(2) == 0 { S } else { X };
                let (k, o) = (key(object as u8), owner(who));
                let model = &mut models[object];
                let expected = model_in_the_way(model, &cells, who, range, mode);
                let call = rng.below(10);
                let shown = format!("seed {seed} step {step} call {call} {who} {range:?} {mode:?}");
                if call < 6 {
                    match arbiter.acquire(&k, &o, range, mode, false).await.unwrap() {
                        Acquired::Granted => {
                            assert_eq!(expected, vec![], "{shown}: granted over these");
                            for held in &mut model[covered(&cells, range)] {
                                held.insert(who, mode);
                            }
                        }
                        Acquired::Conflict(holder) => {
                            assert_ne!(expected, vec![], "{shown}: refused over nothing");
                            assert_names_a_lock_in_the_way(
                                model, &cells, &holder, who, range, mode, &shown,
                            );
                        }
                    }
                } else if call < 9 {
                    arbiter.release(&k, &o, range).await.unwrap();
                    for held in &mut model[covered(&cells, range)] {
                        held.remove(&who);
                    }
                } else {
                    match arbiter.test(&k, &o, range, mode).await.unwrap() {
                        None => assert_eq!(expected, vec![], "{shown}: tested free"),
                        Some(holder) => assert_names_a_lock_in_the_way(
                            model, &cells, &holder, who, range, mode, &shown,
                        ),
                    }
                }
                assert_holds_the_model(&arbiter, &models, &cells, &shown).await;
            }
        }
    }
}
