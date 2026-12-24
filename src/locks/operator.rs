//! What an operator sees of the books (`arcticwolfctl locks`): every lock
//! and waiter listed.

use std::sync::Arc;

use super::{Books, File, Mode, Owner, Range, Visit, unpoisoned};

/// How an [`Entry`] stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    Held,
    /// Held for a waiter that has not taken it yet ([`super::offers`]).
    Offered,
    /// Waiting, and told when its lock comes free, if its client can be.
    Waiting,
    /// Waiting, and never told: it asks again every few seconds.
    Asking,
}

impl Standing {
    /// Whether the lock is taken, rather than waited for.
    pub fn holds(self) -> bool {
        matches!(self, Standing::Held | Standing::Offered)
    }
}

/// A lock held, or waited for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub owner: Owner,
    pub file: File,
    pub range: Range,
    pub mode: Mode,
    pub standing: Standing,
}

impl Books {
    /// Every lock and every waiter, by client, then file and range. Each
    /// object's are of one moment; two objects' may not be.
    pub async fn entries(&self) -> Vec<Entry> {
        let visits: Vec<Visit<'_>> = unpoisoned(&self.slots)
            .iter()
            .map(|(key, slot)| Visit {
                books: self,
                key: key.clone(),
                slot: Arc::clone(slot),
            })
            .collect();
        let mut entries = Vec::new();
        for visit in &visits {
            let record = visit.slot.record.lock().await;
            entries.extend(record.locks.iter().map(|lock| Entry {
                owner: lock.owner.clone(),
                file: lock.file,
                range: lock.range,
                mode: lock.mode,
                standing: match lock.offer {
                    None => Standing::Held,
                    Some(_) => Standing::Offered,
                },
            }));
            entries.extend(record.waiters.iter().map(|waiter| Entry {
                owner: waiter.owner.clone(),
                file: waiter.file,
                range: waiter.range,
                mode: waiter.mode,
                standing: match waiter.asking {
                    false => Standing::Waiting,
                    true => Standing::Asking,
                },
            }));
        }
        entries.sort_by(|one, other| {
            let key = |entry: &Entry| (entry.file, entry.range, entry.standing);
            let (client, than) = (one.owner.client(), other.owner.client());
            (client.front() as u8, client.bytes())
                .cmp(&(than.front() as u8, than.bytes()))
                .then_with(|| key(one).cmp(&key(other)))
        });
        entries
    }
}

/// The lock books, for the operator.
pub struct LockAdmin {
    books: Arc<Books>,
}

impl LockAdmin {
    pub fn new(books: Arc<Books>) -> Self {
        Self { books }
    }

    pub fn books(&self) -> &Books {
        &self.books
    }
}
