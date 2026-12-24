//! What an operator sees of the books and may do to them
//! (`arcticwolfctl locks`): every lock and waiter listed, and everything
//! of one client freed.
//!
//! [`LockAdmin::clear`] is for a client that is gone for good. It frees
//! what FREE_ALL frees (`crate::nlm::free_all`), and nothing smaller: the
//! client is told nothing, so on a live one two processes then believe
//! they hold one range.
//!
//! # The client's record
//!
//! A clear forgets the client's record too ([`super::records`]): after a
//! restart of the server a client recorded is told, and takes back every
//! lock it believes it has, those cleared among them. One not recorded is
//! not told, and a Linux client reclaims only when it is
//! (`nlmclnt_recovery`, fs/lockd/clntlock.c). The rest follows:
//!
//! - Without a restart no reclaim gives a cleared lock back: after the
//!   grace period only what the books hold is granted to one
//!   (`Books::lock`). In the grace period any reclaim is granted, so a
//!   clear is refused in it ([`NotCleared::InGrace`]).
//! - A client alive after all is recorded anew, probed first, at its next
//!   lock. What stays open: if the server restarts after that, the client
//!   is told, and its kernel reclaims the cleared locks it still believes
//!   in with the new ones. A reclaim says nothing that tells them apart.
//! - A crash just after may bring the record back (`RecordStore::forget`:
//!   in a state directory it is unlinked, not synced; out of a state
//!   Secret it goes with a later write when the API cannot be had). That
//!   costs a client that is gone nothing but a notice.
//!
//! While the books are frozen ([`super::frozen`]) both are served. A clear
//! frees the locks there, for nobody until the thaw; the store writes
//! nothing, so the record is kept, and said to be
//! ([`Forgotten::Failed`]), until the sweep after the thaw. Until then it
//! is as in the last point above. The list shows no lock asked for since
//! the freeze began: those are not queued.
//!
//! NFSv4: the list and the clear are the same with its clients; a clear
//! there must also drop the client id and its sessions, so that the
//! client is told by its next call (`force_expire_client`,
//! fs/nfsd/nfs4state.c).

use std::sync::Arc;

use super::records::{DurableRecords, Forgotten};
use super::{Books, ClientName, File, Mode, Owner, Range, Released, Visit, unpoisoned};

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

/// What a clear freed, or a dry run would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Had {
    pub held: usize,
    pub waiting: usize,
}

/// Why a client was not cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCleared {
    /// The grace period is on (the module's doc).
    InGrace,
    /// It holds nothing and waits for nothing.
    HasNothing,
    /// Not all of it could be released; its record is kept.
    StillHeld(Released),
}

/// The lock books and their records, for the operator. See the module's
/// doc.
pub struct LockAdmin {
    books: Arc<Books>,
    records: Arc<DurableRecords>,
}

impl LockAdmin {
    pub fn new(books: Arc<Books>, records: Arc<DurableRecords>) -> Self {
        Self { books, records }
    }

    pub fn books(&self) -> &Books {
        &self.books
    }

    /// What [`clear`](Self::clear) of `client` would free now.
    pub async fn would_clear(&self, client: &ClientName) -> Result<Had, NotCleared> {
        if self.books.in_grace() {
            return Err(NotCleared::InGrace);
        }
        let mut had = Had {
            held: 0,
            waiting: 0,
        };
        for entry in self.books.entries().await {
            if entry.owner.client() != client {
                continue;
            }
            if entry.standing.holds() {
                had.held += 1;
            } else {
                had.waiting += 1;
            }
        }
        if had.held + had.waiting == 0 {
            return Err(NotCleared::HasNothing);
        }
        Ok(had)
    }

    /// Everything `client` holds and waits for freed, for whoever waits
    /// behind it, and its record forgotten: what it had when asked, and
    /// what became of the record. A lock it is granted meanwhile is kept
    /// (`Books::release_client`), and its record with it.
    pub async fn clear(&self, client: &ClientName) -> Result<(Had, Forgotten), NotCleared> {
        let had = self.would_clear(client).await?;
        match self.books.release_client(client, None).await {
            Released::Done => Ok((had, self.records.forget(client).await)),
            not => Err(NotCleared::StillHeld(not)),
        }
    }
}
