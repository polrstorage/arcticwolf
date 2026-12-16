//! The clients the server has recorded, on stable storage
//! (`crate::fsal::state`): a client is recorded before its first lock is
//! answered (design 4.1: "Never answered: GRANTED before the client's
//! record is on stable storage"), loaded at startup, and forgotten lazily
//! once it has held nothing for [`FORGET_AFTER`].
//!
//! # Each client, one at a time
//!
//! A client has an entry with an async lock, under which its record is
//! written and under which it is forgotten; different clients are
//! written at once (at most `crate::fsal::state::WRITERS`). A first lock
//! costs one record's write (two syncs and a confirmation); every later
//! lock a look in the map. A record that could not be written is
//! answered as an error, which the books answer "no resources"
//! (NLM4_DENIED_NOLOCKS: ENOLCK to the application), and the next lock
//! of that client writes it anew.
//!
//! D1's probe (pull request 5: the client's portmapper and status
//! monitor asked before its first lock is recorded) goes inside
//! [`DurableRecords`]' `record`, before the write, under the same client
//! lock and with the same guard held, so that the trait does not change
//! again: a client that does not answer is an error there, like a write
//! that failed.
//!
//! # Forgetting, and the race with the same client's next lock
//!
//! [`DurableRecords::sweep`] forgets a client that has held nothing
//! ([`Books::knows`]) and asked for nothing for [`FORGET_AFTER`], 300 s:
//! lockd's `NLM_HOST_EXPIRE` (fs/lockd/host.c, `nlm_gc_hosts`, which then
//! has statd forget it: `nsm_unmonitor`). A client that waits for a lock
//! asks again every 30 s (`NLMCLNT_POLL_TIMEOUT`), and each ask, as each
//! lock call, refreshes it; a client recorded at startup is not forgotten
//! in the grace period, nor within 300 s of the start. Pull request 5
//! calls the sweep every minute; a full table calls it first, for any
//! client that holds nothing.
//!
//! What keeps a forget from losing a record a lock rests on:
//! - the books hold what `record` returned ([`Recorded`]) until the lock
//!   it was asked for is in their index; the sweep forgets nobody with
//!   one held, and asks [`Books::knows`] after it has looked;
//! - the sweep decides, removes the file, and only then takes the entry
//!   out of the map, all under the entry's lock. A `record` that comes
//!   meanwhile takes its guard on the same entry and waits for that lock;
//!   it then finds the entry gone from the map and starts again with a
//!   new one, whose record it writes anew before it returns.
//!
//! A forget syncs nothing (`StateDir::forget`): a crash leaves the record
//! of a client that holds nothing, which is harmless.
//!
//! The log has one line when a record is written and one when it is
//! forgotten, each naming the client as its front end shows it
//! ([`Namer`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use tracing::{info, warn};

use super::{Books, ClientName, ClientRecords, Clock, Front, Recorded, unpoisoned};
use crate::fsal::state::{Record, StateDir};

/// How long a client that holds nothing is kept recorded: lockd's
/// `NLM_HOST_EXPIRE` (the module's doc).
pub const FORGET_AFTER: Duration = Duration::from_secs(300);

/// What one recorded client costs at most in memory: its name at its
/// longest, the map's entry and the entry itself, counted for each of
/// [`super::Bounds::clients`] (`Bounds::bytes`).
pub const RECORD_BYTES: usize = super::MOST_NAME_BYTES + 128;

/// How a front end shows its client in the log, on one line (escaped as
/// this tree's logs show names: `{:?}`).
pub type Namer = fn(&ClientName) -> String;

/// The kind of a record of a client of `front`.
fn kind_of(front: Front) -> u8 {
    match front {
        Front::Nlm => 1,
        Front::Nfs4 => 2,
    }
}

/// The record of `client`.
pub fn record_of(client: &ClientName) -> Record {
    Record {
        kind: kind_of(client.front()),
        name: client.bytes().to_vec(),
        extra: Vec::new(),
    }
}

/// The client `record` is of; `None` for a kind this server does not
/// know, or a name too long.
pub fn client_of(record: &Record) -> Option<ClientName> {
    let front = [Front::Nlm, Front::Nfs4]
        .into_iter()
        .find(|front| kind_of(*front) == record.kind)?;
    ClientName::new(front, &record.name)
}

struct Entry {
    /// Requests between their `record` and the books' note of their lock.
    guards: AtomicUsize,
    state: tokio::sync::Mutex<State>,
}

struct State {
    /// The record is on stable storage.
    recorded: bool,
    /// When the client last asked, on the books' clock.
    last_use: Duration,
}

/// What `record` answers: its entry's guard, given back when dropped.
struct Guard(Arc<Entry>);

impl Guard {
    fn on(entry: &Arc<Entry>) -> Self {
        entry.guards.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(entry))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.guards.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
type Between =
    Box<dyn FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

/// The server's client records. See the module's doc.
pub struct DurableRecords {
    store: StateDir,
    clock: Arc<dyn Clock>,
    namer: Namer,
    /// The most clients recorded, past which a new one is refused once a
    /// sweep has made no room (records loaded at startup are kept past
    /// it).
    bound: usize,
    books: OnceLock<Weak<Books>>,
    clients: Mutex<HashMap<ClientName, Arc<Entry>>>,
    /// For tests: what to do, once, between a forget decided and its file
    /// removed.
    #[cfg(test)]
    between: Mutex<Option<Between>>,
    /// For tests: what to do, once, between the sweep's two questions of
    /// one client.
    #[cfg(test)]
    questions: Mutex<Option<Between>>,
}

impl DurableRecords {
    /// Records kept in `store`, `loaded` at startup at `clock`'s now, at
    /// most `bound` clients besides those.
    pub fn new(
        store: StateDir,
        loaded: &[ClientName],
        clock: Arc<dyn Clock>,
        namer: Namer,
        bound: usize,
    ) -> Self {
        let now = clock.now();
        let clients = loaded
            .iter()
            .map(|client| {
                let state = State {
                    recorded: true,
                    last_use: now,
                };
                let entry = Entry {
                    guards: AtomicUsize::new(0),
                    state: tokio::sync::Mutex::new(state),
                };
                (client.clone(), Arc::new(entry))
            })
            .collect();
        Self {
            store,
            clock,
            namer,
            bound,
            books: OnceLock::new(),
            clients: Mutex::new(clients),
            #[cfg(test)]
            between: Mutex::new(None),
            #[cfg(test)]
            questions: Mutex::new(None),
        }
    }

    /// The books these records are of, which the sweep asks who holds
    /// anything. Until they are given, nothing is forgotten.
    pub fn serve(&self, books: &Arc<Books>) {
        let _first = self.books.set(Arc::downgrade(books));
    }

    /// How many clients are recorded, or being recorded.
    pub fn count(&self) -> usize {
        unpoisoned(&self.clients).len()
    }

    /// Whether `entry` is still `client`'s in the map.
    fn current(&self, client: &ClientName, entry: &Arc<Entry>) -> bool {
        unpoisoned(&self.clients)
            .get(client)
            .is_some_and(|now| Arc::ptr_eq(now, entry))
    }

    /// `client`'s entry, a new one if it has none; `None` when the table
    /// is full.
    fn entry(&self, client: &ClientName) -> Option<Arc<Entry>> {
        let mut clients = unpoisoned(&self.clients);
        if let Some(entry) = clients.get(client) {
            return Some(Arc::clone(entry));
        }
        if clients.len() >= self.bound {
            return None;
        }
        let entry = Arc::new(Entry {
            guards: AtomicUsize::new(0),
            state: tokio::sync::Mutex::new(State {
                recorded: false,
                last_use: self.clock.now(),
            }),
        });
        clients.insert(client.clone(), Arc::clone(&entry));
        Some(entry)
    }

    /// Forget every client that has held nothing and asked for nothing
    /// for [`FORGET_AFTER`] at `now`, on the books' clock: how many.
    pub async fn sweep(&self, now: Duration) -> usize {
        self.forget_idle(now, FORGET_AFTER).await
    }

    /// Forget every client idle for `idle` at `now` (the module's doc).
    /// Nothing in the grace period: a client recorded at startup that has
    /// not reclaimed yet holds nothing in the books.
    async fn forget_idle(&self, now: Duration, idle: Duration) -> usize {
        let Some(books) = self.books.get().and_then(Weak::upgrade) else {
            return 0;
        };
        if books.in_grace() {
            return 0;
        }
        let entries: Vec<(ClientName, Arc<Entry>)> = unpoisoned(&self.clients)
            .iter()
            .map(|(client, entry)| (client.clone(), Arc::clone(entry)))
            .collect();
        let mut forgotten = 0;
        for (client, entry) in entries {
            let mut state = entry.state.lock().await;
            // First the guards, then the books: a request that notes its
            // lock and gives its guard back between the two is seen by
            // the second. The other order misses it.
            if !self.current(&client, &entry) || entry.guards.load(Ordering::SeqCst) > 0 {
                continue;
            }
            #[cfg(test)]
            {
                let between = unpoisoned(&self.questions).take();
                if let Some(between) = between {
                    between().await;
                }
            }
            if books.knows(&client) || now.saturating_sub(state.last_use) < idle {
                continue;
            }
            #[cfg(test)]
            {
                let between = unpoisoned(&self.between).take();
                if let Some(between) = between {
                    between().await;
                }
            }
            if state.recorded
                && let Err(error) = self.store.forget(&record_of(&client)).await
            {
                warn!(
                    "{}: its record could not be removed, and is kept: {error}",
                    (self.namer)(&client)
                );
                continue;
            }
            state.recorded = false;
            unpoisoned(&self.clients).remove(&client);
            forgotten += 1;
            info!(
                "{}: forgotten, having held no lock for {} s",
                (self.namer)(&client),
                idle.as_secs()
            );
        }
        forgotten
    }

    /// For tests: `between` once, at the next forget, after it is decided
    /// and before the record is removed.
    #[cfg(test)]
    fn between(&self, between: Between) {
        *unpoisoned(&self.between) = Some(between);
    }

    /// For tests: `between` once, at the sweep's next client that passes
    /// its first question, before its second.
    #[cfg(test)]
    fn between_questions(&self, between: Between) {
        *unpoisoned(&self.questions) = Some(between);
    }

    /// For tests: the store, to hook its writes.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &StateDir {
        &self.store
    }

    /// For tests: the guards held on `client`'s entry.
    #[cfg(test)]
    fn guards(&self, client: &ClientName) -> usize {
        unpoisoned(&self.clients)
            .get(client)
            .map_or(0, |entry| entry.guards.load(Ordering::SeqCst))
    }
}

#[async_trait]
impl ClientRecords for DurableRecords {
    async fn record(&self, client: &ClientName) -> anyhow::Result<Recorded> {
        loop {
            let entry = match self.entry(client) {
                Some(entry) => entry,
                None => {
                    // A full table: room made by forgetting whoever holds
                    // nothing, however recently it asked; once.
                    self.forget_idle(self.clock.now(), Duration::ZERO).await;
                    self.entry(client).ok_or_else(|| {
                        anyhow::anyhow!(
                            "{} clients are recorded, the most there may be",
                            self.bound
                        )
                    })?
                }
            };
            let guard = Guard::on(&entry);
            let mut state = entry.state.lock().await;
            if !self.current(client, &entry) {
                // Forgotten while this waited: anew, with a new entry.
                continue;
            }
            state.last_use = self.clock.now();
            if !state.recorded {
                if let Err(error) = self.store.record(&record_of(client)).await {
                    warn!(
                        "{}: could not be recorded, and its lock is refused: {error}",
                        (self.namer)(client)
                    );
                    return Err(error.into());
                }
                state.recorded = true;
                info!(
                    "{}: recorded, so that its locks can be reclaimed after a restart",
                    (self.namer)(client)
                );
            }
            return Ok(Recorded::holding(guard));
        }
    }
}

#[cfg(test)]
mod tests;
