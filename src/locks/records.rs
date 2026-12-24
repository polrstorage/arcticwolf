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
//! # Each client's epoch
//!
//! A record keeps the highest [`Epoch`] its client asked for a lock in
//! (NLM: its NSM state number), and a lock in a higher one is answered
//! only once the record says it, as a first lock is answered only once
//! there is a record: one write for each restart of a client. After the
//! server's restart a reclaim that carries no epoch is of the record's
//! ([`Recorded`]), so that what says "I restarted" can be compared with
//! it: a late word of the epoch the client reclaimed in is not newer, one
//! of a higher epoch is. Were the write not waited for, a crash would
//! give the lower number back, and the late word would release live
//! locks. A lower epoch, or 0, is never written over a higher one. A
//! write that fails may have left either number on the disk; memory keeps
//! the lower, so that the client's next lock in the higher one writes
//! again. A client recorded by a build before 0.1.0 has none until it
//! locks again.
//!
//! # Each server address, probed and recorded
//!
//! A record keeps, in its `extra`, the [`Contact`]s the client reached
//! the server at: at most [`MOST_CONTACTS`], each a length byte and its
//! bytes. A Linux client's lockd has a host of its own for each server
//! address it mounted (fs/lockd/host.c, `nlmclnt_lookup_host`), and its
//! statd matches a restart's notice against the address it monitors for
//! that host (nfs-utils utils/statd/callback.c, `sm_notify_1_svc`): only a
//! notice at that address makes it reclaim that host's locks. So the rule
//! of a first lock holds for each address: a lock that reaches the server
//! at a contact its client's record does not name is granted only once
//! the [`Probe`] (design D1: the client's portmapper and status monitor
//! asked, from that address) has answered and the record naming it is
//! on stable storage, inside `record`, under the client's lock and with
//! its guard held. A client that does not answer is an error there, like
//! a write that failed, and nothing is written. A fifth contact is
//! refused, never one dropped for it: a dropped address is a host the
//! client would never be told of.
//!
//! One exception, the [`Probe`]'s to make ([`Probe::gone`]): where the
//! front end says so, a record that gains a contact leaves out those the
//! server no longer has, before the list is held against the bound.
//! NLM says so only with a `notify_name` and only when the kernel says
//! an address is not this machine's (`crate::nlm::reach`): a notice can
//! then only go out from another address, and the client's statd
//! matches it by the name alone. Behind a Kubernetes Service the record
//! so follows the pod. Nothing else changes on that path, and a contact
//! the record names is answered as before. Memory names only contacts
//! that every record the disk may hold names: a write that fails may
//! have left the old record or the new one (`StateDir` can fail after
//! its rename), so memory then keeps only the contacts both name, and a
//! lock at one left out is written again before it is granted.
//!
//! # Forgetting, and the race with the same client's next lock
//!
//! [`DurableRecords::sweep`] forgets a client that has held nothing
//! ([`Books::knows`]) and asked for nothing for [`FORGET_AFTER`], 300 s:
//! lockd's `NLM_HOST_EXPIRE` (fs/lockd/host.c, `nlm_gc_hosts`, which then
//! has statd forget it: `nsm_unmonitor`). A client that waits for a lock
//! asks again every 30 s (`NLMCLNT_POLL_TIMEOUT`), and each ask, as each
//! lock call, refreshes it; a client recorded at startup is not forgotten
//! in the grace period, nor within 300 s of the start. A server calls
//! the sweep every minute (`crate::startup::locks`); a full table calls
//! it first, for any client that holds nothing; and an operator who
//! clears a client has that one forgotten ([`DurableRecords::forget`]).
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
//! A forget may not outlive a crash (`RecordStore::forget`): what is then
//! left is the record of a client that holds nothing, which is harmless.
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

use super::{
    Books, ClientName, ClientRecords, Clock, Contact, Epoch, Front, MOST_CONTACTS, Probe, Recorded,
    restart::Recalled, unpoisoned,
};
#[cfg(test)]
use crate::fsal::state::StateDir;
use crate::fsal::state::{NotRecorded, Record, RecordStore};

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

/// The record of `client` with no contact and no epoch: its file is the
/// same as with any (the store names a file by kind and name).
pub fn record_of(client: &ClientName) -> Record {
    record_with(client, &[], Epoch(0))
}

/// The record of `client` reached at `contacts`, at `epoch` (the module's
/// doc).
pub fn record_with(client: &ClientName, contacts: &[Contact], epoch: Epoch) -> Record {
    let mut extra = Vec::new();
    for contact in contacts {
        // A contact is at most `MOST_CONTACT_BYTES` (32), so its length
        // is one byte.
        extra.push(u8::try_from(contact.bytes().len()).unwrap_or(u8::MAX));
        extra.extend_from_slice(contact.bytes());
    }
    Record {
        kind: kind_of(client.front()),
        epoch: epoch.0,
        name: client.bytes().to_vec(),
        extra,
    }
}

/// The contacts `record` keeps; `None` when its `extra` is not a list of
/// at most [`MOST_CONTACTS`] contacts.
pub fn contacts_of(record: &Record) -> Option<Vec<Contact>> {
    let mut contacts = Vec::new();
    let mut rest = record.extra.as_slice();
    while let Some((length, after)) = rest.split_first() {
        let (bytes, next) = after.split_at_checked(usize::from(*length))?;
        contacts.push(Contact::new(bytes)?);
        rest = next;
    }
    (contacts.len() <= MOST_CONTACTS).then_some(contacts)
}

/// The client `record` is of; `None` for a kind this server does not
/// know, or a name too long.
pub fn client_of(record: &Record) -> Option<ClientName> {
    let front = [Front::Nlm, Front::Nfs4]
        .into_iter()
        .find(|front| kind_of(*front) == record.kind)?;
    ClientName::new(front, &record.name)
}

/// What forgetting one client came to ([`DurableRecords::forget`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forgotten {
    /// It has no record.
    Gone,
    /// Kept: it holds or waits for something, or asks for it now.
    InUse,
    /// Kept: the store could not remove it, why. The sweep tries again.
    Failed(String),
}

struct Entry {
    /// Requests between their `record` and the books' note of their lock.
    guards: AtomicUsize,
    state: tokio::sync::Mutex<State>,
}

struct State {
    /// The record is on stable storage.
    recorded: bool,
    /// The contacts the record on stable storage names.
    contacts: Vec<Contact>,
    /// The epoch it has: of two it may have, the lower.
    epoch: Epoch,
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
    store: Box<dyn RecordStore>,
    clock: Arc<dyn Clock>,
    namer: Namer,
    probe: Arc<dyn Probe>,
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
    /// most `bound` clients besides those; a contact new to a client is
    /// asked of `probe` first.
    pub fn new(
        store: Box<dyn RecordStore>,
        loaded: &[Recalled],
        clock: Arc<dyn Clock>,
        namer: Namer,
        bound: usize,
        probe: Arc<dyn Probe>,
    ) -> Self {
        let now = clock.now();
        let clients = loaded
            .iter()
            .map(|recalled| {
                let state = State {
                    recorded: true,
                    contacts: recalled.contacts.clone(),
                    epoch: recalled.epoch,
                    last_use: now,
                };
                let entry = Entry {
                    guards: AtomicUsize::new(0),
                    state: tokio::sync::Mutex::new(state),
                };
                (recalled.client.clone(), Arc::new(entry))
            })
            .collect();
        Self {
            store,
            clock,
            namer,
            probe,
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
                contacts: Vec::new(),
                epoch: Epoch(0),
                last_use: self.clock.now(),
            }),
        });
        clients.insert(client.clone(), Arc::clone(&entry));
        Some(entry)
    }

    /// The contacts of `client`'s record once it gains `contact`, probed
    /// first, those `kept` now that are gone left out (the module's doc).
    async fn gaining(
        &self,
        client: &ClientName,
        contact: &Contact,
        kept: &[Contact],
    ) -> anyhow::Result<Vec<Contact>> {
        let gone = self.probe.gone(kept);
        let mut contacts: Vec<Contact> = (0..)
            .zip(kept)
            .filter(|(n, _)| gone.get(*n) != Some(&true))
            .map(|(_, kept)| kept.clone())
            .collect();
        if contacts.len() >= MOST_CONTACTS {
            warn!(
                "{}: reached the server at a {}th address, and its lock is refused: a \
                 record keeps {MOST_CONTACTS}, and one dropped is an address it would \
                 never be told of a restart at",
                (self.namer)(client),
                MOST_CONTACTS + 1
            );
            anyhow::bail!("{MOST_CONTACTS} server addresses recorded already");
        }
        // The probe logs its own refusal (once a while per client).
        self.probe
            .probe(client, contact)
            .await
            .map_err(|why| anyhow::anyhow!("not reachable: {why}"))?;
        contacts.push(contact.clone());
        Ok(contacts)
    }

    /// The store given back at a clean stop (`RecordStore::give_back`),
    /// once no request that could record a client is left.
    pub async fn give_back(&self) -> std::io::Result<()> {
        self.store.give_back().await
    }

    /// Forget every client that has held nothing and asked for nothing
    /// for [`FORGET_AFTER`] at `now`, on the books' clock: how many.
    pub async fn sweep(&self, now: Duration) -> usize {
        self.forget_idle(now, FORGET_AFTER).await
    }

    /// Forget `client` now, however recently it asked, for an operator who
    /// cleared it (`super::operator`): by the sweep's own rule for the
    /// rest, so a client that holds something, or asks for it now, keeps
    /// its record.
    pub async fn forget(&self, client: &ClientName) -> Forgotten {
        let Some(books) = self.books.get().and_then(Weak::upgrade) else {
            return Forgotten::InUse;
        };
        let Some(entry) = unpoisoned(&self.clients).get(client).cloned() else {
            return Forgotten::Gone;
        };
        let (now, any) = (self.clock.now(), Duration::ZERO);
        self.forget_one(&books, client, &entry, now, any, "an operator cleared it")
            .await
    }

    /// Forget every client idle for `idle` at `now` (the module's doc).
    /// Nothing in the grace period: a client recorded at startup that has
    /// not reclaimed yet holds nothing in the books. Nor while they are
    /// frozen: the store writes nothing.
    async fn forget_idle(&self, now: Duration, idle: Duration) -> usize {
        let Some(books) = self.books.get().and_then(Weak::upgrade) else {
            return 0;
        };
        if books.in_grace() || books.frozen() {
            return 0;
        }
        let entries: Vec<(ClientName, Arc<Entry>)> = unpoisoned(&self.clients)
            .iter()
            .map(|(client, entry)| (client.clone(), Arc::clone(entry)))
            .collect();
        let why = format!("having held no lock for {} s", idle.as_secs());
        let mut forgotten = 0;
        for (client, entry) in entries {
            let one = self.forget_one(&books, &client, &entry, now, idle, &why);
            if matches!(one.await, Forgotten::Gone) {
                forgotten += 1;
            }
        }
        forgotten
    }

    /// Forget `client`, of `entry`, if it holds nothing and has been idle
    /// for `idle` at `now` (the module's doc, "Forgetting"); `why`, for
    /// the log.
    async fn forget_one(
        &self,
        books: &Books,
        client: &ClientName,
        entry: &Arc<Entry>,
        now: Duration,
        idle: Duration,
        why: &str,
    ) -> Forgotten {
        let mut state = entry.state.lock().await;
        // First the guards, then the books: a request that notes its
        // lock and gives its guard back between the two is seen by
        // the second. The other order misses it.
        if !self.current(client, entry) || entry.guards.load(Ordering::SeqCst) > 0 {
            return Forgotten::InUse;
        }
        #[cfg(test)]
        {
            let between = unpoisoned(&self.questions).take();
            if let Some(between) = between {
                between().await;
            }
        }
        if books.knows(client) || now.saturating_sub(state.last_use) < idle {
            return Forgotten::InUse;
        }
        #[cfg(test)]
        {
            let between = unpoisoned(&self.between).take();
            if let Some(between) = between {
                between().await;
            }
        }
        if state.recorded
            && let Err(error) = self.store.forget(&record_of(client)).await
        {
            warn!(
                "{}: its record could not be removed, and is kept: {error}",
                (self.namer)(client)
            );
            return Forgotten::Failed(error.to_string());
        }
        state.recorded = false;
        state.contacts.clear();
        unpoisoned(&self.clients).remove(client);
        info!("{}: forgotten, {why}", (self.namer)(client));
        Forgotten::Gone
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

    /// For tests: the store, a state directory, to hook its writes.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &StateDir {
        let store: &dyn std::any::Any = self.store.as_ref();
        store.downcast_ref().expect("a state directory")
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
    async fn record(
        &self,
        client: &ClientName,
        contact: &Contact,
        epoch: Epoch,
    ) -> Result<Recorded, NotRecorded> {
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
            // A contact is known only of a client recorded.
            let known = state.contacts.contains(contact);
            if known && epoch <= state.epoch {
                return Ok(Recorded::holding(guard, state.epoch));
            }
            let contacts = if known {
                state.contacts.clone()
            } else {
                self.gaining(client, contact, &state.contacts).await?
            };
            let was = state.contacts.iter();
            let left_out = was.filter(|was| !contacts.contains(was)).count();
            let epoch = epoch.max(state.epoch);
            let record = record_with(client, &contacts, epoch);
            if let Err(error) = self.store.record(&record).await {
                warn!(
                    "{}: could not be recorded, and its lock is {}: {error}",
                    (self.namer)(client),
                    match error {
                        NotRecorded::Later(_) => "put off",
                        NotRecorded::Refused(_) => "refused",
                    }
                );
                // The old record or the new one is on disk, nobody knows
                // which: memory keeps only the contacts both name, and the
                // lower epoch, the old one.
                state.contacts.retain(|kept| contacts.contains(kept));
                return Err(error);
            }
            let first = !state.recorded;
            state.recorded = true;
            state.contacts = contacts;
            state.epoch = epoch;
            if left_out > 0 {
                info!(
                    "{}: {left_out} server address(es) left out of its record: no longer \
                     this server's, and a notice of a restart names the server by the name \
                     the client mounted",
                    (self.namer)(client)
                );
            }
            if first {
                info!(
                    "{}: recorded, so that its locks can be reclaimed after a restart",
                    (self.namer)(client)
                );
            } else if known {
                info!(
                    "{}: recorded in a newer state of its own ({})",
                    (self.namer)(client),
                    epoch.0
                );
            } else {
                info!(
                    "{}: recorded at a server address more ({} now)",
                    (self.namer)(client),
                    state.contacts.len()
                );
            }
            return Ok(Recorded::holding(guard, epoch));
        }
    }

    fn frozen(&self) -> bool {
        !self.store.is_ours()
    }

    fn frozen_for(&self) -> Duration {
        self.store.not_ours_for()
    }
}

#[cfg(test)]
mod tests;
