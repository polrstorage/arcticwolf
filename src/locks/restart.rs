//! The lock books of a server that starts on its state directory: the
//! records loaded, the grace period that follows from them, and the
//! server's state number, all made before anything is served. The one
//! place a server that turns locks on calls (`crate::startup::locks`):
//! `crate::fsal::state::StateDir::open_kept`, then [`restart`].
//! The budget it then keeps is `crate::startup::lock_books_memory`, and
//! the descriptors still to come `StateDir::DESCRIPTORS_TO_COME`.
//!
//! What an empty directory means is decided in one place, [`grace_kind`]:
//! see there.

use std::sync::Arc;

use super::grace::{GraceClock, Kind, LONGEST};
use super::records::{DurableRecords, Namer, client_of, contacts_of};
use super::{Books, Bounds, ClientName, Clock, Contact, Front, Probe};
use crate::fsal::state::{Number, Opened, StateNumber};

/// What a start on a state directory made.
pub struct Restarted {
    pub books: Arc<Books>,
    pub grace: Arc<GraceClock>,
    pub records: Arc<DurableRecords>,
    /// The clients recorded before this start: whom the notifier tells
    /// (`crate::nlm::notify`), with the contacts each record names.
    pub clients: Vec<Recalled>,
    /// The server's state number for this start, on stable storage.
    pub number: StateNumber,
    /// What to say at startup, one line each.
    pub said: Vec<String>,
}

/// A client recorded before this start, and where it reached the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recalled {
    pub client: ClientName,
    pub contacts: Vec<Contact>,
}

/// The grace period a start has, from what its directory held: the
/// server's number as it was `found`, how many clients were `recorded`,
/// how many records were `damaged`; and the line to say of it.
///
/// - Something that did not read back (a damaged record, an unreadable
///   number): the full grace period, which notifying does not shorten
///   (design 4.1, "the server's state volume is lost").
/// - Clients recorded: a grace period (D8).
/// - No client recorded and the number read back: nobody held a lock, no
///   grace period.
/// - No client recorded and no number: a directory that is new, or one
///   that lost everything, which cannot be told apart. Taken as a first
///   start: no grace period, and the line says what is lost if it was not
///   one. A grace period would save no lock there: a Linux client
///   reclaims only when it is notified (`nlmclnt_recovery`, fs/lockd/
///   clntlock.c, called only from `nlm_host_rebooted`, host.c; v6.12 and
///   v7.0), and a directory without records has nobody to notify.
///   The other way, the full grace period for it too, is a change of
///   this arm alone.
pub fn grace_kind(found: &Number, recorded: usize, damaged: usize) -> (Kind, Option<String>) {
    let longest = LONGEST.as_secs();
    match found {
        Number::Unreadable(why) => (
            Kind::Full,
            Some(format!(
                "Locks: the server's state number did not read back ({why}): what clients \
                 held before is not known, so for {longest} s only reclaims are granted"
            )),
        ),
        _ if damaged > 0 => (
            Kind::Full,
            Some(format!(
                "Locks: {damaged} client record(s) did not read back (moved to damaged/): \
                 those clients cannot be told of this restart, so for {longest} s only \
                 reclaims are granted"
            )),
        ),
        _ if recorded > 0 => (
            Kind::Notifiable,
            Some(format!(
                "Locks: {recorded} client(s) recorded before this start: only reclaims are \
                 granted for up to {longest} s"
            )),
        ),
        Number::Kept => (Kind::None, None),
        Number::Absent => (
            Kind::None,
            Some(
                "Locks: the state directory has no server state number, and is taken as a \
                 first start: no grace period. If it held this server's state before, the \
                 locks its clients held are lost and nobody is told"
                    .to_string(),
            ),
        ),
    }
}

/// The books of a start on `opened`: its records loaded, the grace
/// period they give (from the books' `clock` now), and the books with
/// `bounds`, their records' `namer` and `probe` the front end's.
pub fn restart(
    opened: Opened,
    bounds: Bounds,
    clock: Arc<dyn Clock>,
    namer: Namer,
    probe: Arc<dyn Probe>,
) -> Restarted {
    restart_with_contacts(opened, bounds, clock, namer, probe, None)
}

/// As [`restart`], with a front end whose clients all mount one stable
/// name. The notifier still needs every old address. For new locks and
/// reclaims, collect the addresses reached in this start only. The first
/// successful probe and durable write replace the old list on disk.
pub(crate) fn restart_with_contacts(
    opened: Opened,
    bounds: Bounds,
    clock: Arc<dyn Clock>,
    namer: Namer,
    probe: Arc<dyn Probe>,
    named: Option<Front>,
) -> Restarted {
    let Opened {
        dir,
        number,
        found,
        records,
        mut damaged,
        warnings,
    } = opened;
    let mut clients = Vec::new();
    for record in &records {
        match (client_of(record), contacts_of(record)) {
            (Some(client), Some(contacts)) => clients.push(Recalled { client, contacts }),
            (Some(_), None) => damaged.push(format!(
                "{}: its server addresses do not read back",
                record.file_name()
            )),
            (None, _) => damaged.push(format!(
                "{}: a record of a kind this server does not know ({})",
                record.file_name(),
                record.kind
            )),
        }
    }
    let (kind, line) = grace_kind(&found, clients.len(), damaged.len());
    let grace = Arc::new(GraceClock::started(kind, clock.now()));
    let loaded: Vec<(ClientName, Vec<Contact>)> = clients
        .iter()
        .map(|recalled| {
            let contacts = if named == Some(recalled.client.front()) {
                Vec::new()
            } else {
                recalled.contacts.clone()
            };
            (recalled.client.clone(), contacts)
        })
        .collect();
    let records = Arc::new(DurableRecords::new(
        dir,
        &loaded,
        Arc::clone(&clock),
        namer,
        bounds.clients,
        probe,
    ));
    let books = Books::new(bounds, clock, grace.clone(), records.clone());
    records.serve(&books);
    let mut said: Vec<String> = warnings
        .into_iter()
        .map(|warning| format!("Warning: the state directory: {warning}"))
        .collect();
    said.extend(
        damaged
            .iter()
            .map(|why| format!("Locks: a damaged client record: {why}")),
    );
    said.extend(
        clients
            .iter()
            .map(|recalled| format!("Locks: recorded: {}", namer(&recalled.client))),
    );
    said.extend(line);
    said.push(format!(
        "Locks: the server's state number is {}",
        number.get()
    ));
    Restarted {
        books,
        grace,
        records,
        clients,
        number,
        said,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four cases of [`grace_kind`], the empty directory among them:
    /// no grace period, and a line that says what is lost if it was not a
    /// first start.
    #[test]
    fn an_empty_directory_is_a_first_start_and_says_so() {
        let (kind, line) = grace_kind(&Number::Absent, 0, 0);
        assert_eq!(kind, Kind::None);
        let line = line.unwrap();
        assert!(
            line.contains("first start") && line.contains("lost and nobody is told"),
            "{line}"
        );
        assert_eq!(grace_kind(&Number::Kept, 0, 0), (Kind::None, None));
        assert_eq!(grace_kind(&Number::Kept, 2, 0).0, Kind::Notifiable);
        assert_eq!(grace_kind(&Number::Absent, 2, 0).0, Kind::Notifiable);
        assert_eq!(grace_kind(&Number::Kept, 2, 1).0, Kind::Full);
        assert_eq!(grace_kind(&Number::Kept, 0, 1).0, Kind::Full);
        let unreadable = Number::Unreadable("torn".into());
        let (kind, line) = grace_kind(&unreadable, 0, 0);
        assert_eq!(kind, Kind::Full);
        assert!(line.unwrap().contains("torn"));
    }

    /// A stray file in `clients/` whose name is not UTF-8: the start holds
    /// the full grace period, and says so.
    #[test]
    fn a_stray_name_gives_the_full_grace() {
        use std::os::unix::ffi::OsStrExt;
        struct At0;
        impl Clock for At0 {
            fn now(&self) -> std::time::Duration {
                std::time::Duration::ZERO
            }
        }
        let base = tempfile::TempDir::new().unwrap();
        drop(crate::fsal::state::StateDir::open(base.path()).unwrap());
        let stray = std::ffi::OsStr::from_bytes(b"\xff");
        std::fs::write(base.path().join("clients").join(stray), b"x").unwrap();
        let opened = crate::fsal::state::StateDir::open(base.path()).unwrap();
        let namer: Namer = |_| String::new();
        let started = restart(
            opened,
            Bounds::default(),
            Arc::new(At0),
            namer,
            Arc::new(crate::locks::Reachable),
        );
        assert_eq!(started.grace.kind(), Kind::Full);
        assert!(started.books.in_grace());
        assert!(
            started.said.iter().any(|line| line.contains(r#""\xff""#)),
            "{:?}",
            started.said
        );
    }
}
