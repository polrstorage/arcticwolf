//! `locks list` command — every lock held and every one waited for, by
//! client.
//!
//! The client is shown as an operator names it to `locks clear`
//! (`crate::nlm::edge::for_operator`). The file is shown as its export
//! and inode number, kept with each lock since the LOCK that asked for it
//! looked at the file: a file handle names no path, and the inode number
//! finds it (`find -inum`), or tells that it is gone.
//!
//! # A full answer
//!
//! One response is one frame of at most [`MAX_FRAME_BYTES`]. The books at
//! their bounds (4096 locks, 1024 waiters, 256 clients) with names as
//! hosts have them fit; with names as long as a client may make them they
//! do not. So each client goes in first with its counts, then the locks
//! while there is room, and what is left out is said:
//! `clients_left_out`, and for a client `held` and `waiting` against the
//! `locks` listed.
//!
//! # NFSv4
//!
//! Its clients would be rows of protocol `nfs4`, named by client id, their
//! opens and delegations further states beside `held`; `svid` is NLM's.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::admin::protocol::MAX_FRAME_BYTES;
use crate::admin::{AdminContext, AdminResponse};
use crate::fsal::locks::Mode;
use crate::locks::operator::{Entry, LockAdmin, Standing};
use crate::nlm::edge;

/// The room for clients and locks in one response: the frame, less what
/// is around them.
const ROOM: usize = MAX_FRAME_BYTES - 1024;

/// `locks list` — the locks, or that they are off.
pub async fn handle(context: &AdminContext) -> AdminResponse {
    let Some(locks) = locks_of(context) else {
        return AdminResponse::Ok {
            data: json!({ "enabled": false }),
        };
    };
    let exports = context.filesystem.list_exports();
    let exports = exports.into_iter().map(|e| (e.uid, e.name)).collect();
    let entries = locks.books().entries().await;
    let (clients, clients_left_out) = listed(&entries, &exports, ROOM);
    AdminResponse::Ok {
        data: json!({
            "enabled": true,
            "in_grace": locks.books().in_grace(),
            "held": held(&entries),
            "waiting": entries.len() - held(&entries),
            "clients": clients,
            "clients_left_out": clients_left_out,
        }),
    }
}

/// The locks of a server that has them on.
pub(super) fn locks_of(context: &AdminContext) -> Option<std::sync::Arc<LockAdmin>> {
    context.locks.get()?.upgrade()
}

/// The clients of `entries`, which are in their order, each with its
/// locks, in at most `room` bytes of JSON; and how many clients are left
/// out.
fn listed(entries: &[Entry], exports: &HashMap<u32, String>, room: usize) -> (Vec<Value>, usize) {
    let mut room = Room(room);
    let (shown, left_out): (Vec<&[Entry]>, Vec<&[Entry]>) = entries
        .chunk_by(|one, next| one.owner.client() == next.owner.client())
        .partition(|of_one| room.takes(&client_row(of_one, Vec::new())));
    let clients = shown
        .into_iter()
        .map(|of_one| {
            let locks = of_one.iter().map(|entry| lock_row(entry, exports));
            client_row(of_one, locks.filter(|lock| room.takes(lock)).collect())
        })
        .collect();
    (clients, left_out.len())
}

/// The bytes left.
struct Room(usize);

impl Room {
    /// Whether `row`, and a comma, still fits: its bytes are then taken.
    fn takes(&mut self, row: &Value) -> bool {
        match self.0.checked_sub(row.to_string().len() + 1) {
            Some(left) => {
                self.0 = left;
                true
            }
            None => false,
        }
    }
}

fn held(entries: &[Entry]) -> usize {
    entries.iter().filter(|e| e.standing.holds()).count()
}

/// The client whose entries `of_one` all are, with `locks` of them.
fn client_row(of_one: &[Entry], locks: Vec<Value>) -> Value {
    let client = of_one.first().map(|entry| entry.owner.client());
    let (address, name) = client.and_then(edge::address_and_name).unzip();
    json!({
        "client": client.and_then(edge::for_operator),
        "protocol": "nlm",
        "address": address.map(|address| address.to_string()),
        "name": name.map(String::from_utf8_lossy),
        "held": held(of_one),
        "waiting": of_one.len() - held(of_one),
        "locks": locks,
    })
}

fn lock_row(entry: &Entry, exports: &HashMap<u32, String>) -> Value {
    let range = entry.range;
    json!({
        // None once the export is removed.
        "export": exports.get(&entry.file.export),
        "export_uid": entry.file.export,
        "inode": entry.file.fileid,
        "start": range.start(),
        // The last byte; none for the end of the file.
        "end": (!range.to_end()).then(|| range.end()),
        "mode": match entry.mode {
            Mode::Shared => "shared",
            Mode::Exclusive => "exclusive",
        },
        "svid": edge::svid(&entry.owner),
        "state": match entry.standing {
            Standing::Held => "held",
            Standing::Offered => "offered",
            Standing::Waiting => "waiting",
            Standing::Asking => "asking",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::locks::Range;
    use crate::locks::{File, Owner};
    use crate::nlm::stage::*;
    use crate::protocol::v3::nlm::nlm4_stats::*;

    fn ok(response: AdminResponse) -> Value {
        match response {
            AdminResponse::Ok { data } => data,
            AdminResponse::Err { error } => panic!("{error}"),
        }
    }

    /// With locks off the answer says so: no empty list that reads as
    /// "nobody holds a lock".
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn with_locks_off_it_says_so() {
        let (context, _tmp, _guard) = AdminContext::for_test();
        assert_eq!(ok(handle(&context).await), json!({ "enabled": false }));
    }

    /// A lock and a waiter of two clients, asked over NLM, listed with
    /// what each asked for: the inode number is the file's.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps other tests out for the whole test"
    )]
    async fn it_lists_who_holds_and_who_waits() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::TempDir::new().unwrap();
        let s = Stage::on_state(dir.path());
        let locks = s.admin();
        let (context, _tmp, _guard) = AdminContext::for_test();
        assert!(context.locks.set(std::sync::Arc::downgrade(&locks)).is_ok());
        let f = s.file("f", 1000, 0o644).await;
        assert_eq!(s.lock(A.process(7), &f, (5, 10), READ).await, NLM4_GRANTED);
        assert_eq!(s.lock(B.process(8), &f, ALL, WAIT).await, NLM4_BLOCKED);
        let inode = std::fs::metadata(s.path("f")).unwrap().ino();
        let row = |start, end: Option<u64>, mode, svid, state| {
            json!({ "export": "/data", "export_uid": 1, "inode": inode, "start": start,
                "end": end, "mode": mode, "svid": svid, "state": state })
        };
        let expected = json!({
            "enabled": true, "in_grace": false, "held": 1, "waiting": 1, "clients_left_out": 0,
            "clients": [
                { "client": "192.0.2.10/client-a", "protocol": "nlm", "address": "192.0.2.10",
                    "name": "client-a", "held": 1, "waiting": 0,
                    "locks": [row(5, Some(14), "shared", 7, "held")] },
                { "client": "192.0.2.11/client-b", "protocol": "nlm", "address": "192.0.2.11",
                    "name": "client-b", "held": 0, "waiting": 1,
                    "locks": [row(0, None, "exclusive", 8, "waiting")] },
            ],
        });
        assert_eq!(ok(handle(&context).await), expected);
        // Listing leaves nothing behind.
        s.cancel(B.process(8), &f, ALL, true).await;
        s.unlock(A.process(7), &f, (5, 10)).await;
        assert_eq!(ok(handle(&context).await)["clients"], json!([]));
        assert_eq!(s.counts().objects, 0);
    }

    /// `locks` of each of `clients` clients, their names of `name` bytes.
    fn entries(clients: u8, locks: u64, name: usize) -> Vec<Entry> {
        let all = (0..clients).flat_map(|n| (0..locks).map(move |at| (n, at)));
        all.map(|(n, at)| {
            let address = std::net::Ipv4Addr::new(192, 168, 100, n);
            let client = edge::client(address.into(), &vec![0xff; name]).unwrap();
            Entry {
                owner: Owner::new(client, &[0x80, 0, 0, 0]).unwrap(),
                file: File {
                    export: 1,
                    fileid: u64::MAX,
                },
                range: Range::new(i64::MAX as u64 - 2, i64::MAX as u64 - 1).unwrap(),
                mode: Mode::Exclusive,
                standing: match at % 2 {
                    0 => Standing::Offered,
                    _ => Standing::Asking,
                },
            }
        })
        .collect()
    }

    /// The most the books hold fits, with names of the length Linux
    /// allows a host; each value here is at its longest.
    #[test]
    fn the_books_at_their_bounds_fit() {
        let exports = HashMap::from([(1, "/srv/exports/data".to_string())]);
        let entries = entries(128, 40, 64);
        assert_eq!(entries.len(), 4096 + 1024);
        let (clients, left_out) = listed(&entries, &exports, ROOM);
        assert_eq!((clients.len(), left_out), (128, 0));
        assert!(clients.iter().all(|client| locks(client) == 40));
    }

    /// How many locks of `client` are listed.
    fn locks(client: &Value) -> usize {
        client["locks"].as_array().unwrap().len()
    }

    /// Past the room, every client that fits is still named with its
    /// counts, the rest counted, and the frame is kept to.
    #[test]
    fn what_does_not_fit_is_counted_never_dropped_in_silence() {
        let exports = HashMap::new();
        let (clients, left_out) = listed(&entries(20, 40, 8), &exports, 50_000);
        assert_eq!((clients.len(), left_out), (20, 0));
        for client in &clients {
            assert!(client["held"] == 20 && client["waiting"] == 20, "{client}");
        }
        let listed_locks: usize = clients.iter().map(locks).sum();
        assert!((200..300).contains(&listed_locks), "{listed_locks}");

        let (clients, left_out) = listed(&entries(255, 4, 1000), &exports, ROOM);
        assert!(clients.len() > 100, "{}", clients.len());
        assert_eq!(clients.len() + left_out, 255);
        assert!(left_out > 0);
        let whole = AdminResponse::Ok {
            data: json!({ "clients": clients, "clients_left_out": left_out }),
        };
        let bytes = serde_json::to_vec(&whole).unwrap().len();
        assert!(bytes < MAX_FRAME_BYTES - 512, "room for the other keys");
    }

    /// Rows are taken while they fit as they are sent, the comma after
    /// each with them, and no longer: at every size of room.
    #[test]
    fn rows_are_taken_until_their_array_fills_the_room() {
        let row = json!("ab");
        // The rows as sent, each with its comma, without the brackets.
        let sent = |rows: usize| format!("{row},").repeat(rows).len();
        for size in 0..40 {
            let mut room = Room(size);
            let rows = (0..40).take_while(|_| room.takes(&row)).count();
            assert!(sent(rows) <= size, "{rows} rows in {size} bytes");
            assert!(sent(rows + 1) > size, "only {rows} rows in {size} bytes");
        }
    }
}
