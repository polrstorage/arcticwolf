//! The store against an API in memory, which keeps one Secret and its
//! version and answers a stale write 409 as the real one, on the
//! runtime's paused time: a wait of 20 s takes none.

use std::collections::VecDeque;

use serde_json::{Value, json};

use super::*;
use crate::fsal::state::StateNumber;

/// What becomes of one request.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    /// It does not arrive.
    Unavailable,
    /// It is seen to, and the answer does not arrive.
    AnswerLost,
    /// The API refuses it.
    Refused,
    /// Another writer was first.
    Conflict,
}

struct Kept {
    secret: Value,
    version: u64,
    down: bool,
    gets: VecDeque<Fault>,
    puts: VecDeque<Fault>,
    written: usize,
}

/// The API, holding one Secret.
pub(crate) struct FakeApi(Mutex<Kept>);

impl FakeApi {
    /// A Secret somebody made, with a label and a key of theirs in it.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Kept {
            secret: json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "s", "labels": {"team": "storage"}},
                "type": "Opaque",
                "data": {"note": "aGk="},
            }),
            version: 7,
            down: false,
            gets: VecDeque::new(),
            puts: VecDeque::new(),
            written: 0,
        })))
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.0.lock().unwrap()
    }

    /// Whether any request is served from now on.
    pub(crate) fn down(&self, down: bool) {
        self.kept().down = down;
    }

    fn fail_gets(&self, faults: impl IntoIterator<Item = Fault>) {
        self.kept().gets.extend(faults);
    }

    fn fail_puts(&self, faults: impl IntoIterator<Item = Fault>) {
        self.kept().puts.extend(faults);
    }

    /// The Secret's data changed by hand.
    pub(crate) fn edit(&self, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
        let mut kept = self.kept();
        edit(kept.secret["data"].as_object_mut().unwrap());
        kept.version += 1;
    }

    /// How many writes were taken.
    fn written(&self) -> usize {
        self.kept().written
    }

    fn secret(&self) -> Value {
        self.kept().secret.clone()
    }

    /// The value of `key`, decoded.
    pub(crate) fn value(&self, key: &str) -> Option<Vec<u8>> {
        let secret = self.secret();
        let value = secret["data"].get(key)?.as_str().unwrap();
        Some(STANDARD.decode(value).unwrap())
    }

    /// The keys that start with `prefix`.
    pub(crate) fn keys(&self, prefix: &str) -> Vec<String> {
        let secret = self.secret();
        let keys = secret["data"].as_object().unwrap().keys();
        keys.filter(|key| key.starts_with(prefix))
            .cloned()
            .collect()
    }

    pub(crate) fn given_back(&self) -> bool {
        self.value(HOLDER).unwrap().starts_with(b"given back ")
    }
}

impl Kept {
    fn read(&self) -> Object {
        let mut secret = self.secret.clone();
        secret["metadata"]["resourceVersion"] = json!(self.version.to_string());
        Object::read(secret.to_string().as_bytes()).unwrap_or_else(|why| panic!("{why}"))
    }

    fn fault(&mut self, put: bool) -> Option<Fault> {
        let faults = if put { &mut self.puts } else { &mut self.gets };
        faults
            .pop_front()
            .or(self.down.then_some(Fault::Unavailable))
    }
}

/// What a request a fault befell is answered.
fn failed(fault: Fault) -> Failure {
    match fault {
        Fault::Unavailable | Fault::AnswerLost => Failure::Unavailable("no route".into()),
        Fault::Refused => Failure::Refused("the API answered 403".into()),
        Fault::Conflict => Failure::Conflict,
    }
}

#[async_trait]
impl SecretApi for FakeApi {
    async fn get(&self) -> Result<Object, Failure> {
        let mut kept = self.kept();
        match kept.fault(false) {
            Some(fault) => Err(failed(fault)),
            None => Ok(kept.read()),
        }
    }

    async fn put(&self, object: &Object) -> Result<Object, Failure> {
        let mut kept = self.kept();
        let fault = kept.fault(true);
        if let Some(fault) = fault
            && !matches!(fault, Fault::AnswerLost)
        {
            return Err(failed(fault));
        }
        let mut sent: Value = serde_json::from_slice(&object.body()).unwrap();
        let metadata = sent["metadata"].as_object_mut().unwrap();
        let version = metadata.remove("resourceVersion");
        // The real one takes a PUT that names none.
        let version = version.expect("a PUT that names no version");
        if version != json!(kept.version.to_string()) {
            return Err(Failure::Conflict);
        }
        kept.secret = sent;
        kept.version += 1;
        kept.written += 1;
        match fault {
            Some(fault) => Err(failed(fault)),
            None => Ok(kept.read()),
        }
    }
}

/// The runtime's time, from now.
fn clock() -> Now {
    let start = tokio::time::Instant::now();
    Arc::new(move || start.elapsed())
}

async fn opened(api: &Arc<FakeApi>) -> Opened<SecretStore> {
    let opened = SecretStore::open(api.clone(), clock()).await;
    opened.unwrap_or_else(|why| panic!("{why:#}"))
}

/// What a start that fails says.
async fn refused(api: &Arc<FakeApi>) -> String {
    let opened = SecretStore::open(api.clone(), clock()).await;
    format!("{:#}", opened.err().expect("opened"))
}

fn client(name: &str) -> Record {
    Record {
        kind: 1,
        epoch: 3,
        name: name.as_bytes().to_vec(),
        extra: Vec::new(),
    }
}

/// How long `doing` takes, in seconds.
async fn timed<T>(doing: impl Future<Output = T>) -> (T, u64) {
    let start = tokio::time::Instant::now();
    let done = doing.await;
    (done, start.elapsed().as_secs())
}

async fn after(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// The watch of `store`, which ends within ten minutes.
type Watch = tokio::task::JoinHandle<(Lost, u64)>;

/// Each freeze (`true`) and thaw a watch told of, and at which second.
type Turns = Arc<Mutex<Vec<(bool, u64)>>>;

fn watched(store: &SecretStore) -> Watch {
    watched_turning(store).0
}

fn watched_turning(store: &SecretStore) -> (Watch, Turns) {
    let (store, turns, start) = (store.clone(), Turns::default(), tokio::time::Instant::now());
    let told = Arc::clone(&turns);
    let watch = tokio::spawn(async move {
        let frozen = |on| told.lock().unwrap().push((on, start.elapsed().as_secs()));
        let watching = timed(store.watch(frozen));
        let ended = tokio::time::timeout(Duration::from_secs(600), watching).await;
        ended.expect("still the holder after 600 s")
    });
    (watch, turns)
}

/// A Secret with none of the server's keys is a first start, and waits for
/// nobody: the number and the holder are written, and what somebody else
/// put there is as it was.
#[tokio::test(start_paused = true)]
async fn a_first_start_claims_the_secret_and_leaves_the_rest_of_it() {
    let api = FakeApi::new();
    let before = api.secret();
    let (first, took) = timed(opened(&api)).await;
    assert_eq!((first.found, took), (Number::Absent, 0));
    assert!(first.records.is_empty() && first.damaged.is_empty() && first.warnings.is_empty());
    assert_eq!(api.value(STATE), Some(state_encoded(first.number)));
    let holder = api.value(HOLDER).unwrap();
    assert!(holder.starts_with(b"held ") && holder.len() == 5 + 32 + 1);
    let mut after = api.secret();
    let data = after["data"].as_object_mut().unwrap();
    assert!(data.remove(STATE).is_some() && data.remove(HOLDER).is_some());
    assert_eq!(after, before);
}

/// A Secret as `kubectl create secret generic` makes it has no `data`.
#[tokio::test(start_paused = true)]
async fn a_secret_with_no_data_is_a_first_start() {
    let api = FakeApi::new();
    api.kept().secret.as_object_mut().unwrap().remove("data");
    assert_eq!(opened(&api).await.found, Number::Absent);
    assert!(api.value(STATE).is_some());
}

/// After a clean stop the next start does not wait: its number is the one
/// after, the records come back, and those that do not read back are set
/// aside, said, and never read again. A forgotten one is gone.
#[tokio::test(start_paused = true)]
async fn a_restart_reads_the_records_and_sets_the_damaged_aside() {
    let api = FakeApi::new();
    let first = opened(&api).await;
    let (a, b, c) = (client("a"), client("b"), client("c"));
    for record in [&a, &b, &c] {
        first.store.record(record).await.unwrap();
    }
    assert_eq!(api.value(&key_of(&a)), a.encoded());
    first.store.forget(&c).await.unwrap();
    first.store.forget(&c).await.unwrap();
    first.store.give_back().await.unwrap();
    assert!(api.given_back());
    let encoded = |record: &Record| json!(STANDARD.encode(record.encoded().unwrap()));
    api.edit(|data| {
        data.insert(key_of(&b), json!("dG9ybg=="));
        data.insert(format!("{CLIENT}x"), encoded(&a));
    });
    let (again, took) = timed(opened(&api)).await;
    assert_eq!((again.found, took), (Number::Kept, 0));
    assert_eq!(again.number, StateNumber::after(first.number.get()));
    assert_eq!(again.records, std::slice::from_ref(&a));
    assert_eq!(again.damaged.len(), 2, "{:?}", again.damaged);
    let said = again.damaged.join("\n");
    assert!(said.contains(&key_of(&b)) && said.contains("not the name of what it holds"));
    assert_eq!(api.keys(CLIENT), [key_of(&a)]);
    let aside = api.keys(DAMAGED);
    assert_eq!(aside.len(), 2);
    assert!(aside.iter().all(|key| said.contains(key)), "{said}");
    assert!(aside.iter().any(|key| api.value(key).unwrap() == b"torn"));

    // Nor is what was set aside the server's: a person removes it, and it
    // stays away.
    again.store.give_back().await.unwrap();
    let third = opened(&api).await;
    assert!(third.damaged.is_empty(), "{:?}", third.damaged);
    api.edit(|data| data.retain(|key, _| !key.starts_with(DAMAGED)));
    third.store.record(&b).await.unwrap();
    assert!(api.keys(DAMAGED).is_empty());
}

/// A state number that does not read back is said to be so, and another
/// is drawn.
#[tokio::test(start_paused = true)]
async fn a_damaged_number_is_said() {
    let api = FakeApi::new();
    api.edit(|data| drop(data.insert(STATE.into(), json!("dG9ybg=="))));
    let first = opened(&api).await;
    assert!(matches!(first.found, Number::Unreadable(_)));
    assert_eq!(api.value(STATE), Some(state_encoded(first.number)));
}

/// A holder that did not give the Secret back (a crash), or one that does
/// not read, is waited for: 20 s from the claim, which is there from the
/// start of the wait.
#[tokio::test(start_paused = true)]
async fn a_start_waits_for_a_holder_that_did_not_give_back() {
    let api = FakeApi::new();
    let first = opened(&api).await;
    let held = api.value(HOLDER);
    let next = tokio::spawn({
        let api = api.clone();
        async move { timed(opened(&api)).await }
    });
    after(1).await;
    assert_ne!(api.value(HOLDER), held, "claimed before the wait");
    let (next, took) = next.await.unwrap();
    assert_eq!(took, WAIT.as_secs());
    assert_eq!(next.number, StateNumber::after(first.number.get()));
    // Shown the holder at the end of the wait, not at its claim alone.
    next.store.record(&client("a")).await.unwrap();

    api.edit(|data| drop(data.insert(HOLDER.into(), json!("Pz8/"))));
    assert_eq!(timed(opened(&api)).await.1, WAIT.as_secs());
}

/// The holder before learns of the claim at its next read, and has ended
/// before the wait is over; it writes nothing more, not even that it gave
/// the Secret back.
#[tokio::test(start_paused = true)]
async fn a_holder_superseded_ends_before_the_next_serves() {
    let api = FakeApi::new();
    let first = opened(&api).await.store;
    let watch = watched(&first);
    after(7).await;
    let next = opened(&api).await.store;
    assert!(watch.is_finished(), "both held the Secret");
    assert_eq!(watch.await.unwrap(), (Lost::Superseded, 10));
    let written = api.written();
    assert!(first.record(&client("a")).await.is_err());
    assert!(first.forget(&client("a")).await.is_err());
    first.give_back().await.unwrap();
    assert_eq!(api.written(), written);
    next.record(&client("a")).await.unwrap();
}

/// A write refused for another holder's claim, before any read: the lock
/// is refused and the watch ends at once.
#[tokio::test(start_paused = true)]
async fn a_write_that_meets_another_holder_ends_this_one() {
    let api = FakeApi::new();
    let first = opened(&api).await.store;
    let watch = watched(&first);
    after(1).await;
    let next = tokio::spawn({
        let api = api.clone();
        async move { opened(&api).await }
    });
    after(1).await;
    let said = first.record(&client("a")).await.unwrap_err().to_string();
    assert!(said.contains("another server has taken"), "{said}");
    assert_eq!(watch.await.unwrap(), (Lost::Superseded, 2));
    assert!(api.keys(CLIENT).is_empty());
    next.await.unwrap().store.give_back().await.unwrap();
    // One that claimed and gave back since is another holder all the same.
    let third = opened(&api).await.store;
    let fourth = tokio::spawn({
        let api = api.clone();
        async move { opened(&api).await.store.give_back().await }
    });
    fourth.await.unwrap().unwrap();
    third.inner.proof.shown((third.inner.proof.now)());
    assert!(third.record(&client("a")).await.is_err());
    assert!(third.inner.proof.over.is_cancelled());
}

/// With the API gone, this server is the holder for 15 s from the last
/// request that showed it so, a write as well as a read, and no longer;
/// a failure before that ends nothing. From then on it writes nothing and
/// is told frozen, until a read shows it the holder again; what it wrote
/// before is there, and it goes on.
#[tokio::test(start_paused = true)]
async fn without_the_api_the_proof_lasts_15_s() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let (watch, turns) = watched_turning(&store);
    after(6).await;
    api.down(true);
    after(8).await;
    // Reads at 5 (served) and 10 (not): served again at 15 and 20.
    api.down(false);
    after(8).await;
    store.record(&client("a")).await.unwrap();
    api.down(true);
    // Written at 22: until 37.
    after(14).await;
    assert!(!watch.is_finished());
    assert_eq!(store.inner.proof.left(), Duration::from_secs(1));
    assert!(store.is_ours() && turns.lock().unwrap().is_empty());
    after(2).await;
    assert!(!store.is_ours());
    api.down(false);
    let said = store.record(&client("b")).await.unwrap_err().to_string();
    assert!(said.contains("nothing shows this server"), "{said}");
    assert!(store.forget(&client("a")).await.is_err());
    // The read at 40.
    after(3).await;
    assert!(store.is_ours());
    assert_eq!(*turns.lock().unwrap(), [(true, 37), (false, 40)]);
    store.record(&client("b")).await.unwrap();
    assert_eq!(api.keys(CLIENT).len(), 2);
    api.down(true);
    after(200).await;
    api.down(false);
    after(6).await;
    let turned: Vec<u64> = turns.lock().unwrap().iter().map(|(_, at)| *at).collect();
    let &[froze, thawed, froze_again, thawed_again] = &turned[..] else {
        panic!("not frozen and thawed again: {turned:?}");
    };
    let lapsed = (thawed - froze) + (thawed_again - froze_again);
    assert_eq!(store.not_ours_for(), Duration::from_secs(lapsed));
    assert!(store.is_ours() && !watch.is_finished());
    watch.abort();
    store.give_back().await.unwrap();
    assert!(api.given_back());
    assert!(store.record(&client("b")).await.is_err());
}

/// What a record that is not written says: "later" while the API does not
/// answer, whichever request it is, and once nothing shows this server the
/// holder; not when it answers and refuses.
#[tokio::test(start_paused = true)]
async fn a_record_waits_only_for_an_api_that_does_not_answer() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let later = async || match store.record(&client("a")).await {
        Err(NotRecorded::Later(_)) => true,
        Err(NotRecorded::Refused(_)) => false,
        Ok(()) => panic!("written"),
    };
    for (puts, get, expected) in [
        (vec![Fault::Unavailable], None, true),
        (vec![Fault::Conflict], Some(Fault::Unavailable), true),
        (vec![Fault::Refused], None, false),
        (vec![Fault::Conflict], Some(Fault::Refused), false),
        (vec![Fault::Conflict, Fault::Conflict], None, false),
        (vec![Fault::AnswerLost], None, true),
    ] {
        api.fail_puts(puts.clone());
        api.fail_gets(get);
        assert_eq!(later().await, expected, "{puts:?} {get:?}");
    }
    after(20).await;
    assert!(!store.is_ours());
    assert!(later().await);
}

/// A server stopped while frozen cannot give the Secret back, and the next
/// one waits; with the API there again and nobody else, it can.
#[tokio::test(start_paused = true)]
async fn a_stop_while_frozen_leaves_the_next_start_to_wait() {
    for back in [false, true] {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        api.down(true);
        after(30).await;
        assert!(!store.is_ours());
        api.down(!back);
        assert_eq!(store.give_back().await.is_ok(), back);
        api.down(false);
        let waited = if back { 0 } else { WAIT.as_secs() };
        assert_eq!(timed(opened(&api)).await.1, waited);
    }
}

/// A frozen server that finds another holder, or none, when it can read
/// again has to stop: it says which, never thaws, and writes nothing.
#[tokio::test(start_paused = true)]
async fn a_frozen_server_that_is_not_the_holder_stops() {
    for (named, lost) in [(true, Lost::Superseded), (false, Lost::Unnamed)] {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        let (watch, turns) = watched_turning(&store);
        api.down(true);
        after(31).await;
        api.edit(|data| {
            data.remove(HOLDER);
            if named {
                data.insert(HOLDER.into(), json!(holder_value("another", false)));
            }
        });
        let written = api.written();
        api.down(false);
        assert_eq!(watch.await.unwrap(), (lost, 35));
        assert_eq!(*turns.lock().unwrap(), [(true, 15)]);
        assert!(!store.is_ours());
        store.give_back().await.unwrap();
        assert_eq!(api.written(), written);
        let says = if named {
            "another server has taken"
        } else {
            "names no holder"
        };
        assert!(lost.to_string().contains(says), "{lost}");
    }
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// The log has one line for a freeze, however long, with what the last
/// read came to, and one for the thaw; the reads that fail are warned of
/// before the freeze alone.
fn a_freeze_and_a_thaw_are_said_once_each(alone) {
    let logged = alone.capture();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        let watch = watched(&store);
        api.down(true);
        after(101).await;
        let frozen = logged.lines("Locks: frozen: for 15 s");
        assert_eq!(frozen.len(), 1);
        assert!(frozen[0].contains("no route"), "{frozen:?}");
        let failed = logged.lines("could not be read again").len();
        assert!((1..=2).contains(&failed), "{failed}");
        assert!(logged.lines("Locks: granted again").is_empty());
        api.down(false);
        after(20).await;
        assert_eq!(logged.lines("Locks: granted again").len(), 1);
        assert_eq!(logged.lines("Locks: frozen").len(), 1);
        watch.abort();
    });
}
}

/// Somebody edits the Secret, this server still its holder: a write that
/// meets the edit, and the next read, each put the server's own keys back
/// and leave the rest as edited.
#[tokio::test(start_paused = true)]
async fn an_edit_by_hand_is_answered_with_the_servers_own_keys() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let (a, b) = (client("a"), client("b"));
    store.record(&a).await.unwrap();
    let edit = || {
        api.edit(|data| {
            data.remove(&key_of(&a));
            data.insert(STATE.into(), json!("dG9ybg=="));
            data.insert(format!("{CLIENT}stray"), json!("aGk="));
            data.insert("theirs".into(), json!("aGk="));
        });
    };
    edit();
    store.record(&b).await.unwrap();
    let ours = |records: &[&Record]| {
        let mut keys: Vec<String> = records.iter().map(|record| key_of(record)).collect();
        keys.sort();
        assert_eq!(api.keys(CLIENT), keys);
        assert_ne!(api.value(STATE).unwrap(), b"torn");
        assert_eq!(api.value("theirs").unwrap(), b"hi");
    };
    ours(&[&a, &b]);
    edit();
    let watch = watched(&store);
    after(6).await;
    ours(&[&a, &b]);
    let written = api.written();
    after(20).await;
    assert_eq!(api.written(), written, "written with nothing changed");
    assert!(!watch.is_finished());
    // Changed again while it is written again: refused, and no more tried.
    api.fail_puts([Fault::Conflict, Fault::Conflict]);
    assert!(store.record(&client("c")).await.is_err());
    assert_eq!(api.written(), written);
    watch.abort();
}

crate::test_children::alone_test! {
crate::test_children::Setup::Plain,
/// Somebody's edit is warned of, once each time; what this server's own
/// lost write left there is not. No value of the Secret is logged.
fn an_edit_by_hand_is_warned_of(alone) {
    let logged = alone.capture();
    let warned = || logged.lines("was changed by something else").len();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        let watch = watched(&store);
        api.fail_puts([Fault::AnswerLost]);
        assert!(store.record(&client("a")).await.is_err());
        after(6).await;
        assert!(api.keys(CLIENT).is_empty());
        assert_eq!(warned(), 0);
        api.edit(|data| drop(data.insert(STATE.into(), json!("dG9ybg=="))));
        after(11).await;
        assert_eq!(warned(), 1);
        api.edit(|_| ());
        store.record(&client("a")).await.unwrap();
        assert_eq!(warned(), 2);
        let secret = api.secret();
        for value in secret["data"].as_object().unwrap().values() {
            assert!(logged.lines(value.as_str().unwrap()).is_empty());
        }
        watch.abort();
    });
}
}

/// Somebody deletes `holder` alone, or wipes the Secret: the next read,
/// and a write that meets it, each put all of the server's keys back; it
/// goes on, and a start after that finds a holder to wait for.
#[tokio::test(start_paused = true)]
async fn a_secret_that_names_no_holder_is_written_again() {
    for wiped in [false, true] {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        let (a, b) = (client("a"), client("b"));
        store.record(&a).await.unwrap();
        let watch = watched(&store);
        let ours = || ["holder", "state"].map(|key| api.value(key));
        let before = ours();
        let edit = || {
            api.edit(|data| data.retain(|key, _| !wiped && key != HOLDER));
            assert!(api.value(HOLDER).is_none());
        };
        edit();
        after(6).await;
        assert_eq!(
            (ours(), api.keys(CLIENT)),
            (before.clone(), vec![key_of(&a)])
        );
        edit();
        store.record(&b).await.unwrap();
        assert_eq!((ours(), api.keys(CLIENT).len()), (before, 2));
        after(20).await;
        assert!(!watch.is_finished());
        assert_eq!(timed(opened(&api)).await.1, WAIT.as_secs());
    }
}

/// It proves nobody the holder all the same. While it cannot be written,
/// the proof ends 15 s after the last read that showed one; and from then
/// on, when another may have claimed it and served since, it is not
/// written, and the server stops.
#[tokio::test(start_paused = true)]
async fn a_secret_that_names_no_holder_proves_nothing() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let watch = watched(&store);
    let written = api.written();
    api.fail_puts([Fault::Unavailable; 3]);
    api.edit(|data| drop(data.remove(HOLDER)));
    let ended = watch.await.unwrap();
    assert_eq!(ended, (Lost::Unnamed, VALID_FOR.as_secs()));
    api.kept().puts.clear();
    let said = store.inner.read().await.unwrap_err().to_string();
    assert!(said.contains("names no holder"), "{said}");
    assert_eq!(api.written(), written);
}

/// Another claims the Secret, and it is wiped: written again by the holder
/// in its 15 s, it ends the other's wait, and one of the two serves.
#[tokio::test(start_paused = true)]
async fn a_claim_wiped_during_its_wait_starts_nobody() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let watch = watched(&store);
    after(6).await;
    let next = tokio::spawn({
        let api = api.clone();
        async move { timed(refused(&api)).await }
    });
    after(1).await;
    assert_ne!(api.value(HOLDER).unwrap(), held_by(&store));
    api.edit(|data| data.clear());
    let (said, took) = next.await.unwrap();
    assert!(said.contains("another server claimed"), "{said}");
    assert_eq!(took, WAIT.as_secs());
    assert_eq!(api.value(HOLDER).unwrap(), held_by(&store));
    assert!(!watch.is_finished());
    watch.abort();
}

/// What `holder` is while `store`'s server holds the Secret.
fn held_by(store: &SecretStore) -> Vec<u8> {
    STANDARD
        .decode(holder_value(&store.inner.id, false))
        .unwrap()
}

/// A start that finds no holder waits when the Secret has a number or a
/// record in it, whose server may still run.
#[tokio::test(start_paused = true)]
async fn a_start_waits_where_only_the_holder_is_gone() {
    for left in [STATE, CLIENT] {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        store.record(&client("a")).await.unwrap();
        api.edit(|data| data.retain(|key, _| key.starts_with(left)));
        assert_eq!(timed(opened(&api)).await.1, WAIT.as_secs(), "{left}");
    }
}

/// Each way a record's write fails is an error; memory keeps the record
/// before it, which the next read puts back if the write was taken after
/// all, and the next write is made anew.
#[tokio::test(start_paused = true)]
async fn a_record_that_fails_leaves_the_one_before() {
    let old = client("a");
    let new = Record {
        epoch: 5,
        ..old.clone()
    };
    for (fault, taken) in [
        (Fault::Unavailable, false),
        (Fault::Refused, false),
        (Fault::AnswerLost, true),
    ] {
        let api = FakeApi::new();
        let store = opened(&api).await.store;
        store.record(&old).await.unwrap();
        let there = || api.value(&key_of(&old));
        api.fail_puts([fault]);
        assert!(store.record(&new).await.is_err());
        let held = if taken { &new } else { &old };
        assert_eq!(there(), held.encoded(), "{fault:?}");
        let watch = watched(&store);
        after(6).await;
        assert_eq!(there(), old.encoded(), "{fault:?}");
        store.record(&new).await.unwrap();
        assert_eq!(there(), new.encoded(), "{fault:?}");
        // Taken with its answer lost, and asked for again before any
        // read: found there, with no write more.
        api.fail_puts([Fault::AnswerLost]);
        let newer = Record {
            epoch: 6,
            ..old.clone()
        };
        assert!(store.record(&newer).await.is_err());
        let written = api.written();
        store.record(&newer).await.unwrap();
        assert_eq!((there(), api.written()), (newer.encoded(), written));
        // The read a refused write is followed by fails too.
        api.edit(|_| ());
        api.fail_gets([Fault::Unavailable]);
        assert!(store.record(&old).await.is_err());
        assert_eq!(there(), newer.encoded());
        watch.abort();
    }
}

/// A record longer than a record may be is refused with nothing sent.
#[tokio::test(start_paused = true)]
async fn too_long_a_record_is_refused() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let written = api.written();
    let long = client(&"x".repeat(super::super::MOST_PART_BYTES + 1));
    assert!(store.record(&long).await.is_err());
    assert_eq!(api.written(), written);
}

/// A removal that fails is out of memory all the same, and out of the
/// Secret after the next read: a record memory counts on is always there.
#[tokio::test(start_paused = true)]
async fn a_removal_that_fails_is_made_good() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    let a = client("a");
    store.record(&a).await.unwrap();
    api.fail_puts([Fault::Unavailable]);
    store.forget(&a).await.unwrap();
    assert_eq!(api.keys(CLIENT), [key_of(&a)]);
    let watch = watched(&store);
    after(6).await;
    assert!(api.keys(CLIENT).is_empty());
    let written = api.written();
    store.forget(&a).await.unwrap();
    assert_eq!(api.written(), written, "nothing to remove");
    watch.abort();
}

/// A record that would take the Secret past its bound is refused, one that
/// fills it to the byte is written, and the Secret can still be given
/// back and claimed.
#[tokio::test(start_paused = true)]
async fn a_full_secret_refuses_a_record() {
    let api = FakeApi::new();
    let store = opened(&api).await.store;
    // A name whose record is a multiple of three bytes, as every size
    // here, so that sizes in base64 are exact.
    let record = client("abcd");
    let size = record.encoded().unwrap().len();
    assert_eq!(size % 3, 0);
    let taken = {
        let held = store.inner.held.lock().await;
        bytes_of(&held.last)
    };
    let room = MOST_BYTES - taken - "filler".len() - key_of(&record).len() - size;
    assert_eq!(room % 3, 0);
    let fill = |bytes: usize| {
        api.edit(|data| {
            data.insert("filler".into(), json!(STANDARD.encode(vec![0; bytes])));
        });
    };
    let watch = watched(&store);
    fill(room + 3);
    after(6).await;
    let refused = store.record(&record).await.unwrap_err().to_string();
    assert!(refused.contains("the Secret is full"), "{refused}");
    assert!(api.keys(CLIENT).is_empty());
    fill(room);
    after(6).await;
    store.record(&record).await.unwrap();
    watch.abort();
    store.give_back().await.unwrap();
    assert_eq!(opened(&api).await.records, [record]);
}

/// A key and a value count, a value for the bytes it stands for.
#[test]
fn the_size_of_a_secret_is_its_keys_and_values() {
    let read = json!({
        "metadata": {"resourceVersion": "1"},
        "data": {"ab": STANDARD.encode([0; 30]), "c": STANDARD.encode([0; 3])},
    });
    let object = Object::read(read.to_string().as_bytes()).ok().unwrap();
    assert_eq!(bytes_of(&object), 2 + 30 + 1 + 3);
    assert_eq!(MOST_BYTES, 983_040);
}

/// While the API cannot be had a start asks again, at 1, 2, 4 and then
/// every 8 s, and starts when it can; what the API refuses ends it.
#[tokio::test(start_paused = true)]
async fn a_start_asks_until_the_api_is_there() {
    let api = FakeApi::new();
    api.fail_gets([Fault::Unavailable; 5]);
    let (first, took) = timed(opened(&api)).await;
    assert_eq!(took, 1 + 2 + 4 + 8 + 8);
    first.store.give_back().await.unwrap();
    api.fail_gets([Fault::Refused]);
    let (said, took) = timed(refused(&api)).await;
    assert!(said.contains("403") && took == 0, "{said}");
    let written = api.written();
    api.fail_puts([Fault::Refused]);
    assert!(refused(&api).await.contains("403"));
    assert_eq!(api.written(), written);
}

/// A claim whose answer was lost is found to be this server's own: it is
/// not taken for another holder's, and the server before it is waited for
/// if it was there.
#[tokio::test(start_paused = true)]
async fn a_claim_whose_answer_was_lost_is_known_again() {
    let api = FakeApi::new();
    api.fail_puts([Fault::AnswerLost]);
    let (first, took) = timed(opened(&api)).await;
    assert_eq!((first.found, took, api.written()), (Number::Absent, 1, 1));
    assert_eq!(api.value(STATE), Some(state_encoded(first.number)));
    first.store.record(&client("a")).await.unwrap();

    api.fail_puts([Fault::Unavailable, Fault::Conflict, Fault::AnswerLost]);
    let (next, took) = timed(opened(&api)).await;
    assert_eq!(took, 1 + 2 + 4 + WAIT.as_secs());
    assert_eq!(next.number, StateNumber::after(first.number.get()));
    assert_eq!(next.records, [client("a")]);
}

/// A server that claims while another waits is the one that starts.
#[tokio::test(start_paused = true)]
async fn of_two_that_wait_the_last_to_claim_starts() {
    let api = FakeApi::new();
    opened(&api).await;
    let waits = tokio::spawn({
        let api = api.clone();
        async move { refused(&api).await }
    });
    after(3).await;
    let (last, took) = timed(opened(&api)).await;
    assert_eq!(took, WAIT.as_secs());
    let said = waits.await.unwrap();
    assert!(said.contains("another server claimed"), "{said}");
    last.store.record(&client("a")).await.unwrap();
}

/// A wait given up (a shutdown) leaves the claim not given back: the
/// holder before it may still run, and the next start waits as well.
#[tokio::test(start_paused = true)]
async fn a_wait_given_up_is_waited_for_again() {
    let api = FakeApi::new();
    opened(&api).await;
    let stop = CancellationToken::new();
    let waits = stop.run_until_cancelled(SecretStore::open(api.clone(), clock()));
    let stops = async {
        after(5).await;
        stop.cancel();
    };
    let (waited, ()) = tokio::join!(waits, stops);
    assert!(waited.is_none() && !api.given_back());
    assert_eq!(timed(opened(&api)).await.1, WAIT.as_secs());
}

/// A read whose API is gone at the end of the wait is asked again.
#[tokio::test(start_paused = true)]
async fn the_wait_ends_with_a_read_that_is_answered() {
    let api = FakeApi::new();
    opened(&api).await;
    let waits = tokio::spawn({
        let api = api.clone();
        async move { timed(opened(&api)).await.1 }
    });
    after(1).await;
    api.fail_gets([Fault::Unavailable]);
    assert_eq!(waits.await.unwrap(), WAIT.as_secs() + 1);
}

/// What names no version is no Secret to write from, whatever else it
/// holds: there is no body without one. The error says nothing of what
/// was read.
#[test]
fn an_object_is_only_made_of_an_answer_with_a_version() {
    for (body, why) in [
        (json!({"data": {"k": "c2VjcmV0"}}), "no resourceVersion"),
        (json!({"metadata": {}}), "no resourceVersion"),
        (
            json!({"metadata": {"resourceVersion": ""}}),
            "no resourceVersion",
        ),
        (
            json!({"metadata": {"resourceVersion": 5}}),
            "no resourceVersion",
        ),
        (json!("c2VjcmV0"), "no JSON object"),
    ] {
        let said = Object::read(body.to_string().as_bytes()).err().unwrap();
        assert!(said.contains(why) && !said.contains("c2VjcmV0"), "{said}");
    }
    let whole = json!({"metadata": {"resourceVersion": "41"}, "data": {"k": "c2VjcmV0"}});
    let object = Object::read(whole.to_string().as_bytes()).ok().unwrap();
    let written = object.with_data([("n".to_string(), "aGk=".to_string())]);
    let body: Value = serde_json::from_slice(&written.body()).unwrap();
    assert_eq!(
        body,
        json!({"metadata": {"resourceVersion": "41"}, "data": {"n": "aGk="}})
    );
}
