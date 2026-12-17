//! Tests that watch what is logged, each in a process of its own
//!
//! Whether a `tracing` event reaches a subscriber is decided by state the
//! whole process shares: the level every event is first held against
//! (`LevelFilter::current()`) and the `Interest` cached in each callsite
//! when it is first reached. A reload of a filter, from any thread,
//! recomputes both for every callsite
//! (`tracing_core::callsite::rebuild_interest_cache`), and while a single
//! subscriber is registered it asks the default subscriber *of the thread
//! doing it*. A thread with none answers that no callsite is wanted.
//!
//! The tests of a binary run as threads of one process, and several reload
//! a filter (`AdminContext::for_test` does, on every call). A test that had
//! installed a subscriber for its own thread (`set_default`) lost an event
//! whenever such a reload, from another test's thread, landed while the
//! event's callsite was being reached for the first time: the other
//! thread's "not wanted" was stored over the test's "wanted". About one run
//! of the library's tests in sixty
//! (`log_level::tests::handle_set_actually_changes_event_filtering`).
//!
//! So a test that installs a subscriber is an
//! [`alone_test`](crate::test_children::alone_test): it runs again in a
//! child of its own, where no other test runs, and installs the
//! subscriber there with [`Alone::install`] (`set_global_default`), for
//! the whole child, as `main.rs` installs the daemon's, so any thread of
//! the test, or of the code it drives, is answered by it.
//! `tests/test_architecture.rs` keeps subscribers from being installed
//! anywhere else.

use crate::test_children::Alone;

impl Alone {
    /// Installs `subscriber` for the whole process, as `main.rs` does.
    pub(crate) fn install<S>(&self, subscriber: S)
    where
        S: tracing::Subscriber + Send + Sync + 'static,
    {
        tracing::subscriber::set_global_default(subscriber)
            .expect("only one subscriber is installed in a process of its own");
    }

    /// Installs a subscriber that keeps every line logged, at every level,
    /// without colours: what [`Logged::lines`] reads back.
    pub(crate) fn capture(&self) -> Logged {
        let logged = Logged::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logged.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        self.install(subscriber);
        logged
    }
}

/// What a test's process logged ([`Alone::capture`]).
#[derive(Clone, Default)]
pub(crate) struct Logged(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Logged {
    /// The lines logged so far that contain `text`.
    pub(crate) fn lines(&self, text: &str) -> Vec<String> {
        let bytes = self.0.lock().unwrap_or_else(|p| p.into_inner()).clone();
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_string)
            .collect()
    }
}

impl std::io::Write for Logged {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logged {
    type Writer = Logged;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}
