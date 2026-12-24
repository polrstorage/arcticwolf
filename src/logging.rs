//! Where the daemon's log lines go: to standard output, from a thread of
//! their own, so that nothing that logs waits for whoever reads them.
//!
//! In a pod standard output is a pipe the container runtime reads, 64 KiB
//! by default (`pipe(7)`). With the runtime stopped it fills, and a write
//! to it then waits for a reader: every request that logs a line would.
//! So a line is put in memory, [`HELD`] bytes of them at the most, and the
//! thread writes them out. With no room left a line is lost and counted
//! (`server.log_lines_lost_total` in the metrics), and so is every one
//! after it until the thread has written what it had and takes what waits:
//! there it says, in one line, how many were lost.
//!
//! What this does not cover: the lines still in memory when the process is
//! killed or aborts are gone. One that exits waits for them,
//! [`EXIT_WAIT`] at the most ([`Flushed`]).
//!
//! Not `tracing-appender`'s `non_blocking` (0.2.6): its queue is bounded in
//! lines, not bytes, and with the queue full its guard says so with a
//! `println!` (`WorkerGuard::drop`), which waits for the very reader that
//! is not there, for ever.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The bytes of lines that may wait to be written, 4 MiB. As many again
/// may be with the thread that writes them: twice this is the most memory
/// the log takes.
pub const HELD: usize = 4_194_304;

/// How long an exit waits for the lines in memory to be written. A reader
/// that is there takes them in milliseconds; without one this is how much
/// later the process exits.
pub const EXIT_WAIT: Duration = Duration::from_secs(2);

/// The log: `tracing`'s writer (as `Arc<Log>`), one `write` a line.
#[derive(Debug)]
pub struct Log {
    queue: Mutex<Queue>,
    /// Something was logged.
    logged: Condvar,
    /// The thread is done with what it took.
    written: Condvar,
    /// The most bytes `Queue::held` holds: [`HELD`].
    room: usize,
    /// Every line lost since the start.
    lost_total: Arc<AtomicU64>,
}

#[derive(Debug)]
struct Queue {
    /// Whole lines, in order.
    held: Vec<u8>,
    /// How many calls to `write` made `held`.
    lines: u64,
    /// Lines lost after those of `held`, not told yet.
    lost: u64,
    /// Something was logged since the thread last took the queue.
    logged: bool,
    /// The thread is writing what it took.
    writing: bool,
}

/// Has the lines in memory written when it is dropped, waiting
/// [`EXIT_WAIT`] at the most.
#[must_use = "dropped at once, it waits for nothing"]
#[derive(Debug)]
pub struct Flushed(Arc<Log>);

impl Drop for Flushed {
    fn drop(&mut self) {
        self.0.flush(EXIT_WAIT);
    }
}

impl Log {
    /// The log to standard output, its lost lines counted in `lost_total`;
    /// and what the end of `main` waits for it with.
    pub fn to_stdout(lost_total: Arc<AtomicU64>) -> io::Result<(Arc<Self>, Flushed)> {
        let log = Self::to(io::stdout(), HELD, lost_total)?;
        Ok((Arc::clone(&log), Flushed(log)))
    }

    fn to(
        out: impl Write + Send + 'static,
        room: usize,
        lost_total: Arc<AtomicU64>,
    ) -> io::Result<Arc<Self>> {
        let log = Arc::new(Self {
            queue: Mutex::new(Queue {
                // The room taken at once, here and in `write_out`: a line
                // is then only copied under the lock, and no buffer grows
                // past it (a `Vec` that grows doubles).
                held: Vec::with_capacity(room),
                lines: 0,
                lost: 0,
                logged: false,
                writing: false,
            }),
            logged: Condvar::new(),
            written: Condvar::new(),
            room,
            lost_total,
        });
        let writer = Arc::clone(&log);
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || writer.write_out(out))?;
        Ok(log)
    }

    /// Waits until every line logged so far is written, or was refused by
    /// the output, for `at_most`: whether it was so.
    pub fn flush(&self, at_most: Duration) -> bool {
        let waited = self
            .written
            .wait_timeout_while(self.queue(), at_most, |q| q.logged || q.writing);
        let (_queue, waited) = waited.unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, line: &[u8]) {
        let mut queue = self.queue();
        // Once a line is lost so are those after it, until the thread
        // takes the queue: they are told of in one place, in their place.
        if queue.lost > 0 || line.len() > self.room.saturating_sub(queue.held.len()) {
            queue.lost += 1;
            self.lost_total.fetch_add(1, Ordering::Relaxed);
        } else {
            queue.held.extend_from_slice(line);
            queue.lines += 1;
        }
        queue.logged = true;
        drop(queue);
        self.logged.notify_one();
    }

    /// The thread's work: the queue taken whole and written, with no lock
    /// held while it waits for `out`.
    fn write_out(&self, mut out: impl Write) {
        let mut taken = Vec::with_capacity(self.room);
        loop {
            let waited = self.logged.wait_while(self.queue(), |q| !q.logged);
            let mut queue = waited.unwrap_or_else(PoisonError::into_inner);
            queue.logged = false;
            queue.writing = true;
            std::mem::swap(&mut queue.held, &mut taken);
            let lines = std::mem::take(&mut queue.lines);
            let lost = std::mem::take(&mut queue.lost);
            drop(queue);

            // What the output refuses is lost too, and told of with the
            // next line that comes: nothing is tried again before.
            let untold = if out.write_all(&taken).and_then(|()| out.flush()).is_err() {
                self.lost_total.fetch_add(lines, Ordering::Relaxed);
                lost + lines
            } else if lost > 0 && out.write_all(told(lost).as_bytes()).is_err() {
                lost
            } else {
                0
            };
            taken.clear();

            let mut queue = self.queue();
            queue.lost += untold;
            queue.writing = false;
            drop(queue);
            self.written.notify_all();
        }
    }
}

/// The line that stands where `lost` lines do not, whatever the log level.
fn told(lost: u64) -> String {
    format!(
        "{}  WARN arcticwolf::logging: {lost} log line(s) lost here: the log could not be \
         written as fast as they came, and the server does not wait for it\n",
        crate::admin::audit::rfc3339_micros_now()
    )
}

/// Never waits for the output, and never fails.
impl Write for &Log {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.put(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const DEADLINE: Duration = Duration::from_secs(30);

    /// An output that takes nothing while it is `shut`, and fails while it
    /// is `broken`.
    #[derive(Default)]
    struct Pipe {
        shut: bool,
        broken: bool,
        /// A write waits for it to open.
        waiting: bool,
        text: Vec<u8>,
    }

    #[derive(Clone, Default)]
    struct Output(Arc<(Mutex<Pipe>, Condvar)>);

    impl Output {
        fn set(&self, change: impl FnOnce(&mut Pipe)) {
            change(&mut self.0.0.lock().unwrap());
            self.0.1.notify_all();
        }

        /// Waits until the log's thread waits in a write.
        fn stuck(&self) {
            let pipe = self.0.0.lock().unwrap();
            let waited = self.0.1.wait_timeout_while(pipe, DEADLINE, |p| !p.waiting);
            assert!(!waited.unwrap().1.timed_out(), "nothing is written");
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.0.lock().unwrap().text.clone()).unwrap()
        }
    }

    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut pipe = self.0.0.lock().unwrap();
            while pipe.shut {
                pipe.waiting = true;
                self.0.1.notify_all();
                pipe = self.0.1.wait(pipe).unwrap();
            }
            pipe.waiting = false;
            if pipe.broken {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            pipe.text.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn log(room: usize) -> (Arc<Log>, Output, Arc<AtomicU64>) {
        let (output, lost) = (Output::default(), Arc::new(AtomicU64::new(0)));
        let log = Log::to(output.clone(), room, Arc::clone(&lost)).unwrap();
        (log, output, lost)
    }

    fn say(mut log: &Log, line: &str) {
        assert_eq!(log.write(line.as_bytes()).unwrap(), line.len());
    }

    /// `text` with its lines on lost lines cut to how many they say.
    fn cut(text: &str) -> Vec<String> {
        let cut = |line: &str| match line.split_once("arcticwolf::logging: ") {
            Some((_, said)) => said.split(" log line(s) lost here").next().unwrap().into(),
            None => line.to_string(),
        };
        text.lines().map(cut).collect()
    }

    /// While the output takes nothing, lines are kept as long as there is
    /// room; then lost and counted, a shorter one that would have fitted
    /// too. One line says how many, in their place.
    #[test]
    fn lines_without_room_are_lost_counted_and_told_of_once() {
        let (log, output, lost) = log(13);
        output.set(|pipe| pipe.shut = true);
        say(&log, "first\n");
        output.stuck();
        for line in ["kept1\n", "kept2\n", "lost1\n", "\n", "lost3\n"] {
            say(&log, line);
        }
        assert_eq!(lost.load(Ordering::Relaxed), 3);
        assert_eq!(output.text(), "");
        output.set(|pipe| pipe.shut = false);
        assert!(log.flush(DEADLINE));
        say(&log, "after\n");
        assert!(log.flush(DEADLINE));
        assert_eq!(
            cut(&output.text()),
            ["first", "kept1", "kept2", "3", "after"]
        );
        assert_eq!(lost.load(Ordering::Relaxed), 3);
    }

    /// A line takes the room to its last byte. One that could never fit is
    /// lost, and told of with no other line behind it.
    #[test]
    fn a_line_longer_than_the_room_is_lost_and_told_of() {
        let (log, output, lost) = log(5);
        say(&log, "fits\n");
        assert!(log.flush(DEADLINE));
        say(&log, "longer\n");
        assert!(log.flush(DEADLINE));
        assert_eq!(cut(&output.text()), ["fits", "1"]);
        assert_eq!(lost.load(Ordering::Relaxed), 1);
    }

    /// Lines the output refuses are lost, counted once each, and told of
    /// when it takes lines again; waiting for them ends.
    #[test]
    fn lines_the_output_refuses_are_lost_and_counted_once() {
        let (log, output, lost) = log(100);
        output.set(|pipe| pipe.broken = true);
        for line in ["one\n", "two\n"] {
            say(&log, line);
            assert!(log.flush(DEADLINE));
        }
        assert_eq!(lost.load(Ordering::Relaxed), 2);
        output.set(|pipe| pipe.broken = false);
        // Lost with those before it, whose place this is.
        say(&log, "three\n");
        assert!(log.flush(DEADLINE));
        say(&log, "four\n");
        assert!(log.flush(DEADLINE));
        assert_eq!(cut(&output.text()), ["3", "four"]);
        assert_eq!(lost.load(Ordering::Relaxed), 3);
    }

    /// `tracing`'s writer waits for nothing and never fails, a flush of it
    /// neither, with an output that takes nothing and with one that
    /// refuses. (Nothing flushes it today: tracing-subscriber's `fmt`
    /// layer only writes.)
    #[test]
    fn writing_and_flushing_never_wait_and_never_fail() {
        let (log, output, _) = log(100);
        output.set(|pipe| pipe.shut = true);
        say(&log, "being written\n");
        output.stuck();
        // On a thread, so that one that waits fails the test.
        let (done, answered) = std::sync::mpsc::channel();
        let logging = Arc::clone(&log);
        std::thread::spawn(move || {
            say(&logging, "waiting\n");
            done.send(Write::flush(&mut &*logging)).unwrap();
        });
        answered.recv_timeout(DEADLINE).unwrap().unwrap();
        assert_eq!(output.text(), "");
        output.set(|pipe| (pipe.shut, pipe.broken) = (false, true));
        assert!(log.flush(DEADLINE));
        say(&log, "refused\n");
        Write::flush(&mut &*log).unwrap();
    }

    /// Waiting for the lines ends when its time does, with an output that
    /// takes nothing: with a line being written, and with one waiting.
    #[test]
    fn waiting_for_an_output_that_takes_nothing_ends() {
        let (log, output, _) = log(100);
        output.set(|pipe| pipe.shut = true);
        say(&log, "being written\n");
        output.stuck();
        let wait = Duration::from_millis(50);
        let began = Instant::now();
        assert!(!log.flush(wait));
        assert!(began.elapsed() >= wait);
        say(&log, "waiting\n");
        assert!(!log.flush(wait));
        output.set(|pipe| pipe.shut = false);
        assert!(log.flush(DEADLINE));
        assert_eq!(output.text(), "being written\nwaiting\n");
    }
}
